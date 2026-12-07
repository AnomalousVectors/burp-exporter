package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mockStatic;

import java.util.AbstractList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.ControlStatusBridge;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.export.BulkOutcomeBreakdown;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.export.SearchDocumentRevision;

/** Exercises retry handoffs without traffic generation or an external database. */
class IndexingRetryCoordinatorRunOwnershipTest {
    private static final String INDEX = "tool-burp-traffic";
    private static final String URL = "https://opensearch.url:9200";

    @ParameterizedTest
    @CsvSource({"PROXY,proxy", "REPEATER,repeater", "REPEATER_TABS,repeater_tabs",
            "SCANNER,scanner", "EXTENSIONS,extensions", "INTRUDER,intruder",
            "SEQUENCER,sequencer", "BURP_AI,burp_ai",
            "proxy_history_snapshot,proxy_history", "proxy_websocket_history,proxy_history",
            "proxy_websocket_live,proxy"})
    void retryAdmissionAndCleanupUseRetainedRouteRatherThanExportedFields(String route, String source) {
        try (Fixture fixture = new Fixture()) {
            fixture.selectSources(source, "repeater");
            var document = routedDocument("route", route);
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(document), List.of(), 0)).isEqualTo(1);
            fixture.selectSources();
            assertThat(fixture.coordinator.purgeDisabledTraffic(fixture.token)).isEqualTo(1);
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(document), List.of(), 0)).isZero();
            assertThat(fixture.queue().totalBytesEstimate()).isZero();
            assertThat(ExportStats.getRetryQueueDrops("traffic")).isZero();
            assertThat(ExportStats.getPermanentDrops("traffic")).isZero();
            fixture.selectSources(source);
            assertThat(fixture.coordinator.getTotalQueueSize()).isZero();
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(document), List.of(), 0)).isEqualTo(1);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void retryDequeueSkipsDisabledOnlyBatchesAndKeepsSelectedStreamingIdentity(boolean stop) {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            fixture.selectSources("proxy", "repeater");
            var disabled = routedDocument("disabled", "PROXY");
            var selected = routedDocument("selected", "REPEATER");
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(disabled, selected), List.of(), 0)).isEqualTo(2);
            fixture.selectSources("repeater");
            if (stop) {
                RuntimeConfig.setExportStopping(true);
                RuntimeConfig.setExportRunning(false);
                client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                        URL, INDEX, List.of(selected))).thenReturn(new SearchClientWrapper.BulkResult(
                                BulkOutcomeBreakdown.classified(1, 1), List.of()));
                var result = fixture.coordinator.drainPendingRetriesDuringShutdown(1_000);
                assertThat(result.attempted()).isEqualTo(1);
                assertThat(result.recovered()).isEqualTo(1);
                assertThat(result.remaining()).isZero();
                client.verify(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                        URL, INDEX, List.of(selected)));
            } else {
                Object ownership = Reflect.call(fixture.coordinator, "captureRetryOwnership");
                Object batch = Reflect.call(fixture.coordinator, "takeRetryBatch", ownership, INDEX, 1);
                assertThat(Reflect.call(batch, "documents")).isEqualTo(List.of(selected));
                assertThat(selected.operationId()).isEqualTo("selected");
                assertThat(selected.searchRevision()).isEqualTo(new SearchDocumentRevision("capture-selected", 7));
                assertThat(Reflect.call(fixture.coordinator, "completeRetryBatch", ownership, batch, List.of()))
                        .isEqualTo(true);
            }
            assertThat(fixture.queue().totalBytesEstimate()).isZero();
            assertThat(ExportStats.getRetryQueueDrops("traffic")).isZero();
            assertThat(ExportStats.getPermanentDrops("traffic")).isZero();
        }
    }

    @Test
    void sourceChangeDuringSendFiltersFailedRemainderWithoutTouchingNonTraffic() {
        try (Fixture fixture = new Fixture()) {
            fixture.selectSources("proxy", "repeater");
            var disabled = routedDocument("disabled", "PROXY");
            var selected = routedDocument("selected", "REPEATER");
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(disabled, selected), List.of(), 0)).isEqualTo(2);
            Object ownership = Reflect.call(fixture.coordinator, "captureRetryOwnership");
            Object batch = Reflect.call(fixture.coordinator, "takeRetryBatch", ownership, INDEX, 10);
            fixture.selectSources("repeater");
            assertThat(fixture.coordinator.purgeDisabledTraffic(fixture.token)).isZero();
            assertThat(Reflect.call(fixture.coordinator, "completeRetryBatch", ownership, batch,
                    List.of(disabled, selected))).isEqualTo(true);
            assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactly(selected);
            var settings = new PreparedExportDocument("settings", "tool-burp-settings", "settings",
                    Map.of(), 32, new byte[] {'{', '}'});
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    settings.indexName(), "settings", List.of(settings), List.of(), 0)).isEqualTo(1);
            fixture.selectSources();
            assertThat(fixture.coordinator.purgeDisabledTraffic(fixture.token)).isEqualTo(1);
            assertThat(fixture.queue().snapshotDocuments(settings.indexName())).containsExactly(settings);
            assertThat(fixture.queue().totalBytesEstimate()).isEqualTo(32);
            assertThat(ExportStats.getPermanentDrops("traffic")).isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void delayedSelectionCleanupUsesLatestSelectionAndCannotTouchReplacement(boolean restart) {
        try (Fixture fixture = new Fixture()) {
            fixture.selectSources("proxy", "repeater");
            if (restart) fixture.discard(true);
            fixture.selectSources("proxy", "repeater");
            var document = routedDocument("retained", "PROXY");
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(document), List.of(), 0)).isEqualTo(1);
            assertThat(fixture.coordinator.purgeDisabledTraffic(fixture.token)).isZero();
            assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactly(document);
            assertThat(fixture.queue().totalBytesEstimate()).isEqualTo(32);
        }
    }

    @Test
    void stopDrainContinuesToAnotherIndexAfterRemovingItsOldestDisabledBatch() {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            AtomicLong now = new AtomicLong(100L);
            var queue = new RetryQueue(10, now::get);
            Reflect.set(fixture.coordinator, "queue", queue);
            queue.offer(INDEX, routedDocument("disabled", "PROXY"));
            now.set(200L);
            var settings = new PreparedExportDocument("settings", "tool-burp-settings", "settings",
                    Map.of(), 32, new byte[] {'{', '}'});
            queue.offer(settings.indexName(), settings);
            fixture.selectSources();
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                    URL, settings.indexName(), List.of(settings))).thenReturn(new SearchClientWrapper.BulkResult(
                            BulkOutcomeBreakdown.classified(1, 1), List.of()));

            var result = fixture.coordinator.drainPendingRetriesDuringShutdown(1_000);

            assertThat(result.attempted()).isEqualTo(1);
            assertThat(result.recovered()).isEqualTo(1);
            assertThat(result.remaining()).isZero();
            assertThat(queue.totalBytesEstimate()).isZero();
            client.verify(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                    URL, settings.indexName(), List.of(settings)));
            client.verifyNoMoreInteractions();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void authorizationPausedSingleAndBulkAdmissionHonorSourceChanges(boolean bulk) {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            fixture.selectSources("repeater");
            Reflect.set(fixture.coordinator, "authorizationRecoveryPaused", new AtomicBoolean(true));
            var disabled = routedDocument("disabled", "PROXY");
            var selected = routedDocument("selected", "REPEATER");
            if (bulk) {
                fixture.coordinator.pushPreparedBulkWithResult(URL, INDEX, List.of(disabled, selected), "traffic");
            } else {
                fixture.coordinator.pushPreparedDocumentWithResult(URL, disabled);
                fixture.coordinator.pushPreparedDocumentWithResult(URL, selected);
            }
            assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactly(selected);
            assertThat(fixture.queue().totalBytesEstimate()).isEqualTo(32);
            assertThat(ExportStats.getRetryQueueDrops("traffic")).isZero();
            client.verifyNoInteractions();
        }
    }

    private static PreparedExportDocument routedDocument(String operation, String route) {
        // Exported labels can be filtered out or describe an originating tool, not its reporter.
        return new PreparedExportDocument(operation, INDEX, "traffic",
                Map.of("burp", Map.of("reporting_tool", "Scanner")), 32, new byte[] {'{', '}'},
                route, new SearchDocumentRevision("capture-" + operation, 7));
    }

    @ParameterizedTest
    @CsvSource({"false,timeout", "true,timeout", "false,mapper_parsing_exception", "true,mapper_parsing_exception"})
    void delayedFailurePartitionCannotRefillDiscardedOrReplacementRun(boolean restart, String failureType)
            throws Exception {
        try (Fixture fixture = new Fixture()) {
            PausedDocuments documents = new PausedDocuments(document("old"), false);
            CompletableFuture<Integer> work = fixture.async(() -> fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", documents,
                    List.of(new SearchClientWrapper.FailedItem(0, failureType, "fixture")), 0));
            try {
                documents.awaitPaused();
                fixture.discardWithin(restart);
                documents.release();
                assertThat(work.get(5, TimeUnit.SECONDS)).isZero();
                assertThat(fixture.coordinator.getTotalQueueSize()).isZero();
                assertThat(fixture.queue().totalBytesEstimate()).isZero();
                assertThat(ExportStats.getPermanentDrops("traffic")).isZero();
                assertThat(ExportStats.getRetryQueueDrops("traffic")).isZero();
            } finally {
                documents.release();
                work.get(5, TimeUnit.SECONDS);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void delayedAuthorizationRetentionCannotCrossDiscard(boolean restart) throws Exception {
        try (Fixture fixture = new Fixture()) {
            Reflect.set(fixture.coordinator, "authorizationRecoveryPaused", new AtomicBoolean(true));
            List<String> statuses = new CopyOnWriteArrayList<>();
            ControlStatusBridge.register(statuses::add);
            PausedDocuments documents = new PausedDocuments(document("authorization"), true);
            CompletableFuture<Integer> work = fixture.async(() -> fixture.coordinator
                    .pushPreparedBulkWithResult(URL, INDEX, documents, "traffic").successCount());
            try {
                documents.awaitPaused();
                fixture.discardWithin(restart);
                documents.release();
                assertThat(work.get(5, TimeUnit.SECONDS)).isZero();
                assertThat(fixture.coordinator.getTotalQueueSize()).isZero();
                assertThat(fixture.queue().totalBytesEstimate()).isZero();
                assertThat(statuses).isEmpty();
            } finally {
                documents.release();
                work.get(5, TimeUnit.SECONDS);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void unscopedBulkKeepsItsOriginalOwnerAcrossDelayedFailurePartition(boolean restart) throws Exception {
        try (Fixture fixture = new Fixture()) {
            Reflect.set(fixture.coordinator, "outageMode", new AtomicBoolean(true));
            PausedDocuments documents = new PausedDocuments(document("unscoped-bulk"), false);
            CompletableFuture<Integer> work = CompletableFuture.supplyAsync(() -> {
                try (var client = mockStatic(SearchClientWrapper.class)) {
                    client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                            anyString(), anyString(), anyList())).thenReturn(new SearchClientWrapper.BulkResult(
                                    BulkOutcomeBreakdown.classified(0, 1),
                                    List.of(new SearchClientWrapper.FailedItem(0, "timeout", "fixture"))));
                    return fixture.coordinator.pushPreparedBulkWithResult(URL, INDEX, documents, "traffic")
                            .successCount();
                }
            });
            try {
                documents.awaitPaused();
                fixture.discardWithin(restart);
                ExportStats.resetForTests();
                documents.release();
                assertThat(work.get(5, TimeUnit.SECONDS)).isZero();
                assertThat(fixture.coordinator.getTotalQueueSize()).isZero();
                assertThat(Reflect.get(fixture.coordinator, "consecutiveFailures", AtomicInteger.class).get())
                        .isZero();
                assertThat(fixture.queue().totalBytesEstimate()).isZero();
            } finally {
                documents.release();
                work.get(5, TimeUnit.SECONDS);
            }
        }
    }

    @ParameterizedTest
    @CsvSource({"false,false", "false,true", "true,false", "true,true"})
    void delayedSingleAndBulkOutcomesDoNotBecomeNewRunRetries(boolean bulk, boolean restart) throws Exception {
        try (Fixture fixture = new Fixture()) {
            CountDownLatch inHttp = new CountDownLatch(1);
            CountDownLatch response = new CountDownLatch(1);
            CompletableFuture<Void> work = fixture.async(() -> {
                try (var client = mockStatic(SearchClientWrapper.class)) {
                    if (bulk) {
                        client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                                anyString(), anyString(), anyList())).thenAnswer(invocation -> {
                                    inHttp.countDown();
                                    await(response);
                                    return new SearchClientWrapper.BulkResult(
                                            BulkOutcomeBreakdown.classified(0, 1),
                                            List.of(new SearchClientWrapper.FailedItem(0, "timeout", "fixture")));
                                });
                        fixture.coordinator.pushPreparedBulkWithResult(
                                URL, INDEX, List.of(document("bulk")), "traffic");
                    } else {
                        client.when(() -> SearchClientWrapper.doPushPreparedDocument(anyString(), any()))
                                .thenAnswer(invocation -> {
                                    inHttp.countDown();
                                    await(response);
                                    return new SearchClientWrapper.SingleDocPushResult(
                                            false, BulkOutcomeBreakdown.classified(0, 1), "timeout");
                                });
                        fixture.coordinator.pushPreparedDocumentWithResult(URL, document("single"));
                    }
                }
                return null;
            });
            try {
                assertThat(inHttp.await(5, TimeUnit.SECONDS)).isTrue();
                fixture.discardWithin(restart);
                response.countDown();
                work.get(5, TimeUnit.SECONDS);
                assertThat(fixture.coordinator.getTotalQueueSize()).isZero();
                assertThat(fixture.queue().totalBytesEstimate()).isZero();
                assertThat(ExportStats.getRetryQueueDrops("traffic")).isZero();
            } finally {
                response.countDown();
                work.get(5, TimeUnit.SECONDS);
            }
        }
    }

    @Test
    void stopRecoveryBeforeFinalDiscardPreservesThePreparedOperation() {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            PreparedExportDocument document = document("stop-recovery");
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(document), List.of(), 0)).isEqualTo(1);
            assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactly(document);
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                    URL, INDEX, List.of(document))).thenReturn(new SearchClientWrapper.BulkResult(
                            BulkOutcomeBreakdown.classified(1, 1), List.of()));

            var result = fixture.coordinator.drainPendingRetriesDuringShutdown(1_000);

            assertThat(result.attempted()).isEqualTo(1);
            assertThat(result.recovered()).isEqualTo(1);
            assertThat(result.remaining()).isZero();
            assertThat(fixture.queue().totalBytesEstimate()).isZero();
            assertThat(Reflect.get(fixture.coordinator, "drainInFlight", AtomicReference.class).get()).isNull();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void dequeuedOwnershipIsDiscardedOnceAndCannotRequeueIntoReplacement(boolean restart) {
        try (Fixture fixture = new Fixture()) {
            PreparedExportDocument old = document("in-flight");
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(old), List.of(), 0)).isEqualTo(1);
            Object ownership = Reflect.call(fixture.coordinator, "captureRetryOwnership");
            Object batch = Reflect.call(fixture.coordinator, "takeRetryBatch", ownership, INDEX, 10);
            assertThat(batch).isNotNull();
            assertThat(fixture.coordinator.getTotalQueueSize()).isZero();
            assertThat(fixture.queue().totalBytesEstimate()).isZero();
            fixture.discard(restart);
            assertThat(ExportStats.getPermanentDrops("traffic")).isEqualTo(1);
            assertThat(Reflect.call(fixture.coordinator, "completeRetryBatch", ownership, batch, List.of(old)))
                    .isEqualTo(false);
            assertThat(fixture.coordinator.getTotalQueueSize()).isZero();
            assertThat(ExportStats.getPermanentDrops("traffic")).isEqualTo(1);
        }
    }

    @Test
    void delayedOldCleanupCannotDiscardFreshRunWork() {
        try (Fixture fixture = new Fixture()) {
            fixture.discard(true);
            PreparedExportDocument fresh = document("fresh");
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(fresh), List.of(), 0)).isEqualTo(1);

            fixture.coordinator.clearPendingWork(fixture.token);

            assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactly(fresh);
            assertThat(fixture.queue().totalBytesEstimate()).isEqualTo(32);
            assertThat(ExportStats.getPermanentDrops("traffic")).isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void permanentOutcomeAndFinalDiscardHaveOneAccountingOwner(boolean discardFirst) {
        try (Fixture fixture = new Fixture()) {
            PreparedExportDocument document = document("permanent");
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(document), List.of(), 0)).isEqualTo(1);
            Object ownership = Reflect.call(fixture.coordinator, "captureRetryOwnership");
            Object batch = Reflect.call(fixture.coordinator, "takeRetryBatch", ownership, INDEX, 10);
            Object partition = Reflect.callStatic(IndexingRetryCoordinator.class, "partitionFailures",
                    List.of(document),
                    List.of(new SearchClientWrapper.FailedItem(0, "mapper_parsing_exception", "fixture")), 0);
            assertThat(ExportStats.getPermanentDrops("traffic")).isZero();
            if (discardFirst) fixture.discard(false);

            assertThat(Reflect.call(fixture.coordinator, "completeRetryBatch", ownership, batch, partition))
                    .isEqualTo(!discardFirst);
            fixture.discard(false);

            assertThat(ExportStats.getPermanentDrops("traffic")).isEqualTo(1);
            assertThat(ExportStats.getTrafficToolTypePermanentDrops("PROXY")).isEqualTo(1);
            assertThat(fixture.coordinator.getTotalQueueSize()).isZero();
            assertThat(fixture.queue().totalBytesEstimate()).isZero();
        }
    }

    @Test
    void delayedStopDrainOutcomeCannotTouchReplacementQueueOrAccounting() throws Exception {
        try (Fixture fixture = new Fixture()) {
            PreparedExportDocument old = document("stop-in-flight");
            assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                    INDEX, "traffic", List.of(old), List.of(), 0)).isEqualTo(1);
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            CountDownLatch inHttp = new CountDownLatch(1);
            CountDownLatch response = new CountDownLatch(1);
            CompletableFuture<IndexingRetryCoordinator.StopDrainResult> work = fixture.async(() -> {
                try (var client = mockStatic(SearchClientWrapper.class)) {
                    client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                            anyString(), anyString(), anyList())).thenAnswer(invocation -> {
                                inHttp.countDown();
                                await(response);
                                return new SearchClientWrapper.BulkResult(
                                        BulkOutcomeBreakdown.classified(1, 1), List.of());
                            });
                    return fixture.coordinator.drainPendingRetriesDuringShutdown(1_000);
                }
            });
            try {
                assertThat(inHttp.await(5, TimeUnit.SECONDS)).isTrue();
                fixture.discardWithin(true);
                ExportStats.resetForTests();
                PreparedExportDocument fresh = document("replacement");
                assertThat(fixture.coordinator.enqueueFailedPreparedDocuments(
                        INDEX, "traffic", List.of(fresh), List.of(), 0)).isEqualTo(1);
                response.countDown();

                var result = work.get(5, TimeUnit.SECONDS);

                assertThat(result.recovered()).isZero();
                assertThat(result.remaining()).isZero();
                assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactly(fresh);
                assertThat(fixture.queue().totalBytesEstimate()).isEqualTo(32);
                assertThat(ExportStats.getPermanentDrops("traffic")).isZero();
                assertThat(ExportStats.getRetryQueueDrops("traffic")).isZero();
            } finally {
                response.countDown();
                work.get(5, TimeUnit.SECONDS);
            }
        }
    }

    private static PreparedExportDocument document(String operation) {
        return new PreparedExportDocument(operation, INDEX, "traffic",
                Map.of("burp", Map.of("reporting_tool", "Proxy")), 32, new byte[] {'{', '}'});
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("Fixture wait expired");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(interrupted);
        }
    }

    /** Pauses caller-owned collection access, never a production lifecycle lock. */
    private static final class PausedDocuments extends AbstractList<PreparedExportDocument> {
        private final PreparedExportDocument document;
        private final boolean pauseCopy;
        private final CountDownLatch paused = new CountDownLatch(1);
        private final CountDownLatch released = new CountDownLatch(1);

        private PausedDocuments(PreparedExportDocument document, boolean pauseCopy) {
            this.document = document;
            this.pauseCopy = pauseCopy;
        }

        @Override public int size() { return 1; }

        @Override public PreparedExportDocument get(int index) {
            if (index != 0) throw new IndexOutOfBoundsException(index);
            if (!pauseCopy) pause();
            return document;
        }

        @Override public Object[] toArray() {
            if (pauseCopy) pause();
            return new Object[] {document};
        }

        private void pause() { paused.countDown(); await(released); }
        private void release() { released.countDown(); }
        private void awaitPaused() throws InterruptedException {
            assertThat(paused.await(5, TimeUnit.SECONDS)).isTrue();
        }
    }

    /** Holds automatic draining idle; tests own every operation and perform no network I/O. */
    private static final class Fixture implements AutoCloseable {
        private final ConfigState.State previous = RuntimeConfig.getState();
        private final IndexingRetryCoordinator coordinator = new IndexingRetryCoordinator();
        private final CountDownLatch releaseOwner = new CountDownLatch(1);
        private final Thread owner = new Thread(() -> {
            try {
                releaseOwner.await();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            }
        }, "RetryOwnershipFixture");
        private final ExportRunToken token;

        private Fixture() {
            RuntimeConfig.setExportStopping(false);
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(new ConfigState.State(List.of("traffic"), "all", List.of(),
                    new ConfigState.Sinks(false, "", true, URL, "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
            RuntimeConfig.setExportRunning(true);
            token = RuntimeConfig.currentExportRunToken();
            ExportStats.resetForTests();
            owner.setDaemon(true);
            owner.start();
            Reflect.set(coordinator, "drainThread", owner);
        }

        private <T> CompletableFuture<T> async(Supplier<T> work) {
            return CompletableFuture.supplyAsync(() -> ExportRunContext.call(token, work));
        }

        private RetryQueue queue() { return Reflect.get(coordinator, "queue", RetryQueue.class); }

        private void selectSources(String... sources) {
            RuntimeConfig.updateState(new ConfigState.State(List.of("traffic"), "all", List.of(),
                    RuntimeConfig.getState().sinks(), ConfigState.DEFAULT_SETTINGS_SUB, List.of(sources),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
        }

        private void discardWithin(boolean restart) throws Exception {
            CompletableFuture.runAsync(() -> discard(restart)).get(5, TimeUnit.SECONDS);
        }

        private void discard(boolean restart) {
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            coordinator.clearPendingWork(token);
            if (restart) {
                RuntimeConfig.setExportStopping(false);
                RuntimeConfig.setExportRunning(true);
            }
        }

        @Override public void close() {
            releaseOwner.countDown();
            coordinator.stopDrainThread(5_000);
            RuntimeConfig.setExportRunning(false);
            coordinator.clearPendingWork();
            RuntimeConfig.setExportStopping(false);
            RuntimeConfig.updateState(previous);
            ExportStats.resetForTests();
            BulkRateLimitBackoff.clear();
            ControlStatusBridge.clear();
        }
    }
}
