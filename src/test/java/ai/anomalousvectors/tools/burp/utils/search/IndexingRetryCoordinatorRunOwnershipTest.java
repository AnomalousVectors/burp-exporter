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
import ai.anomalousvectors.tools.burp.utils.ControlStatusBridge;
import ai.anomalousvectors.tools.burp.utils.ExportAdmissionController;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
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
    void canceledSplitRetryDoesNotCreditAResultThatCannotBeAttributed() {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            var batch = List.of(document("first"), document("second"));
            fixture.queue().offerAll(INDEX, batch);
            ExportStats.recordFailure("traffic", batch.size());
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(URL, INDEX, batch))
                    .thenAnswer(invocation -> {
                        RuntimeConfig.requestExportStopForceAbort();
                        return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 1), List.of());
                    });

            assertThat(fixture.coordinator.drainPendingRetriesDuringShutdown(1_000))
                    .isEqualTo(new IndexingRetryCoordinator.StopDrainResult(2, 0, 2));
            assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactlyElementsOf(batch);
            assertThat(ExportStats.getRecoveredFailureCount("traffic")).isZero();
            assertThat(ExportStats.getExportedCount("traffic")).isZero();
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
    void stopHandoffSettlesOnlyTheOriginalRunsRetryRemainder(boolean restart) {
        try (Fixture fixture = new Fixture()) {
            var batch = List.of(document("acknowledged"), document("permanent"), document("retry"));
            fixture.queue().offerAll(INDEX, batch);
            ExportStats.recordFailure("traffic", batch.size());
            Object ownership = Reflect.call(fixture.coordinator, "captureRetryOwnership");
            Object pending = Reflect.call(fixture.coordinator, "takeRetryBatch", ownership, INDEX, 10);
            var outcome = new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 3), List.of(
                    new SearchClientWrapper.FailedItem(1, "mapper_parsing_exception", "invalid"),
                    new SearchClientWrapper.FailedItem(2, "unavailable_shards_exception", "retry")));
            var fresh = document("replacement");
            if (restart) {
                fixture.discard(true);
                ExportStats.resetForTests();
                fixture.queue().offer(INDEX, fresh);
            } else {
                RuntimeConfig.setExportStopping(true);
                RuntimeConfig.setExportRunning(false);
            }
            Supplier<Object> settle = () -> ExportRunContext.callForDrain(fixture.token,
                    () -> Reflect.call(fixture.coordinator, "settleStopRetry", ownership, pending, outcome));
            assertThat(settle.get()).isEqualTo(restart ? -1 : 1);
            assertThat(settle.get()).isEqualTo(-1);
            assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactly(restart ? fresh : batch.get(2));
            assertThat(ExportStats.getRecoveredFailureCount("traffic")).isEqualTo(restart ? 0 : 1);
            assertThat(ExportStats.getPermanentDrops("traffic")).isEqualTo(restart ? 0 : 1);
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
                    .isEqualTo(discardFirst ? -1 : 0);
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

    @Test
    void stopRecoveryLogDistinguishesWritesNoopsPermanentAndRetryableFailures() throws Exception {
        List<String> logs = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> logs.add(message);
        Logger.registerListener(listener);
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            var batch = List.of(document("created"), document("updated"), document("noop"),
                    document("permanent"), document("retryable"));
            fixture.queue().offerAll(INDEX, batch);
            ExportStats.recordFailure("traffic", batch.size());
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            var outcome = new SearchClientWrapper.BulkResult(new BulkOutcomeBreakdown(1, 1, 1, 2),
                    List.of(new SearchClientWrapper.FailedItem(3, "mapper_parsing_exception", "invalid"),
                            new SearchClientWrapper.FailedItem(4, "unavailable_shards_exception", "retry")),
                    0L, List.of(2));
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(URL, INDEX, batch))
                    .thenAnswer(invocation -> {
                        RuntimeConfig.requestExportStopForceAbort();
                        return outcome;
                    });
            var result = fixture.coordinator.drainPendingRetriesDuringShutdown(5_000);
            javax.swing.SwingUtilities.invokeAndWait(() -> { });
            assertThat(result).isEqualTo(new IndexingRetryCoordinator.StopDrainResult(5, 3, 1));
            assertThat(logs).anySatisfy(message -> assertThat(message)
                    .contains("Recovered previously failed documents:", "successCount=3/5",
                            "exported=2", "noop=1", "stillQueued=1")
                    .doesNotContain("countedInExported=true"));
            assertThat(ExportStats.getExportedCount("traffic")).isEqualTo(2);
            assertThat(ExportStats.getNoopCount("traffic")).isEqualTo(1);
            assertThat(ExportStats.getRecoveredFailureCount("traffic")).isEqualTo(3);
            assertThat(ExportStats.getPermanentDrops("traffic")).isEqualTo(1);
            assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactly(batch.get(4));
        } finally {
            Logger.unregisterListener(listener);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void stopRetryBackoffPreservesDeadlineAndPreparedIdentity(boolean recover) {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            var original = document("retained");
            fixture.queue().offer(INDEX, original);
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            AtomicInteger attempts = new AtomicInteger();
            AtomicLong firstAt = new AtomicLong();
            AtomicLong secondAt = new AtomicLong();
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                    URL, INDEX, List.of(original))).thenAnswer(invocation -> {
                        if (attempts.incrementAndGet() == 1) {
                            firstAt.set(System.nanoTime());
                            return transientResult();
                        }
                        secondAt.set(System.nanoTime());
                        return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 1), List.of());
                    });
            var result = fixture.coordinator.drainPendingRetriesDuringShutdown(recover ? 5_000 : 250);
            assertThat(attempts.get()).isEqualTo(recover ? 2 : 1);
            assertThat(result.recovered()).isEqualTo(recover ? 1 : 0);
            assertThat(result.remaining()).isEqualTo(recover ? 0 : 1);
            if (recover) {
                assertThat(secondAt.get() - firstAt.get()).isGreaterThanOrEqualTo(TimeUnit.SECONDS.toNanos(1));
                assertThat(fixture.queue().totalBytesEstimate()).isZero();
            } else {
                assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactly(original);
                assertThat(fixture.queue().totalBytesEstimate()).isEqualTo(original.estimatedBulkBytes());
            }
            assertThat(BulkRateLimitBackoff.isCoolingDown(INDEX)).isFalse();
            assertThat(ExportStats.getPermanentDrops("traffic")).isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"throttled", "mixed", "ordinary"})
    void onlyFullyThrottledBatchesBypassInlineRetry(String kind) {
        var controller = BatchSizeController.getInstance();
        BatchSizeController.setInstance(BatchSizeController.isolatedController());
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            BulkRateLimitBackoff.resetForStart();
            var batch = List.of(document("first"), document("second"));
            var throttle = new SearchClientWrapper.FailedItem(0, "es_rejected_execution_exception", "busy");
            var ordinary = new SearchClientWrapper.FailedItem(0, "unavailable_shards_exception", "retry");
            boolean throttled = kind.equals("throttled");
            var failure = new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(0, 2),
                    List.of(kind.equals("ordinary") ? ordinary : throttle,
                            throttled ? new SearchClientWrapper.FailedItem(1, "circuit_breaking_exception", "busy")
                                    : ordinary.atIndex(1)));
            var success = new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(2, 2), List.of());
            var sends = new AtomicInteger();
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(URL, INDEX, batch))
                    .thenAnswer(invocation -> sends.incrementAndGet() == 1 ? failure : success);
            var coordinator = fixture.coordinator;
            var result = coordinator.pushPreparedBulkWithResult(URL, INDEX, batch, "traffic");
            assertThat(result.successCount()).isEqualTo(throttled ? 0 : 2);
            assertThat(sends.get()).isEqualTo(throttled ? 1 : 2);
            assertThat(ExportStats.getCapacityPressureEvents()).isEqualTo(throttled ? 1 : 0);
            assertThat(BulkRateLimitBackoff.isCoolingDown(INDEX)).isEqualTo(throttled);
            assertThat(BulkRateLimitBackoff.isCoolingDown("tool-burp-sitemap")).isFalse();
            if (throttled) {
                ExportStats.recordBulkBreakdown("traffic", result.breakdown());
                assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactlyElementsOf(batch);
                assertThat(ExportStats.getOutstandingFailureCount("traffic")).isEqualTo(2);
                RuntimeConfig.setExportStopping(true);
                RuntimeConfig.setExportRunning(false);
                assertThat(coordinator.drainPendingRetriesDuringShutdown(200))
                        .isEqualTo(new IndexingRetryCoordinator.StopDrainResult(0, 0, 2));
                assertThat(sends.get()).isEqualTo(1);
                BulkRateLimitBackoff.clearCooldownDeadline();
                assertThat(coordinator.drainPendingRetriesDuringShutdown(2_000))
                        .isEqualTo(new IndexingRetryCoordinator.StopDrainResult(2, 2, 0));
                assertThat(sends.get()).isEqualTo(2);
                assertThat(ExportStats.getRecoveredFailureCount("traffic")).isEqualTo(2);
                assertThat(ExportStats.getOutstandingFailureCount("traffic")).isZero();
            }
            assertThat(fixture.queue().totalBytesEstimate()).isZero();
            assertThat(ExportStats.getTotalPermanentDrops()).isZero();
            assertThat(ExportStats.getTotalRetryQueueDrops()).isZero();
        } finally {
            BatchSizeController.setInstance(controller);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"prepared", "active", "stop", "single", "logs"})
    void itemPressureReducesOnlyItsOwnBudgetAndRetainsOriginalOperations(String path) {
        var controller = BatchSizeController.getInstance();
        BatchSizeController.setInstance(BatchSizeController.isolatedController());
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            BulkRateLimitBackoff.resetForStart();
            long ceiling = BulkByteBudget.ADAPTIVE_MAX_BYTES;
            Reflect.getStatic(BulkByteBudget.class, "budgetBytes", AtomicLong.class).set(ceiling);
            boolean logs = path.equals("logs");
            String key = logs ? "exporter" : "traffic";
            String index = RuntimeConfig.indexNameForKey(key);
            var batch = logs ? List.of(
                    new PreparedExportDocument("sent", index, key, Map.of(), 32, new byte[] {'{', '}'}),
                    new PreparedExportDocument("retry", index, key, Map.of(), 32, new byte[] {'{', '}'}))
                    : List.of(document("sent"), document("retry"));
            var outcome = new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 2),
                    List.of(new SearchClientWrapper.FailedItem(1, "es_rejected_execution_exception", "busy")));
            var coordinator = fixture.coordinator;
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(URL, index, batch)).thenReturn(outcome);
            switch (path) {
                case "prepared" -> assertThat(coordinator.pushPreparedBulk(URL, index, batch, key)).isEqualTo(1);
                case "logs" -> coordinator.pushAcceptedLogBatch(URL, batch);
                case "single" -> {
                    client.when(() -> SearchClientWrapper.doPushPreparedDocument(URL, batch.getLast()))
                            .thenReturn(new SearchClientWrapper.SingleDocPushResult(false,
                                    BulkOutcomeBreakdown.classified(0, 1), "busy",
                                    List.of(outcome.failedItems.getFirst().atIndex(0))));
                    assertThat(coordinator.pushPreparedDocumentWithResult(URL, batch.getLast()).success()).isFalse();
                }
                case "active", "stop" -> {
                    fixture.queue().offerAll(index, batch);
                    ExportStats.recordFailure(key, batch.size());
                    if (path.equals("active")) {
                        Object owner = Reflect.call(coordinator, "captureRetryOwnership");
                        assertThat(Reflect.call(coordinator, "drainActivePass", owner, URL)).isEqualTo(true);
                    } else {
                        RuntimeConfig.setExportStopping(true);
                        RuntimeConfig.setExportRunning(false);
                        assertThat(coordinator.drainPendingRetriesDuringShutdown(250))
                                .isEqualTo(new IndexingRetryCoordinator.StopDrainResult(2, 1, 1));
                    }
                    assertThat(ExportStats.getRecoveredFailureCount(key)).isEqualTo(1);
                    assertThat(ExportStats.getOutstandingFailureCount(key)).isEqualTo(1);
                }
                default -> throw new AssertionError(path);
            }
            assertThat(fixture.queue().snapshotDocuments(index)).containsExactly(batch.getLast());
            assertThat(fixture.queue().totalBytesEstimate()).isEqualTo(batch.getLast().estimatedBulkBytes());
            assertThat(ExportStats.getTotalPermanentDrops()).isZero();
            assertThat(ExportStats.getTotalRetryQueueDrops()).isZero();
            assertThat(ExportStats.getCapacityPressureEvents()).isEqualTo(1);
            assertThat(BulkRateLimitBackoff.isCoolingDown(index)).isTrue();
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(ceiling * 3 / 4);
            BulkByteBudget.recordFailure();
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(ceiling * 3 / 8);
        } finally {
            BatchSizeController.setInstance(controller);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"document_too_large", "live_bulk_budget_exceeded"})
    void sizeRejectionBesideSuccessPreservesTheBudgetAndRetryPolicy(String type) {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            BulkRateLimitBackoff.resetForStart();
            long before = BulkByteBudget.currentMaxBytes();
            var batch = List.of(document("sent"), document("oversized"));
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(URL, INDEX, batch))
                    .thenReturn(new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 2),
                            List.of(new SearchClientWrapper.FailedItem(1, type, "too large"))));
            assertThat(fixture.coordinator.pushPreparedBulk(URL, INDEX, batch, "traffic")).isEqualTo(1);
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(before);
            assertThat(ExportStats.getCapacityPressureEvents()).isZero();
            boolean permanent = type.equals("document_too_large");
            assertThat(ExportStats.getPermanentDrops("traffic")).isEqualTo(permanent ? 1 : 0);
            assertThat(fixture.queue().snapshotDocuments(INDEX))
                    .isEqualTo(permanent ? List.of() : List.of(batch.getLast()));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"traffic-first", "sitemap-first", "mid-pass"})
    void activeDrainLeavesCoolingWorkQueuedAndResumesInAgeOrder(String order) {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            var queue = new RetryQueue(10, new AtomicLong(100L)::getAndIncrement);
            Reflect.set(fixture.coordinator, "queue", queue);
            var traffic = document("waiting");
            var sitemap = sitemapDocument();
            if (!order.equals("traffic-first")) queue.offer(sitemap.indexName(), sitemap);
            queue.offer(INDEX, traffic);
            if (order.equals("traffic-first")) queue.offer(sitemap.indexName(), sitemap);
            if (!order.equals("mid-pass")) {
                for (int i = 0; i < 3; i++) {
                    BulkRateLimitBackoff.noteItemCapacityPressure(INDEX, "Retry", "throttled");
                }
            }
            List<String> sent = new CopyOnWriteArrayList<>();
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                    anyString(), anyString(), anyList())).thenAnswer(invocation -> {
                        sent.add(invocation.getArgument(1, String.class));
                        if (order.equals("mid-pass") && sent.size() == 1) {
                            BulkRateLimitBackoff.noteItemCapacityPressure(INDEX, "Retry", "throttled");
                        }
                        return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 1), List.of());
                    });
            Object owner = Reflect.call(fixture.coordinator, "captureRetryOwnership");
            assertThat(Reflect.call(fixture.coordinator, "drainActivePass", owner, URL)).isEqualTo(true);
            assertThat(sent).containsExactly(sitemap.indexName());
            assertThat(queue.snapshotDocuments(INDEX)).containsExactly(traffic);
            assertThat(ExportAdmissionController.shouldForceLiveTrafficToSpill()).isTrue();
            assertThat(ExportAdmissionController.shouldRefillFromSpill()).isFalse();
            queue.offer(sitemap.indexName(), sitemap);
            BulkRateLimitBackoff.clearCooldownDeadline();
            assertThat(Reflect.call(fixture.coordinator, "drainActivePass", owner, URL)).isEqualTo(true);
            assertThat(sent).containsExactly(sitemap.indexName(), INDEX, sitemap.indexName());
            assertThat(queue.totalBytesEstimate()).isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"traffic-first", "sitemap-first", "during-wait", "cluster"})
    void stopDrainsReadyWorkWithinAShorterBudgetThanCooldown(String order) {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            var queue = new RetryQueue(10, new AtomicLong(100L)::getAndIncrement);
            Reflect.set(fixture.coordinator, "queue", queue);
            var traffic = document("waiting");
            var sitemap = sitemapDocument();
            boolean cluster = order.equals("cluster");
            if (order.equals("sitemap-first")) queue.offer(sitemap.indexName(), sitemap);
            queue.offer(INDEX, traffic);
            if (order.equals("traffic-first") || cluster) queue.offer(sitemap.indexName(), sitemap);
            if (cluster) BulkRateLimitBackoff.noteRateLimited(429, null, INDEX, "Retry");
            else BulkRateLimitBackoff.noteItemCapacityPressure(INDEX, "Retry", "throttled");
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            List<String> sent = new CopyOnWriteArrayList<>();
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                    anyString(), anyString(), anyList())).thenAnswer(invocation -> {
                        sent.add(invocation.getArgument(1, String.class));
                        return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 1), List.of());
                    });
            // A final accepted write can enter the queue after Stop has selected a cooling index.
            AtomicBoolean addLate = new AtomicBoolean(order.equals("during-wait"));
            Logger.LogListener listener = (level, message) -> {
                if (message.contains("Bulk cooldown wait:") && addLate.getAndSet(false)) {
                    queue.offer(sitemap.indexName(), sitemap);
                }
            };
            Logger.registerListener(listener);
            try {
                var result = fixture.coordinator.drainPendingRetriesDuringShutdown(500);
                assertThat(result).isEqualTo(cluster
                        ? new IndexingRetryCoordinator.StopDrainResult(0, 0, 2)
                        : new IndexingRetryCoordinator.StopDrainResult(1, 1, 1));
                assertThat(sent).isEqualTo(cluster ? List.of() : List.of(sitemap.indexName()));
                assertThat(queue.snapshotDocuments(INDEX)).containsExactly(traffic);
                assertThat(queue.bytesEstimate(INDEX)).isEqualTo(traffic.estimatedBulkBytes());
                assertThat(ExportStats.getPermanentDrops("traffic")).isZero();
                assertThat(BulkRateLimitBackoff.isCoolingDown(INDEX)).isTrue();
            } finally {
                Logger.unregisterListener(listener);
            }
        }
    }

    private static PreparedExportDocument sitemapDocument() {
        return new PreparedExportDocument("ready", "tool-burp-sitemap", "sitemap",
                Map.of(), 32, new byte[] {'{', '}'});
    }

    @Test
    void stopBackoffDoesNotDelayAnotherIndexOrSuccessfulBatches() {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            AtomicLong now = new AtomicLong(100);
            var queue = new RetryQueue(10, now::get);
            Reflect.set(fixture.coordinator, "queue", queue);
            var failed = document("retryable");
            var settings = new PreparedExportDocument("ready", "tool-burp-settings", "settings",
                    Map.of(), 32, new byte[] {'{', '}'});
            queue.offer(INDEX, failed);
            now.incrementAndGet();
            queue.offer(settings.indexName(), settings);
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            List<String> order = new CopyOnWriteArrayList<>();
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                    anyString(), anyString(), anyList())).thenAnswer(invocation -> {
                        String index = invocation.getArgument(1, String.class);
                        order.add(index);
                        if (index.equals(INDEX)) return transientResult();
                        return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 1), List.of());
                    });
            var result = fixture.coordinator.drainPendingRetriesDuringShutdown(500);
            assertThat(order).containsExactly(INDEX, settings.indexName());
            assertThat(result).isEqualTo(new IndexingRetryCoordinator.StopDrainResult(2, 1, 1));
            assertThat(queue.snapshotDocuments(INDEX)).containsExactly(failed);
            assertThat(queue.bytesEstimate(settings.indexName())).isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"force", "interrupt", "restart", "deselect"})
    void stopBackoffRespondsToCancellationOwnershipAndSourceChanges(String action) throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.queue().offer(INDEX, document("waiting"));
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            AtomicReference<Thread> worker = new AtomicReference<>();
            AtomicBoolean interrupted = new AtomicBoolean();
            AtomicInteger attempts = new AtomicInteger();
            CountDownLatch attempted = new CountDownLatch(1);
            var work = fixture.async(() -> {
                worker.set(Thread.currentThread());
                try (var client = mockStatic(SearchClientWrapper.class)) {
                    client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                            anyString(), anyString(), anyList())).thenAnswer(invocation -> {
                                attempts.incrementAndGet();
                                attempted.countDown();
                                return transientResult();
                            });
                    var result = fixture.coordinator.drainPendingRetriesDuringShutdown(10_000);
                    interrupted.set(Thread.currentThread().isInterrupted());
                    return result;
                } finally {
                    Thread.interrupted();
                }
            });
            try {
                assertThat(attempted.await(5, TimeUnit.SECONDS)).isTrue();
                long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (worker.get().getState() != Thread.State.TIMED_WAITING && System.nanoTime() < until) {
                    Thread.sleep(5);
                }
                assertThat(worker.get().getState()).isEqualTo(Thread.State.TIMED_WAITING);
                PreparedExportDocument fresh = document("new-run");
                switch (action) {
                    case "force" -> RuntimeConfig.requestExportStopForceAbort();
                    case "interrupt" -> worker.get().interrupt();
                    case "restart" -> {
                        fixture.discard(true);
                        fixture.queue().offer(INDEX, fresh);
                    }
                    case "deselect" -> fixture.selectSources();
                    default -> throw new IllegalArgumentException(action);
                }
                var result = work.get(5, TimeUnit.SECONDS);
                assertThat(result.recovered()).isZero();
                assertThat(interrupted.get()).isEqualTo(action.equals("interrupt"));
                if (action.equals("restart")) {
                    assertThat(fixture.queue().snapshotDocuments(INDEX)).containsExactly(fresh);
                } else if (action.equals("deselect")) {
                    assertThat(fixture.queue().totalBytesEstimate()).isZero();
                } else {
                    assertThat(result.remaining()).isEqualTo(1);
                }
                assertThat(attempts.get()).isEqualTo(1);
            } finally {
                RuntimeConfig.requestExportStopForceAbort();
                work.get(5, TimeUnit.SECONDS);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void retryLogsCountOnlyRemainderActuallyAdmitted(boolean capacityRefusal) throws Exception {
        List<String> logs = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> logs.add(message);
        Logger.registerListener(listener);
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            fixture.selectSources("proxy", "repeater");
            var batch = List.of(routedDocument("failed", "PROXY"), routedDocument("ack", "REPEATER"));
            fixture.queue().offerAll(INDEX, batch);
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(URL, INDEX, batch))
                    .thenAnswer(invocation -> {
                        if (capacityRefusal) ExportAdmissionController.setRetryBudgetOverrideForTests(1L);
                        else fixture.selectSources("repeater");
                        return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 2),
                                List.of(new SearchClientWrapper.FailedItem(
                                        0, "unavailable_shards_exception", "retry")));
                    });
            var result = fixture.coordinator.drainPendingRetriesDuringShutdown(5_000);
            javax.swing.SwingUtilities.invokeAndWait(() -> { });
            assertThat(result).isEqualTo(new IndexingRetryCoordinator.StopDrainResult(2, 1, 0));
            assertThat(logs).anySatisfy(message -> assertThat(message)
                    .contains("Recovered previously failed documents:", "successCount=1/2", "exported=1")
                    .doesNotContain("stillQueued="));
            assertThat(fixture.queue().totalBytesEstimate()).isZero();
            assertThat(ExportStats.getRetryQueueDrops("traffic")).isEqualTo(capacityRefusal ? 1 : 0);
        } finally {
            ExportAdmissionController.setRetryBudgetOverrideForTests(null);
            Logger.unregisterListener(listener);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void stopRecoveryLogReportsPureWriteOrNoopWithoutChangingAccounting(boolean noop) throws Exception {
        List<String> logs = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> logs.add(message);
        Logger.registerListener(listener);
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            var original = document("acknowledged");
            fixture.queue().offer(INDEX, original);
            ExportStats.recordFailure("traffic", 1);
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            var breakdown = noop ? new BulkOutcomeBreakdown(0, 0, 1, 0)
                    : new BulkOutcomeBreakdown(1, 0, 0, 0);
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(URL, INDEX, List.of(original)))
                    .thenReturn(new SearchClientWrapper.BulkResult(breakdown, List.of(), 0L,
                            noop ? List.of(0) : List.of()));
            var result = fixture.coordinator.drainPendingRetriesDuringShutdown(5_000);
            javax.swing.SwingUtilities.invokeAndWait(() -> { });
            assertThat(result).isEqualTo(new IndexingRetryCoordinator.StopDrainResult(1, 1, 0));
            assertThat(logs).anySatisfy(message -> assertThat(message)
                    .contains("Recovered previously failed documents:", "successCount=1/1",
                            "exported=" + (noop ? 0 : 1), "noop=" + (noop ? 1 : 0))
                    .doesNotContain("countedInExported=true"));
            assertThat(ExportStats.getExportedCount("traffic")).isEqualTo(noop ? 0 : 1);
            assertThat(ExportStats.getRecoveredFailureCount("traffic")).isEqualTo(1);
        } finally {
            Logger.unregisterListener(listener);
        }
    }

    @Test
    void successfulStopBatchesDrainWithoutFailureBackoff() {
        try (Fixture fixture = new Fixture(); var client = mockStatic(SearchClientWrapper.class)) {
            int batchSize = BatchSizeController.getInstance().getCurrentBatchSize();
            var documents = java.util.stream.IntStream.rangeClosed(0, batchSize)
                    .mapToObj(index -> document("success-" + index)).toList();
            fixture.queue().offerAll(INDEX, documents);
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            AtomicInteger pushes = new AtomicInteger();
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(
                    anyString(), anyString(), anyList())).thenAnswer(invocation -> {
                        pushes.incrementAndGet();
                        int count = invocation.getArgument(2, List.class).size();
                        return new SearchClientWrapper.BulkResult(
                                BulkOutcomeBreakdown.classified(count, count), List.of());
                    });
            var result = fixture.coordinator.drainPendingRetriesDuringShutdown(500);
            assertThat(pushes.get()).isEqualTo(2);
            assertThat(result.recovered()).isEqualTo(documents.size());
            assertThat(result.remaining()).isZero();
            assertThat(fixture.queue().totalBytesEstimate()).isZero();
        }
    }

    private static PreparedExportDocument document(String operation) {
        return new PreparedExportDocument(operation, INDEX, "traffic",
                Map.of("burp", Map.of("reporting_tool", "Proxy")), 32, new byte[] {'{', '}'});
    }

    private static SearchClientWrapper.BulkResult transientResult() {
        return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(0, 1),
                List.of(new SearchClientWrapper.FailedItem(0, "unavailable_shards_exception", "retry")));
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
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null));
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
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null));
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
