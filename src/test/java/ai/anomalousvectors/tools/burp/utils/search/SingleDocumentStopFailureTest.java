package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexLogForwarder;
import ai.anomalousvectors.tools.burp.testutils.HeldExporterWrite;
import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.export.BulkOutcomeBreakdown;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;

/** Exercises initial single-document failures inside their accepted delivery ownership. */
class SingleDocumentStopFailureTest {
    private static final String INDEX = "tool-burp-exporter";
    private final ConfigState.State previous = RuntimeConfig.getState();
    private Path retryFiles;

    @BeforeEach
    void reset() {
        ExportReporterLifecycle.resetForTests();
        ExportStats.resetForTests();
        Logger.resetState();
    }

    @AfterEach
    void cleanup() throws IOException {
        RuntimeConfig.setExportStopping(true);
        RuntimeConfig.setExportRunning(false);
        IndexingRetryCoordinator.getInstance().stopDrainThread(1_000L);
        IndexingRetryCoordinator.getInstance().clearPendingWork();
        SearchConnector.closeAll();
        ExportReporterLifecycle.resetForTests();
        RuntimeConfig.updateState(previous);
        Logger.resetState();
        if (retryFiles != null) {
            TestPathSupport.cleanupExportArtifacts(retryFiles);
            Files.deleteIfExists(retryFiles);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void alternatingFailuresStopAtBothSinksAndRestoreThePreviousContext(boolean filesFirst) {
        RuntimeConfig.updateState(new ConfigState.State(List.of(ConfigKeys.SRC_EXPORTER),
                ConfigKeys.SCOPE_ALL, List.of(),
                new ConfigState.Sinks(true, "build/tmp", false, true, true, "http://127.0.0.1:1", "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null));
        RuntimeConfig.setExportRunning(true);
        var parent = filesFirst ? new LogDelivery(1, 2) : new LogDelivery(2, 1);
        List<LogDelivery> observed = new ArrayList<>();
        parent.run(() -> {
            assertThat(LogDelivery.capture().hasDestination()).isTrue();
            Runnable failure = () -> {
                observed.add(LogDelivery.capture());
                assertThat(LogDelivery.capture().hasDestination()).isFalse();
                throw new IllegalStateException("test write failed");
            };
            assertThatThrownBy(() -> {
                parent.writeFiles(failure);
                parent.writeSearch(failure);
            }).hasMessage("test write failed");
            assertThat(LogDelivery.capture()).isEqualTo(parent);
        });
        assertThat(observed).containsExactly(new LogDelivery(2, 2));
        assertThat(LogDelivery.capture()).isEqualTo(LogDelivery.ORIGINAL);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void reportRetryProgressReturnsToSearchOnceEvenWhenNoticesNeedRetry(boolean rejectNotices)
            throws Exception {
        retryFiles = TestPathSupport.createDirectory("report-retry");
        var coordinator = IndexingRetryCoordinator.getInstance();
        try (var destination = new HeldExporterWrite(!rejectNotices);
                var client = mockStatic(SearchClientWrapper.class, CALLS_REAL_METHODS)) {
            String url = destination.baseUrl();
            RuntimeConfig.updateState(new ConfigState.State(List.of(ConfigKeys.SRC_EXPORTER),
                    ConfigKeys.SCOPE_ALL, List.of(),
                    new ConfigState.Sinks(true, retryFiles.toString(), false, true, true, url, "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS, List.of(ConfigKeys.SRC_EXPORTER_INFO),
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS, null));
            RuntimeConfig.setExportRunning(true);
            // Only the test thread controls the report and retry outcomes. The forwarder's
            // worker sends the resulting notices through the real HTTP and Files paths.
            List<String> ids = new ArrayList<>();
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(anyString(), anyString(), anyList()))
                    .thenAnswer(invocation -> {
                        List<PreparedExportDocument> batch = invocation.getArgument(2);
                        batch.forEach(doc -> ids.add(doc.operationId()));
                        // One accepted report keeps two rejected notices below the outage threshold.
                        if (ids.size() == 2) {
                            return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 2),
                                    List.of(new SearchClientWrapper.FailedItem(1, "unavailable_shards_exception", "retry")));
                        }
                        return new SearchClientWrapper.BulkResult(
                                BulkOutcomeBreakdown.classified(batch.size(), batch.size()), List.of());
                    });
            ExportRunContext.run(RuntimeConfig.currentExportRunToken(), () ->
                    SearchClientWrapper.pushExporterLogs(List.of(document(), document()), new LogDelivery(0, 1)));
            assertThat(coordinator.stopDrainThread(1_000)).isTrue();
            Object ownership = Reflect.call(coordinator, "captureRetryOwnership");
            var forwarder = new ExporterIndexLogForwarder();
            List<String> local = new ArrayList<>();
            Logger.LogListener listener = (level, message) -> {
                if (message.contains("Retry drain push starting:")
                        || message.contains("Recovered previously failed documents:")) {
                    local.add(message);
                    forwarder.onLog(level, message);
                }
            };
            Logger.registerListener(listener);
            try {
                destination.releaseLog();
                drainActive(coordinator, ownership, url);
                forwarder.awaitPending(TimeUnit.SECONDS.toNanos(5));
                assertThat(coordinator.stopDrainThread(1_000)).isTrue();
                assertThat(ids.getFirst()).isNotEqualTo(ids.get(1));
                assertThat(ids).containsExactly(ids.getFirst(), ids.get(1), ids.get(1));
                assertThat(local).hasSize(2);
                assertThat(local.getFirst()).contains("Retry drain push starting:");
                assertThat(local.getLast()).contains("Recovered previously failed documents:");
                assertThat(coordinator.getTotalQueueSize()).isEqualTo(rejectNotices ? 2 : 0);
                if (rejectNotices) {
                    drainActive(coordinator, ownership, url);
                    forwarder.awaitPending(TimeUnit.SECONDS.toNanos(5));
                    assertThat(local).hasSize(4);
                }
                assertThat(destination.failure()).isNull();
                assertThat(destination.logBatches().stream().flatMap(batch -> batch.stream()))
                        .containsExactly(local.get(0), local.get(1));
                var lines = Files.readAllLines(retryFiles.resolve(INDEX + ".ndjson"));
                assertThat(lines).hasSize(4 + 2 * local.size());
                for (int i = 0; i < local.size(); i++) {
                    assertThat(lines.get(5 + 2 * i)).contains(local.get(i));
                }
                if (rejectNotices) {
                    assertThat(lines.get(4)).contains(ids.get(3));
                    assertThat(lines.get(6)).contains(ids.get(4));
                }
                assertThat(ExportStats.getRecoveredFailureCount("exporter")).isEqualTo(rejectNotices ? 3 : 1);
                assertThat(coordinator.getTotalQueueSize()).isZero();
                assertThat(LogDelivery.capture()).isEqualTo(LogDelivery.ORIGINAL);
            } finally {
                Logger.unregisterListener(listener);
                forwarder.stop();
            }
        }
    }

    private static void drainActive(IndexingRetryCoordinator coordinator, Object ownership, String url) {
        Object batch = Reflect.call(coordinator, "takeRetryBatch", ownership, INDEX, 10);
        assertThat(Reflect.call(coordinator, "drainActiveBatch", ownership, batch, url)).isEqualTo(true);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void retryKeepsDiagnosticOriginAndSeparatesOrdinaryEventsAcrossRequeue(boolean stopping) {
        String url = "http://127.0.0.1:1";
        start(url);
        var coordinator = IndexingRetryCoordinator.getInstance();
        var token = RuntimeConfig.currentExportRunToken();
        List<LogDelivery> origins = new ArrayList<>();
        List<String> ids = new ArrayList<>();
        try (var client = mockStatic(SearchClientWrapper.class, CALLS_REAL_METHODS)) {
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(anyString(), anyString(), anyList()))
                    .thenAnswer(invocation -> {
                        List<PreparedExportDocument> batch = invocation.getArgument(2);
                        assertThat(batch).hasSize(1);
                        ids.add(batch.getFirst().operationId());
                        origins.add(LogDelivery.capture());
                        if (ids.size() <= 3) {
                            var failure = new SearchClientWrapper.FailedItem(
                                    0, "unavailable_shards_exception", "retry");
                            return new SearchClientWrapper.BulkResult(
                                    BulkOutcomeBreakdown.classified(0, 1), List.of(failure));
                        }
                        return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 1), List.of());
                    });
            var first = new LogDelivery(0, 1);
            var recursive = new LogDelivery(0, 2);
            ExportRunContext.run(token, () -> {
                SearchClientWrapper.pushExporterLogs(List.of(document()), first);
                SearchClientWrapper.pushExporterLogs(List.of(document()), LogDelivery.ORIGINAL);
            });
            assertThat(coordinator.stopDrainThread(1_000)).isTrue();
            if (stopping) {
                beginStop();
                assertThat(coordinator.drainPendingRetriesDuringShutdown(3_000).recovered()).isEqualTo(2);
            } else {
                Object ownership = Reflect.call(coordinator, "captureRetryOwnership");
                for (int i = 0; i < 3; i++) {
                    drainActive(coordinator, ownership, url);
                }
            }
            assertThat(origins).containsExactly(recursive, first, recursive, first, recursive);
            assertThat(ids.getFirst()).isNotEqualTo(ids.get(1));
            assertThat(ids).containsExactly(ids.getFirst(), ids.get(1), ids.getFirst(), ids.get(1), ids.getFirst());
            assertThat(LogDelivery.capture()).isEqualTo(LogDelivery.ORIGINAL);
            assertThat(coordinator.getTotalQueueSize()).isZero();
            assertThat(ExportStats.getRecoveredFailureCount("exporter")).isEqualTo(2);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void groupedLogAcknowledgementsKeepExactRetryIdentityAndStopOwnership(boolean restart) {
        start("http://127.0.0.1:1");
        var token = RuntimeConfig.currentExportRunToken();
        var sent = new AtomicReference<List<PreparedExportDocument>>();
        try (var client = mockStatic(SearchClientWrapper.class, CALLS_REAL_METHODS)) {
            client.when(() -> SearchClientWrapper.doPushPreparedBulkWithDetails(anyString(), anyString(), anyList()))
                    .thenAnswer(invocation -> {
                        sent.set(invocation.getArgument(2));
                        assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isFalse();
                        beginStop();
                        if (restart) {
                            RuntimeConfig.setExportStopping(false);
                            RuntimeConfig.setExportRunning(true);
                        }
                        return new SearchClientWrapper.BulkResult(new BulkOutcomeBreakdown(1, 0, 1, 2), List.of(
                                new SearchClientWrapper.FailedItem(2, "mapper_parsing_exception", "invalid"),
                                new SearchClientWrapper.FailedItem(3, "unavailable_shards_exception", "retry")),
                                0L, List.of(1));
                    });
            ExportRunContext.run(token, () -> SearchClientWrapper.pushExporterLogs(
                    List.of(document(), document(), document(), document()), LogDelivery.ORIGINAL));
            assertThat(sent.get()).extracting(entry -> entry.operationId()).doesNotHaveDuplicates();
            assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isTrue();
            assertThat(ExportStats.getExportedCount("exporter")).isEqualTo(restart ? 0 : 1);
            assertThat(ExportStats.getExportedBytes("exporter"))
                    .isEqualTo(restart ? 0 : sent.get().getFirst().estimatedBulkBytes());
            assertThat(ExportStats.getNoopCount("exporter")).isEqualTo(restart ? 0 : 1);
            assertThat(ExportStats.getFailureCount("exporter")).isEqualTo(restart ? 0 : 2);
            assertThat(ExportStats.getPermanentDrops("exporter")).isEqualTo(restart ? 0 : 1);
            assertThat(IndexingRetryCoordinator.getInstance().snapshotQueuedDocuments(INDEX))
                    .containsExactlyElementsOf(restart ? List.of() : List.of(sent.get().getLast()));
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void initialRejectionIsCountedOnceAndRecoveredWithinStop(boolean stopping) throws Exception {
        try (HeldExporterWrite destination = new HeldExporterWrite(false, true)) {
            start(destination.baseUrl());
            var token = RuntimeConfig.currentExportRunToken();
            CompletableFuture<Boolean> push = pushAsync(destination.baseUrl());
            try {
                assertThat(destination.awaitLog()).isTrue();
                assertThat(IndexingRetryCoordinator.getInstance().stopDrainThread(1_000L)).isTrue();
                if (stopping) beginStop();
                destination.releaseLog();
                assertThat(push.get(5L, TimeUnit.SECONDS)).isFalse();
                assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isTrue();
                assertThat(ExportStats.getFailureCount("exporter")).isEqualTo(1);
                assertThat(ExportStats.getLastError("exporter")).isNotBlank();
                assertThat(IndexingRetryCoordinator.getInstance().getTotalQueueSize()).isEqualTo(1);
                if (!stopping) beginStop();
                var result = IndexingRetryCoordinator.getInstance().drainPendingRetriesDuringShutdown(2_000L);
                assertThat(result.recovered()).isEqualTo(1);
                assertThat(result.remaining()).isZero();
                assertThat(ExportStats.getFailureCount("exporter")).isEqualTo(1);
                assertThat(ExportStats.getRecoveredFailureCount("exporter")).isEqualTo(1);
                assertThat(ExportStats.getExportedCount("exporter")).isEqualTo(1);
                assertThat(ExportStats.getPermanentDrops("exporter")).isZero();
                assertThat(destination.failure()).isNull();
            } finally {
                destination.releaseLog();
                push.get(5L, TimeUnit.SECONDS);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"expired", "expired-before-invalidation", "forced"})
    void exhaustedOrForcedStopCountsTheUnrecoveredRejectionAsDrop(String mode) throws Exception {
        try (HeldExporterWrite destination = new HeldExporterWrite(false)) {
            start(destination.baseUrl());
            CompletableFuture<Boolean> push = pushAsync(destination.baseUrl());
            try {
                assertThat(destination.awaitLog()).isTrue();
                assertThat(IndexingRetryCoordinator.getInstance().stopDrainThread(1_000L)).isTrue();
                if ("expired-before-invalidation".equals(mode)) {
                    RuntimeConfig.beginExportStop();
                    RuntimeConfig.setExportStopping(true);
                } else beginStop();
                if ("forced".equals(mode)) RuntimeConfig.requestExportStopForceAbort();
                else Reflect.getStatic(RuntimeConfig.class, "exportStopDeadlineNanos", AtomicLong.class)
                        .set(System.nanoTime() - 1L);
                destination.releaseLog();
                assertThat(push.get(5L, TimeUnit.SECONDS)).isFalse();
                assertThat(ExportStats.getFailureCount("exporter")).isEqualTo(1);
                assertThat(ExportStats.getPermanentDrops("exporter")).isEqualTo(1);
                assertThat(IndexingRetryCoordinator.getInstance().getTotalQueueSize()).isZero();
            } finally {
                destination.releaseLog();
                push.get(5L, TimeUnit.SECONDS);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void completedOrReplacementRunDoesNotAcceptOldFailure(boolean restart) throws Exception {
        try (HeldExporterWrite destination = new HeldExporterWrite(false)) {
            start(destination.baseUrl());
            CompletableFuture<Boolean> push = pushAsync(destination.baseUrl());
            try {
                assertThat(destination.awaitLog()).isTrue();
                assertThat(IndexingRetryCoordinator.getInstance().stopDrainThread(1_000L)).isTrue();
                RuntimeConfig.setExportRunning(false);
                if (restart) RuntimeConfig.setExportRunning(true);
                destination.releaseLog();
                assertThat(push.get(5L, TimeUnit.SECONDS)).isFalse();
                assertThat(ExportStats.getFailureCount("exporter")).isZero();
                assertThat(ExportStats.getPermanentDrops("exporter")).isZero();
                assertThat(ExportStats.getLastError("exporter")).isNull();
                assertThat(IndexingRetryCoordinator.getInstance().getTotalQueueSize()).isZero();
            } finally {
                destination.releaseLog();
                push.get(5L, TimeUnit.SECONDS);
            }
        }
    }

    @Test
    void repeatedRetryFailureDoesNotCountInitialFailureAgain() throws Exception {
        try (HeldExporterWrite destination = new HeldExporterWrite(false)) {
            start(destination.baseUrl());
            CompletableFuture<Boolean> push = pushAsync(destination.baseUrl());
            try {
                assertThat(destination.awaitLog()).isTrue();
                assertThat(IndexingRetryCoordinator.getInstance().stopDrainThread(1_000L)).isTrue();
                beginStop();
                destination.releaseLog();
                assertThat(push.get(5L, TimeUnit.SECONDS)).isFalse();
                IndexingRetryCoordinator.getInstance().drainPendingRetriesDuringShutdown(100L);
                assertThat(ExportStats.getFailureCount("exporter")).isEqualTo(1);
                assertThat(IndexingRetryCoordinator.getInstance().getTotalQueueSize()).isEqualTo(1);
                IndexingRetryCoordinator.getInstance().clearPendingWork();
                assertThat(ExportStats.getPermanentDrops("exporter")).isEqualTo(1);
                assertThat(ExportStats.getOutstandingFailureCount("exporter")).isZero();
            } finally {
                destination.releaseLog();
                push.get(5L, TimeUnit.SECONDS);
            }
        }
    }

    @Test
    void lifecycleResetDoesNotMistakeAReusedTestRunNumberForRetiredWork() {
        start("http://127.0.0.1:1");
        var retired = RuntimeConfig.currentExportRunToken();
        IndexingRetryCoordinator.getInstance().clearPendingWork(retired);
        RuntimeConfig.setExportRunning(false);
        ExportReporterLifecycle.resetForTests();
        start("http://127.0.0.1:1");
        assertThat(RuntimeConfig.currentExportRunToken()).isEqualTo(retired);
        try (var client = mockStatic(SearchClientWrapper.class, CALLS_REAL_METHODS)) {
            client.when(() -> SearchClientWrapper.doPushPreparedDocument(anyString(), any()))
                    .thenReturn(new SearchClientWrapper.SingleDocPushResult(true,
                            BulkOutcomeBreakdown.classified(1, 1), null));
            assertThat(SearchClientWrapper.pushDocument("http://127.0.0.1:1", INDEX, "exporter", document()))
                    .isTrue();
            assertThat(ExportStats.getExportedCount("exporter")).isEqualTo(1);
        }
    }

    @Test
    void permanentInitialRejectionIsCountedAndNotQueued() {
        start("http://127.0.0.1:1");
        var failure = new SearchClientWrapper.FailedItem(0, "mapper_parsing_exception", "fixture");
        try (var client = mockStatic(SearchClientWrapper.class, CALLS_REAL_METHODS)) {
            client.when(() -> SearchClientWrapper.doPushPreparedDocument(anyString(), any()))
                    .thenReturn(new SearchClientWrapper.SingleDocPushResult(false,
                            BulkOutcomeBreakdown.classified(0, 1), "fixture", List.of(failure)));
            assertThat(SearchClientWrapper.pushDocument("http://127.0.0.1:1", INDEX, "exporter", document()))
                    .isFalse();
            assertThat(ExportStats.getFailureCount("exporter")).isEqualTo(1);
            assertThat(ExportStats.getPermanentDrops("exporter")).isEqualTo(1);
            assertThat(IndexingRetryCoordinator.getInstance().getTotalQueueSize()).isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void realTransportFailureAndTeardownCancellationRemainDistinct(boolean cancellation) throws Exception {
        start("http://127.0.0.1:1");
        try (var transport = mockStatic(SearchBulkHttpExecutor.class)) {
            transport.when(() -> SearchBulkHttpExecutor.executeBulkPost(
                    anyString(), anyString(), any(byte[].class), anyInt(), any()))
                    .thenAnswer(invocation -> {
                        beginStop();
                        throw new IOException(cancellation ? "Connection is closed" : "Read timed out");
                    });
            assertThat(SearchClientWrapper.pushDocument("http://127.0.0.1:1", INDEX, "exporter", document()))
                    .isFalse();
            assertThat(ExportStats.getFailureCount("exporter")).isEqualTo(cancellation ? 0L : 1L);
            assertThat(IndexingRetryCoordinator.getInstance().getTotalQueueSize())
                    .isEqualTo(cancellation ? 0 : 1);
            assertThat(ExportStats.getPermanentDrops("exporter")).isZero();
        }
    }

    private static void start(String baseUrl) {
        RuntimeConfig.updateState(new ConfigState.State(List.of(ConfigKeys.SRC_EXPORTER),
                ConfigKeys.SCOPE_ALL, List.of(),
                new ConfigState.Sinks(false, null, true, baseUrl, "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null));
        RuntimeConfig.setExportRunning(true);
    }

    private static CompletableFuture<Boolean> pushAsync(String baseUrl) {
        return CompletableFuture.supplyAsync(() ->
                SearchClientWrapper.pushDocument(baseUrl, INDEX, "exporter", document()));
    }

    private static Map<String, Object> document() {
        return Map.of("event", Map.of("type", "log", "message", "held initial failure"));
    }

    private static void beginStop() {
        RuntimeConfig.beginExportStop();
        RuntimeConfig.setExportStopping(true);
        RuntimeConfig.setExportRunning(false);
    }
}
