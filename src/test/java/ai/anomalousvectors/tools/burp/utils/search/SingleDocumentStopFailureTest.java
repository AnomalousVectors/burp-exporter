package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.testutils.HeldExporterWrite;
import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.export.BulkOutcomeBreakdown;

/** Exercises initial single-document failures inside their accepted delivery ownership. */
class SingleDocumentStopFailureTest {
    private static final String INDEX = "tool-burp-exporter";
    private final ConfigState.State previous = RuntimeConfig.getState();

    @BeforeEach
    void reset() {
        ExportReporterLifecycle.resetForTests();
        ExportStats.resetForTests();
        Logger.resetState();
    }

    @AfterEach
    void cleanup() {
        RuntimeConfig.setExportStopping(true);
        RuntimeConfig.setExportRunning(false);
        IndexingRetryCoordinator.getInstance().stopDrainThread(1_000L);
        IndexingRetryCoordinator.getInstance().clearPendingWork();
        SearchConnector.closeAll();
        ExportReporterLifecycle.resetForTests();
        RuntimeConfig.updateState(previous);
        Logger.resetState();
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
                ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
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
