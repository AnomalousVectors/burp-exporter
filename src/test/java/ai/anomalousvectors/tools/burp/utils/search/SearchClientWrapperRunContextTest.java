package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.FileExportService;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.export.BulkPushOutcome;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;

class SearchClientWrapperRunContextTest {

    @ParameterizedTest
    @CsvSource({"exporter,false", "exporter,true", "settings,false", "settings,true"})
    void acknowledgedSingleWriteRemainsCountedDuringItsOwnStop(String indexKey, boolean scoped)
            throws Exception {
        singleWriteAcrossTransition(indexKey, scoped, "draining", 1L);
    }

    @ParameterizedTest
    @CsvSource({"false,completed", "true,completed", "false,restarted", "true,restarted"})
    void lateSingleWriteCannotChangeCompletedOrReplacementRun(boolean scoped, String transition)
            throws Exception {
        singleWriteAcrossTransition("exporter", scoped, transition, 0L);
    }

    private static void singleWriteAcrossTransition(
            String indexKey, boolean scoped, String transition, long expectedDatabaseCount) throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        CountDownLatch received = new CountDownLatch(1);
        CountDownLatch response = new CountDownLatch(1);
        AtomicInteger writes = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/tool-burp-" + indexKey + "/_bulk", exchange -> {
            exchange.getRequestBody().readAllBytes();
            writes.incrementAndGet();
            received.countDown();
            try {
                if (!response.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Response was not released");
                byte[] body = "{\"items\":[{\"index\":{\"status\":201,\"result\":\"created\"}}]}"
                        .getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                try (var output = exchange.getResponseBody()) { output.write(body); }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            } finally {
                exchange.close();
            }
        });
        CompletableFuture<Boolean> work = null;
        try {
            ExportReporterLifecycle.resetForTests();
            server.start();
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            RuntimeConfig.updateState(new ConfigState.State(
                    List.of(ConfigKeys.SRC_EXPORTER, ConfigKeys.SRC_SETTINGS), ConfigKeys.SCOPE_ALL, List.of(),
                    new ConfigState.Sinks(true, TestPathSupport.createDirectory("single-write-stop").toString(),
                            false, true, true, baseUrl, "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
            RuntimeConfig.setExportRunning(true);
            var token = RuntimeConfig.currentExportRunToken();
            work = CompletableFuture.supplyAsync(() -> {
                java.util.function.Supplier<Boolean> push = () -> SearchClientWrapper.pushDocument(
                        baseUrl, "tool-burp-" + indexKey, indexKey, Map.of("meta", Map.of("schema_version", "1")));
                return scoped ? ExportRunContext.call(token, push) : push.get();
            });
            assertThat(received.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(FileExportStats.getWrittenCount(indexKey)).isEqualTo(1L);
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            if (!"draining".equals(transition)) RuntimeConfig.setExportStopping(false);
            if ("restarted".equals(transition)) {
                RuntimeConfig.setExportRunning(true);
                ExportStats.recordExportStartRequested();
            }
            response.countDown();
            assertThat(work.get(5, TimeUnit.SECONDS)).isEqualTo(expectedDatabaseCount == 1L);
            assertThat(writes.get()).isEqualTo(1);
            assertThat(ExportStats.getExportedCount(indexKey)).isEqualTo(expectedDatabaseCount);
            assertThat(ExportStats.getTotalFailureCount()).isZero();
        } finally {
            response.countDown();
            try {
                if (work != null) work.get(5, TimeUnit.SECONDS);
            } finally {
                server.stop(0);
                FileExportService.resetForTests();
                ExportReporterLifecycle.resetForTests();
                RuntimeConfig.updateState(previous);
            }
        }
    }

    @ParameterizedTest
    @CsvSource({"exporter,draining", "settings,draining", "exporter,forced", "exporter,expired",
            "exporter,completed", "exporter,restarted"})
    void acceptedSingleWriteRetainsDatabaseHandoffAfterFileEmission(String indexKey, String transition)
            throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        AtomicInteger writes = new AtomicInteger();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/tool-burp-" + indexKey + "/_bulk", exchange -> {
            exchange.getRequestBody().readAllBytes();
            writes.incrementAndGet();
            byte[] body = "{\"items\":[{\"index\":{\"status\":201,\"result\":\"created\"}}]}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (var output = exchange.getResponseBody()) { output.write(body); }
            finally { exchange.close(); }
        });
        try {
            ExportReporterLifecycle.resetForTests();
            server.start();
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            RuntimeConfig.updateState(new ConfigState.State(
                    List.of(ConfigKeys.SRC_EXPORTER, ConfigKeys.SRC_SETTINGS), ConfigKeys.SCOPE_ALL, List.of(),
                    new ConfigState.Sinks(true, TestPathSupport.createDirectory("single-handoff-stop").toString(),
                            false, true, true, baseUrl, "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
            RuntimeConfig.setExportRunning(true);
            try (var files = mockStatic(FileExportService.class, CALLS_REAL_METHODS)) {
                files.when(() -> FileExportService.emit(any(PreparedExportDocument.class)))
                        .thenAnswer(invocation -> {
                            invocation.callRealMethod();
                            RuntimeConfig.beginExportStop();
                            RuntimeConfig.setExportStopping(true);
                            RuntimeConfig.setExportRunning(false);
                            if ("forced".equals(transition)) RuntimeConfig.requestExportStopForceAbort();
                            if ("expired".equals(transition)) {
                                Reflect.getStatic(RuntimeConfig.class, "exportStopDeadlineNanos", AtomicLong.class)
                                        .set(System.nanoTime() - 1L);
                            }
                            if ("completed".equals(transition) || "restarted".equals(transition)) {
                                RuntimeConfig.setExportStopping(false);
                            }
                            if ("restarted".equals(transition)) RuntimeConfig.setExportRunning(true);
                            return null;
                        });
                boolean success = SearchClientWrapper.pushDocument(baseUrl, "tool-burp-" + indexKey,
                        indexKey, Map.of("meta", Map.of("schema_version", "1")));
                boolean draining = "draining".equals(transition);
                assertThat(success).isEqualTo(draining);
                assertThat(writes.get()).isEqualTo(draining ? 1 : 0);
                assertThat(FileExportStats.getWrittenCount(indexKey)).isEqualTo(1L);
                assertThat(ExportStats.getExportedCount(indexKey)).isEqualTo(draining ? 1L : 0L);
                assertThat(ExportStats.getTotalFailureCount()).isZero();
                assertThat(ExportStats.getPermanentDrops(indexKey))
                        .isEqualTo("forced".equals(transition) || "expired".equals(transition) ? 1L : 0L);
                assertThat(IndexingRetryCoordinator.getInstance().getTotalQueueSize()).isZero();
            }
        } finally {
            server.stop(0);
            FileExportService.resetForTests();
            ExportReporterLifecycle.resetForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    @Test
    void pushDocumentRejectsStaleOwnerBeforeCreatingAFileOrSendingHttp() throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        try {
            ExportReporterLifecycle.resetForTests();
            RuntimeConfig.updateState(new ConfigState.State(
                    List.of(ConfigKeys.SRC_EXPORTER), ConfigKeys.SCOPE_ALL, List.of(),
                    new ConfigState.Sinks(true, TestPathSupport.createDirectory("stale-single-write").toString(),
                            false, true, true, "https://must-not-be-contacted.invalid", "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
            RuntimeConfig.setExportRunning(true);
            var stale = RuntimeConfig.currentExportRunToken();
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.setExportRunning(true);

            boolean success = ExportRunContext.call(stale, () -> SearchClientWrapper.pushDocument(
                    "https://must-not-be-contacted.invalid", "tool-burp-exporter", "exporter", Map.of()));

            assertThat(success).isFalse();
            assertThat(FileExportStats.getWrittenCount("exporter")).isZero();
            assertThat(ExportStats.getExportedCount("exporter")).isZero();
        } finally {
            FileExportService.resetForTests();
            ExportReporterLifecycle.resetForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    @Test
    void pushPreparedBulk_rejectsScopedStaleTokenInsteadOfCapturingNextRun() {
        RuntimeConfig.resetExportRunForTests();
        try {
            RuntimeConfig.setExportRunning(true);
            RuntimeConfig.ExportRunToken stale = RuntimeConfig.currentExportRunToken();
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.setExportRunning(true);
            RuntimeConfig.ExportRunToken current = RuntimeConfig.currentExportRunToken();
            PreparedExportDocument document = ExportDocumentIdentity.prepare(
                    "tool-burp-traffic", "traffic", Map.of("marker", "stale"));

            BulkPushOutcome outcome = ExportRunContext.call(
                    stale,
                    () -> SearchClientWrapper.pushPreparedBulk(
                            "https://must-not-be-contacted.invalid",
                            "tool-burp-traffic",
                            "traffic",
                            List.of(document)));

            assertThat(current).isNotEqualTo(stale);
            assertThat(RuntimeConfig.isExportRunActive(current)).isTrue();
            assertThat(outcome.attempted()).isZero();
            assertThat(outcome.exportedCount()).isZero();
        } finally {
            RuntimeConfig.resetExportRunForTests();
        }
    }
}
