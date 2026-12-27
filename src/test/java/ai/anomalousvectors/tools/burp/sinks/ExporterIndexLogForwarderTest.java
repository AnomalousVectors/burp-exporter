package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;

import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.testutils.HeldExporterWrite;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.ui.ExportShutdownCoordinator;
import ai.anomalousvectors.tools.burp.ui.ExportShutdownStatus;
import ai.anomalousvectors.tools.burp.utils.BurpRuntimeMetadata;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.IndexNaming;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.BulkNdjsonResponseParser;

class ExporterIndexLogForwarderTest {

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void onlyFirstFailureReportsReturnToRejectingSinkWhileFilesAndLocalLogKeepAll(boolean recover)
            throws Exception {
        var previous = RuntimeConfig.getState();
        ExportReporterLifecycle.resetForTests();
        try (var destination = HeldExporterWrite.mappingFailure(recover)) {
            Path root = TestPathSupport.createDirectory("exporter-log-feedback");
            RuntimeConfig.updateState(new ConfigState.State(
                    List.of(ConfigKeys.SRC_EXPORTER), ConfigKeys.SCOPE_ALL, List.of(),
                    new ConfigState.Sinks(true, root.toString(), false, true,
                            true, destination.baseUrl(), "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS,
                    List.of(ConfigKeys.SRC_EXPORTER_DEBUG, ConfigKeys.SRC_EXPORTER_ERROR),
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS, null));
            RuntimeConfig.setExportRunning(true);
            var forwarder = new ExporterIndexLogForwarder();
            List<String> local = new CopyOnWriteArrayList<>();
            var firstReports = new CountDownLatch(1);
            Logger.LogListener observer = (level, message) -> {
                if ("DEBUG".equals(level) || "ERROR".equals(level)) local.add(message);
                if (message.contains("Dropped 1 permanently rejected")) firstReports.countDown();
            };
            Logger.registerListener(forwarder);
            Logger.registerListener(observer);
            try {
                Logger.logErrorPanelOnly("original");
                assertThat(destination.awaitLog()).isTrue();
                destination.releaseLog();
                assertThat(firstReports.await(5, TimeUnit.SECONDS)).isTrue();
                // Each round joins the events emitted during the previous round, including
                // reports sent only to Files after the database rejects its own diagnostics.
                for (int i = 0; i < 3; i++) forwarder.awaitPending(TimeUnit.SECONDS.toNanos(5));
                assertThat(destination.failure()).isNull();
                var sent = destination.logBatches().stream().flatMap(batch -> batch.stream()).toList();
                assertThat(sent).hasSize(3);
                assertThat(sent.getFirst()).isEqualTo("original");
                assertThat(sent.get(1)).contains("Bulk item failure:");
                assertThat(sent.getLast()).contains("Dropped 1 permanently rejected");
                assertThat(local).startsWith("original", sent.get(1), sent.getLast()).hasSize(recover ? 3 : 6);
                assertThat(ExportStats.getPermanentDrops("exporter")).isEqualTo(recover ? 1 : 3);
                assertThat(ExportStats.getFailureCount("exporter")).isEqualTo(recover ? 1 : 3);
                assertThat(ExportStats.getExportedCount("exporter")).isEqualTo(recover ? 2 : 0);
                var lines = Files.readAllLines(root.resolve("tool-burp-exporter.ndjson"));
                assertThat(lines).hasSize(local.size() * 2);
                for (int i = 0; i < local.size(); i++) {
                    assertThat(lines.get(2 * i + 1)).contains(local.get(i));
                }
                // An independent event with identical text must still be forwarded.
                Logger.logErrorPanelOnly(sent.getLast());
                forwarder.awaitPending(TimeUnit.SECONDS.toNanos(5));
                assertThat(destination.logBatches().get(2)).containsExactly(sent.getLast());
            } finally {
                destination.releaseLog();
                Logger.unregisterListener(forwarder);
                Logger.unregisterListener(observer);
                forwarder.stop();
            }
        } finally {
            ExportReporterLifecycle.resetForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    @Test
    void cooperativeStopDrainsLogsQueuedBehindAnInFlightWriteBeforeFinalStats() throws Exception {
        var previous = RuntimeConfig.getState();
        ExportReporterLifecycle.resetForTests();
        try (var destination = new HeldExporterWrite(true)) {
            RuntimeConfig.updateState(new ConfigState.State(
                    List.of(ConfigKeys.SRC_EXPORTER), ConfigKeys.SCOPE_ALL, List.of(),
                    new ConfigState.Sinks(false, "", true, destination.baseUrl(), "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS,
                    List.of(ConfigKeys.SRC_EXPORTER_ERROR, ConfigKeys.SRC_EXPORTER_STATS),
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS, null));
            RuntimeConfig.setExportRunning(true);
            var forwarder = new ExporterIndexLogForwarder();
            var stopping = new CountDownLatch(1);
            var complete = new CountDownLatch(1);
            Logger.registerListener(forwarder);
            try {
                forwarder.onLog("ERROR", "first");
                assertThat(destination.awaitLog()).isTrue();
                forwarder.onLog("ERROR", "second");
                forwarder.onLog("INFO", "disabled");
                forwarder.onLog("ERROR", "third");
                RuntimeConfig.beginExportStop();
                RuntimeConfig.setExportStopping(true);
                ExportShutdownCoordinator.start(ExportShutdownStatus.capture(),
                        ignored -> stopping.countDown(), ignored -> complete.countDown());
                assertThat(stopping.await(5, TimeUnit.SECONDS)).isTrue();
                destination.releaseLog();
                assertThat(complete.await(5, TimeUnit.SECONDS)).isTrue();
                assertThat(destination.failure()).isNull();
                assertThat(destination.logBatches()).containsExactly(List.of("first"), List.of("second", "third"));
                assertThat(destination.snapshots()).singleElement().satisfies(snapshot ->
                        assertThat(snapshot.path("event").path("data").path("indexes")
                                .path("exporter").path("exported").asLong()).isEqualTo(3));
            } finally {
                destination.releaseLog();
                RuntimeConfig.awaitExportStopWorker(5_000L);
                Logger.unregisterListener(forwarder);
                forwarder.stop();
            }
        } finally {
            ExportReporterLifecycle.resetForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    @Test
    void queuedBurstPreservesEachDocumentAndCompletionBeforeStopAcrossBothSinks() throws Exception {
        var previous = RuntimeConfig.getState();
        ExportReporterLifecycle.resetForTests();
        ExportStats.resetForTests();
        try (var destination = new HeldExporterWrite(true)) {
            Path root = TestPathSupport.createDirectory("exporter-log-burst");
            RuntimeConfig.updateState(new ConfigState.State(
                    List.of(ConfigKeys.SRC_EXPORTER), ConfigKeys.SCOPE_ALL, List.of(),
                    new ConfigState.Sinks(true, root.toString(), false, true, true,
                            destination.baseUrl(), "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null));
            RuntimeConfig.setExportRunning(true);
            var forwarder = new ExporterIndexLogForwarder();
            try {
                forwarder.onLog("INFO", "first");
                assertThat(destination.awaitLog()).isTrue();
                List<String> expected = new ArrayList<>(List.of("first"));
                for (int i = 0; i < 998; i++) {
                    String line = i == 90 ? "x".repeat(33_000) : "slice " + i;
                    expected.add(line);
                    forwarder.onLog("DEBUG", line);
                }
                expected.add("[SnapshotExport] Sitemap: snapshot complete");
                expected.add("[SnapshotExport] ProxyHistory: snapshot complete");
                forwarder.onLog("INFO", expected.get(999));
                forwarder.onLog("INFO", expected.getLast());
                forwarder.onLog("INFO", "beyond queue capacity");
                destination.releaseLog();
                forwarder.awaitPending(TimeUnit.SECONDS.toNanos(10));
                assertThat(destination.failure()).isNull();
                var batches = destination.logBatches();
                assertThat(batches).hasSizeLessThan(40).allSatisfy(batch -> {
                    assertThat(batch).hasSizeLessThanOrEqualTo(32);
                    if (batch.size() > 1) {
                        assertThat(batch.stream().mapToInt(line -> line.length()).sum()).isLessThanOrEqualTo(32_768);
                    }
                });
                assertThat(batches.stream().flatMap(batch -> batch.stream())).containsExactlyElementsOf(expected);
                assertThat(ExportStats.getExportedCount("exporter")).isEqualTo(expected.size());
                assertThat(ExportStats.getFailureCount("exporter")).isZero();
                var lines = Files.readAllLines(root.resolve("tool-burp-exporter.ndjson"));
                assertThat(lines).hasSize(expected.size() * 2);
                for (int i = 0; i < expected.size(); i++) {
                    assertThat(lines.get(2 * i + 1)).contains("\"summary\":\"" + expected.get(i) + "\"");
                }
            } finally {
                destination.releaseLog();
                forwarder.stop();
            }
        } finally {
            ExportReporterLifecycle.resetForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    @Test
    void onLog_noops_beforeStart_and_doesNotQueueWork() {
        ExporterIndexLogForwarder forwarder = new ExporterIndexLogForwarder();
        try {
            RuntimeConfig.setExportRunning(false);

            forwarder.onLog("INFO", "pre-start log");
        } finally {
            forwarder.stop();
            RuntimeConfig.setExportRunning(false);
            BurpRuntimeMetadata.clear();
            MontoyaApiProvider.set(null);
        }
    }

    @Test
    void onLog_noops_duringStartupBootstrap_and_doesNotQueueWork() {
        ExporterIndexLogForwarder forwarder = new ExporterIndexLogForwarder();
        try {
            RuntimeConfig.setExportRunning(true);
            RuntimeConfig.setExportStarting(true);

            forwarder.onLog("INFO", "startup log");
        } finally {
            forwarder.stop();
            RuntimeConfig.setExportRunning(false);
            BurpRuntimeMetadata.clear();
            MontoyaApiProvider.set(null);
        }
    }

    @Test
    void onLog_writesExporterLog_whenOnlyFileExportIsEnabled_andSavedOpenSearchUrlExists() throws Exception {
        ExporterIndexLogForwarder forwarder = null;
        try {
            Path root = TestPathSupport.createDirectory("exporter-log-file-only");
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_SETTINGS, ConfigKeys.SRC_EXPORTER),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(true, root.toString(), false, true,
                            false, "https://opensearch.url:9200", "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null
            ));
            RuntimeConfig.setExportRunning(true);
            RuntimeConfig.setExportStarting(false);
            long openSearchExporterSuccessBefore = ExportStats.getSuccessCount("exporter");
            forwarder = new ExporterIndexLogForwarder();

            forwarder.onLog("INFO", "file-only log");

            Path ndjsonPath = root.resolve(IndexNaming.indexNameForShortName("exporter") + ".ndjson");
            java.util.concurrent.TimeUnit.MILLISECONDS.sleep(250L);
            assertThat(ndjsonPath).exists();
            assertThat(Files.readString(ndjsonPath)).contains("file-only log");
            assertThat(ExportStats.getSuccessCount("exporter")).isEqualTo(openSearchExporterSuccessBefore);
        } finally {
            if (forwarder != null) {
                forwarder.stop();
            }
            RuntimeConfig.setExportRunning(false);
            BurpRuntimeMetadata.clear();
            MontoyaApiProvider.set(null);
        }
    }

    @Test
    void onLog_skipsFileWrite_whenExporterSourceDisabled() throws Exception {
        ExporterIndexLogForwarder forwarder = null;
        try {
            Path root = TestPathSupport.createDirectory("exporter-log-disabled");
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_SETTINGS),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(true, root.toString(), false, true,
                            false, "https://opensearch.url:9200", "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null
            ));
            RuntimeConfig.setExportRunning(true);
            RuntimeConfig.setExportStarting(false);
            forwarder = new ExporterIndexLogForwarder();

            forwarder.onLog("INFO", "should not be exported");
            java.util.concurrent.TimeUnit.MILLISECONDS.sleep(250L);

            Path ndjsonPath = root.resolve(IndexNaming.indexNameForShortName("exporter") + ".ndjson");
            assertThat(ndjsonPath).doesNotExist();
        } finally {
            if (forwarder != null) {
                forwarder.stop();
            }
            RuntimeConfig.setExportRunning(false);
            BurpRuntimeMetadata.clear();
            MontoyaApiProvider.set(null);
        }
    }

    @Test
    void stop_terminatesWorkerExecutor_onUnload() throws Exception {
        ExporterIndexLogForwarder forwarder = new ExporterIndexLogForwarder();
        ExecutorService worker = workerOf(forwarder);
        try {
            assertThat(worker.isShutdown()).isFalse();

            forwarder.stop();

            assertThat(worker.isShutdown()).isTrue();
            assertThat(worker.awaitTermination(2, TimeUnit.SECONDS)).isTrue();
        } finally {
            RuntimeConfig.setExportRunning(false);
            BurpRuntimeMetadata.clear();
            MontoyaApiProvider.set(null);
        }
    }

    @Test
    void onLog_skipsExporterStatsAndBulkLifecycleNoise() throws Exception {
        ExporterIndexLogForwarder forwarder = null;
        try {
            Path root = TestPathSupport.createDirectory("exporter-log-noise-filter");
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_SETTINGS, ConfigKeys.SRC_EXPORTER),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(true, root.toString(), false, true,
                            false, "https://opensearch.url:9200", "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null
            ));
            RuntimeConfig.setExportRunning(true);
            RuntimeConfig.setExportStarting(false);
            forwarder = new ExporterIndexLogForwarder();

            forwarder.onLog("INFO", "[PeriodicExport] Exporter stats: push failed index=tool-burp-exporter reason=busy.");
            forwarder.onLog("INFO", "[Amazon OpenSearch] Bulk HTTP slow response: requestId=1 index=tool-burp-exporter.");
            forwarder.onLog("INFO", "keep this operator line");

            Path ndjsonPath = root.resolve(IndexNaming.indexNameForShortName("exporter") + ".ndjson");
            awaitFileContains(ndjsonPath, "keep this operator line");
            String body = Files.readString(ndjsonPath);
            assertThat(body).contains("keep this operator line");
            assertThat(body).doesNotContain("Exporter stats: push failed");
            assertThat(body).doesNotContain("Bulk HTTP slow response");
        } finally {
            if (forwarder != null) {
                forwarder.stop();
            }
            RuntimeConfig.setExportRunning(false);
            BurpRuntimeMetadata.clear();
            MontoyaApiProvider.set(null);
        }
    }

    @Test
    void destinationDiagnostic_reachesPanelAndExporterFileAsSameSanitizedEvent() throws Exception {
        ExporterIndexLogForwarder forwarder = null;
        Logger.LogListener panelListener = null;
        try {
            Path root = TestPathSupport.createDirectory("exporter-log-diagnostic-boundary");
            RuntimeConfig.updateState(new ConfigState.State(
                    List.of(ConfigKeys.SRC_SETTINGS, ConfigKeys.SRC_EXPORTER),
                    ConfigKeys.SCOPE_ALL,
                    List.of(),
                    new ConfigState.Sinks(true, root.toString(), false, true,
                            false, "https://opensearch.url:9200", "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);
            RuntimeConfig.setExportStarting(false);
            List<String> panelEvents = new CopyOnWriteArrayList<>();
            panelListener = (level, message) -> {
                if ("DEBUG".equals(level) && message.contains("Bulk item failure:")) {
                    panelEvents.add(message);
                }
            };
            forwarder = new ExporterIndexLogForwarder();
            Logger.registerListener(panelListener);
            Logger.registerListener(forwarder);

            BulkNdjsonResponseParser.parse(
                    "{\"errors\":true,\"items\":[{\"index\":{\"status\":400,\"error\":{"
                            + "\"type\":\"mapper_parsing_exception\","
                            + "\"reason\":\"bad\\r\\nforged password=echoed-secret\"}}}]}",
                    "tool-burp-exporter");
            SwingUtilities.invokeAndWait(() -> {});

            Path ndjsonPath = root.resolve(
                    IndexNaming.indexNameForShortName("exporter") + ".ndjson");
            awaitFileContains(ndjsonPath, "Bulk item failure:");
            assertThat(panelEvents).singleElement().satisfies(message -> {
                assertThat(message)
                        .doesNotContain("\r", "\n", "echoed-secret")
                        .contains("password=***");
                assertThat(Files.readString(ndjsonPath))
                        .contains(message)
                        .doesNotContain("echoed-secret");
            });
        } finally {
            if (panelListener != null) {
                Logger.unregisterListener(panelListener);
            }
            if (forwarder != null) {
                Logger.unregisterListener(forwarder);
                forwarder.stop();
            }
            Logger.resetState();
            RuntimeConfig.setExportRunning(false);
            BurpRuntimeMetadata.clear();
            MontoyaApiProvider.set(null);
        }
    }

    private static ExecutorService workerOf(ExporterIndexLogForwarder forwarder) throws Exception {
        Field field = ExporterIndexLogForwarder.class.getDeclaredField("worker");
        field.setAccessible(true);
        return (ExecutorService) field.get(forwarder);
    }

    private static void awaitFileContains(Path path, String expected) throws Exception {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3L);
        while (System.nanoTime() < deadline) {
            if (Files.exists(path) && Files.readString(path).contains(expected)) {
                return;
            }
            TimeUnit.MILLISECONDS.sleep(25L);
        }
        assertThat(path).exists();
        assertThat(Files.readString(path)).contains(expected);
    }
}
