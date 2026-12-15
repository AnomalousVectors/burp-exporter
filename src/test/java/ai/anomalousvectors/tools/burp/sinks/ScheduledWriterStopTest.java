package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

import java.lang.reflect.Method;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import javax.swing.SwingUtilities;

import org.apache.hc.client5.http.impl.async.HttpAsyncClients;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import ai.anomalousvectors.tools.burp.testutils.HeldExporterWrite;
import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.concurrent.LazyScheduler;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnectionSettings;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnector;
import burp.api.montoya.MontoyaApi;

/** Verifies accepted scheduled delivery through cooperative Stop and live Stats changes. */
class ScheduledWriterStopTest {
    private final ConfigState.State previous = RuntimeConfig.getState();
    private final MontoyaApi previousApi = MontoyaApiProvider.get();

    @BeforeEach
    void reset() {
        ExportReporterLifecycle.resetForTests();
        ExportStats.resetForTests();
        FileExportService.resetForTests();
    }

    @AfterEach
    void cleanup() {
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStopping(false);
        ExportReporterLifecycle.resetForTests();
        SearchConnector.closeAll();
        FileExportService.resetForTests();
        RuntimeConfig.updateState(previous);
        MontoyaApiProvider.set(previousApi);
    }

    @ParameterizedTest
    @CsvSource({"exporter,false", "exporter,true", "settings,false", "settings,true",
            "sitemap,false", "sitemap,true", "findings,false", "findings,true"})
    void stopSettlesAcceptedDeliveryBeforeRetiringRun(String index, boolean asynchronous) throws Exception {
        try (HeldExporterWrite destination = new HeldExporterWrite(index,
                index.equals("exporter") ? "stats_snapshot" : "")) {
            Path output = TestPathSupport.createDirectory("scheduled-writer-stop");
            start(output, destination.baseUrl(), asynchronous, 60, true);
            Class<?> owner = owner(index);
            LazyScheduler scheduler = Reflect.getStatic(owner, "SCHEDULER", LazyScheduler.class);
            var executor = scheduler.getOrStart();
            var token = RuntimeConfig.currentExportRunToken();
            var pending = executor.submit(() -> invokeWriter(owner, index, token, asynchronous));
            CompletableFuture<Void> stopped = null;
            try {
                assertThat(destination.awaitLog()).isTrue();
                assertThat(FileExportStats.getWrittenCount(index)).isEqualTo(1);
                RuntimeConfig.beginExportStop();
                RuntimeConfig.setExportStopping(true);
                RuntimeConfig.invalidateExportRun();
                stopped = CompletableFuture.runAsync(() -> invokeStop(owner));
                await(executor::isShutdown);
                assertThat(pending.isDone()).isFalse();
                assertThat(stopped.isDone()).isFalse();
                assertThat(ExportStats.getFailureCount(index)).isZero();
                destination.releaseLog();
                stopped.get(5, TimeUnit.SECONDS);
                pending.get(5, TimeUnit.SECONDS);
                RuntimeConfig.setExportRunning(false);
                assertThat(ExportStats.getExportedCount(index)).isEqualTo(1);
                assertThat(FileExportStats.getWrittenCount(index)).isEqualTo(1);
                assertThat(ExportStats.getFailureCount(index)).isZero();
                assertThat(ExportStats.getPermanentDrops(index)).isZero();
                assertThat(IndexingRetryCoordinator.getInstance().getTotalQueueSize()).isZero();
                assertThat(RuntimeConfig.isExportStopForceAbortRequested()).isFalse();
                assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isTrue();
                assertThat(destination.failure()).isNull();
            } finally {
                destination.releaseLog();
                pending.get(5, TimeUnit.SECONDS);
                if (stopped != null) stopped.get(5, TimeUnit.SECONDS);
            }
        }
    }

    @Test
    void liveStatsChangesAreNonblockingAndSerializeWithAcceptedDelivery() throws Exception {
        try (HeldExporterWrite destination = new HeldExporterWrite("exporter", "stats_snapshot")) {
            Path output = TestPathSupport.createDirectory("scheduled-stats-reschedule");
            start(output, destination.baseUrl(), true, 60, true);
            ExporterIndexStatsReporter.start();
            LazyScheduler scheduler = Reflect.getStatic(ExporterIndexStatsReporter.class,
                    "SCHEDULER", LazyScheduler.class);
            var executor = scheduler.peek();
            var token = RuntimeConfig.currentExportRunToken();
            var pending = executor.submit(() -> invokeWriter(
                    ExporterIndexStatsReporter.class, "exporter", token, true));
            try {
                assertThat(destination.awaitLog()).isTrue();
                SwingUtilities.invokeAndWait(() -> {
                    for (int interval = 61; interval <= 80; interval++) {
                        update(output, destination.baseUrl(), true, interval, true);
                        ExporterIndexStatsReporter.refreshScheduleForCurrentState();
                    }
                    update(output, destination.baseUrl(), true, 80, false);
                    ExporterIndexStatsReporter.refreshScheduleForCurrentState();
                    assertThat(((ScheduledThreadPoolExecutor) executor).getQueue()).isEmpty();
                    update(output, destination.baseUrl(), true, 80, true);
                    ExporterIndexStatsReporter.refreshScheduleForCurrentState();
                });
                assertThat(scheduler.peek()).isSameAs(executor);
                assertThat(((ScheduledThreadPoolExecutor) executor).getQueue()).hasSize(1);
                assertThat(pending.isDone()).isFalse();
                destination.releaseLog();
                pending.get(5, TimeUnit.SECONDS);
                assertThat(ExportStats.getExportedCount("exporter")).isEqualTo(1);
                assertThat(ExportStats.getFailureCount("exporter")).isZero();
                assertThat(ExportStats.getPermanentDrops("exporter")).isZero();
            } finally {
                destination.releaseLog();
                pending.get(5, TimeUnit.SECONDS);
            }
        }
    }

    private static void invokeWriter(Class<?> owner, String index,
            RuntimeConfig.ExportRunToken token, boolean asynchronous) {
        try (var client = HttpAsyncClients.createDefault();
                var connector = mockStatic(SearchConnector.class, CALLS_REAL_METHODS)) {
            client.start();
            if (asynchronous) connector.when(() -> SearchConnector.getAsyncHttpClient(
                    any(SearchConnectionSettings.class))).thenReturn(client);
            ExportRunContext.run(token, () -> {
                boolean bulk = index.equals("sitemap") || index.equals("findings");
                try {
                    Method method = owner.getDeclaredMethod(bulk
                            ? (index.equals("sitemap") ? "flushBatch" : "flushPreparedBatch")
                            : (index.equals("settings") ? "pushSnapshotIfChanged" : "pushPeriodicSnapshot"),
                            bulk ? new Class<?>[] {List.class} : new Class<?>[0]);
                    method.setAccessible(true);
                    if (bulk) method.invoke(null, List.of(ExportDocumentIdentity.prepare(
                            RuntimeConfig.indexNameForKey(index), index, Map.of("meta", Map.of("schema_version", "1")))));
                    else method.invoke(null);
                } catch (ReflectiveOperationException failure) {
                    throw new IllegalStateException(failure);
                }
            });
        } catch (java.io.IOException failure) {
            throw new IllegalStateException(failure);
        }
    }

    private static Class<?> owner(String index) throws ClassNotFoundException {
        return Class.forName("ai.anomalousvectors.tools.burp.sinks." + switch (index) {
            case "settings" -> "SettingsIndexReporter";
            case "sitemap" -> "SitemapIndexReporter";
            case "findings" -> "FindingsIndexReporter";
            default -> "ExporterIndexStatsReporter";
        });
    }

    private static void invokeStop(Class<?> owner) {
        try {
            owner.getMethod("stop").invoke(null);
        } catch (ReflectiveOperationException failure) {
            throw new IllegalStateException(failure);
        }
    }

    private static void start(Path output, String url, boolean asynchronous, int interval, boolean stats) {
        update(output, url, asynchronous, interval, stats);
        MontoyaApi api = mock(MontoyaApi.class, RETURNS_DEEP_STUBS);
        when(api.burpSuite().exportProjectOptionsAsJson()).thenReturn("{}");
        when(api.burpSuite().exportUserOptionsAsJson()).thenReturn("{}");
        MontoyaApiProvider.set(api);
        RuntimeConfig.setExportRunning(true);
    }

    private static void update(Path output, String url, boolean asynchronous, int interval, boolean stats) {
        var options = new ConfigState.OpenSearchOptions(asynchronous ? "Certificate" : "None",
                "", "", "", "", "", "");
        RuntimeConfig.updateState(new ConfigState.State(List.of(ConfigKeys.SRC_EXPORTER,
                ConfigKeys.SRC_SETTINGS, ConfigKeys.SRC_SITEMAP, ConfigKeys.SRC_FINDINGS),
                ConfigKeys.SCOPE_ALL, List.of(), new ConfigState.Sinks(true, output.toString(), true, false,
                        false, 10.0, false, 99, true, url, "", "", ConfigState.OPEN_SEARCH_TLS_VERIFY, options),
                ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                stats ? List.of(ConfigKeys.SRC_EXPORTER_STATS) : List.of(ConfigKeys.SRC_EXPORTER_CONFIG),
                interval, null));
    }

    private static void await(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!condition.getAsBoolean() && System.nanoTime() < deadline) TimeUnit.MILLISECONDS.sleep(1);
        assertThat(condition.getAsBoolean()).isTrue();
    }
}
