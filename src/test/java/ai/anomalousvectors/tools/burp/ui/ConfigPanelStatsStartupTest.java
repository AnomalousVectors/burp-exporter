package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.call;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.callStatic;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.getStatic;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JTextField;
import javax.swing.SwingUtilities;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexStatsReporter;
import ai.anomalousvectors.tools.burp.sinks.FileExportService;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;
import ai.anomalousvectors.tools.burp.utils.FileUtil;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.concurrent.LazyScheduler;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Exercises live Config publication while the real startup pipeline awaits destination setup. */
class ConfigPanelStatsStartupTest {
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void intervalChangesDuringPreflightDoNotAdmitStatsAndCanceledStartupStaysStopped(boolean cancel)
            throws Exception {
        var previous = RuntimeConfig.getState();
        var previousApi = MontoyaApiProvider.get();
        ExportReporterLifecycle.resetForTests();
        FileExportService.resetForTests();
        ExportStats.resetForTests();
        MontoyaApiProvider.set(null);
        AtomicReference<ConfigPanel> owner = new AtomicReference<>();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CompletableFuture<Void> startup = null;
        try {
            Path root = TestPathSupport.createDirectory("config-stats-preflight");
            var state = new ConfigState.State(List.of(ConfigKeys.SRC_EXPORTER), ConfigKeys.SCOPE_ALL,
                    List.of(), new ConfigState.Sinks(true, root.toString(), true, false,
                            false, "https://opensearch.url:9200", "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES, List.of(ConfigKeys.SRC_EXPORTER_STATS),
                    30, null);
            SwingUtilities.invokeAndWait(() -> {
                owner.set(new ConfigPanel());
                owner.get().onImportResult(state);
                RuntimeConfig.beginExportStart();
            });
            var token = RuntimeConfig.currentExportRunToken();
            var callbacks = new ConfigControlPanel.StartUiCallbacks(() -> { }, () -> { }, ignored -> { },
                    new ExportStartupStatus.Snapshot(false, false));
            startup = CompletableFuture.runAsync(() -> {
                try (var files = mockStatic(FileUtil.class, CALLS_REAL_METHODS)) {
                    files.when(() -> FileUtil.ensureDirectoryWritable(any(Path.class), anyString()))
                            .thenAnswer(invocation -> {
                                entered.countDown();
                                assertThat(release.await(10, TimeUnit.SECONDS)).isTrue();
                                return invocation.callRealMethod();
                            });
                    call(owner.get(), "runStartupPipeline", token, "", state.dataSources(), callbacks,
                            List.of(), true, false);
                }
            });
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(RuntimeConfig.isExportStarting()).isTrue();
            SwingUtilities.invokeAndWait(() -> {
                get(owner.get(), "exporterStatsIntervalField", JTextField.class).setText("45");
                call(owner.get(), "updateRuntimeConfig");
            });
            LazyScheduler scheduler = getStatic(ExporterIndexStatsReporter.class, "SCHEDULER", LazyScheduler.class);
            assertThat(scheduler.peek()).isNull();
            assertThat(RuntimeConfig.exporterStatsIntervalSeconds()).isEqualTo(45);
            callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
            ExporterIndexStatsReporter.pushSnapshotNow();
            assertThat(FileExportStats.getWrittenCount("exporter")).isZero();
            assertThat(ExportStats.getPermanentDrops("exporter")).isZero();

            if (cancel) RuntimeConfig.setExportRunning(false);
            release.countDown();
            startup.get(10, TimeUnit.SECONDS);
            SwingUtilities.invokeAndWait(() -> { });
            assertThat(RuntimeConfig.isExportReady()).isEqualTo(!cancel);
            assertThat(scheduler.isStarted()).isEqualTo(!cancel);
            if (!cancel) {
                assertThat(getStatic(ExporterIndexStatsReporter.class, "scheduledIntervalSeconds")).isEqualTo(45);
                ExporterIndexStatsReporter.pushSnapshotNow();
                assertThat(FileExportStats.getWrittenCount("exporter")).isEqualTo(1);
            }
        } finally {
            release.countDown();
            try {
                if (startup != null) startup.get(10, TimeUnit.SECONDS);
            } finally {
                if (owner.get() != null) SwingUtilities.invokeAndWait(owner.get()::closeForUnload);
                ExportReporterLifecycle.resetForTests();
                FileExportService.resetForTests();
                ExportStats.resetForTests();
                RuntimeConfig.updateState(previous);
                MontoyaApiProvider.set(previousApi);
            }
        }
    }
}
