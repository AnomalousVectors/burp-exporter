package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.call;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.getStatic;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.atLeastOnce;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;

import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexStatsReporter;
import ai.anomalousvectors.tools.burp.sinks.ProxyWebSocketLiveHandler;
import ai.anomalousvectors.tools.burp.utils.concurrent.LazyScheduler;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Verifies shared live validation without restarting exports or resetting unchanged captures. */
class ConfigPanelIntegerValidationTest {
    private ConfigPanel panel;

    @BeforeEach
    void setUp() throws Exception {
        ExportReporterLifecycle.resetForTests();
        SwingUtilities.invokeAndWait(() -> {
            panel = new ConfigPanel();
            panel.onImportResult(baseline());
        });
    }

    @AfterEach
    void tearDown() throws Exception {
        SwingUtilities.invokeAndWait(panel::closeForUnload);
        ExportReporterLifecycle.resetForTests();
    }

    @ParameterizedTest
    @MethodSource("invalidEdits")
    void invalidEditsRetainValuesWithoutResettingTheRunOrWebSocketPayloads(boolean disk, String invalid)
            throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            RuntimeConfig.setExportRunning(true);
            RuntimeConfig.setExportStarting(false);
            var run = RuntimeConfig.currentExportRunToken();
            JTextField input = input(disk);
            try (var webSockets = mockStatic(ProxyWebSocketLiveHandler.class)) {
                input.setText(invalid);
                assertThat(input.getText()).isEqualTo(invalid);
                assertThat(value(RuntimeConfig.getState(), disk)).isEqualTo(disk ? 42 : 120);
                assertThat(indicator(disk).isVisible()).isTrue();
                assertThat(indicator(disk).getToolTipText()).contains("last valid value");
                assertThat(RuntimeConfig.currentExportRunToken()).isSameAs(run);
                webSockets.verify(ProxyWebSocketLiveHandler::clearRunState, never());

                get(panel, "sitemapCheckbox", JCheckBox.class).doClick(0);
                assertThat(RuntimeConfig.getState().dataSources()).contains("sitemap");
                assertThat(value(RuntimeConfig.getState(), disk)).isEqualTo(disk ? 42 : 120);
                webSockets.verify(ProxyWebSocketLiveHandler::clearRunState, atLeastOnce());

                try {
                    var restored = ConfigJsonMapper.parseState(ConfigJsonMapper.build(RuntimeConfig.getState()));
                    assertThat(value(restored, disk)).isEqualTo(disk ? 42 : 120);
                } catch (java.io.IOException failure) {
                    throw new AssertionError(failure);
                }
                input.setText(disk ? "43" : "121");
                assertThat(value(RuntimeConfig.getState(), disk)).isEqualTo(disk ? 42 : 121);
                assertThat(indicator(disk).isVisible()).isFalse();
                assertThat(RuntimeConfig.currentExportRunToken()).isSameAs(run);
                if (disk) {
                    assertThat(input.isEnabled()).isFalse();
                    RuntimeConfig.setExportRunning(false);
                    call(panel, "updateRuntimeConfig");
                    assertThat(value(RuntimeConfig.getState(), true)).isEqualTo(43);
                }
            }
        });
    }

    private static Stream<Arguments> invalidEdits() {
        return Stream.of(true, false).flatMap(disk -> Stream.of("", "0", "-1", "bad", "1.5", "1e2",
                        "2147483648", "NaN", "Infinity")
                .map(value -> Arguments.of(disk, value)));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void rejectsConfigExportBeforeAChooserAndStartBeforeDestinationWork(boolean disk) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            input(disk).setText("0");
            call(panel, "exportConfig");
            assertThat(get(panel, "controlStatus", JTextArea.class).getText())
                    .contains("before exporting configuration", disk ? "disk-used percentage" : "Exporter Stats interval");
            get(panel, disk ? "fileSinkCheckbox" : "exporterCheckbox", JCheckBox.class).setSelected(true);
            get(panel, disk ? "fileDiskUsagePercentCheckbox" : "exporterStatsCheckbox", JCheckBox.class).setSelected(true);
            AtomicBoolean failed = new AtomicBoolean();
            RuntimeConfig.beginExportStart();
            var callbacks = new ConfigControlPanel.StartUiCallbacks(() -> failed.set(true),
                    () -> { throw new AssertionError("Invalid numeric input must not start"); },
                    ignored -> {}, new ExportStartupStatus.Snapshot(disk, false));
            call(panel, "startExportAsync", callbacks);
            assertThat(failed.get()).isTrue();
            assertThat(RuntimeConfig.isExportRunning()).isFalse();
        });
    }

    @Test
    void unselectedInvalidControlsDoNotGateStartButStillGateConfigExport() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            input(true).setText("0");
            input(false).setText("0");
            assertThat(call(panel, "numericInputIssue", true)).isNull();
            assertThat(call(panel, "numericInputIssue", false)).isNotNull();
        });
    }

    @Test
    void configJsonReloadRestoresRetainedValuesAfterInvalidEdits() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            input(true).setText("bad");
            input(false).setText("bad");
            ConfigPanel restored = null;
            try {
                ConfigState.State state = ConfigJsonMapper.parseState(ConfigJsonMapper.build(RuntimeConfig.getState()));
                restored = new ConfigPanel();
                restored.onImportResult(state);
                assertThat(value(state, true)).isEqualTo(42);
                assertThat(value(state, false)).isEqualTo(120);
                assertThat(get(restored, "fileDiskUsagePercentField", JTextField.class).getText()).isEqualTo("42");
                assertThat(get(restored, "exporterStatsIntervalField", JTextField.class).getText()).isEqualTo("120");
            } catch (Exception failure) {
                throw new AssertionError(failure);
            } finally {
                if (restored != null) restored.closeForUnload();
            }
        });
    }

    @Test
    void invalidIntervalEditsPreserveTheScheduledWorkerAndValidEditsReschedule() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            try {
                panel.onImportResult(ConfigJsonMapper.parseState("""
                        {"dataSources":["exporter"],"dataSourceOptions":{
                         "exporter":["stats"],"exporterStatsIntervalSeconds":120}}
                        """));
                RuntimeConfig.setExportRunning(true);
                RuntimeConfig.setExportStarting(false);
                ExporterIndexStatsReporter.refreshScheduleForCurrentState();
                LazyScheduler holder = getStatic(ExporterIndexStatsReporter.class, "SCHEDULER", LazyScheduler.class);
                var original = holder.peek();
                var originalRegistration = get(holder, "recurringTask", Object.class);
                assertThat(original).isNotNull();
                for (String invalid : new String[] {"", "0", "bad", "120.5"}) {
                    input(false).setText(invalid);
                    assertThat(holder.peek()).isSameAs(original);
                    assertThat(get(holder, "recurringTask", Object.class)).isSameAs(originalRegistration);
                    assertThat(RuntimeConfig.exporterStatsIntervalSeconds()).isEqualTo(120);
                }
                input(false).setText("121");
                assertThat(holder.peek()).isSameAs(original);
                assertThat(get(holder, "recurringTask", Object.class)).isNotSameAs(originalRegistration);
                assertThat(((java.util.concurrent.Future<?>) originalRegistration).isCancelled()).isTrue();
                assertThat(RuntimeConfig.exporterStatsIntervalSeconds()).isEqualTo(121);
                assertThat(original.isShutdown()).isFalse();
            } catch (java.io.IOException failure) {
                throw new AssertionError(failure);
            }
        });
    }

    private JTextField input(boolean disk) {
        return get(panel, disk ? "fileDiskUsagePercentField" : "exporterStatsIntervalField", JTextField.class);
    }

    private JLabel indicator(boolean disk) {
        return get(panel, disk ? "fileDiskUsagePercentValidationIndicator" : "exporterStatsIntervalValidationIndicator",
                JLabel.class);
    }

    private static int value(ConfigState.State state, boolean disk) {
        return disk ? state.sinks().fileDiskUsagePercent() : state.exporterStatsIntervalSeconds();
    }

    private static ConfigState.State baseline() {
        try {
            return ConfigJsonMapper.parseState("""
                    {"dataSources":[],"dataSourceOptions":{"exporter":[],"exporterStatsIntervalSeconds":120},
                     "sinks":{"files":{"enabled":false,"limits":{"maxDiskUsedPercent":42}},
                     "database":{"enabled":false}}}
                    """);
        } catch (java.io.IOException failure) {
            throw new AssertionError(failure);
        }
    }
}
