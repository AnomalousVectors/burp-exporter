package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.call;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.swing.JCheckBox;
import javax.swing.JLabel;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Verifies precise cap application, invalid-edit feedback and existing configuration boundaries. */
class ConfigPanelFileCapValidationTest {
    private ConfigPanel panel;

    @BeforeEach
    void setUp() throws Exception {
        ExportReporterLifecycle.resetForTests();
        SwingUtilities.invokeAndWait(() -> panel = new ConfigPanel());
    }

    @AfterEach
    void tearDown() throws Exception {
        SwingUtilities.invokeAndWait(panel::closeForUnload);
        ExportReporterLifecycle.resetForTests();
    }

    @ParameterizedTest
    @ValueSource(strings = {"openSearch", "openSearchAmazon", "elasticsearch"})
    void importsAndReexportsPreciseLimitsForEveryDestination(String destination) throws Exception {
        for (String value : new String[] {"0.0001", "0.0005", "1.23456", "9.313225746154785e-10"}) {
            var imported = ConfigJsonMapper.parseState(config(destination, value));
            SwingUtilities.invokeAndWait(() -> panel.onImportResult(imported));
            JTextField input = get(panel, "fileTotalCapField", JTextField.class);
            assertThat(Double.parseDouble(input.getText())).isEqualTo(Double.parseDouble(value));
            assertThat(get(panel, "fileTotalCapValidationIndicator", JLabel.class).isVisible()).isFalse();
            var restored = ConfigJsonMapper.parseState(ConfigJsonMapper.build(RuntimeConfig.getState()));
            assertThat(restored.sinks().fileTotalCapBytes()).isEqualTo(imported.sinks().fileTotalCapBytes());
            assertThat(restored.sinks().fileTotalCapGb()).isEqualTo(imported.sinks().fileTotalCapGb());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "invalid", "0", "-1", "NaN", "1e309", "1e-309"})
    void invalidLiveInputKeepsTheLastLimitAndOtherChangesRemainImmediate(String invalid) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            JTextField input = get(panel, "fileTotalCapField", JTextField.class);
            input.setText("0.0001");
            RuntimeConfig.setExportRunning(true);
            RuntimeConfig.setExportStarting(false);
            var run = RuntimeConfig.currentExportRunToken();
            input.setText(invalid);
            assertThat(input.getText()).isEqualTo(invalid);
            assertThat(RuntimeConfig.getState().sinks().fileTotalCapGb()).isEqualTo(0.0001d);
            JLabel indicator = get(panel, "fileTotalCapValidationIndicator", JLabel.class);
            assertThat(indicator.isVisible()).isTrue();
            assertThat(indicator.getToolTipText()).contains("last valid value");
            boolean sitemapSelected = RuntimeConfig.getState().dataSources().contains("sitemap");
            get(panel, "sitemapCheckbox", JCheckBox.class).doClick(0);
            assertThat(RuntimeConfig.getState().dataSources().contains("sitemap")).isNotEqualTo(sitemapSelected);
            assertThat(RuntimeConfig.getState().sinks().fileTotalCapBytes()).isEqualTo(107_374L);
            assertThat(RuntimeConfig.currentExportRunToken()).isSameAs(run);
            input.setText("0.0005");
            assertThat(input.isEnabled()).isFalse();
            assertThat(RuntimeConfig.getState().sinks().fileTotalCapGb()).isEqualTo(0.0001d);
            RuntimeConfig.setExportRunning(false);
            call(panel, "updateRuntimeConfig");
            assertThat(RuntimeConfig.getState().sinks().fileTotalCapGb()).isEqualTo(0.0005d);
            assertThat(indicator.isVisible()).isFalse();
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"openSearch", "openSearchAmazon", "elasticsearch"})
    void invalidImportIsRejectedWithoutReplacingTheAppliedConfiguration(String destination) throws Exception {
        SwingUtilities.invokeAndWait(() -> get(panel, "fileTotalCapField", JTextField.class).setText("1.23456"));
        var before = RuntimeConfig.getState();
        assertThatThrownBy(() -> ConfigJsonMapper.parseState(config(destination, "1e309")))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("sinks.files.limits.totalGb");
        assertThat(RuntimeConfig.getState()).isEqualTo(before);
        assertThat(get(panel, "fileTotalCapField", JTextField.class).getText()).isEqualTo("1.23456");
    }

    @Test
    void invalidInputPreventsConfigExportBeforeOpeningAFileChooser() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            get(panel, "fileTotalCapField", JTextField.class).setText("1e309");
            call(panel, "exportConfig");
            assertThat(get(panel, "controlStatus", JTextArea.class).getText())
                    .contains("Fix the total file cap before exporting configuration");
        });
    }

    @Test
    void invalidActiveCapAbortsStartBeforeDestinationWork() throws Exception {
        AtomicBoolean failed = new AtomicBoolean();
        SwingUtilities.invokeAndWait(() -> {
            get(panel, "fileSinkCheckbox", JCheckBox.class).setSelected(true);
            get(panel, "fileTotalCapCheckbox", JCheckBox.class).setSelected(true);
            get(panel, "fileTotalCapField", JTextField.class).setText("1e309");
            RuntimeConfig.beginExportStart();
            var callbacks = new ConfigControlPanel.StartUiCallbacks(() -> failed.set(true),
                    () -> { throw new AssertionError("Invalid cap must not start"); },
                    ignored -> { }, new ExportStartupStatus.Snapshot(true, false));
            call(panel, "startExportAsync", callbacks);
            assertThat(failed.get()).isTrue();
            assertThat(RuntimeConfig.isExportRunning()).isFalse();
            assertThat(get(panel, "controlStatus", JTextArea.class).getText())
                    .contains("fix the total file cap");
        });
    }

    private static String config(String destination, String value) {
        return """
                {"dataSources":[],"scope":["all"],"sinks":{
                 "files":{"enabled":false,"limits":{"totalGb":%s}},
                 "database":{"enabled":false,"type":"%s"}}}
                """.formatted(value, destination);
    }
}
