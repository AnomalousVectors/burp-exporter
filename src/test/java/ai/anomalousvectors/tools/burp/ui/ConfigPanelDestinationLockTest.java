package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.call;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.getStatic;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.ArgumentMatchers.anyLong;

import java.awt.Component;
import java.awt.Container;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import javax.swing.AbstractButton;
import javax.swing.JComboBox;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.SearchAuth;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnector;
import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;

/** Covers every destination and lifecycle phase without starting background export work. */
class ConfigPanelDestinationLockTest {
    @Test
    void onlyDisplayedPanelsRegisterDestinationObservers() throws Exception {
        AtomicReference<ConfigPanel> panel = new AtomicReference<>();
        java.util.List<?> listeners = getStatic(RuntimeConfig.class, "trafficGateListeners", java.util.List.class);
        int before = listeners.size();
        try {
            SwingUtilities.invokeAndWait(() -> {
                panel.set(new ConfigPanel());
                assertThat(listeners).hasSize(before);
                panel.get().addNotify();
                assertThat(listeners).hasSize(before + 1);
                panel.get().removeNotify();
                assertThat(listeners).hasSize(before);
            });
        } finally {
            if (panel.get() != null) SwingUtilities.invokeAndWait(panel.get()::closeForUnload);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void abortedStartReleasesItsDestinationLockEvenWhenCleanupThrows(boolean worker) throws Exception {
        var previous = RuntimeConfig.getState();
        RuntimeConfig.resetExportRunForTests();
        AtomicReference<ConfigPanel> panel = new AtomicReference<>();
        try {
            SwingUtilities.invokeAndWait(() -> {
                panel.set(new ConfigPanel());
                RuntimeConfig.beginExportStart();
            });
            Runnable verifyFailure = () -> {
                try (var lifecycle = mockStatic(ExportReporterLifecycle.class)) {
                    lifecycle.when(() -> ExportReporterLifecycle.discardPendingRunState(anyLong()))
                            .thenThrow(new IllegalStateException("Cleanup fixture"));
                    var callbacks = new ConfigControlPanel.StartUiCallbacks(() -> { }, () -> { }, ignored -> { },
                            new ExportStartupStatus.Snapshot(false, false));
                    assertThatThrownBy(() -> call(panel.get(), worker ? "abortStartFromWorker" : "abortStartOnEdt",
                            "fixture", callbacks)).hasCauseInstanceOf(IllegalStateException.class);
                    assertThat(RuntimeConfig.areDestinationsLocked()).isFalse();
                }
            };
            if (worker) verifyFailure.run();
            else SwingUtilities.invokeAndWait(verifyFailure);
        } finally {
            if (panel.get() != null) SwingUtilities.invokeAndWait(panel.get()::closeForUnload);
            RuntimeConfig.resetExportRunForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    @Test
    void startupRetiresIdleClientsBeforeDestinationPreflight() throws Exception {
        var previous = RuntimeConfig.getState();
        RuntimeConfig.resetExportRunForTests();
        AtomicReference<ConfigPanel> panel = new AtomicReference<>();
        try {
            var empty = ConfigJsonMapper.parseState("{\"dataSources\":[],\"sinks\":{"
                    + "\"files\":{\"enabled\":false},\"database\":{\"enabled\":false}}}");
            SwingUtilities.invokeAndWait(() -> {
                panel.set(new ConfigPanel());
                panel.get().onImportResult(empty);
                RuntimeConfig.beginExportStart();
            });
            String url = "http://127.0.0.1:1";
            var idle = SearchConnector.getClassicHttpClient(url, SearchAuth.none());
            var callbacks = new ConfigControlPanel.StartUiCallbacks(() -> { }, () -> { }, ignored -> { },
                    new ExportStartupStatus.Snapshot(false, false));
            call(panel.get(), "runStartupPipeline", RuntimeConfig.currentExportRunToken(), "",
                    java.util.List.of(), callbacks, java.util.List.of(), false, false);
            assertThat(SearchConnector.getClassicHttpClient(url, SearchAuth.none())).isNotSameAs(idle);
            SwingUtilities.invokeAndWait(() -> { });
        } finally {
            if (panel.get() != null) SwingUtilities.invokeAndWait(panel.get()::closeForUnload);
            SearchConnector.closeAll();
            RuntimeConfig.resetExportRunForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    static Stream<Arguments> destinationsAndPhases() {
        return Stream.of(ConfigState.SearchDestination.values()).flatMap(destination ->
                Stream.of("starting", "running", "stopping").map(phase -> Arguments.of(destination, phase)));
    }

    @ParameterizedTest
    @MethodSource("destinationsAndPhases")
    void inputsLockAndRestoreWithoutFreezingSourcesOrAcceptingImports(
            ConfigState.SearchDestination destination, String phase) throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        RuntimeConfig.resetExportRunForTests();
        AtomicReference<ConfigPanel> owner = new AtomicReference<>();
        var imported = ConfigJsonMapper.parseState("{\"sinks\":{\"database\":{\"enabled\":true,\"type\":\""
                + destination.configKey() + "\",\"" + destination.configKey()
                + "\":{\"url\":\"https://fixture.example\",\"tlsMode\":\"verify\"}}}}");
        try {
            SwingUtilities.invokeAndWait(() -> {
                ConfigPanel panel = new ConfigPanel();
                owner.set(panel);
                panel.addNotify();
                panel.onImportResult(imported);
                RuntimeConfig.beginExportStart();
                if (!phase.equals("starting")) RuntimeConfig.setExportStarting(false);
                if (phase.equals("stopping")) {
                    RuntimeConfig.setExportStopping(true);
                    RuntimeConfig.setExportRunning(false);
                }
                assertInputsDisabled((JPanel) get(panel, "destinationPanel"));
                assertThat(((JTextField) get(panel, "indexNameBaseTemplateField")).isEnabled()).isFalse();
                assertThat(((AbstractButton) get(panel, "settingsCheckbox")).isEnabled()).isTrue();
                assertThat(((AbstractButton) get(panel, "allRadio")).isEnabled()).isTrue();
                assertThatThrownBy(() -> panel.onImportResult(imported))
                        .isInstanceOf(IllegalStateException.class).hasMessageContaining("Stop the export");
                RuntimeConfig.setExportRunning(false);
                RuntimeConfig.setExportStopping(false);
                String prefix = switch (destination) {
                    case OPEN_SEARCH -> "openSearch";
                    case OPEN_SEARCH_AMAZON -> "openSearchAmazon";
                    case ELASTICSEARCH -> "elasticSearch";
                };
                assertThat(((JTextField) get(panel, prefix + "UrlField")).isEnabled()).isTrue();
                assertThat(((JComboBox<?>) get(panel, prefix + "TlsModeCombo")).isEnabled()).isTrue();
                assertThat(((JTextField) get(panel, "indexNameBaseTemplateField")).isEnabled()).isTrue();
                assertThat(((AbstractButton) get(panel, "importPinnedCertificateButton")).isEnabled()).isFalse();
                assertThat(((AbstractButton) get(panel, "importOpenSearchAmazonPinnedCertificateButton")).isEnabled()).isFalse();
                assertThat(((AbstractButton) get(panel, "importElasticsearchPinnedCertificateButton")).isEnabled()).isFalse();
                panel.onImportResult(imported);
            });
        } finally {
            if (owner.get() != null) SwingUtilities.invokeAndWait(owner.get()::closeForUnload);
            RuntimeConfig.resetExportRunForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    private static void assertInputsDisabled(Component component) {
        if (component instanceof AbstractButton || component instanceof JTextField || component instanceof JComboBox<?>) {
            assertThat(component.isEnabled()).as("disabled destination input %s", component.getName()).isFalse();
        }
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) assertInputsDisabled(child);
        }
    }
}
