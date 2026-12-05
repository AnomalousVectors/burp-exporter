package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.call;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.ui.controller.ConfigController;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.SearchEndpoint;

/** Verifies endpoint normalization preserves current tests while real edits still invalidate them. */
class ConfigPanelEndpointNormalizationTest {
    private ConfigPanel panel;
    private ConfigController controller;

    @BeforeEach
    void initialize() throws Exception {
        ExportReporterLifecycle.resetForTests();
        controller = mock(ConfigController.class);
        SwingUtilities.invokeAndWait(() -> panel = new ConfigPanel(controller));
    }

    @AfterEach
    void cleanup() throws Exception {
        SwingUtilities.invokeAndWait(panel::closeForUnload);
        ExportReporterLifecycle.resetForTests();
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void startDoesNotInvalidateAnUnchangedEndpoint(ConfigState.SearchDestination destination) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            configure(destination);
            get(panel, "indexNameBaseTemplateField", JTextField.class).setText("Invalid Base");
            clearInvocations(controller);
            AtomicBoolean rejected = new AtomicBoolean();
            var callbacks = new ConfigControlPanel.StartUiCallbacks(
                    () -> rejected.set(true), () -> { }, ignored -> { },
                    new ExportStartupStatus.Snapshot(false, true));
            RuntimeConfig.beginExportStart();
            // Invalid index naming ends this actual Start path before any transport or disk work.
            call(panel, "startExportAsync", callbacks);
            assertThat(rejected).isTrue();
            assertThat(RuntimeConfig.isExportRunning()).isFalse();
            verify(controller, never()).connectionSettingsChanged(destination);
        });
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void normalizationSkipsIdenticalTextButInvalidatesAChangedValue(
            ConfigState.SearchDestination destination) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            configure(destination);
            JTextField field = JTextField.class.cast(call(panel, "selectedSearchUrlField"));
            AtomicInteger events = new AtomicInteger();
            field.getDocument().addDocumentListener(new DocumentListener() {
                @Override public void insertUpdate(DocumentEvent event) { events.incrementAndGet(); }
                @Override public void removeUpdate(DocumentEvent event) { events.incrementAndGet(); }
                @Override public void changedUpdate(DocumentEvent event) { events.incrementAndGet(); }
            });
            clearInvocations(controller);
            call(panel, "normalizeSelectedSearchUrl", SearchEndpoint.parse(field.getText()));
            assertThat(events).hasValue(0);
            verify(controller, never()).connectionSettingsChanged(destination);
            field.setText(" HTTPS://LAB.INVALID:9200/ ");
            clearInvocations(controller);
            call(panel, "normalizeSelectedSearchUrl", SearchEndpoint.parse(field.getText()));
            assertThat(field.getText()).isEqualTo("https://lab.invalid:9200");
            assertThat(events.get()).isPositive();
            verify(controller, org.mockito.Mockito.atLeastOnce()).connectionSettingsChanged(destination);
        });
    }

    private void configure(ConfigState.SearchDestination destination) {
        String type = switch (destination) {
            case OPEN_SEARCH -> "openSearch";
            case OPEN_SEARCH_AMAZON -> "openSearchAmazon";
            case ELASTICSEARCH -> "elasticsearch";
        };
        try {
            panel.onImportResult(ConfigJsonMapper.parseState("""
                    {"dataSources":["traffic"],"dataSourceOptions":{"traffic":["proxy"],"exporter":[]},
                     "scope":["all"],"sinks":{"files":{"enabled":false},"database":{"enabled":true,
                     "type":"%s","openSearch":{"url":"https://lab.invalid:9200","auth":{"type":"None"}},
                     "openSearchAmazon":{"url":"https://lab.invalid:9200","region":"us-east-1",
                     "deploymentType":"hosted","auth":{"type":"Basic","username":"lab"}},
                     "elasticsearch":{"url":"https://lab.invalid:9200","auth":{"type":"None"}}}}}
                    """.formatted(type)));
        } catch (java.io.IOException failure) {
            throw new AssertionError("Invalid endpoint fixture", failure);
        }
    }
}
