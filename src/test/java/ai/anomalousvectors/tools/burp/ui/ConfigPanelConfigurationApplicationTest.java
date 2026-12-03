package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.call;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.swing.JCheckBox;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Verifies complete import publication and immediate, acknowledged mid-run configuration changes. */
class ConfigPanelConfigurationApplicationTest {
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
    void importPublishesOnlyTheCompleteFinalConfiguration(String destination) throws Exception {
        SwingUtilities.invokeAndWait(() -> panel.onImportResult(state("before", destination)));
        List<ConfigState.State> publications = new ArrayList<>();
        RuntimeConfig.StateListener listener = publications::add;
        RuntimeConfig.registerStateListener(listener);
        publications.clear();
        try {
            SwingUtilities.invokeAndWait(() -> panel.onImportResult(state("after", destination)));
            assertThat(publications).hasSize(1);
            ConfigState.State applied = publications.getFirst();
            assertThat(applied.indexNameBaseTemplate()).isEqualTo("after");
            assertThat(ConfigJsonMapper.build(applied)).contains(
                    "/path/to/directory/after", "https://after.invalid:9200",
                    "https://aws-after.invalid", "https://elastic-after.invalid:9200");
            assertThat(applied.trafficToolTypes()).containsExactly("proxy");
            assertThat(applied.scopeType()).isEqualTo("all");
            assertThat(applied).isEqualTo(RuntimeConfig.getState());
        } finally {
            RuntimeConfig.unregisterStateListener(listener);
        }
    }

    @Test
    void failedPopulationDoesNotPublishPartialStateAndReleasesTheGuard() throws Exception {
        SwingUtilities.invokeAndWait(() -> panel.onImportResult(state("before", "openSearch")));
        ConfigState.State before = RuntimeConfig.getState();
        JTextField path = get(panel, "filePathField", JTextField.class);
        AtomicBoolean failOnce = new AtomicBoolean(true);
        DocumentListener failure = new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent event) { fail(); }
            @Override public void removeUpdate(DocumentEvent event) { fail(); }
            @Override public void changedUpdate(DocumentEvent event) { fail(); }
            private void fail() {
                if (failOnce.getAndSet(false)) throw new IllegalStateException("Population fixture");
            }
        };
        SwingUtilities.invokeAndWait(() -> path.getDocument().addDocumentListener(failure));
        try {
            assertThatThrownBy(() -> SwingUtilities.invokeAndWait(
                    () -> panel.onImportResult(state("after", "openSearch"))))
                    .isInstanceOf(InvocationTargetException.class)
                    .hasCauseInstanceOf(IllegalStateException.class);
            assertThat(RuntimeConfig.getState()).isEqualTo(before);
        } finally {
            SwingUtilities.invokeAndWait(() -> path.getDocument().removeDocumentListener(failure));
        }
        SwingUtilities.invokeAndWait(() -> path.setText("/path/to/directory/recovered"));
        assertThat(ConfigJsonMapper.build(RuntimeConfig.getState()))
                .contains("/path/to/directory/recovered");
    }

    @Test
    void rapidLiveChangesApplyImmediatelyKeepTheRunAndCoalesceAcknowledgments() throws Exception {
        SwingUtilities.invokeAndWait(() -> panel.onImportResult(state("before", "openSearch")));
        RuntimeConfig.setExportRunning(true);
        RuntimeConfig.setExportStarting(false);
        var run = RuntimeConfig.currentExportRunToken();
        CountDownLatch logged = new CountDownLatch(1);
        List<String> messages = new java.util.concurrent.CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if (message.startsWith("[Config] Configuration changes applied")) {
                messages.add(level + ":" + message);
                logged.countDown();
            }
        };
        Logger.registerListener(listener);
        try {
            SwingUtilities.invokeAndWait(() -> {
                JCheckBox proxy = get(panel, "trafficProxyCheckbox", JCheckBox.class);
                proxy.doClick(0);
                assertThat(RuntimeConfig.getState().trafficToolTypes()).doesNotContain("proxy");
                proxy.doClick(0);
                assertThat(RuntimeConfig.getState().trafficToolTypes()).contains("proxy");
                JTextField path = get(panel, "filePathField", JTextField.class);
                path.setText("/path/to/directory/changed");
                assertThat(ConfigJsonMapper.build(RuntimeConfig.getState()))
                        .contains("/path/to/directory/changed");
                assertThat(get(panel, "controlStatus", JTextArea.class).getText())
                        .contains("Configuration changes applied.");
            });
            assertThat(RuntimeConfig.currentExportRunToken()).isSameAs(run);
            assertThat(logged.await(3, TimeUnit.SECONDS)).isTrue();
            SwingUtilities.invokeAndWait(() -> {});
            assertThat(messages).containsExactly(
                    "INFO:[Config] Configuration changes applied to the running export.");
        } finally {
            Logger.unregisterListener(listener);
        }
    }

    @Test
    void noOpUpdateDoesNotAcknowledgeAndRestartDoesNotReuseTheOldAcknowledgment() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            panel.onImportResult(state("before", "openSearch"));
            RuntimeConfig.setExportRunning(true);
            RuntimeConfig.setExportStarting(false);
            call(panel, "updateRuntimeConfig");
            assertThat(get(panel, "configurationChangeLogTimer")).isNull();
            assertThat(get(panel, "controlStatus", JTextArea.class).getText())
                    .doesNotContain("Configuration changes applied.");
            get(panel, "filePathField", JTextField.class).setText("/path/to/directory/changed");
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.setExportRunning(true);
            call(panel, "updateRuntimeConfig");
            assertThat(get(panel, "controlStatus", JTextArea.class).getText())
                    .doesNotContain("Configuration changes applied.");
            panel.closeForUnload();
            assertThat(get(panel, "configurationChangeLogTimer", Timer.class).isRunning()).isFalse();
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"stop", "restart", "unload", "remove"})
    void delayedAcknowledgmentDoesNotPublishAfterItsOwnerRetires(String transition) throws Exception {
        List<String> messages = new java.util.concurrent.CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if (message.startsWith("[Config] Configuration changes applied")) messages.add(message);
        };
        Logger.registerListener(listener);
        try {
            SwingUtilities.invokeAndWait(() -> {
                panel.onImportResult(state("before", "openSearch"));
                RuntimeConfig.setExportRunning(true);
                RuntimeConfig.setExportStarting(false);
                get(panel, "filePathField", JTextField.class).setText("/path/to/directory/changed");
                Timer timer = get(panel, "configurationChangeLogTimer", Timer.class);
                switch (transition) {
                    case "unload" -> panel.closeForUnload();
                    case "remove" -> panel.removeNotify();
                    default -> {
                        RuntimeConfig.setExportRunning(false);
                        if ("restart".equals(transition)) RuntimeConfig.setExportRunning(true);
                    }
                }
                if ("remove".equals(transition)) {
                    assertThat(timer.isRunning()).isFalse();
                } else {
                    // A callback already posted to the EDT must also honor the retired owner.
                    for (var action : timer.getActionListeners()) {
                        action.actionPerformed(new java.awt.event.ActionEvent(
                                timer, java.awt.event.ActionEvent.ACTION_PERFORMED, "queued"));
                    }
                }
            });
            assertThat(messages).isEmpty();
        } finally {
            Logger.unregisterListener(listener);
        }
    }

    private static ConfigState.State state(String marker, String destination) {
        try {
            return ConfigJsonMapper.parseState("""
                    {"dataSources":["traffic"],"dataSourceOptions":{"traffic":["proxy"],"exporter":[]},
                     "scope":["all"],"indexNames":{"baseTemplate":"%1$s"},
                     "sinks":{"files":{"enabled":false,"path":"/path/to/directory/%1$s",
                     "formats":["ndjson"]},"database":{"enabled":false,"type":"%2$s",
                     "openSearch":{"url":"https://%1$s.invalid:9200","auth":{"type":"None"}},
                     "openSearchAmazon":{"url":"https://aws-%1$s.invalid","region":"us-east-1",
                     "deploymentType":"hosted","auth":{"type":"Basic","username":"lab"}},
                     "elasticsearch":{"url":"https://elastic-%1$s.invalid:9200",
                     "auth":{"type":"None"}}}}}
                    """.formatted(marker, destination));
        } catch (java.io.IOException e) {
            throw new AssertionError("Invalid configuration fixture", e);
        }
    }
}
