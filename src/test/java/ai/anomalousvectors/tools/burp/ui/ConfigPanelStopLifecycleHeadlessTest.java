package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.testutils.LazySchedulers.peek;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static org.assertj.core.api.Assertions.assertThat;

import java.awt.Component;
import java.awt.Container;
import java.nio.file.Path;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import com.sun.net.httpserver.HttpServer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.FindingsIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.SettingsIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.SitemapIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexStatsReporter;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexLogForwarder;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.ui.controller.ConfigController;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;

class ConfigPanelStopLifecycleHeadlessTest {

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void stopWaitsForPendingLogAcknowledgementBeforeBuildingFinalStats(boolean logSucceeds) throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        CountDownLatch logReceived = new CountDownLatch(1);
        CountDownLatch releaseLog = new CountDownLatch(1);
        CountDownLatch waitingForSingles = new CountDownLatch(1);
        CountDownLatch finalReceived = new CountDownLatch(1);
        AtomicReference<JsonNode> finalDocument = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var serverWorkers = Executors.newFixedThreadPool(2);
        server.setExecutor(serverWorkers);
        var json = JsonMapper.builderWithJackson2Defaults().build();
        server.createContext("/tool-burp-exporter/_bulk", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            JsonNode document = json.readTree(body.lines().skip(1L).findFirst().orElseThrow());
            boolean isLog = "log".equals(document.path("event").path("type").asString());
            try {
                if (isLog) {
                    logReceived.countDown();
                    if (!releaseLog.await(10, TimeUnit.SECONDS)) {
                        throw new IllegalStateException("Log response was not released");
                    }
                } else {
                    finalDocument.set(document);
                    finalReceived.countDown();
                }
                int status = isLog && !logSucceeds ? 400 : 201;
                byte[] response = ("{\"items\":[{\"index\":{\"status\":" + status
                        + (status == 201 ? ",\"result\":\"created\"" : ",\"error\":{\"type\":\"fixture_rejection\"}")
                        + "}}]}").getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, response.length);
                try (var output = exchange.getResponseBody()) { output.write(response); }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            } finally {
                exchange.close();
            }
        });
        Logger.LogListener progress = (level, message) -> {
            if (message.contains(ExportShutdownStatus.waitingForSingleDocumentsMessage())) {
                waitingForSingles.countDown();
            }
        };
        ExporterIndexLogForwarder forwarder = null;
        try {
            ExportReporterLifecycle.resetForTests();
            server.start();
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            RuntimeConfig.updateState(new ConfigState.State(
                    List.of(ConfigKeys.SRC_EXPORTER), ConfigKeys.SCOPE_ALL, List.of(),
                    new ConfigState.Sinks(false, "", false, true, true, baseUrl, "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
            RuntimeConfig.setExportRunning(true);
            var token = RuntimeConfig.currentExportRunToken();
            ConfigPanel panel = newPanelOnEdt();
            JTextArea controlStatus = findByName(panel, "control.status", JTextArea.class);
            JButton stopButton = findByName(panel, "control.startStop", JButton.class);
            Logger.registerListener(progress);
            forwarder = new ExporterIndexLogForwarder();
            forwarder.onLog("INFO", "controlled pending log acknowledgement");
            assertThat(logReceived.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isFalse();

            runEdt(stopButton::doClick);
            assertThat(waitingForSingles.await(5, TimeUnit.SECONDS)).isTrue();
            runEdt(() -> { }); // The EDT remains usable while Stop waits for the response.
            assertThat(finalReceived.getCount()).isEqualTo(1L);
            assertThat(ExportStats.getExportedCount("exporter")).isZero();
            releaseLog.countDown();
            assertThat(finalReceived.await(5, TimeUnit.SECONDS)).isTrue();
            waitForControlStatus(controlStatus, "Stopped");

            long expected = logSucceeds ? 2L : 1L;
            assertThat(finalDocument.get().path("event").path("data").path("indexes")
                    .path("exporter").path("exported").asLong()).isEqualTo(expected);
            assertThat(ExportStats.getExportedCount("exporter")).isEqualTo(expected);
            assertThat(SearchClientWrapper.awaitPendingSingleDocuments(token, 0L)).isTrue();
            assertThat(RuntimeConfig.isExportStopForceAbortRequested()).isFalse();
        } finally {
            releaseLog.countDown();
            RuntimeConfig.awaitExportStopWorker(5_000L);
            Logger.unregisterListener(progress);
            if (forwarder != null) forwarder.stop();
            server.stop(0);
            serverWorkers.shutdownNow();
            ExportReporterLifecycle.resetForTests();
            ConfigPanel.shutdownStartupExecutor();
            RuntimeConfig.updateState(previous);
        }
    }

    @Test
    void stopButton_quiescesBackgroundReporters() throws Exception {
        try {
            RuntimeConfig.setExportRunning(true);
            ExporterIndexStatsReporter.start();
            SettingsIndexReporter.start();
            FindingsIndexReporter.start();
            SitemapIndexReporter.start();

            ConfigPanel panel = newPanelOnEdt();
            JButton stopButton = (JButton) findByName(panel, "control.startStop");
            assertThat(stopButton).isNotNull();

            runEdt(stopButton::doClick);
            waitUntilExportNotRunning();
            waitUntilBackgroundReportersStopped();
            waitForControlStatus(findByName(panel, "control.status", JTextArea.class), "Stopped");

            assertThat(RuntimeConfig.isExportRunning()).isFalse();
            assertThat(peek(ExporterIndexStatsReporter.class, "SCHEDULER")).isNull();
            assertThat(peek(SettingsIndexReporter.class, "SCHEDULER")).isNull();
            assertThat(peek(FindingsIndexReporter.class, "SCHEDULER")).isNull();
            assertThat(peek(SitemapIndexReporter.class, "SCHEDULER")).isNull();
        } finally {
            RuntimeConfig.requestExportStopForceAbort();
            assertThat(RuntimeConfig.awaitExportStopWorker(5_000L)).isTrue();
            runEdt(() -> { });
            ExportReporterLifecycle.resetForTests();
            ConfigPanel.shutdownStartupExecutor();
        }
    }

    @Test
    void startThenStop_updatesVisibleControlStatusThroughConfigPanelFlow() throws Exception {
        Path exportRoot = TestPathSupport.createDirectory("af-stop-lifecycle-root");
        Path exportRootAbs = exportRoot.toAbsolutePath().normalize();
        List<String> infoMessages = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if ("INFO".equals(level)) {
                infoMessages.add(message);
            }
        };
        Logger.registerListener(listener);
        try {
            RuntimeConfig.setExportRunning(false);
            ConfigPanel panel = newPanelOnEdt();
            JButton startStop = (JButton) findByName(panel, "control.startStop");
            JTextArea controlStatus = findByName(panel, "control.status", JTextArea.class);
            JCheckBox databaseEnabled = findByName(panel, "database.enable", JCheckBox.class);
            JCheckBox filesEnabled = findByName(panel, "files.enable", JCheckBox.class);
            JTextField filePathField = JTextField.class.cast(get(panel, "filePathField"));
            assertThat(startStop).isNotNull();
            assertThat(controlStatus).isNotNull();

            runEdt(() -> {
                if (databaseEnabled.isSelected()) {
                    databaseEnabled.doClick();
                }
                if (!filesEnabled.isSelected()) {
                    filesEnabled.doClick();
                }
                filePathField.setText(exportRootAbs.toString());
            });

            runEdt(startStop::doClick);
            String expectedRunning = "Files: Running -> " + exportRootAbs;
            waitForControlStatus(controlStatus, expectedRunning);

            assertThat(RuntimeConfig.isExportRunning()).isTrue();
            assertThat(startStop.getText()).isEqualTo("Stop");
            assertThat(controlStatus.getText()).isEqualTo(expectedRunning);

            runEdt(startStop::doClick);
            waitForControlStatus(controlStatus, "Stopped");

            assertThat(RuntimeConfig.isExportRunning()).isFalse();
            assertThat(startStop.getText()).isEqualTo("Start");
            assertThat(controlStatus.getText()).isEqualTo("Stopped");
            flushLogListeners();
            assertThat(infoMessages)
                    .contains("[Export] Stopping: waiting for in-flight traffic batch …")
                    .contains("[Export] Stopping: clearing queued traffic …")
                    .contains("[Export] Stopping: pushing final exporter stats …")
                    .contains("[Export] Stopping: validating file artifacts …")
                    .contains("[Export] Stopping: closing destination connections …");
            assertThat(infoMessages)
                    .noneMatch(message -> message.contains("collecting final OpenSearch counts"));
        } finally {
            Logger.unregisterListener(listener);
            TestPathSupport.cleanupExportArtifacts(exportRoot);
            ExportReporterLifecycle.resetForTests();
            ConfigPanel.shutdownStartupExecutor();
        }
    }

    @Test
    void closeForUnload_fencesLaterControlStatusCallbacks() throws Exception {
        try {
            RuntimeConfig.resetExportRunForTests();
            ConfigPanel panel = newPanelOnEdt();
            JTextArea controlStatus = findByName(panel, "control.status", JTextArea.class);

            runEdt(() -> panel.onControlStatus("before unload"));
            panel.closeForUnload();
            panel.onControlStatus("after unload");
            runEdt(() -> { });

            assertThat(controlStatus.getText()).isEqualTo("before unload");
        } finally {
            ExportReporterLifecycle.resetForTests();
            ConfigPanel.shutdownStartupExecutor();
        }
    }

    private static ConfigPanel newPanelOnEdt() throws Exception {
        AtomicReference<ConfigPanel> ref = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            ConfigPanel panel = new ConfigPanel(new ConfigController(new ConfigController.Ui() {
                @Override public void onFileStatus(String message) { }
                @Override public void onDatabaseStatus(String message) { }
                @Override public void onControlStatus(String message) { }
            }));
            panel.setSize(1000, 700);
            panel.doLayout();
            ref.set(panel);
        });
        return ref.get();
    }

    private static void waitUntilExportNotRunning() throws Exception {
        long deadline = System.currentTimeMillis() + 10_000L;
        while (RuntimeConfig.isExportRunning() && System.currentTimeMillis() < deadline) {
            runEdt(() -> { });
            java.util.concurrent.locks.LockSupport.parkNanos(50_000_000L);
        }
        if (RuntimeConfig.isExportRunning()) {
            throw new AssertionError("Export still running after Stop");
        }
    }

    private static void waitUntilBackgroundReportersStopped() throws Exception {
        long deadline = System.currentTimeMillis() + 30_000L;
        while (System.currentTimeMillis() < deadline) {
            if (peek(ExporterIndexStatsReporter.class, "SCHEDULER") == null
                    && peek(SettingsIndexReporter.class, "SCHEDULER") == null
                    && peek(FindingsIndexReporter.class, "SCHEDULER") == null
                    && peek(SitemapIndexReporter.class, "SCHEDULER") == null) {
                return;
            }
            runEdt(() -> { });
            java.util.concurrent.locks.LockSupport.parkNanos(100_000_000L);
        }
        throw new AssertionError("Background reporters still running after Stop");
    }

    private static void runEdt(Runnable runnable) throws Exception {
        if (SwingUtilities.isEventDispatchThread()) {
            runnable.run();
        } else {
            SwingUtilities.invokeAndWait(runnable);
        }
    }

    private static void waitForControlStatus(JTextArea controlStatus, String expected) {
        long deadline = System.currentTimeMillis() + 10_000;
        while (System.currentTimeMillis() < deadline) {
            try {
                SwingUtilities.invokeAndWait(() -> { });
            } catch (java.lang.InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new RuntimeException(e);
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new RuntimeException(e);
            }
            if (expected.equals(controlStatus.getText())) {
                return;
            }
            java.util.concurrent.locks.LockSupport.parkNanos(100_000_000L);
        }
        throw new AssertionError("Control status did not reach expected value: " + expected);
    }

    private static void flushLogListeners() throws Exception {
        runEdt(() -> { });
    }

    private static Component findByName(Container root, String name) {
        if (name.equals(root.getName())) {
            return root;
        }
        for (Component child : root.getComponents()) {
            if (name.equals(child.getName())) {
                return child;
            }
            if (child instanceof Container nested) {
                Component found = findByName(nested, name);
                if (found != null) {
                    return found;
                }
            }
        }
        return null;
    }

    private static <T extends Component> T findByName(Container root, String name, Class<T> type) {
        Component found = findByName(root, name);
        if (found == null) {
            return null;
        }
        if (!type.isInstance(found)) {
            throw new AssertionError("Component found for " + name + " but was not a " + type.getSimpleName());
        }
        return type.cast(found);
    }
}
