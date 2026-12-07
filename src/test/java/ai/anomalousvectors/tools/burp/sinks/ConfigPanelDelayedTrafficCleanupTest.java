package ai.anomalousvectors.tools.burp.sinks;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.getStatic;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JCheckBox;
import javax.swing.SwingUtilities;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.ui.ConfigPanel;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;
import ai.anomalousvectors.tools.burp.utils.search.RetryQueue;

/** Exercises deferred source cleanup through real Config controls without destination delivery. */
class ConfigPanelDelayedTrafficCleanupTest {
    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void offOnBeforeScheduledCleanupRetainsNewlyAcceptedTraffic(boolean restart) throws Exception {
        AtomicReference<ConfigPanel> panelRef = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            var panel = new ConfigPanel();
            panelRef.set(panel);
            panel.onImportResult(new ConfigState.State(List.of("traffic"), "all", List.of(),
                    new ConfigState.Sinks(true, "/path/to/directory", false, "", "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES, List.of(),
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS, "tool-burp", null));
        });
        ConfigPanel panel = panelRef.get();
        var executor = getStatic(ConfigPanel.class, "startupExecutor", ExecutorService.class);
        var entered = new CountDownLatch(1);
        var release = new CountDownLatch(1);
        var hold = executor.submit(() -> {
            entered.countDown();
            try {
                if (!release.await(5, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("Cleanup fixture timed out");
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(e);
            }
        });
        try {
            assertThat(entered.await(2, TimeUnit.SECONDS)).isTrue();
            TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
                RuntimeConfig.setExportRunning(true);
                RuntimeConfig.setExportStarting(false);
                SwingUtilities.invokeAndWait(() -> {
                    JCheckBox proxy = get(panel, "trafficProxyCheckbox", JCheckBox.class);
                    proxy.doClick(0);
                    if (restart) {
                        RuntimeConfig.setExportRunning(false);
                        RuntimeConfig.setExportRunning(true);
                    }
                    proxy.doClick(0);
                });
                assertThat(TrafficExportQueue.offerAccepted(
                        Map.of("burp", Map.of("reporting_tool", "Proxy")))).isTrue();
                var retries = get(IndexingRetryCoordinator.getInstance(), "queue", RetryQueue.class);
                var retry = ExportDocumentIdentity.prepareWithTrafficRoute(
                        "tool-burp-traffic", "traffic", Map.of(), "PROXY");
                assertThat(retries.offer("tool-burp-traffic", retry)).isTrue();
                var finished = executor.submit(() -> {});
                release.countDown();
                hold.get(2, TimeUnit.SECONDS);
                finished.get(2, TimeUnit.SECONDS);
                assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
                assertThat(retries.size("tool-burp-traffic")).isEqualTo(1);
                assertThat(retries.totalBytesEstimate()).isEqualTo(retry.estimatedBulkBytes());
            });
        } finally {
            release.countDown();
            hold.get(2, TimeUnit.SECONDS);
            SwingUtilities.invokeAndWait(panel::closeForUnload);
            ExportReporterLifecycle.resetForTests();
        }
    }
}
