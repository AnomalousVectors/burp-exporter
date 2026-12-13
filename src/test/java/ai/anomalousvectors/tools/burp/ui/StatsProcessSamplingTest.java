package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.onEdt;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mockStatic;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import javax.swing.JLabel;
import javax.swing.SwingUtilities;
import javax.swing.Timer;

import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.SystemMetrics;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

class StatsProcessSamplingTest {
    @Test
    void actualPanelKeepsHeapAndDashboardRefreshResponsiveWhileProcessCollectionIsHeld() throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        StatsPanel panel = onEdt(() -> StatsPanel.withProcessMetrics(() -> {
            assertThat(SwingUtilities.isEventDispatchThread()).isFalse();
            entered.countDown();
            try {
                if (!release.await(5, TimeUnit.SECONDS)) throw new AssertionError("Collector was not released");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(e);
            }
            return SystemMetrics.snapshot();
        }));
        try {
            onEdt(() -> {
                assertThat(text(panel, "heapUsedMaxValue")).isEqualTo("n/a");
                assertThat(text(panel, "processSampleAgeValue")).isEqualTo("-");
                // This guard is EDT-local; background collection still executes the real method.
                try (var metrics = mockStatic(SystemMetrics.class)) {
                    metrics.when(SystemMetrics::heapSnapshot).thenReturn(new SystemMetrics.HeapSnapshot(128, 512, 1024));
                    metrics.when(SystemMetrics::snapshot).thenThrow(new AssertionError("Full metrics ran on EDT"));
                    panel.addNotify();
                    Reflect.call(panel, "refreshVisibleStats");
                    Reflect.call(panel, "refreshDashboard");
                    Reflect.call(panel, "timerTick");
                    assertThat(text(panel, "exportRunningValue"))
                            .isEqualTo(RuntimeConfig.isExportRunning() ? "Yes" : "No");
                }
            });
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            onEdt(() -> assertThat(text(panel, "heapUsedMaxValue")).isEqualTo("n/a"));
            release.countDown();
            await(() -> onEdt(() -> !text(panel, "heapUsedMaxValue").equals("n/a")));
            onEdt(() -> {
                assertThat(text(panel, "heapUsedMaxValue")).matches(".+ / .+ \\(\\d+\\.\\d+%\\)");
                assertThat(text(panel, "processSampleAgeValue")).matches("\\d+s ago");
            });
        } finally {
            release.countDown();
            panel.closeForUnload();
            onEdt(panel::removeNotify);
        }
    }

    @Test
    void failedRefreshPreservesLastGoodValuesAndAgeUntilRecovery() {
        StatsPanel panel = onEdt(StatsPanel::new);
        try {
            onEdt(() -> {
                long sampledAt = System.currentTimeMillis() - 65_000;
                Reflect.call(panel, "acceptProcessMetrics", new StatsProcessSampler.Result(
                        StatsProcessSamplerTest.sample(256), sampledAt, null, RuntimeConfig.currentExportRunToken()));
                String heap = text(panel, "heapUsedMaxValue");
                assertThat(text(panel, "processSampleAgeValue")).isEqualTo("1m ago");
                Reflect.call(panel, "acceptProcessMetrics", new StatsProcessSampler.Result(
                        null, 0, new IllegalStateException("fixture unavailable"), RuntimeConfig.currentExportRunToken()));
                Reflect.call(panel, "refreshDashboard");
                assertThat(text(panel, "heapUsedMaxValue")).isEqualTo(heap);
                assertThat(text(panel, "processSampleAgeValue")).isEqualTo("1m ago");
                JLabel age = Reflect.get(panel, "processSampleAgeValue", JLabel.class);
                assertThat(age.getToolTipText()).contains("fixture unavailable", "next refresh");
                Reflect.call(panel, "acceptProcessMetrics", new StatsProcessSampler.Result(
                        StatsProcessSamplerTest.sample(512), System.currentTimeMillis(), null,
                        RuntimeConfig.currentExportRunToken()));
                assertThat(text(panel, "heapUsedMaxValue")).isNotEqualTo(heap);
                assertThat(age.getToolTipText()).doesNotContain("fixture unavailable");
            });
        } finally {
            panel.closeForUnload();
        }
    }

    @Test
    void unloadStopsActualPanelTimerAndPreventsReattachmentFromRestartingIt() {
        StatsPanel panel = onEdt(StatsPanel::new);
        onEdt(panel::addNotify);
        Timer timer = Reflect.get(panel, "refreshTimer", Timer.class);
        try {
            onEdt(() -> assertThat(timer.isRunning()).isTrue());
            panel.closeForUnload();
            onEdt(() -> {
                assertThat(timer.isRunning()).isFalse();
                panel.removeNotify();
                panel.addNotify();
                assertThat(timer.isRunning()).isFalse();
                StatsProcessSampler sampler = Reflect.get(panel, "processMetrics", StatsProcessSampler.class);
                assertThat(sampler.isClosed()).isTrue();
            });
        } finally {
            panel.closeForUnload();
            onEdt(panel::removeNotify);
        }
    }

    private static String text(StatsPanel panel, String field) {
        return Reflect.get(panel, field, JLabel.class).getText();
    }

    private static void await(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() >= deadline) throw new AssertionError("Process reading did not arrive");
            TimeUnit.MILLISECONDS.sleep(10);
        }
    }
}
