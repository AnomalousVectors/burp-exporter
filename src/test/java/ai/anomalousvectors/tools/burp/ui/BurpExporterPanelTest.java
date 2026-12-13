package ai.anomalousvectors.tools.burp.ui;

import static org.assertj.core.api.Assertions.assertThat;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.onEdt;

import java.awt.event.ActionEvent;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.swing.Action;

import javax.swing.PopupFactory;
import javax.swing.SwingUtilities;
import javax.swing.ToolTipManager;

import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.testutils.Reflect;

class BurpExporterPanelTest {
    @Test
    void suiteTabUnloadRetiresItsActualProcessSampler() throws Exception {
        BurpExporterPanel panel = onEdt(BurpExporterPanel::new);
        StatsPanel stats = Reflect.get(panel, "statsPanel", StatsPanel.class);
        StatsProcessSampler sampler = Reflect.get(stats, "processMetrics", StatsProcessSampler.class);
        try {
            onEdt(sampler::attach);
            ExecutorService executor = Reflect.get(sampler, "executor", ExecutorService.class);
            panel.closeForUnload();
            assertThat(sampler.isClosed()).isTrue();
            assertThat(executor.isShutdown()).isTrue();
            assertThat(executor.awaitTermination(5, TimeUnit.SECONDS)).isTrue();
        } finally {
            panel.closeForUnload();
        }
    }

    @Test
    void suiteTabUnloadRetiresItsActualClipboardExecutorAndFencesCompletion() throws Exception {
        CountDownLatch collecting = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger completions = new AtomicInteger();
        BurpExporterPanel panel = onEdt(BurpExporterPanel::new);
        ClipboardCopy clipboard = Reflect.get(panel, "clipboard", ClipboardCopy.class);
        try {
            Action action = onEdt(() -> clipboard.scope().action("Copy", "tip", true, () -> {
                collecting.countDown();
                if (!release.await(5, TimeUnit.SECONDS)) throw new AssertionError("Collection was not released");
                // Even a regressed unload path must not let this test touch the system clipboard.
                throw new IllegalStateException("Fixture stops before clipboard delivery");
            }, result -> completions.incrementAndGet()));
            onEdt(() -> action.actionPerformed(new ActionEvent(panel, 0, "copy")));
            assertThat(collecting.await(5, TimeUnit.SECONDS)).isTrue();
            ExecutorService executor = Reflect.get(clipboard, "executor", ExecutorService.class);

            panel.closeForUnload();

            assertThat(executor.isShutdown()).isTrue();
            assertThat(executor.awaitTermination(5, TimeUnit.SECONDS)).isTrue();
            onEdt(() -> assertThat(action.isEnabled()).isFalse());
            assertThat(completions).hasValue(0);
        } finally {
            clipboard.close();
            release.countDown();
            panel.closeForUnload();
        }
    }

    @Test
    void extensionUiPreservesHostTooltipPolicyDuringConstructionAndUnload() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            ToolTipManager manager = ToolTipManager.sharedInstance();
            int initial = manager.getInitialDelay();
            int reshow = manager.getReshowDelay();
            int dismiss = manager.getDismissDelay();
            PopupFactory factory = PopupFactory.getSharedInstance();
            BurpExporterPanel panel = new BurpExporterPanel();
            try {
                assertThat(manager.getInitialDelay()).isEqualTo(initial);
                assertThat(manager.getReshowDelay()).isEqualTo(reshow);
                assertThat(manager.getDismissDelay()).isEqualTo(dismiss);
                assertThat(PopupFactory.getSharedInstance()).isSameAs(factory);
            } finally {
                panel.closeForUnload();
            }
            assertThat(manager.getInitialDelay()).isEqualTo(initial);
            assertThat(manager.getReshowDelay()).isEqualTo(reshow);
            assertThat(manager.getDismissDelay()).isEqualTo(dismiss);
            assertThat(PopupFactory.getSharedInstance()).isSameAs(factory);
        });
    }
}
