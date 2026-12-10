package ai.anomalousvectors.tools.burp.ui;

import static org.assertj.core.api.Assertions.assertThat;

import javax.swing.PopupFactory;
import javax.swing.SwingUtilities;
import javax.swing.ToolTipManager;

import org.junit.jupiter.api.Test;

class BurpExporterPanelTest {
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
