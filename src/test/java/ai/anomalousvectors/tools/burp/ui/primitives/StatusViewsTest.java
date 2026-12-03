package ai.anomalousvectors.tools.burp.ui.primitives;

import static org.assertj.core.api.Assertions.assertThat;

import java.awt.Dimension;
import java.awt.Point;

import javax.swing.BoxLayout;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.text.DefaultCaret;

import org.junit.jupiter.api.Test;

/** Verifies shared status updates do not navigate away from controls in an enclosing viewport. */
class StatusViewsTest {
    @Test
    void changingStatusKeepsTheEnclosingViewportPosition() throws Exception {
        JScrollPane scroll = new JScrollPane();
        JTextArea area = new JTextArea();
        JPanel wrapper = new JPanel();
        SwingUtilities.invokeAndWait(() -> {
            StatusViews.configureTextArea(area);
            assertThat(((DefaultCaret) area.getCaret()).getUpdatePolicy())
                    .isEqualTo(DefaultCaret.NEVER_UPDATE);
            JPanel content = new JPanel();
            content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));
            JPanel controls = new JPanel();
            controls.setPreferredSize(new Dimension(500, 2_000));
            content.add(controls);
            wrapper.add(area);
            content.add(wrapper);
            scroll.setViewportView(content);
            scroll.setSize(600, 400);
            scroll.doLayout();
            content.setSize(content.getPreferredSize());
            content.doLayout();
            scroll.getViewport().setViewPosition(new Point(0, 150));
            StatusViews.setStatus(area, wrapper, "Export is running.\nConfiguration changes applied.", 1, 80);
        });
        SwingUtilities.invokeAndWait(() -> {
            assertThat(scroll.getViewport().getViewPosition()).isEqualTo(new Point(0, 150));
            assertThat(area.getRows()).isEqualTo(2);
            assertThat(wrapper.isVisible()).isTrue();
            StatusViews.setStatus(area, wrapper, "Export is running.", 1, 80);
        });
        SwingUtilities.invokeAndWait(() ->
                assertThat(scroll.getViewport().getViewPosition()).isEqualTo(new Point(0, 150)));
    }
}
