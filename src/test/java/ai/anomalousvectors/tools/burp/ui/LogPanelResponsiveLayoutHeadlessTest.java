package ai.anomalousvectors.tools.burp.ui;

import static org.assertj.core.api.Assertions.assertThat;

import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Rectangle;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.prefs.Preferences;

import javax.swing.AbstractButton;
import javax.swing.JComboBox;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import ai.anomalousvectors.tools.burp.ui.primitives.ScrollPanes;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Verifies toolbar reflow inside the same nested viewports used by the Exporter tab. */
class LogPanelResponsiveLayoutHeadlessTest {
    private final ConfigState.State previousState = RuntimeConfig.getState();
    private final Preferences preferences = Preferences.userRoot().node("ai.anomalousvectors.tools.burp.ui.LogPanel");
    private final Map<String, String> previousPreferences = new LinkedHashMap<>();
    private LogPanel panel;

    @BeforeEach
    void prepare() throws Exception {
        for (String key : preferences.keys()) previousPreferences.put(key, preferences.get(key, ""));
        panel = LogPanelTestHarness.newPanel();
        LogPanelTestHarness.resetPanelState(panel);
    }

    @AfterEach
    void restore() throws Exception {
        LogPanelTestHarness.onEdt(() -> RuntimeConfig.updateState(previousState));
        preferences.clear();
        previousPreferences.forEach(preferences::put);
    }

    @ParameterizedTest
    @CsvSource({"500,12", "700,12", "900,12", "700,17", "900,17", "700,24", "900,24"})
    void narrowViewportKeepsEveryControlVisibleAndPreservesLogState(int width, int fontSize) {
        LogPanelTestHarness.onEdt(() -> {
            Container toolbar = (Container) panel.getComponent(0);
            setFont(toolbar, fontSize);
            panel.onLog("INFO", "needle " + "long log text ".repeat(80));
            LogPanelTestHarness.field(panel, "log.search.field").setText("needle");
            var text = LogPanelTestHarness.textPane(panel);
            var document = text.getDocument();
            var highlighter = text.getHighlighter();
            String content = text.getText();
            List<Component> controls = controls(toolbar);
            JScrollPane outer = ScrollPanes.wrap(panel);
            layout(outer, 2200, 600);
            int wideHeight = toolbar.getHeight();
            assertControlsFit(toolbar, controls);
            var pause = LogPanelTestHarness.button(panel, "log.pause");
            var metrics = pause.getFontMetrics(pause.getFont());
            var insets = pause.getInsets();
            assertThat(pause.getPreferredSize().width)
                    .isGreaterThanOrEqualTo(metrics.stringWidth("Unpause") + insets.left + insets.right);
            assertThat(pause.getPreferredSize().height)
                    .isGreaterThanOrEqualTo(metrics.getHeight() + insets.top + insets.bottom);
            layout(outer, width, 600);
            assertThat(outer.getHorizontalScrollBar().isVisible()).isFalse();
            assertThat(panel.getWidth()).isEqualTo(outer.getViewport().getWidth());
            assertThat(toolbar.getHeight()).isGreaterThan(wideHeight);
            assertControlsFit(toolbar, controls);
            assertThat(text.getWidth()).isLessThanOrEqualTo(panel.getWidth());
            assertThat(text.getDocument()).isSameAs(document);
            assertThat(text.getHighlighter()).isSameAs(highlighter);
            assertThat(text.getText()).isEqualTo(content);
            assertThat(LogPanelTestHarness.searchCountText(panel)).isEqualTo("1/1");
            assertThat(controls(toolbar)).containsExactlyElementsOf(controls);
            layout(outer, 2200, 600);
            assertThat(toolbar.getHeight()).isEqualTo(wideHeight);
            assertControlsFit(toolbar, controls);
        });
    }

    @Test
    void longQueriesAndAppearanceRefreshKeepControlsInsideTheViewport() {
        LogPanelTestHarness.onEdt(() -> {
            Container toolbar = (Container) panel.getComponent(0);
            JScrollPane outer = ScrollPanes.wrap(panel);
            LogPanelTestHarness.field(panel, "log.filter.text").setText("filter".repeat(100));
            LogPanelTestHarness.field(panel, "log.search.field").setText("search".repeat(100));
            layout(outer, 700, 600);
            assertControlsFit(toolbar, controls(toolbar));
            SwingUtilities.updateComponentTreeUI(panel);
            setFont(toolbar, 20);
            layout(outer, 700, 600);
            assertThat(outer.getHorizontalScrollBar().isVisible()).isFalse();
            assertControlsFit(toolbar, controls(toolbar));
            assertThat(LogPanelTestHarness.field(panel, "log.filter.text").getText()).hasSize(600);
        });
    }

    @Test
    void extremelySmallViewportRetainsFallbackScrollingInsteadOfClippingControls() {
        LogPanelTestHarness.onEdt(() -> {
            JScrollPane outer = ScrollPanes.wrap(panel);
            layout(outer, 180, 30);
            assertThat(outer.getHorizontalScrollBar().isVisible()).isTrue();
            assertThat(outer.getVerticalScrollBar().isVisible()).isTrue();
            assertThat(panel.getWidth()).isGreaterThan(outer.getViewport().getWidth());
            assertControlsFit((Container) panel.getComponent(0), controls((Container) panel.getComponent(0)));
        });
    }

    private static void layout(JScrollPane outer, int width, int height) {
        outer.setSize(width, height);
        // Nested scroll panes negotiate extents after preferred/minimum sizes are measured.
        for (int pass = 0; pass < 5; pass++) layoutTree(outer);
        Dimension size = outer.getViewport().getView().getSize();
        layoutTree(outer);
        assertThat(outer.getViewport().getView().getSize()).isEqualTo(size);
    }

    private static void layoutTree(Container container) {
        container.doLayout();
        for (Component child : container.getComponents()) {
            if (child instanceof Container nested) layoutTree(nested);
        }
    }

    private static void setFont(Container container, int size) {
        container.setFont(container.getFont().deriveFont(Font.PLAIN, size));
        for (Component child : container.getComponents()) {
            child.setFont(child.getFont().deriveFont(Font.PLAIN, size));
            if (child instanceof Container nested) setFont(nested, size);
        }
    }

    private static List<Component> controls(Container parent) {
        List<Component> result = new ArrayList<>();
        for (Component child : parent.getComponents()) {
            if (child.getName() != null && child.getName().startsWith("log.")
                    && (child instanceof AbstractButton || child instanceof JTextField
                        || child instanceof JComboBox<?>)) result.add(child);
            if (child instanceof Container nested) result.addAll(controls(nested));
        }
        return result;
    }

    private static void assertControlsFit(Container toolbar, List<Component> controls) {
        assertThat(controls).hasSize(13);
        Rectangle available = new Rectangle(toolbar.getSize());
        for (Component control : controls) {
            Rectangle bounds = SwingUtilities.convertRectangle(control.getParent(), control.getBounds(), toolbar);
            assertThat(bounds.width).as(control.getName()).isPositive();
            assertThat(bounds.height).as(control.getName()).isPositive();
            assertThat(available.contains(bounds)).as(control.getName() + " " + bounds + " in " + available).isTrue();
        }
    }
}
