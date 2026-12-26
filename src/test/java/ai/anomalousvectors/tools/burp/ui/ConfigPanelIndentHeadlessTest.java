package ai.anomalousvectors.tools.burp.ui;

import static org.assertj.core.api.Assertions.assertThat;

import java.awt.Component;
import java.awt.Container;
import java.awt.Point;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.ui.primitives.TriStateCheckBox;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

class ConfigPanelIndentHeadlessTest {

    @Test
    void periodicSourcesHaveIndependentOrderedTimingChoices() throws Exception {
        ConfigPanel panel = newPanelOnEdt();
        runEdt(() -> {
            for (String source : new String[] {"src.sitemap", "src.issues"}) {
                var parent = findByName(panel, source, TriStateCheckBox.class);
                var existing = findByName(panel, source + ".existing", JCheckBox.class);
                var fresh = findByName(panel, source + ".new", JCheckBox.class);
                assertThat(existing.getParent().isVisible()).isFalse();
                findByName(panel, source + ".expand", JButton.class).doClick(0);
                layoutTree(panel);
                assertThat(existing.getParent().isVisible()).isTrue();
                assertThat(existing.getText()).isEqualTo("Existing");
                assertThat(fresh.getText()).isEqualTo("New");
                assertThat(existing.getY()).isLessThan(fresh.getY());
                assertThat(parent.getState()).isEqualTo(TriStateCheckBox.State.SELECTED);
                existing.doClick(0);
                assertThat(parent.isIndeterminate()).isTrue();
                var timing = RuntimeConfig.getState().snapshotOptions();
                assertThat(source.endsWith("issues") ? timing.issues() : timing.sitemap()).containsExactly("new");
                fresh.doClick(0);
                assertThat(parent.isSelected()).isFalse();
                String key = source.endsWith("issues") ? "findings" : "sitemap";
                assertThat(RuntimeConfig.getState().dataSources()).doesNotContain(key);
                parent.doClick(0);
                assertThat(existing.isSelected() && fresh.isSelected()).isTrue();
                assertThat(RuntimeConfig.getState().dataSources()).contains(key);
            }
            assertThat(findByName(panel, "src.issues.high", JCheckBox.class)).isNull();
        });
    }

    @Test
    void sourcesSubOptions_useWiderChildIndent() throws Exception {
        ConfigPanel panel = newPanelOnEdt();
        JButton trafficExpand = findByName(panel, "src.traffic.expand", JButton.class);
        JCheckBox traffic = findByName(panel, "src.traffic", JCheckBox.class);
        JCheckBox proxyHistory = findByName(panel, "src.traffic.proxy_history", JCheckBox.class);

        runEdt(() -> {
            trafficExpand.doClick();
            layoutTree(panel);

            assertThat(absoluteX(proxyHistory, panel) - absoluteX(traffic, panel)).isGreaterThanOrEqualTo(55);
        });
    }

    @Test
    void trafficShowsExistingAboveNewForBothTools() throws Exception {
        ConfigPanel panel = newPanelOnEdt();
        runEdt(() -> {
            findByName(panel, "src.traffic.expand", JButton.class).doClick();
            layoutTree(panel);
            JCheckBox history = findByName(panel, "src.traffic.proxy_history", JCheckBox.class);
            JCheckBox proxy = findByName(panel, "src.traffic.proxy", JCheckBox.class);
            JCheckBox tabs = findByName(panel, "src.traffic.repeater_tabs", JCheckBox.class);
            JCheckBox repeater = findByName(panel, "src.traffic.repeater", JCheckBox.class);
            assertThat(history.getText()).isEqualTo("Proxy existing");
            assertThat(proxy.getText()).isEqualTo("Proxy new");
            assertThat(tabs.getText()).isEqualTo("Repeater existing");
            assertThat(repeater.getText()).isEqualTo("Repeater new");
            assertThat(history.getToolTipText()).contains(proxy.getText());
            assertThat(proxy.getToolTipText()).contains(history.getText());
            assertThat(tabs.getToolTipText()).contains(repeater.getText());
            assertThat(repeater.getToolTipText()).contains(tabs.getText());
            int previousY = Integer.MIN_VALUE;
            for (JCheckBox source : new JCheckBox[] {history, proxy, tabs, repeater}) {
                int y = SwingUtilities.convertPoint(source, 0, 0, panel).y;
                assertThat(y).as(source.getText()).isGreaterThan(previousY);
                previousY = y;
            }
        });
    }

    @Test
    void fieldNestedChildren_useWiderChildIndent_withoutChangingTopSectionIndent() throws Exception {
        ConfigPanel panel = newPanelOnEdt();
        JButton trafficExpand = findByName(panel, "fields.traffic.expand", JButton.class);
        JButton burpExpand = findByName(panel, "fields.traffic.section.burp.expand", JButton.class);
        TriStateCheckBox burp = findByName(panel, "fields.traffic.section.burp", TriStateCheckBox.class);
        TriStateCheckBox proxy = findByName(panel, "fields.traffic.section.burp.proxy", TriStateCheckBox.class);
        JCheckBox notes = findByName(panel, "fields.traffic.burp.notes", JCheckBox.class);
        JCheckBox proxyHistoryId = findByName(panel, "fields.traffic.burp.proxy.history_id", JCheckBox.class);

        runEdt(() -> {
            trafficExpand.doClick();
            burpExpand.doClick();
            layoutTree(panel);

            assertThat(absoluteX(notes, panel) - absoluteX(burp, panel)).isGreaterThanOrEqualTo(55);
            assertThat(absoluteX(proxyHistoryId, panel) - absoluteX(proxy, panel)).isGreaterThanOrEqualTo(55);
        });
    }

    private static ConfigPanel newPanelOnEdt() throws Exception {
        AtomicReference<ConfigPanel> ref = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            ConfigPanel panel = new ConfigPanel();
            panel.setSize(1000, 900);
            layoutTree(panel);
            ref.set(panel);
        });
        return ref.get();
    }

    private static void runEdt(Runnable runnable) throws Exception {
        if (SwingUtilities.isEventDispatchThread()) {
            runnable.run();
        } else {
            SwingUtilities.invokeAndWait(runnable);
        }
    }

    private static <T extends Component> T findByName(Container root, String name, Class<T> type) {
        for (Component component : root.getComponents()) {
            String componentName = component.getName();
            if (type.isInstance(component) && componentName != null && name.equals(componentName)) {
                return type.cast(component);
            }
            if (component instanceof Container child) {
                T nested = findByName(child, name, type);
                if (nested != null) {
                    return nested;
                }
            }
        }
        return null;
    }

    private static int absoluteX(Component component, Component root) {
        assertThat(component).isNotNull();
        Point point = SwingUtilities.convertPoint(component.getParent(), component.getLocation(), root);
        return point.x;
    }

    private static void layoutTree(Container container) {
        container.doLayout();
        for (Component component : container.getComponents()) {
            if (component instanceof Container child) {
                layoutTree(child);
            }
        }
    }
}
