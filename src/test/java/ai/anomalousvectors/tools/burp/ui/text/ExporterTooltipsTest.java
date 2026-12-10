package ai.anomalousvectors.tools.burp.ui.text;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.awt.Component;
import java.awt.GraphicsConfiguration;
import java.awt.GraphicsDevice;
import java.awt.Graphics2D;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.event.ActionEvent;
import java.awt.event.ComponentEvent;
import java.awt.event.FocusEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseEvent;
import java.io.Serial;
import java.awt.image.BufferedImage;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JComboBox;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JToolTip;
import javax.swing.MenuElement;
import javax.swing.MenuSelectionManager;
import javax.swing.Popup;
import javax.swing.PopupFactory;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.ToolTipManager;

import org.jfree.chart.ChartFactory;
import org.jfree.chart.ChartRenderingInfo;
import org.jfree.chart.entity.ChartEntity;
import org.jfree.chart.entity.StandardEntityCollection;
import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.ui.primitives.TriStateCheckBox;

class ExporterTooltipsTest {
    @Test
    void ordinaryHelpUsesOwnedDelayAndPersistsUntilExitWithoutAffectingForeignControls()
            throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            ToolTipManager manager = ToolTipManager.sharedInstance();
            int initial = manager.getInitialDelay();
            int reshow = manager.getReshowDelay();
            int dismiss = manager.getDismissDelay();
            JButton foreign = Tooltips.apply(new JButton(), "host help");
            assertThat(foreign.getMouseListeners()).contains(manager);
            PopupFactory original = PopupFactory.getSharedInstance();
            RecordingFactory factory = new RecordingFactory();
            PopupFactory.setSharedInstance(factory);
            JPanel root = new JPanel();
            ShowingButton button = Tooltips.apply(new ShowingButton(), "<html>exporter help</html>");
            root.add(button);
            try (ExporterTooltips owner = new ExporterTooltips(root)) {
                assertThat(button.getMouseListeners()).doesNotContain(manager);
                hover(button, 10);
                Timer timer = get(owner, "showTimer", Timer.class);
                assertThat(timer.getInitialDelay()).isEqualTo(Tooltips.TOOLTIP_SHOW_DELAY_MS);
                assertThat(timer.isRepeats()).isFalse();
                assertThat(factory.tips).isEmpty();
                fireTimer(owner);
                assertThat(factory.tips).singleElement().satisfies(tip -> {
                    assertThat(tip.getTipText()).isEqualTo(button.getToolTipText());
                    assertThat(tip.contains(1, 1)).isFalse();
                });
                hover(button, 11);
                assertThat(factory.shown).isEqualTo(1);
                assertThat(factory.hidden).isZero();
                Tooltips.apply(button, button.getToolTipText());
                assertThat(factory.hidden).as("No-op refresh keeps visible help").isZero();
                assertThat(timer.isRunning()).isFalse();
                button.getAccessibleContext().setAccessibleDescription(null);
                assertThat(button.getAccessibleContext().getAccessibleDescription())
                        .isEqualTo(button.getToolTipText());
                exit(button);
                assertThat(factory.hidden).isEqualTo(1);
                assertThat(manager.getInitialDelay()).isEqualTo(initial);
                assertThat(manager.getReshowDelay()).isEqualTo(reshow);
                assertThat(manager.getDismissDelay()).isEqualTo(dismiss);
                assertThat(foreign.getMouseListeners()).contains(manager);
                assertThat(PopupFactory.getSharedInstance()).isSameAs(factory);
            } finally {
                PopupFactory.setSharedInstance(original);
                manager.unregisterComponent(foreign);
            }
        });
    }

    @Test
    void unrelatedLayoutChangesKeepHelpButAncestorChangesDismissIt() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            PopupFactory original = PopupFactory.getSharedInstance();
            RecordingFactory factory = new RecordingFactory();
            PopupFactory.setSharedInstance(factory);
            JPanel root = new JPanel();
            JPanel section = new JPanel();
            ShowingButton button = Tooltips.apply(new ShowingButton(), "help");
            section.add(button);
            root.add(section);
            JButton other = new JButton();
            root.add(other);
            try (ExporterTooltips owner = new ExporterTooltips(root)) {
                hover(button, 1);
                fireTimer(owner);
                for (var listener : other.getComponentListeners()) {
                    listener.componentResized(new ComponentEvent(other, ComponentEvent.COMPONENT_RESIZED));
                }
                root.remove(other);
                assertThat(factory.hidden).isZero();
                for (var listener : section.getComponentListeners()) {
                    listener.componentMoved(new ComponentEvent(section, ComponentEvent.COMPONENT_MOVED));
                }
                assertThat(factory.hidden).isEqualTo(1);
            } finally {
                PopupFactory.setSharedInstance(original);
            }
        });
    }

    @Test
    void positionDependentHelpWorksWithoutStaticTextAndRemainsAvailableWhenDisabled()
            throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            PopupFactory original = PopupFactory.getSharedInstance();
            RecordingFactory factory = new RecordingFactory();
            PopupFactory.setSharedInstance(factory);
            JPanel root = new JPanel();
            ShowingButton button = new ShowingButton() {
                @Serial private static final long serialVersionUID = 1L;
                @Override public String getToolTipText(MouseEvent event) {
                    return event.getX() < 20 ? "left help" : "right help";
                }
            };
            root.add(button);
            try (ExporterTooltips owner = new ExporterTooltips(root)) {
                assertThat(button.getToolTipText()).isNull();
                hover(button, 1);
                fireTimer(owner);
                assertThat(factory.tips.getLast().getTipText()).isEqualTo("left help");
                hover(button, 25);
                assertThat(factory.hidden).isEqualTo(1);
                fireTimer(owner);
                assertThat(factory.tips.getLast().getTipText()).isEqualTo("right help");
                button.setEnabled(false);
                hover(button, 1);
                fireTimer(owner);
                assertThat(factory.tips.getLast().getTipText()).isEqualTo("left help");
            } finally {
                PopupFactory.setSharedInstance(original);
            }
        });
    }

    @Test
    void triStateTooltipObserverKeepsSingleToggleAndDetachesOnClose() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            JPanel root = new JPanel();
            TriStateCheckBox box = Tooltips.apply(new TriStateCheckBox(
                    "parent", TriStateCheckBox.State.INDETERMINATE), "parent help");
            root.add(box);
            java.awt.event.MouseAdapter observer;
            try (ExporterTooltips owner = new ExporterTooltips(root)) {
                box.addNotify();
                observer = get(owner, "mouse", java.awt.event.MouseAdapter.class);
                assertThat(box.getMouseListeners()).contains(observer);
                java.awt.event.MouseAdapter unrelated = new java.awt.event.MouseAdapter() {};
                box.addMouseListener(unrelated);
                assertThat(box.getMouseListeners()).doesNotContain(unrelated);
                hover(box, 1);
                assertThat(get(owner, "showTimer", Timer.class).isRunning()).isTrue();
                exit(box);
                assertThat(get(owner, "showTimer", Timer.class).isRunning()).isFalse();
                for (var listener : box.getMouseListeners()) {
                    listener.mousePressed(mouse(box, MouseEvent.MOUSE_PRESSED, 1));
                }
                assertThat(box.getState()).isEqualTo(TriStateCheckBox.State.SELECTED);
                for (var listener : box.getMouseListeners()) {
                    listener.mousePressed(mouse(box, MouseEvent.MOUSE_PRESSED, 1));
                }
                assertThat(box.getState()).isEqualTo(TriStateCheckBox.State.DESELECTED);
            } finally {
                box.removeNotify();
            }
            assertThat(box.getMouseListeners()).doesNotContain(observer);
        });
    }

    @Test
    void decorativeChildrenKeepParentEventRoutingAndDynamicHelpOwnsOnlyItsLifetime()
            throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            JPanel root = new JPanel();
            JPanel row = Tooltips.apply(new JPanel(), "row help");
            JPanel child = new JPanel();
            javax.swing.JLabel label = new javax.swing.JLabel("decorative");
            child.add(label);
            row.add(child);
            root.add(row);
            try (ExporterTooltips owner = new ExporterTooltips(root)) {
                assertThat(ExporterTooltips.ownerOf(label)).isSameAs(owner);
                assertThat(child.getMouseListeners()).isEmpty();
                assertThat(child.getMouseMotionListeners()).isEmpty();
                assertThat(label.getMouseListeners()).isEmpty();
                assertThat(label.getMouseMotionListeners()).isEmpty();
                Tooltips.apply(label, "dynamic help");
                assertThat(label.getMouseListeners()).hasSize(1);
                assertThat(label.getMouseMotionListeners()).hasSize(1);
                Tooltips.apply(label, null);
                assertThat(label.getMouseListeners()).isEmpty();
                assertThat(label.getMouseMotionListeners()).isEmpty();
                assertThat(row.getMouseListeners()).isNotEmpty();
            }
        });
    }

    @Test
    void dynamicTextKeyboardAndRemovalShareTheSameOwner() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            PopupFactory original = PopupFactory.getSharedInstance();
            RecordingFactory factory = new RecordingFactory();
            PopupFactory.setSharedInstance(factory);
            JPanel root = new JPanel();
            ShowingButton button = new ShowingButton();
            try (ExporterTooltips owner = new ExporterTooltips(root)) {
                root.add(button);
                Tooltips.apply(button, "new help");
                assertThat(button.getMouseListeners()).doesNotContain(ToolTipManager.sharedInstance());
                key(button, KeyEvent.VK_F1, KeyEvent.CTRL_DOWN_MASK);
                assertThat(factory.shown).isEqualTo(1);
                key(button, KeyEvent.VK_ESCAPE, 0);
                assertThat(factory.hidden).isEqualTo(1);
                hover(button, 1);
                Tooltips.apply(button, "updated help");
                fireTimer(owner);
                assertThat(factory.shown).isEqualTo(1);
                hover(button, 2);
                fireTimer(owner);
                assertThat(factory.tips.getLast().getTipText()).isEqualTo("updated help");
                for (var listener : button.getFocusListeners()) {
                    listener.focusLost(new FocusEvent(button, FocusEvent.FOCUS_LOST));
                }
                assertThat(factory.hidden).isEqualTo(2);
                hover(button, 3);
                root.remove(button);
                fireTimer(owner);
                assertThat(factory.shown).isEqualTo(2);
                assertThat(ExporterTooltips.ownerOf(button)).isNull();
                root.add(button);
                key(button, KeyEvent.VK_F1, KeyEvent.CTRL_DOWN_MASK);
                assertThat(factory.shown).isEqualTo(3);
            } finally {
                PopupFactory.setSharedInstance(original);
            }
            assertThat(factory.hidden).isEqualTo(3);
            assertThat(ExporterTooltips.ownerOf(button)).isNull();
        });
    }

    @Test
    void queuedShowCannotSurviveOffEdtCloseAndReloadDoesNotDuplicateListeners() throws Exception {
        AtomicReference<ExporterTooltips> reference = new AtomicReference<>();
        ShowingButton button = new ShowingButton();
        JPanel root = new JPanel();
        SwingUtilities.invokeAndWait(() -> {
            root.add(Tooltips.apply(button, "help"));
            ExporterTooltips owner = new ExporterTooltips(root);
            reference.set(owner);
            hover(button, 1);
        });
        reference.get().close();
        SwingUtilities.invokeAndWait(() -> {
            ExporterTooltips previous = reference.get();
            assertThat(get(previous, "showTimer", Timer.class).isRunning()).isFalse();
            assertThat(get(previous, "popup")).isNull();
            assertThat(ExporterTooltips.ownerOf(button)).isNull();
            int before = button.getMouseListeners().length;
            try (ExporterTooltips next = new ExporterTooltips(root)) {
                assertThat(button.getMouseListeners()).hasSize(before + 1);
                assertThat(ExporterTooltips.ownerOf(button)).isSameAs(next);
            }
            assertThat(button.getMouseListeners()).hasSize(before);
        });
    }

    @Test
    void directSetterAndLookAndFeelChangesDoNotLeaveNativeTooltipRegistration() throws Exception {
        ShowingButton button = new ShowingButton();
        AtomicReference<ExporterTooltips> reference = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            JPanel root = new JPanel();
            root.add(button);
            reference.set(new ExporterTooltips(root));
            button.setToolTipText("direct setter");
            button.updateUI();
        });
        SwingUtilities.invokeAndWait(() -> {
            try {
                assertThat(button.getMouseListeners()).doesNotContain(ToolTipManager.sharedInstance());
                assertThat(button.getMouseMotionListeners())
                        .doesNotContain(ToolTipManager.sharedInstance());
            } finally {
                reference.get().close();
            }
        });
    }

    @Test
    void comboChildrenForwardToTheirOwnerAndRowPopupsUseTheSameLifetime() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            PopupFactory original = PopupFactory.getSharedInstance();
            RecordingFactory factory = new RecordingFactory();
            PopupFactory.setSharedInstance(factory);
            Tooltips.HtmlComboBox<String> combo = new Tooltips.HtmlComboBox<>(new String[]{"one"});
            Tooltips.apply(combo, "combo help");
            Tooltips.ItemTooltipComboBox<String> rows = new Tooltips.ItemTooltipComboBox<>(
                    new String[]{"one"}, Map.of("one", "row help"));
            JPanel root = new JPanel();
            root.add(combo);
            root.add(rows);
            try (ExporterTooltips owner = new ExporterTooltips(root)) {
                for (Component child : combo.getComponents()) {
                    if (child instanceof JButton arrow) {
                        assertThat(Tooltips.tooltipOwner(arrow)).isSameAs(combo);
                    }
                }
                assertThat(get(rows, "popupList")).isNotNull();
                assertThat(rows.getToolTipText()).isNull();
                // The fixture presents the combo as showing without opening a native menu.
                ShowingButton rowOwner = Tooltips.apply(new ShowingButton(), "unused");
                root.add(rowOwner);
                JList<String> list = new JList<>(new String[]{"one"}) {
                    @Serial private static final long serialVersionUID = 1L;
                    @Override public boolean isShowing() { return true; }
                    @Override public Point getLocationOnScreen() { return new Point(30, 30); }
                    @Override public GraphicsConfiguration getGraphicsConfiguration() {
                        return rowOwner.getGraphicsConfiguration();
                    }
                };
                list.setSize(100, 20);
                owner.showItem(rowOwner, list, mouse(list, MouseEvent.MOUSE_MOVED, 1), "row help");
                assertThat(factory.tips.getLast().getTipText()).isEqualTo("row help");
                owner.hideItem(rowOwner);
                assertThat(factory.hidden).isEqualTo(1);
            } finally {
                PopupFactory.setSharedInstance(original);
            }
            assertThat(get(rows, "popupList")).isNull();
            assertThat(get(rows, "popupTooltipHandler")).isNull();
        });
    }

    @Test
    void escapeDismissesHelpWithoutStealingOpenMenuCancellation() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            PopupFactory original = PopupFactory.getSharedInstance();
            RecordingFactory factory = new RecordingFactory();
            PopupFactory.setSharedInstance(factory);
            MenuSelectionManager menus = MenuSelectionManager.defaultManager();
            MenuElement[] originalPath = menus.getSelectedPath();
            JPanel root = new JPanel();
            ShowingButton button = Tooltips.apply(new ShowingButton(), "help");
            root.add(button);
            try (ExporterTooltips owner = new ExporterTooltips(root)) {
                menus.clearSelectedPath();
                key(button, KeyEvent.VK_F1, KeyEvent.CTRL_DOWN_MASK);
                assertThat(key(button, KeyEvent.VK_ESCAPE, 0).isConsumed()).isTrue();
                assertThat(factory.hidden).isEqualTo(1);
                key(button, KeyEvent.VK_F1, KeyEvent.CTRL_DOWN_MASK);
                menus.setSelectedPath(new MenuElement[]{new JPopupMenu()});
                assertThat(key(button, KeyEvent.VK_ESCAPE, 0).isConsumed()).isFalse();
                assertThat(factory.hidden).isEqualTo(2);
                menus.clearSelectedPath();
                JComboBox<String> combo = new JComboBox<>(new String[]{"one"}) {
                    @Serial private static final long serialVersionUID = 1L;
                    @Override public boolean isPopupVisible() { return true; }
                };
                Tooltips.apply(combo, "combo help");
                root.add(combo);
                hover(combo, 1);
                assertThat(get(owner, "showTimer", Timer.class).isRunning()).isTrue();
                assertThat(key(combo, KeyEvent.VK_ESCAPE, 0).isConsumed()).isFalse();
                assertThat(get(owner, "showTimer", Timer.class).isRunning()).isFalse();
            } finally {
                menus.setSelectedPath(originalPath);
                PopupFactory.setSharedInstance(original);
            }
        });
    }

    @Test
    void chartHoverPreservesChangingHostPolicyAndEntityTooltipLookup() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            ToolTipManager manager = ToolTipManager.sharedInstance();
            int initial = manager.getInitialDelay();
            int reshow = manager.getReshowDelay();
            int dismiss = manager.getDismissDelay();
            ExporterChartPanel chart = new ExporterChartPanel(
                    ChartFactory.createXYLineChart("", "", "", null));
            try {
                manager.setInitialDelay(317);
                manager.setReshowDelay(619);
                manager.setDismissDelay(1234);
                chart.mouseEntered(mouse(chart, MouseEvent.MOUSE_ENTERED, 1));
                assertThat(manager.getInitialDelay()).isEqualTo(317);
                assertThat(manager.getReshowDelay()).isEqualTo(619);
                assertThat(manager.getDismissDelay()).isEqualTo(1234);
                manager.setInitialDelay(811);
                chart.mouseExited(mouse(chart, MouseEvent.MOUSE_EXITED, 1));
                assertThat(manager.getInitialDelay()).isEqualTo(811);
                assertThat(chart.getMouseListeners()).doesNotContain(manager);
                chart.setSize(400, 300);
                Graphics2D graphics = new BufferedImage(400, 300, BufferedImage.TYPE_INT_ARGB)
                        .createGraphics();
                try {
                    chart.paint(graphics);
                } finally {
                    graphics.dispose();
                }
                ChartRenderingInfo info = chart.getChartRenderingInfo();
                StandardEntityCollection entities = new StandardEntityCollection();
                entities.add(new ChartEntity(new Rectangle(0, 0, 20, 20), "entity help"));
                info.setEntityCollection(entities);
                assertThat(chart.getToolTipText(mouse(chart, MouseEvent.MOUSE_MOVED, 1)))
                        .isEqualTo("entity help");
            } finally {
                manager.setInitialDelay(initial);
                manager.setReshowDelay(reshow);
                manager.setDismissDelay(dismiss);
            }
        });
    }

    private static void fireTimer(ExporterTooltips owner) {
        Timer timer = get(owner, "showTimer", Timer.class);
        timer.stop();
        for (var listener : timer.getActionListeners()) {
            listener.actionPerformed(new ActionEvent(timer, ActionEvent.ACTION_PERFORMED, "show"));
        }
    }

    private static MouseEvent mouse(Component component, int id, int x) {
        return new MouseEvent(component, id, 0L, 0, x, 1, 0, false);
    }

    private static void hover(JComponent component, int x) {
        MouseEvent event = mouse(component, MouseEvent.MOUSE_MOVED, x);
        for (var listener : component.getMouseMotionListeners()) {
            listener.mouseMoved(event);
        }
    }

    private static void exit(JComponent component) {
        MouseEvent event = mouse(component, MouseEvent.MOUSE_EXITED, 1);
        for (var listener : component.getMouseListeners()) {
            listener.mouseExited(event);
        }
    }

    private static KeyEvent key(JComponent component, int code, int modifiers) {
        KeyEvent event = new KeyEvent(component, KeyEvent.KEY_PRESSED, 0L, modifiers,
                code, KeyEvent.CHAR_UNDEFINED);
        for (var listener : component.getKeyListeners()) {
            listener.keyPressed(event);
        }
        return event;
    }

    private static class ShowingButton extends JButton {
        @Serial private static final long serialVersionUID = 1L;
        @Override public boolean isShowing() { return true; }
        @Override public Point getLocationOnScreen() { return new Point(30, 30); }
        @Override public GraphicsConfiguration getGraphicsConfiguration() {
            GraphicsConfiguration configuration = mock(GraphicsConfiguration.class);
            GraphicsDevice device = mock(GraphicsDevice.class);
            when(device.getIDstring()).thenReturn("tooltip-test");
            when(configuration.getDevice()).thenReturn(device);
            when(configuration.getBounds()).thenReturn(new Rectangle(0, 0, 1000, 800));
            return configuration;
        }
    }

    private static final class RecordingFactory extends PopupFactory {
        final List<JToolTip> tips = new ArrayList<>();
        int shown;
        int hidden;
        @Override public Popup getPopup(Component owner, Component contents, int x, int y) {
            tips.add((JToolTip) contents);
            return new Popup() {
                @Override public void show() { shown++; }
                @Override public void hide() { hidden++; }
            };
        }
    }
}
