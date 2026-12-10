package ai.anomalousvectors.tools.burp.ui.text;

import java.awt.Component;
import java.awt.Container;
import java.awt.Point;
import java.awt.Window;
import java.awt.event.ComponentAdapter;
import java.awt.event.ComponentEvent;
import java.awt.event.ContainerAdapter;
import java.awt.event.ContainerEvent;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.HierarchyEvent;
import java.awt.event.HierarchyListener;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.beans.PropertyChangeEvent;
import java.beans.PropertyChangeListener;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import javax.swing.JComponent;
import javax.swing.JComboBox;
import javax.swing.JList;
import javax.swing.JToolTip;
import javax.swing.MenuSelectionManager;
import javax.swing.Popup;
import javax.swing.PopupFactory;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.ToolTipManager;

import ai.anomalousvectors.tools.burp.ui.primitives.TriStateCheckBox;

/**
 * Owns fast, persistent help for one exporter component tree without changing host tooltip policy.
 *
 * <p>Construct on the EDT after building the tree. Children added later are enrolled automatically;
 * removed children are detached. All event and popup state is EDT-confined. {@link #close()} may
 * run on any thread and immediately fences queued work before scheduling EDT disposal. The owner
 * does not replace Swing's shared tooltip manager or popup factory.</p>
 */
public final class ExporterTooltips implements AutoCloseable {
    private static final String OWNER_KEY = ExporterTooltips.class.getName() + ".owner";
    private final Set<Component> components = Collections.newSetFromMap(new IdentityHashMap<>());
    private final AtomicBoolean closed = new AtomicBoolean();
    private final JComponent root;
    private final Timer showTimer;
    private Window window;
    private JComponent target;
    private MouseEvent hover;
    private String text;
    private Popup popup;

    private final MouseAdapter mouse = new MouseAdapter() {
        @Override
        public void mouseEntered(MouseEvent event) {
            moved(event);
        }

        @Override
        public void mouseMoved(MouseEvent event) {
            moved(event);
        }

        @Override
        public void mouseExited(MouseEvent event) {
            hide();
        }

        @Override
        public void mousePressed(MouseEvent event) {
            hide();
        }

        @Override
        public void mouseDragged(MouseEvent event) {
            hide();
        }
    };
    private final FocusAdapter focus = new FocusAdapter() {
        @Override
        public void focusLost(FocusEvent event) {
            hide();
        }
    };
    private final KeyAdapter keys = new KeyAdapter() {
        @Override
        public void keyPressed(KeyEvent event) {
            if (event.getKeyCode() == KeyEvent.VK_ESCAPE) {
                if (popup != null || showTimer.isRunning()) {
                    boolean menuOpen = MenuSelectionManager.defaultManager().getSelectedPath().length > 0
                            || target instanceof JComboBox<?> combo && combo.isPopupVisible();
                    hide();
                    // Let Swing close an open menu with the same Escape that dismisses its help.
                    if (!menuOpen) {
                        event.consume();
                    }
                }
            } else if (event.getKeyCode() == KeyEvent.VK_F1
                    && event.getModifiersEx() == KeyEvent.CTRL_DOWN_MASK
                    && event.getComponent() instanceof JComponent component) {
                String help = component.getToolTipText();
                if (help == null || help.isBlank()) {
                    return;
                }
                if (popup != null && target == component) {
                    hide();
                } else {
                    schedule(component, null, help);
                    showPending();
                }
                event.consume();
            }
        }
    };
    private final ContainerAdapter children = new ContainerAdapter() {
        @Override
        public void componentAdded(ContainerEvent event) {
            attach(event.getChild());
        }

        @Override
        public void componentRemoved(ContainerEvent event) {
            detach(event.getChild());
        }
    };
    private final HierarchyListener hierarchy = event -> {
        if ((event.getChangeFlags() & (HierarchyEvent.SHOWING_CHANGED
                | HierarchyEvent.DISPLAYABILITY_CHANGED | HierarchyEvent.PARENT_CHANGED)) != 0) {
            hideIfAffected(event.getComponent());
            updateWindow();
        }
    };
    private final ComponentAdapter geometry = new ComponentAdapter() {
        @Override
        public void componentMoved(ComponentEvent event) {
            hideIfAffected(event.getComponent());
        }

        @Override
        public void componentResized(ComponentEvent event) {
            hideIfAffected(event.getComponent());
        }

        @Override
        public void componentHidden(ComponentEvent event) {
            hideIfAffected(event.getComponent());
        }
    };
    private final WindowAdapter windowEvents = new WindowAdapter() {
        @Override
        public void windowLostFocus(WindowEvent event) {
            hide();
        }

        @Override
        public void windowDeactivated(WindowEvent event) {
            hide();
        }

        @Override
        public void windowClosed(WindowEvent event) {
            hide();
        }
    };
    private final PropertyChangeListener properties = this::propertyChanged;

    /**
     * Enrolls an exporter tree and its future children on the EDT.
     *
     * @param root non-null exporter-owned root; must not already have a tooltip owner
     * @throws IllegalArgumentException if the root already belongs to another owner
     * @throws NullPointerException if {@code root} is {@code null}
     */
    public ExporterTooltips(JComponent root) {
        if (ownerOf(root) != null) {
            throw new IllegalArgumentException("Tooltip tree already has an owner");
        }
        this.root = Objects.requireNonNull(root, "root");
        showTimer = new Timer(Tooltips.TOOLTIP_SHOW_DELAY_MS, event -> showPending());
        showTimer.setRepeats(false);
        attach(root);
        updateWindow();
    }

    static ExporterTooltips ownerOf(JComponent component) {
        Object value = component.getClientProperty(OWNER_KEY);
        return value instanceof ExporterTooltips owner ? owner : null;
    }

    private void attach(Component component) {
        if (closed.get() || !components.add(component)) {
            return;
        }
        component.addHierarchyListener(hierarchy);
        component.addComponentListener(geometry);
        if (component instanceof JComponent jc) {
            jc.putClientProperty(OWNER_KEY, this);
            claimTooltipEvents(jc);
            jc.addKeyListener(keys);
            jc.addFocusListener(focus);
            jc.addPropertyChangeListener(properties);
            if (jc instanceof Tooltips.ItemTooltipComboBox<?> combo) {
                combo.syncPopupListTooltips();
            }
        }
        if (component instanceof Container container) {
            container.addContainerListener(children);
            for (Component child : container.getComponents()) {
                attach(child);
            }
        }
    }

    private void detach(Component component) {
        if (!components.remove(component)) {
            return;
        }
        hideIfAffected(component);
        component.removeHierarchyListener(hierarchy);
        component.removeComponentListener(geometry);
        if (component instanceof JComponent jc) {
            if (jc instanceof Tooltips.ItemTooltipComboBox<?> combo) {
                combo.uninstallPopupListTooltipHandler();
            }
            unregisterShared(jc);
            jc.removeMouseListener(mouse);
            jc.removeMouseMotionListener(mouse);
            jc.removeKeyListener(keys);
            jc.removeFocusListener(focus);
            jc.removePropertyChangeListener(properties);
            jc.putClientProperty(OWNER_KEY, null);
        }
        if (component instanceof Container container) {
            container.removeContainerListener(children);
            for (Component child : container.getComponents()) {
                detach(child);
            }
        }
    }

    private static void unregisterShared(JComponent component) {
        ToolTipManager manager = ToolTipManager.sharedInstance();
        manager.unregisterComponent(component);
        component.removeMouseMotionListener(manager);
    }

    void claimTooltipEvents(JComponent component) {
        unregisterShared(component);
        // A listener changes Swing's lightweight event target. Do not turn decorative children
        // into mouse targets: parent-row click and hover routing must remain intact.
        boolean hasHelp = component.getToolTipText() != null;
        boolean hasMouse = false;
        boolean observesMouse = false;
        for (var listener : component.getMouseListeners()) {
            if (listener == mouse) {
                observesMouse = true;
            } else {
                hasMouse = true;
            }
        }
        if (hasHelp || hasMouse) {
            if (!observesMouse) {
                if (component instanceof TriStateCheckBox triState) {
                    triState.addTooltipMouseListener(mouse);
                } else {
                    component.addMouseListener(mouse);
                }
            }
        } else if (observesMouse) {
            component.removeMouseListener(mouse);
        }
        boolean hasMotion = false;
        boolean observesMotion = false;
        for (var listener : component.getMouseMotionListeners()) {
            if (listener == mouse) {
                observesMotion = true;
            } else {
                hasMotion = true;
            }
        }
        if (hasHelp || hasMotion) {
            if (!observesMotion) {
                component.addMouseMotionListener(mouse);
            }
        } else if (observesMotion) {
            component.removeMouseMotionListener(mouse);
        }
    }

    private void propertyChanged(PropertyChangeEvent event) {
        if (JComponent.TOOL_TIP_TEXT_KEY.equals(event.getPropertyName())
                || "UI".equals(event.getPropertyName())) {
            JComponent component = (JComponent) event.getSource();
            claimTooltipEvents(component);
            hideIfAffected(component);
            // setToolTipText registers with Swing after firing this notification. Finish the
            // handoff after that setter returns, including look-and-feel child reconstruction.
            SwingUtilities.invokeLater(() -> {
                if (!closed.get() && ownerOf(component) == this) {
                    claimTooltipEvents(component);
                }
            });
        }
    }

    private void updateWindow() {
        Window next = closed.get() ? null : SwingUtilities.getWindowAncestor(root);
        if (next == window) {
            return;
        }
        if (window != null) {
            window.removeWindowListener(windowEvents);
            window.removeWindowFocusListener(windowEvents);
            window.removeComponentListener(geometry);
        }
        window = next;
        if (window != null) {
            window.addWindowListener(windowEvents);
            window.addWindowFocusListener(windowEvents);
            window.addComponentListener(geometry);
        }
    }

    private void moved(MouseEvent event) {
        if (closed.get() || !(event.getComponent() instanceof JComponent source)) {
            return;
        }
        JComponent owner = Tooltips.tooltipOwner(source);
        MouseEvent converted = SwingUtilities.convertMouseEvent(source, event, owner);
        schedule(owner, converted, owner.getToolTipText(converted));
    }

    private void schedule(JComponent component, MouseEvent event, String value) {
        if (closed.get() || ownerOf(component) != this || value == null || value.isBlank()) {
            hide();
            return;
        }
        if (target == component && Objects.equals(value, text)) {
            hover = event;
            return;
        }
        hide();
        target = component;
        hover = event;
        text = value;
        showTimer.restart();
    }

    private boolean canShow(JComponent component) {
        return !closed.get() && ownerOf(component) == this && component.isShowing()
                && (window == null || window.isFocused());
    }

    private void showPending() {
        showTimer.stop();
        if (target == null || !canShow(target)) {
            hide();
            return;
        }
        JToolTip tip = Tooltips.createHtmlToolTip(target);
        tip.setTipText(text);
        Point origin = target.getLocationOnScreen();
        Point requested = hover == null ? new Point(10, target.getHeight() + 2)
                : target.getToolTipLocation(hover);
        if (requested == null) {
            requested = new Point(hover.getX(), hover.getY() + 20);
        }
        Point fitted = Tooltips.fitOwnedTooltip(target, tip,
                origin.x + requested.x, origin.y + requested.y);
        showPopup(target, tip, fitted);
    }

    void showItem(JComponent combo, JList<?> list, MouseEvent event, String value) {
        if (!canShow(combo) || !list.isShowing() || value == null || value.isBlank()) {
            hide();
            return;
        }
        if (target == combo && popup != null && Objects.equals(text, value)) {
            return;
        }
        hide();
        target = combo;
        text = value;
        JToolTip tip = Tooltips.createHtmlToolTip(combo);
        tip.setTipText(value);
        showPopup(list, tip, Tooltips.fitComboItemTooltip(list, tip, event));
    }

    private void showPopup(Component owner, JToolTip tip, Point location) {
        if (closed.get()) {
            return;
        }
        popup = PopupFactory.getSharedInstance().getPopup(owner, tip, location.x, location.y);
        popup.show();
    }

    void hideItem(JComponent combo) {
        if (target == combo) {
            hide();
        }
    }

    private void hideIfAffected(Component component) {
        if (target != null && (target == component || SwingUtilities.isDescendingFrom(target, component))) {
            hide();
        }
    }

    private void hide() {
        showTimer.stop();
        if (popup != null) {
            popup.hide();
            popup = null;
        }
        target = null;
        hover = null;
        text = null;
    }

    /**
     * Cancels pending help and releases listeners and popups once, without restoring host settings.
     *
     * <p>Safe on any thread. Off-EDT calls fence new popups immediately and enqueue Swing cleanup.</p>
     */
    @Override
    public void close() {
        if (closed.compareAndSet(false, true)) {
            Runnable cleanup = () -> {
                hide();
                updateWindow();
                detach(root);
            };
            if (SwingUtilities.isEventDispatchThread()) {
                cleanup.run();
            } else {
                SwingUtilities.invokeLater(cleanup);
            }
        }
    }
}
