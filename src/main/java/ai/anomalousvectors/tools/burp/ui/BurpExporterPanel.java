package ai.anomalousvectors.tools.burp.ui;

import java.awt.BorderLayout;
import java.io.Serial;

import javax.swing.JPanel;
import javax.swing.JTabbedPane;

import ai.anomalousvectors.tools.burp.ui.primitives.ScrollPanes;
import ai.anomalousvectors.tools.burp.ui.text.ExporterTooltips;

/**
 * Top-level tabbed UI for the Burp Exporter extension.
 * <p>
 * Hosts the Config, Log, Stats, and About panels in a single {@link JTabbedPane}.</p>
 */
public final class BurpExporterPanel extends JPanel {

    @Serial
    private static final long serialVersionUID = 1L;

    private final ConfigPanel configPanel;
    private final StatsPanel statsPanel;
    /** One clipboard delivery lane is shared across views and retired on unload. */
    private final transient ClipboardCopy clipboard = new ClipboardCopy();
    /** Live tooltip ownership is disposed on unload and is not serialized. */
    private final transient ExporterTooltips tooltips;

    /**
     * Constructs the top-level tab container for the extension.
     * <p>
     * Caller must invoke on the EDT. Mounts all major panels inside a {@link JTabbedPane} wrapped
     * with scroll panes and installs exporter-owned help without changing host tooltip policy.</p>
     */
    public BurpExporterPanel() {
        super(new BorderLayout());

        JTabbedPane tabbedPane = new JTabbedPane();

        configPanel = new ConfigPanel();
        statsPanel = StatsPanel.withClipboard(clipboard);

        tabbedPane.addTab("Config", ScrollPanes.wrap(configPanel));
        tabbedPane.addTab("Log",    ScrollPanes.wrap(LogPanel.withClipboard(clipboard)));
        tabbedPane.addTab("Stats",  ScrollPanes.wrap(statsPanel));
        tabbedPane.addTab("About",  ScrollPanes.wrap(new AboutPanel()));

        add(tabbedPane, BorderLayout.CENTER);
        tooltips = new ExporterTooltips(this);
    }

    /**
     * Closes extension-owned UI callbacks before Burp removes the suite tab.
     *
     * <p>Safe to invoke from Burp's unload thread. Controllers fence later callbacks immediately;
     * tooltip listeners and popups are disposed on the EDT.</p>
     */
    public void closeForUnload() {
        clipboard.close();
        statsPanel.closeForUnload();
        tooltips.close();
        configPanel.closeForUnload();
    }

}
