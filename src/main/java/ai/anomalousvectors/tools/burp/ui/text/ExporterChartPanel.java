package ai.anomalousvectors.tools.burp.ui.text;

import java.awt.event.MouseEvent;
import java.io.Serial;

import org.jfree.chart.ChartPanel;
import org.jfree.chart.JFreeChart;

/**
 * Retains chart interaction and entity help without JFreeChart's shared tooltip timing writes.
 *
 * <p>Caller must construct and mutate on the EDT and include this panel in an
 * {@link ExporterTooltips} tree. Entity tooltip lookup remains in {@link ChartPanel}; the owning
 * controller handles popup timing and lifetime. No live popup state is serialized.</p>
 */
public final class ExporterChartPanel extends ChartPanel {
    @Serial private static final long serialVersionUID = 1L;

    /**
     * Creates a chart panel whose tooltip events belong to the exporter controller.
     *
     * @param chart chart to display; may be {@code null}
     */
    public ExporterChartPanel(JFreeChart chart) {
        super(chart);
        setDisplayToolTips(false);
    }

    /**
     * Leaves host tooltip timing unchanged when the pointer enters the chart.
     *
     * <p>The superclass implementation only swaps shared tooltip delays; the exporter controller
     * already receives hover events and supplies chart help.</p>
     *
     * @param event chart entry event
     */
    @Override
    public void mouseEntered(MouseEvent event) {
        // Do not invoke ChartPanel's process-wide tooltip timing override.
    }

    /**
     * Leaves host tooltip timing unchanged when the pointer exits the chart.
     *
     * @param event chart exit event
     */
    @Override
    public void mouseExited(MouseEvent event) {
        // There is no shared timing state to restore.
    }
}
