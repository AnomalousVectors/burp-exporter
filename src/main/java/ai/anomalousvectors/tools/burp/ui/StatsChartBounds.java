package ai.anomalousvectors.tools.burp.ui;

import java.awt.geom.Point2D;
import java.util.List;

import org.jfree.data.xy.XYDataset;

/**
 * Computes the same visible sample range for every Stats chart style.
 *
 * <p>The time series must be ordered and stable during the EDT pass. Interpolate window
 * crossings before smoothing so an off-screen peak cannot change the scale or clip the line.</p>
 */
final class StatsChartBounds {

    private StatsChartBounds() {}

    /** Returns a non-negative maximum without allocating paths during axis refresh. */
    static double maximum(XYDataset dataset, long minMs, long maxMs) {
        double maximum = 0.0;
        for (int series = 0; series < dataset.getSeriesCount(); series++) {
            maximum = Math.max(maximum, visibleSeries(dataset, series, minMs, Math.max(minMs, maxMs), null));
        }
        return maximum;
    }

    /** Returns the visible maximum and optionally appends the points for the Smooth renderer. */
    static double visibleSeries(XYDataset dataset, int series, double from, double to, List<Point2D> points) {
        double maximum = 0.0;
        double previousX = Double.NaN;
        double previousY = Double.NaN;
        int count = dataset.getItemCount(series);
        for (int item = 0; item < count; item++) {
            double x = dataset.getXValue(series, item);
            double y = dataset.getYValue(series, item);
            if (!Double.isFinite(x) || !Double.isFinite(y)) continue;
            if (previousX < from && x > from) {
                double left = previousY + (y - previousY) * ((from - previousX) / (x - previousX));
                maximum = Math.max(maximum, left);
                if (points != null) points.add(new Point2D.Double(from, left));
            }
            if (x > to) {
                if (previousX < to && to > from) {
                    double right = previousY + (y - previousY) * ((to - previousX) / (x - previousX));
                    maximum = Math.max(maximum, right);
                    if (points != null) points.add(new Point2D.Double(to, right));
                }
                break;
            }
            if (x >= from) {
                maximum = Math.max(maximum, y);
                if (points != null) points.add(new Point2D.Double(x, y));
            }
            previousX = x;
            previousY = y;
        }
        return maximum;
    }
}
