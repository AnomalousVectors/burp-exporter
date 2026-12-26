package ai.anomalousvectors.tools.burp.ui;

import java.awt.GradientPaint;
import java.awt.Graphics2D;
import java.awt.Paint;
import java.awt.geom.GeneralPath;
import java.awt.geom.Point2D;
import java.awt.geom.Rectangle2D;
import java.io.Serial;
import java.util.List;

import org.jfree.chart.axis.ValueAxis;
import org.jfree.chart.plot.XYPlot;
import org.jfree.chart.renderer.xy.XYItemRendererState;
import org.jfree.chart.renderer.xy.XYSplineRenderer;
import org.jfree.data.xy.XYDataset;

/** Draws the vertical Stats charts with a monotone cubic between each pair of visible samples. */
class StatsSplineRenderer extends XYSplineRenderer {
    @Serial private static final long serialVersionUID = 1L;

    StatsSplineRenderer(int precision) {
        super(precision, FillType.TO_LOWER_BOUND);
    }

    /**
     * Paints the gradient and line together on the last item of the series.
     *
     * <p>Caller must invoke on the EDT with the spline state supplied by JFreeChart. Each
     * segment stays between its endpoints even across long gaps in the sample times.</p>
     */
    @Override
    protected void drawPrimaryLineAsPath(XYItemRendererState state, Graphics2D graphics, XYPlot plot,
            XYDataset dataset, int pass, int series, int item, ValueAxis domain, ValueAxis range,
            Rectangle2D area) {
        if (item != dataset.getItemCount(series) - 1) return;
        XYSplineState spline = (XYSplineState) state;
        List<Point2D> points = spline.points;
        points.clear();
        StatsChartBounds.visibleSeries(dataset, series, domain.getLowerBound(), domain.getUpperBound(), points);
        if (points.size() < 2) return;
        for (Point2D point : points) {
            point.setLocation(domain.valueToJava2D(point.getX(), area, plot.getDomainAxisEdge()),
                    range.valueToJava2D(point.getY(), area, plot.getRangeAxisEdge()));
        }
        GeneralPath path = spline.seriesPath;
        path.reset();
        path.moveTo(points.getFirst().getX(), points.getFirst().getY());
        double leftSlope = slope(points.getFirst(), points.get(1));
        for (int i = 1; i < points.size(); i++) {
            Point2D left = points.get(i - 1);
            Point2D right = points.get(i);
            double current = slope(left, right);
            double rightSlope = i + 1 == points.size() ? current : tangent(current, slope(right, points.get(i + 1)));
            appendSegment(path, left, right, leftSlope, rightSlope);
            leftSlope = rightSlope;
        }

        GeneralPath fill = spline.fillArea;
        fill.reset();
        fill.append(path, false);
        fill.lineTo(points.getLast().getX(), area.getMaxY());
        fill.lineTo(points.getFirst().getX(), area.getMaxY());
        fill.closePath();
        Paint paint = getSeriesFillPaint(series);
        if (paint instanceof GradientPaint gradient && getGradientPaintTransformer() != null) {
            paint = getGradientPaintTransformer().transform(gradient, fill);
        }
        graphics.setPaint(paint);
        graphics.fill(fill);
        drawFirstPassShape(graphics, pass, series, item, path);
    }

    private static double slope(Point2D left, Point2D right) {
        double width = right.getX() - left.getX();
        return width > 0.0 ? (right.getY() - left.getY()) / width : 0.0;
    }

    /** Flattens extrema and limits the shared tangent to the gentler adjacent slope. */
    private static double tangent(double left, double right) {
        if (Math.signum(left) != Math.signum(right)) return 0.0;
        return Math.copySign(Math.min(Math.abs(left), Math.abs(right)), left);
    }

    /** Samples a cubic Hermite segment at the configured spline precision. */
    private void appendSegment(GeneralPath path, Point2D left, Point2D right, double startSlope, double endSlope) {
        double width = right.getX() - left.getX();
        double height = right.getY() - left.getY();
        for (int step = 1; step < getPrecision(); step++) {
            double t = (double) step / getPrecision();
            double y = left.getY() + height * t * t * (3.0 - 2.0 * t)
                    + width * t * (1.0 - t) * ((1.0 - t) * startSlope - t * endSlope);
            path.lineTo(left.getX() + width * t, y);
        }
        path.lineTo(right.getX(), right.getY());
    }
}
