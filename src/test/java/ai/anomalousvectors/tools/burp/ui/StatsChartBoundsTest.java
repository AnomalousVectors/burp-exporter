package ai.anomalousvectors.tools.burp.ui;

import java.util.Date;

import org.jfree.data.time.Millisecond;
import org.jfree.data.time.TimeSeries;
import org.jfree.data.time.TimeSeriesCollection;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;

class StatsChartBoundsTest {

    private static final long BASE_MS = 1_700_000_000_000L;

    @Test
    void linearBounds_includeCrossingSegmentsButExcludeInvisibleOldPeaks() {
        TimeSeriesCollection dataset = dataset(new long[] { 0, 30, 60 }, new double[] { 400, 55, 0 });
        assertThat(maximum(dataset, 0, 40)).isEqualTo(400.0);
        assertThat(maximum(dataset, 20, 40)).isCloseTo(170.0, within(1e-8));
        assertThat(maximum(dataset, 35, 40)).isCloseTo(55.0 * 25.0 / 30.0, within(1e-8));
        assertThat(maximum(dataset, 90, 120)).isZero();
    }

    @Test
    void irregularGaps_keepTheMeasuredPeakAndClipToTheVisibleWindow() {
        TimeSeriesCollection dataset = dataset(new long[] { 0, 3, 300, 303 }, new double[] { 0, 10, 0, 0 });
        assertThat(maximum(dataset, 0, 303)).isEqualTo(10.0);
        assertThat(maximum(dataset, 0, 1)).isCloseTo(10.0 / 3.0, within(1e-8));
        assertThat(maximum(dataset, 290, 303)).isCloseTo(100.0 / 297.0, within(1e-8));
    }

    @Test
    void bounds_includeCrossingsEvenWithNoSampleInsideTheWindow() {
        TimeSeriesCollection dataset = dataset(new long[] { 0, 3, 300, 303 }, new double[] { 0, 10, 0, 0 });
        assertThat(maximum(dataset, 80, 120)).isCloseTo(2200.0 / 297.0, within(1e-8));
        assertThat(maximum(dataset, 80, 80)).isCloseTo(2200.0 / 297.0, within(1e-8));
    }

    @Test
    void bounds_handleZeroOneTwoAndConstantSamples() {
        assertThat(maximum(new TimeSeriesCollection(), 0, 30)).isZero();
        TimeSeriesCollection single = dataset(new long[] { 0 }, new double[] { 7 });
        assertThat(maximum(single, 0, 30)).isEqualTo(7.0);
        assertThat(maximum(single, 1, 30)).isZero();
        assertThat(maximum(dataset(new long[] { 0, 30 }, new double[] { 5, 10 }), 10, 20))
                .isCloseTo(25.0 / 3.0, within(1e-8));
        assertThat(maximum(dataset(new long[] { 0, 3, 300, 303 }, new double[] { 7, 7, 7, 7 }), 1, 302))
                .isEqualTo(7.0);
    }

    @Test
    void bounds_useTheLargestSeriesAndSkipMissingNonFiniteValues() {
        TimeSeriesCollection dataset = dataset(new long[] { 0, 30 }, new double[] { 2, 2 });
        TimeSeries larger = new TimeSeries("Other");
        larger.add(new Millisecond(new Date(BASE_MS)), 8.0);
        larger.add(new Millisecond(new Date(BASE_MS + 10_000L)), (Number) null);
        larger.add(new Millisecond(new Date(BASE_MS + 20_000L)), Double.NaN);
        larger.add(new Millisecond(new Date(BASE_MS + 25_000L)), Double.POSITIVE_INFINITY);
        larger.add(new Millisecond(new Date(BASE_MS + 30_000L)), 8.0);
        dataset.addSeries(larger);
        assertThat(maximum(dataset, 0, 30)).isEqualTo(8.0);
    }

    private static double maximum(TimeSeriesCollection dataset, long fromSeconds, long toSeconds) {
        return StatsChartBounds.maximum(
                dataset, BASE_MS + fromSeconds * 1000L, BASE_MS + toSeconds * 1000L);
    }

    private static TimeSeriesCollection dataset(long[] seconds, double[] values) {
        TimeSeries series = new TimeSeries("Traffic");
        for (int item = 0; item < seconds.length; item++) {
            series.add(new Millisecond(new Date(BASE_MS + seconds[item] * 1000L)), values[item]);
        }
        return new TimeSeriesCollection(series);
    }
}
