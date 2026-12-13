package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.call;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.set;
import static org.assertj.core.api.Assertions.assertThat;

import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Font;
import java.beans.PropertyChangeListener;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.UIManager;
import javax.swing.plaf.ColorUIResource;
import javax.swing.plaf.FontUIResource;
import javax.swing.plaf.metal.MetalLookAndFeel;

import org.jfree.chart.JFreeChart;
import org.jfree.chart.renderer.xy.XYLineAndShapeRenderer;
import org.jfree.chart.title.LegendTitle;
import org.jfree.data.time.Millisecond;
import org.jfree.data.time.TimeSeries;
import org.jfree.data.time.TimeSeriesCollection;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Exercises owned Stats appearance changes without replacing telemetry or host defaults. */
@ResourceLock("swing-ui-defaults")
class StatsPanelAppearanceTest {
    private static final List<String> CHARTS = List.of(
            "docsChart", "kibChart", "fileDocsChart", "fileKibChart", "memoryChart");
    private static final List<String> KEYS = List.of("Panel.background", "Table.background",
            "Table.alternateRowColor", "Label.foreground", "Separator.foreground", "Table.font");
    private static final Palette DARK = new Palette(new Color(28, 38, 58), new Color(38, 48, 68),
            new Color(48, 58, 78), new Color(215, 225, 235), new Color(88, 108, 128), 13);
    private static final Palette LIGHT = new Palette(new Color(245, 238, 218), new Color(255, 248, 228),
            new Color(235, 228, 208), new Color(45, 35, 25), new Color(155, 145, 125), 19);
    private final Map<String, Object> previousOverrides = new HashMap<>();
    private final ConfigState.State previousState = RuntimeConfig.getState();
    private final boolean previousRunning = RuntimeConfig.isExportRunning();
    private final javax.swing.LookAndFeel previousLookAndFeel = UIManager.getLookAndFeel();
    private StatsPanel panel;

    @BeforeEach
    void prepare() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            for (String key : KEYS) {
                Object effective = UIManager.get(key);
                previousOverrides.put(key, Objects.equals(effective, UIManager.getLookAndFeelDefaults().get(key))
                        ? null : effective);
            }
            RuntimeConfig.setExportRunning(false);
            DARK.install();
            panel = new StatsPanel();
        });
    }

    @AfterEach
    void restore() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            panel.closeForUnload();
            if (panel.isDisplayable()) panel.removeNotify();
            try {
                UIManager.setLookAndFeel(previousLookAndFeel);
            } catch (javax.swing.UnsupportedLookAndFeelException failure) {
                throw new IllegalStateException(failure);
            }
            previousOverrides.forEach(UIManager::put);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
        });
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2})
    void componentTreeRefreshKeepsChartsDataStylesRangesAndVisibility(int style) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            set(panel, "chartStyleIndex", style);
            call(panel, "applyChartStyles");
            List<Runnable> verify = new ArrayList<>();
            for (String name : CHARTS) {
                JFreeChart chart = get(panel, name, JFreeChart.class);
                var plot = chart.getXYPlot();
                chart.addLegend(new LegendTitle(plot));
                var dataset = (TimeSeriesCollection) plot.getDataset();
                if (dataset.getSeriesCount() == 0) dataset.addSeries(new TimeSeries("sample"));
                dataset.getSeries(0).addOrUpdate(new Millisecond(new Date(1_700_000_000_000L)), 7);
                var renderer = (XYLineAndShapeRenderer) plot.getRenderer();
                renderer.setSeriesVisible(0, false);
                var stroke = renderer.getSeriesStroke(0);
                var shape = renderer.getSeriesShape(0);
                var domain = plot.getDomainAxis().getRange();
                var range = plot.getRangeAxis().getRange();
                int items = dataset.getItemCount(0);
                verify.add(() -> {
                    assertThat(plot.getDataset()).isSameAs(dataset);
                    assertThat(dataset.getItemCount(0)).isEqualTo(items);
                    assertThat(plot.getRenderer()).isSameAs(renderer);
                    assertThat(renderer.getSeriesVisible(0)).isFalse();
                    assertThat(renderer.getSeriesStroke(0)).isEqualTo(stroke);
                    assertThat(renderer.getSeriesShape(0)).isSameAs(shape);
                    assertThat(plot.getDomainAxis().getRange()).isEqualTo(domain);
                    assertThat(plot.getRangeAxis().getRange()).isEqualTo(range);
                    assertThat(get(panel, "chartStyleIndex")).isEqualTo(style);
                });
            }
            for (Palette palette : List.of(LIGHT, DARK, LIGHT)) {
                palette.install();
                SwingUtilities.updateComponentTreeUI(panel);
                assertPalette(palette);
                for (Runnable verification : verify) {
                    verification.run();
                }
                assertPaletteDefaults(palette);
            }
        });
    }

    @Test
    void defaultsOnlyChangeIsAppliedBeforeIdleGateWithoutSamplingOrRebuildingTables() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            set(panel, "idleRefreshSkipCounter", 1L);
            JTable table = get(panel, "byIndexTable", JTable.class);
            Object model = table.getModel();
            long sampled = (Long) get(panel, "previousSampleAtMs");
            int[] events = {0};
            table.getModel().addTableModelListener(event -> events[0]++);
            LIGHT.install();
            call(panel, "timerTick");
            assertPalette(LIGHT);
            assertThat(table.getModel()).isSameAs(model);
            assertThat(events[0]).isZero();
            assertThat(get(panel, "previousSampleAtMs")).isEqualTo(sampled);
            int[] chartEvents = {0};
            get(panel, "docsChart", JFreeChart.class).addChangeListener(event -> chartEvents[0]++);
            call(panel, "refreshAppearance");
            assertThat(chartEvents[0]).isZero();
        });
    }

    @Test
    void explicitComponentPaletteAndFontsSurviveDefaultsChangesAndRefreshOnReattachment() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            JTable table = get(panel, "byIndexTable", JTable.class);
            panel.setBackground(LIGHT.background());
            table.setBackground(LIGHT.row());
            table.setForeground(LIGHT.text());
            table.setFont(new Font(Font.MONOSPACED, Font.BOLD, LIGHT.size()));
            panel.addNotify();
            try {
                JFreeChart chart = get(panel, "docsChart", JFreeChart.class);
                assertThat(chart.getBackgroundPaint()).isEqualTo(LIGHT.background());
                assertThat(chart.getXYPlot().getBackgroundPaint()).isEqualTo(LIGHT.row());
                assertThat(chart.getXYPlot().getRangeAxis().getLabelPaint()).isEqualTo(LIGHT.text());
                assertThat(chart.getXYPlot().getRangeAxis().getTickLabelFont())
                        .isEqualTo(table.getFont().deriveFont(Font.PLAIN));
            } finally {
                panel.removeNotify();
            }
            assertThat(get(panel, "refreshTimer", Timer.class).isRunning()).isFalse();
            panel.setBackground(DARK.background());
            panel.addNotify();
            try {
                assertThat(get(panel, "docsChart", JFreeChart.class).getBackgroundPaint()).isEqualTo(DARK.background());
            } finally {
                panel.removeNotify();
            }
        });
    }

    @Test
    void queuedDirectRestylingCoalescesAndDoesNotRunAfterRemoval() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            panel.addNotify();
            panel.setBackground(LIGHT.background());
            panel.setForeground(LIGHT.text());
            assertThat(get(panel, "appearanceRefreshQueued")).isEqualTo(true);
            panel.removeNotify();
        });
        SwingUtilities.invokeAndWait(() -> {
            assertThat(get(panel, "appearanceRefreshQueued")).isEqualTo(false);
            assertThat(get(panel, "docsChart", JFreeChart.class).getBackgroundPaint()).isEqualTo(DARK.background());
            assertThat(get(panel, "refreshTimer", Timer.class).isRunning()).isFalse();
        });
    }

    @Test
    void lookAndFeelReplacementAndNewPanelsUseCurrentPaletteWithoutGlobalListeners() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            List<PropertyChangeListener> managerListeners = nonBorderListeners(UIManager.getPropertyChangeListeners());
            List<PropertyChangeListener> defaultsListeners = nonBorderListeners(
                    UIManager.getDefaults().getPropertyChangeListeners());
            try {
                UIManager.setLookAndFeel(new MetalLookAndFeel());
            } catch (javax.swing.UnsupportedLookAndFeelException failure) {
                throw new IllegalStateException(failure);
            }
            LIGHT.install();
            SwingUtilities.updateComponentTreeUI(panel);
            assertPalette(LIGHT);
            assertThat(nonBorderListeners(UIManager.getPropertyChangeListeners()))
                    .containsExactlyInAnyOrderElementsOf(managerListeners);
            assertThat(nonBorderListeners(UIManager.getDefaults().getPropertyChangeListeners()))
                    .containsExactlyInAnyOrderElementsOf(defaultsListeners);
            StatsPanel newer = new StatsPanel();
            assertThat(get(newer, "memoryChart", JFreeChart.class).getBackgroundPaint()).isEqualTo(LIGHT.background());
            assertThat(nonBorderListeners(UIManager.getPropertyChangeListeners()))
                    .containsExactlyInAnyOrderElementsOf(managerListeners);
            assertThat(nonBorderListeners(UIManager.getDefaults().getPropertyChangeListeners()))
                    .containsExactlyInAnyOrderElementsOf(defaultsListeners);
            assertThat(get(newer, "refreshTimer", Timer.class).isRunning()).isFalse();
        });
    }

    @Test
    void attachedDirectRestylingCoalescesIntoOneChartNotification() throws Exception {
        int[] events = {0};
        SwingUtilities.invokeAndWait(() -> {
            panel.addNotify();
            get(panel, "docsChart", JFreeChart.class).addChangeListener(event -> events[0]++);
            JTable table = get(panel, "byIndexTable", JTable.class);
            panel.setBackground(LIGHT.background());
            table.setBackground(LIGHT.row());
            table.setForeground(LIGHT.text());
            table.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, LIGHT.size()));
            assertThat(get(panel, "appearanceRefreshQueued")).isEqualTo(true);
            assertThat(events[0]).isZero();
        });
        SwingUtilities.invokeAndWait(() -> {
            JFreeChart chart = get(panel, "docsChart", JFreeChart.class);
            assertThat(chart.getBackgroundPaint()).isEqualTo(LIGHT.background());
            assertThat(chart.getXYPlot().getBackgroundPaint()).isEqualTo(LIGHT.row());
            assertThat(chart.getXYPlot().getRangeAxis().getLabelPaint()).isEqualTo(LIGHT.text());
            assertThat(chart.getXYPlot().getRangeAxis().getTickLabelFont().getSize()).isEqualTo(LIGHT.size());
            assertThat(events[0]).isEqualTo(1);
            assertThat(get(panel, "appearanceRefreshQueued")).isEqualTo(false);
        });
    }

    private void assertPalette(Palette palette) {
        for (String name : CHARTS) {
            JFreeChart chart = get(panel, name, JFreeChart.class);
            assertThat(chart.getBackgroundPaint()).as(name).isEqualTo(palette.background());
            var plot = chart.getXYPlot();
            assertThat(plot.getBackgroundPaint()).isEqualTo(palette.row());
            assertThat(plot.getDomainGridlinePaint()).isEqualTo(palette.grid());
            assertThat(plot.getRangeGridlinePaint()).isEqualTo(palette.grid());
            Color series = (Color) ((XYLineAndShapeRenderer) plot.getRenderer()).getSeriesPaint(0);
            assertThat(new Color(series.getRed(), series.getGreen(), series.getBlue()))
                    .isEqualTo(palette == LIGHT ? new Color(46, 140, 54) : new Color(57, 255, 20));
            for (var axis : List.of(plot.getDomainAxis(), plot.getRangeAxis())) {
                assertThat(axis.getLabelPaint()).isEqualTo(palette.text());
                assertThat(axis.getTickLabelPaint()).isEqualTo(palette.text());
                assertThat(axis.getAxisLinePaint()).isEqualTo(palette.text());
                assertThat(axis.getTickLabelFont().getSize()).isEqualTo(palette.size());
            }
            if (chart.getTitle() != null) {
                assertThat(chart.getTitle().getPaint()).isEqualTo(palette.text());
                assertThat(chart.getTitle().getFont().getSize()).isEqualTo(palette.size());
            }
            if (chart.getLegend() != null) {
                assertThat(chart.getLegend().getBackgroundPaint()).isEqualTo(palette.background());
                assertThat(chart.getLegend().getItemPaint()).isEqualTo(palette.text());
                assertThat(chart.getLegend().getItemFont().getSize()).isEqualTo(palette.size());
            }
            chart.createBufferedImage(500, 180);
        }
        for (String name : List.of("sharedLegendPanel", "memoryLegendPanel")) {
            for (Component child : get(panel, name, JPanel.class).getComponents()) {
                assertThat(child.getFont().getSize()).isEqualTo(palette.size());
                if (child instanceof JLabel) assertThat(child.getForeground()).isEqualTo(palette.text());
            }
        }
        JPanel row = findRow(get(panel, "miscStatsCard", JPanel.class));
        assertThat(row.getBackground()).isIn(palette.row(), palette.alternate());
        JLabel key = (JLabel) ((BorderLayout) row.getLayout()).getLayoutComponent(BorderLayout.WEST);
        assertThat(key.getForeground()).isEqualTo(palette.text());
        assertThat(key.getFont().getSize()).isEqualTo(palette.size());
        assertThat(row.getMaximumSize().height).isEqualTo(row.getPreferredSize().height);
    }

    /** JDK titled-border callbacks are weak/cleaner-owned; GC can remove them during this test. */
    private static List<PropertyChangeListener> nonBorderListeners(PropertyChangeListener[] listeners) {
        return Arrays.stream(listeners)
                .filter(listener -> !listener.getClass().getName().startsWith("javax.swing.border.TitledBorder$"))
                .toList();
    }

    private static JPanel findRow(JPanel panel) {
        if (panel.getName() != null && panel.getName().startsWith("miscStats.row.")) return panel;
        for (Component child : panel.getComponents()) {
            if (child instanceof JPanel nested) {
                JPanel row = findRow(nested);
                if (row != null) return row;
            }
        }
        return null;
    }

    private static void assertPaletteDefaults(Palette palette) {
        assertThat(UIManager.getColor("Panel.background")).isEqualTo(palette.background());
        assertThat(UIManager.getColor("Label.foreground")).isEqualTo(palette.text());
        assertThat(UIManager.getFont("Table.font").getSize()).isEqualTo(palette.size());
    }

    private record Palette(Color background, Color row, Color alternate, Color text, Color grid, int size) {
        private void install() {
            UIManager.getDefaults().putDefaults(new Object[] {
                    "Panel.background", new ColorUIResource(background),
                    "Table.background", new ColorUIResource(row),
                    "Table.alternateRowColor", new ColorUIResource(alternate),
                    "Label.foreground", new ColorUIResource(text),
                    "Separator.foreground", new ColorUIResource(grid),
                    "Table.font", new FontUIResource(Font.SANS_SERIF, Font.PLAIN, size)
            });
        }
    }
}
