package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.call;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.get;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.set;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.allText;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.newPanel;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.onEdt;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.resetPanelState;
import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDateTime;
import java.util.List;

import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.ui.log.LogStore;

/** Verifies logical event boundaries across multi-line compaction, trimming and rebuilds. */
class LogPanelMultilineHeadlessTest {

    @Test
    void consecutiveMultilineDuplicates_replaceTheWholeEventAndPreserveCounts() {
        LogPanel panel = panelWithCapacity(3);
        onEdt(() -> {
            panel.onLog("INFO", "previous event");
            for (int i = 0; i < 4; i++) panel.onLog("WARN", "response header\n\nbody\n");
        });

        String text = allText(panel);
        assertThat(text).contains("previous event").contains("(x4)");
        assertThat(text.indexOf("response header")).isEqualTo(text.lastIndexOf("response header"));
        assertThat(text.indexOf("body")).isEqualTo(text.lastIndexOf("body"));
        assertCanonical(panel);
    }

    @Test
    void trimmingMixedEvents_removesAllPhysicalLinesOfTheDiscardedEvent() {
        LogPanel panel = panelWithCapacity(2);
        onEdt(() -> {
            panel.onLog("INFO", "discarded\nold continuation\n");
            panel.onLog("WARN", "retained single");
            panel.onLog("ERROR", "retained header\nretained body");
        });

        assertThat(allText(panel)).doesNotContain("discarded", "old continuation")
                .contains("retained single", "retained header", "retained body");
        assertCanonical(panel);
        onEdt(() -> panel.onLog("ERROR", "retained header\nretained body"));
        assertThat(allText(panel)).contains("(x2)");
        assertCanonical(panel);
    }

    @Test
    void filteredSeparators_doNotBreakVisibleAggregationOrItsRepeatCount() {
        LogPanel panel = panelWithCapacity(4);
        onEdt(() -> {
            panel.onLog("INFO", "same\nvisible continuation");
            panel.onLog("DEBUG", "hidden separator");
            panel.onLog("INFO", "same\nvisible continuation");
            panel.onLog("INFO", "same\nvisible continuation");
        });

        assertThat(allText(panel)).doesNotContain("hidden separator").contains("(x3)");
        assertCanonical(panel);
    }

    @Test
    void hiddenIngestionAndClear_rebuildOnlyCurrentCompleteEvents() {
        LogPanel panel = panelWithCapacity(2);
        onEdt(() -> {
            set(panel, "viewActive", false);
            panel.onLog("INFO", "discarded\nold body");
            panel.onLog("INFO", "retained\nnew body");
            panel.onLog("WARN", "latest\nlast body");
            set(panel, "viewActive", true);
            call(panel, "rebuildView");
        });
        assertThat(allText(panel)).doesNotContain("discarded", "old body").contains("retained", "latest");
        assertCanonical(panel);
        onEdt(() -> LogPanelTestHarness.button(panel, "log.clear").doClick());
        onEdt(() -> {
            panel.onLog("INFO", "fresh\nnew event");
            panel.onLog("INFO", "fresh\nnew event");
        });
        assertThat(allText(panel)).doesNotContain("retained", "latest").contains("fresh", "(x2)");
        assertCanonical(panel);
    }

    @Test
    void repeatTimestamp_matchesTheCanonicalLatestOccurrenceAfterRebuild() {
        LogStore store = new LogStore(2, (level, text) -> true);
        LocalDateTime first = LocalDateTime.of(2026, 1, 1, 0, 0);
        store.ingest(LogStore.Level.WARN, "same\nbody", first);
        LogStore.Decision repeated = store.ingest(LogStore.Level.WARN, "same\nbody", first.plusSeconds(4));
        List<LogStore.Aggregate> canonical = store.buildVisibleAggregated();
        assertThat(canonical.getFirst().ts()).isEqualTo(repeated.entry().ts);
        assertThat(canonical.getFirst().count()).isEqualTo(2);
    }

    private static LogPanel panelWithCapacity(int capacity) {
        LogPanel panel = newPanel();
        resetPanelState(panel);
        onEdt(() -> set(panel, "store", new LogStore(capacity,
                (level, message) -> level.ordinal() >= LogStore.Level.INFO.ordinal())));
        return panel;
    }

    private static void assertCanonical(LogPanel panel) {
        String incremental = allText(panel);
        onEdt(() -> {
            assertThat(get(panel, "renderedAggregates"))
                    .isEqualTo(LogStore.class.cast(get(panel, "store")).buildVisibleAggregated());
            call(panel, "rebuildView");
        });
        assertThat(allText(panel)).isEqualTo(incremental);
    }
}
