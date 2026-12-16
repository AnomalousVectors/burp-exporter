package ai.anomalousvectors.tools.burp.utils.concurrent;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Verifies bounded INFO summaries and lossless DEBUG detail for snapshot flush-slot waits. */
class SnapshotFlushWaitLogTest {
    private final AtomicLong now = new AtomicLong(1_000L);
    private final List<String> summaries = new ArrayList<>();
    private final List<String> details = new ArrayList<>();

    @Test
    void fastWaitsAndEmptyCompletionRemainSilent() {
        var log = newLog("traffic");
        log.record(0L, 1, 1);
        log.record(999L, 1, 1);
        log.finish();
        assertThat(summaries).isEmpty();
        assertThat(details).isEmpty();
    }

    @Test
    void firstSlowWaitIsImmediateAndSingleEventCompletionDoesNotDuplicateIt() {
        var log = newLog("traffic");
        log.record(1_000L, 2, 3);
        log.finish();
        assertThat(summaries).singleElement().asString().contains(
                "slowWaits=1", "[OpenSearch] index=traffic scope=pass", "totalWaitMs=1000",
                "minWaitMs=1000", "maxWaitMs=1000", "inFlightBeforeWait=2", "maxInFlightFlushes=3");
        assertThat(details).singleElement().asString().contains(
                "Snapshot flush slot wait: index=traffic waitedMs=1000");
    }

    @Test
    void varyingWaitsPreserveEveryDetailAndFinalCountsWithinTheThrottleWindow() {
        var log = newLog("findings");
        log.record(1_200L, 1, 1);
        log.record(3_500L, 2, 2);
        log.record(1_000L, 1, 3);
        assertThat(summaries).hasSize(1);
        assertThat(details).hasSize(3);
        log.finish();
        log.finish();
        assertThat(summaries).hasSize(2);
        assertThat(summaries.getLast()).contains("slowWaits=3", "index=findings", "totalWaitMs=5700",
                "minWaitMs=1000", "maxWaitMs=3500", "latestWaitMs=1000", "summary=final");
    }

    @Test
    void intervalSummariesAreCumulativeAndCompletionRetainsTheRemainder() {
        var log = newLog("sitemap");
        log.record(1_000L, 1, 1);
        now.addAndGet(29_999L);
        log.record(2_000L, 1, 1);
        assertThat(summaries).hasSize(1);
        now.incrementAndGet();
        log.record(3_000L, 1, 1);
        assertThat(summaries).hasSize(2);
        assertThat(summaries.getLast()).contains("slowWaits=3", "totalWaitMs=6000");
        log.record(4_000L, 1, 1);
        log.finish();
        assertThat(summaries).hasSize(3);
        assertThat(summaries.getLast()).contains("slowWaits=4", "totalWaitMs=10000", "maxWaitMs=4000");
        assertThat(details).hasSize(4);
    }

    @Test
    void laterPassesAndOtherIndexesHaveIndependentCountsAndImmediateFirstNotices() {
        var first = newLog("traffic");
        first.record(1_000L, 1, 1);
        first.record(2_000L, 1, 1);
        first.finish();
        newLog("traffic").record(3_000L, 1, 1);
        newLog("sitemap").record(4_000L, 1, 1);
        assertThat(summaries).hasSize(4);
        assertThat(summaries.get(2)).contains("index=traffic", "slowWaits=1", "totalWaitMs=3000");
        assertThat(summaries.get(3)).contains("index=sitemap", "slowWaits=1", "totalWaitMs=4000");
    }

    @Test
    void priorSmokeEventVolumeKeepsExactCountsWithoutAnInfoLineForEveryWait() {
        var log = newLog("traffic");
        long expectedTotalMs = 0L;
        for (int i = 0; i < 1_181; i++) {
            long waitedMs = 1_000L + i;
            expectedTotalMs += waitedMs;
            log.record(waitedMs, 1, 1);
        }
        log.finish();
        assertThat(summaries).hasSize(2);
        assertThat(summaries.getLast()).contains("slowWaits=1181", "totalWaitMs=" + expectedTotalMs,
                "minWaitMs=1000", "maxWaitMs=2180");
        assertThat(details).hasSize(1_181);
    }

    @ParameterizedTest
    @ValueSource(strings = {"[OpenSearch]", "[Elasticsearch]", "[Amazon OpenSearch]"})
    void destinationIdentityIsRetainedInBothSummaryAndDetail(String prefix) {
        var log = new SnapshotFlushWaitLog(prefix, "traffic", now::get, summaries::add, details::add);
        log.record(1_000L, 1, 1);
        assertThat(summaries).singleElement().asString().contains(prefix, "index=traffic");
        assertThat(details).singleElement().asString().startsWith(prefix);
    }

    private SnapshotFlushWaitLog newLog(String index) {
        return new SnapshotFlushWaitLog("[OpenSearch]", index, now::get, summaries::add, details::add);
    }
}
