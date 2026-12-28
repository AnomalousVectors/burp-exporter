package ai.anomalousvectors.tools.burp.sinks;

import static ai.anomalousvectors.tools.burp.testutils.SnapshotExportEngineTestSupport.preparedTrafficDoc;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotMemoryBudget;

/** Exercises shared background admission with tiny documents and large estimates, not load. */
@Timeout(15)
class PreparedSnapshotBatchTest {
    private final PeriodicExportSeenKeys keys = new PeriodicExportSeenKeys();

    @AfterEach
    void released() {
        assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
    }

    @Test
    void flushesPartialBatchBeforeWaitingForAnExclusiveNextItem() throws Exception {
        List<Integer> sent = new ArrayList<>();
        try (var batch = new PreparedSnapshotBatch(100, keys, () -> true, docs -> {
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isPositive();
            docs.forEach(doc -> sent.add(((Number) doc.document().get("sequence")).intValue()));
        })) {
            batch.prepare(1L, () -> "one", () -> preparedTrafficDoc("tool-burp-traffic", 1, 100L));
            batch.prepare(Long.MAX_VALUE, () -> "two", () -> preparedTrafficDoc("tool-burp-traffic", 2, 100L));
            assertThat(sent).containsExactly(1);
            assertThat(keys.isNew("one")).isFalse();
            assertThat(keys.isNew("two")).isTrue();
            batch.flush();
        }
        assertThat(sent).containsExactly(1, 2);
    }

    @Test
    void exclusiveEvidenceRechecksTheIdentityAfterFlushingAndSkipsTheNewlyClaimedKey() throws Exception {
        List<Integer> sent = new ArrayList<>();
        AtomicInteger reads = new AtomicInteger();
        try (var batch = new PreparedSnapshotBatch(10, keys, () -> true, docs -> {
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isOne();
            sent.add(docs.size());
        })) {
            batch.prepare(1L, () -> "first", () -> preparedTrafficDoc("tool-burp-traffic", 1, 100L));
            assertThat(batch.prepare(1L, () -> reads.incrementAndGet() == 1 ? "temporary" : "first",
                    value -> value, value -> Long.MAX_VALUE, value -> {
                        throw new AssertionError("identity now matches the handed-off row");
                    })).isFalse();
            assertThat(reads.get()).isEqualTo(2);
            assertThat(sent).containsExactly(1);
            assertThat(keys.isNew("temporary")).isTrue();
            assertThat(keys.isNew("first")).isFalse();
        }
    }

    @Test
    void exclusiveEvidenceWaitReleasesKeyCapacityAndRetirementLeavesTheRowUnclaimed() throws Exception {
        AtomicBoolean active = new AtomicBoolean(true);
        CountDownLatch waiting = new CountDownLatch(1);
        AtomicBoolean estimated = new AtomicBoolean();
        try (var worker = Executors.newSingleThreadExecutor();
                var held = SnapshotMemoryBudget.shared().acquire(1L, () -> true)) {
            assertThat(held).isNotNull();
            var result = worker.submit(() -> {
                try (var batch = new PreparedSnapshotBatch(10, keys, () -> {
                    if (estimated.get() && ExportStats.getSnapshotBuildAheadReservedPermits() == 1) waiting.countDown();
                    return active.get();
                }, docs -> { throw new AssertionError("retired sender"); })) {
                    return batch.prepare(1L, () -> "new", value -> value, value -> {
                        estimated.set(true);
                        return Long.MAX_VALUE;
                    }, value -> { throw new AssertionError("exclusive capacity unavailable"); });
                }
            });
            assertThat(waiting.await(2, TimeUnit.SECONDS)).isTrue();
            active.set(false);
            assertThat(result.get(2, TimeUnit.SECONDS)).isFalse();
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isOne();
            assertThat(keys.isNew("new")).isTrue();
        }
    }

    @Test
    void competingOwnerPreventsPreparationAndCancellationDoesNotStealItsReservation() throws Exception {
        AtomicBoolean active = new AtomicBoolean(true);
        AtomicInteger builds = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1);
        try (var held = SnapshotMemoryBudget.shared().acquire(Long.MAX_VALUE, () -> true);
                var worker = Executors.newSingleThreadExecutor()) {
            var pending = worker.submit(() -> {
                try (var batch = new PreparedSnapshotBatch(10, keys, () -> {
                    entered.countDown();
                    return active.get();
                }, docs -> { throw new AssertionError("Cancelled batch must not send"); })) {
                    return batch.prepare(1L, () -> "one", () -> {
                        builds.incrementAndGet();
                        return preparedTrafficDoc("tool-burp-traffic", 1, 100L);
                    });
                }
            });
            assertThat(entered.await(2, TimeUnit.SECONDS)).isTrue();
            assertThat(builds.get()).isZero();
            active.set(false);
            assertThat(pending.get(2, TimeUnit.SECONDS)).isFalse();
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isEqualTo(1_024);
            assertThat(held).isNotNull();
        }
    }

    @Test
    void unchangedPreparationAndBothFailureStagesReleaseTheirOwnership() throws Exception {
        try (var batch = new PreparedSnapshotBatch(10, keys, () -> true, docs -> {
            assertThat(keys.isNew("one")).isFalse();
            throw new IllegalStateException("delivery fixture");
        })) {
            assertThat(batch.prepare(1L, () -> "one", () -> null)).isFalse();
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
            assertThat(batch.prepare(1L, () -> "one", () -> {
                throw new IllegalStateException("preparation fixture");
            })).isFalse();
            assertThat(keys.isNew("one")).isTrue();
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
            batch.prepare(1L, () -> "one", () -> preparedTrafficDoc("tool-burp-traffic", 1, 100L));
            assertThatThrownBy(batch::flush).isInstanceOf(IllegalStateException.class);
            assertThat(keys.isNew("one")).isFalse();
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
        }
    }

    @Test
    void cancellationEscapesWithoutFlushingEarlierRows() {
        assertThatThrownBy(() -> {
            try (var batch = new PreparedSnapshotBatch(10, keys, () -> true, docs -> {
                throw new AssertionError("cancelled poll");
            })) {
                batch.prepare(1L, () -> "one", () -> preparedTrafficDoc("tool-burp-traffic", 1, 100L));
                batch.prepare(1L, () -> "two", () -> { throw new CancellationException(); });
            }
        }).isInstanceOf(CancellationException.class);
        assertThat(keys.trackedCount()).isZero();
    }

    @Test
    void cancelledEvidenceEstimateCannotForceAnEarlyFlush() {
        assertThatThrownBy(() -> {
            try (var batch = new PreparedSnapshotBatch(10, keys, () -> true, docs -> {
                throw new AssertionError("cancelled poll");
            })) {
                batch.prepare(1L, () -> "one", () -> preparedTrafficDoc("tool-burp-traffic", 1, 100L));
                batch.prepare(1L, () -> "two", value -> value, value -> { throw new CancellationException(); },
                        value -> { throw new AssertionError("cancelled preparation"); });
            }
        }).isInstanceOf(CancellationException.class);
        assertThat(keys.trackedCount()).isZero();
    }

    @Test
    void senderFailureDuringAutomaticFlushEscapesWithClaimIntact() {
        try (var batch = new PreparedSnapshotBatch(1, keys, () -> true, docs -> {
            throw new IllegalStateException("automatic delivery");
        })) {
            assertThatThrownBy(() -> batch.prepare(1L, () -> "one",
                    () -> preparedTrafficDoc("tool-burp-traffic", 1, 100L)))
                    .isInstanceOf(IllegalStateException.class).hasMessage("automatic delivery");
            assertThat(keys.isNew("one")).isFalse();
        }
    }

    @Test
    void underestimatedPreparationIsReconciledAndCloseDoesNotSend() throws Exception {
        AtomicInteger sent = new AtomicInteger();
        try (var batch = new PreparedSnapshotBatch(10, keys, () -> true, docs -> sent.addAndGet(docs.size()))) {
            batch.prepare(1L, () -> "one", () -> preparedTrafficDoc("tool-burp-traffic", 1, 100_000L));
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isEqualTo(4);
        }
        assertThat(sent.get()).isZero();
        assertThat(keys.isNew("one")).isTrue();
    }

    @Test
    void onlyHandedOffKeysSurviveCancellationAndDuplicatesNeverReachPreparation() throws Exception {
        AtomicBoolean active = new AtomicBoolean(true);
        List<Integer> sent = new ArrayList<>();
        try (var batch = new PreparedSnapshotBatch(2, keys, active::get,
                docs -> docs.forEach(doc -> sent.add(((Number) doc.document().get("sequence")).intValue())))) {
            batch.prepare(1L, () -> "b", () -> preparedTrafficDoc("tool-burp-traffic", 1, 100L));
            assertThat(batch.prepare(1L, () -> "b", () -> {
                throw new AssertionError("pending duplicate");
            })).isFalse();
            assertThat(keys.trackedCount()).isZero();
            batch.prepare(1L, () -> "a", () -> preparedTrafficDoc("tool-burp-traffic", 2, 100L));
            assertThat(batch.prepare(1L, () -> "b", () -> {
                throw new AssertionError("already sent");
            })).isFalse();
            batch.prepare(1L, () -> "c", () -> preparedTrafficDoc("tool-burp-traffic", 3, 100L));
            active.set(false);
            batch.flush();
        }
        assertThat(sent).containsExactly(1, 2);
        assertThat(keys.trackedCount()).isEqualTo(2);
        assertThat(keys.isNew("c")).isTrue();
    }
}
