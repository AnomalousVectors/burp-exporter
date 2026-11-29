package ai.anomalousvectors.tools.burp.sinks;

import static ai.anomalousvectors.tools.burp.testutils.SnapshotExportEngineTestSupport.preparedTrafficDoc;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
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
    @AfterEach
    void released() {
        assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
    }

    @Test
    void flushesPartialBatchBeforeWaitingForAnExclusiveNextItem() throws Exception {
        List<Integer> sent = new ArrayList<>();
        try (var batch = new PreparedSnapshotBatch(100, () -> true, docs -> {
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isPositive();
            docs.forEach(doc -> sent.add(((Number) doc.document().get("sequence")).intValue()));
        })) {
            batch.prepare(1L, () -> preparedTrafficDoc("tool-burp-traffic", 1, 100L));
            batch.prepare(Long.MAX_VALUE, () -> preparedTrafficDoc("tool-burp-traffic", 2, 100L));
            assertThat(sent).containsExactly(1);
            batch.flush();
        }
        assertThat(sent).containsExactly(1, 2);
    }

    @Test
    void competingOwnerPreventsPreparationAndCancellationDoesNotStealItsReservation() throws Exception {
        AtomicBoolean active = new AtomicBoolean(true);
        AtomicInteger builds = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1);
        try (var held = SnapshotMemoryBudget.shared().acquire(Long.MAX_VALUE, () -> true);
                var worker = Executors.newSingleThreadExecutor()) {
            var pending = worker.submit(() -> {
                try (var batch = new PreparedSnapshotBatch(10, () -> {
                    entered.countDown();
                    return active.get();
                }, docs -> { throw new AssertionError("Cancelled batch must not send"); })) {
                    return batch.prepare(1L, () -> {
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
        try (var batch = new PreparedSnapshotBatch(10, () -> true, docs -> {
            throw new IllegalStateException("delivery fixture");
        })) {
            assertThat(batch.prepare(1L, () -> null)).isFalse();
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
            assertThatThrownBy(() -> batch.prepare(1L, () -> {
                throw new IllegalStateException("preparation fixture");
            })).isInstanceOf(IllegalStateException.class);
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
            batch.prepare(1L, () -> preparedTrafficDoc("tool-burp-traffic", 1, 100L));
            assertThatThrownBy(batch::flush).isInstanceOf(IllegalStateException.class);
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
        }
    }

    @Test
    void underestimatedPreparationIsReconciledAndCloseDoesNotSend() throws Exception {
        AtomicInteger sent = new AtomicInteger();
        try (var batch = new PreparedSnapshotBatch(10, () -> true, docs -> sent.addAndGet(docs.size()))) {
            batch.prepare(1L, () -> preparedTrafficDoc("tool-burp-traffic", 1, 100_000L));
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isEqualTo(4);
        }
        assertThat(sent.get()).isZero();
    }
}
