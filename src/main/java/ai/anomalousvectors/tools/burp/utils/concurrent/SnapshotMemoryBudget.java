package ai.anomalousvectors.tools.burp.utils.concurrent;

import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

import ai.anomalousvectors.tools.burp.utils.ExportStats;

/**
 * Shared estimated-memory admission from snapshot construction through delivery.
 *
 * <p>Reservations are quantized, not heap measurements. Completed builds may reconcile above
 * the admission envelope; new builds then wait until capacity returns. An oversized estimate
 * reserves the entire envelope, while its full document remains eligible for Files output.</p>
 */
public final class SnapshotMemoryBudget {
    private static final SnapshotMemoryBudget SHARED = new SnapshotMemoryBudget();
    private int held;

    SnapshotMemoryBudget() {}

    /** Returns the single admission owner shared by startup and background preparation. */
    public static SnapshotMemoryBudget shared() {
        return SHARED;
    }

    /**
     * Waits cooperatively for estimated construction capacity; never call on a callback or EDT.
     *
     * @param estimatedBytes estimated retained bytes; oversized items reserve the whole envelope
     * @param active current originating-owner predicate, checked before admission and during waits
     * @return caller-owned reservation, or {@code null} when the owner retires
     * @throws InterruptedException if the waiting thread is interrupted
     */
    public synchronized Reservation acquire(long estimatedBytes, BooleanSupplier active) throws InterruptedException {
        while (active.getAsBoolean()) {
            Reservation reservation = tryAcquire(estimatedBytes, active);
            if (reservation != null) return reservation;
            TimeUnit.MILLISECONDS.timedWait(this, 100L);
        }
        return null;
    }

    /**
     * Attempts admission without waiting, allowing an observer to retry on a later turn.
     *
     * @param estimatedBytes estimated retained bytes
     * @param active originating-owner predicate
     * @return caller-owned reservation, or {@code null} when busy or retired
     */
    public synchronized Reservation tryAcquire(long estimatedBytes, BooleanSupplier active) {
        int permits = SnapshotExportEngine.buildAheadReservationPermits(estimatedBytes);
        if (!active.getAsBoolean() || held + permits > SnapshotExportEngine.maxBuildAheadPermits()) return null;
        held += permits;
        ExportStats.reserveSnapshotBuildAhead(permits, SnapshotExportEngine.buildAheadReservationBytes(permits));
        return new Reservation(permits);
    }

    /** Thread-safe, idempotently released ownership of estimated preparation memory. */
    public final class Reservation implements AutoCloseable {
        private int permits;
        private boolean closed;
        private long additionalBytes;

        private Reservation(int permits) {
            this.permits = permits;
        }

        /**
         * Reconciles retained bytes without waiting or reducing the original estimate.
         *
         * <p>Underestimated concurrent builds must not wait for each other's held permits.</p>
         *
         * @param bytes estimated prepared tree plus serialized representation bytes
         */
        public void accountPreparedBytes(long bytes) {
            synchronized (SnapshotMemoryBudget.this) {
                if (closed) return;
                int required = SnapshotExportEngine.buildAheadReservationPermits(bytes);
                int extra = Math.max(0, required - permits);
                held += extra;
                permits += extra;
                ExportStats.reserveSnapshotBuildAhead(
                        extra, SnapshotExportEngine.buildAheadReservationBytes(extra));
            }
        }

        /**
         * Accumulates representation estimates before each additional owned allocation.
         *
         * @param bytes nonnegative additional retained bytes; negative values are ignored
         */
        public void accountAdditionalBytes(long bytes) {
            synchronized (SnapshotMemoryBudget.this) {
                long positive = Math.max(0L, bytes);
                additionalBytes = positive > Long.MAX_VALUE - additionalBytes
                        ? Long.MAX_VALUE : additionalBytes + positive;
                accountPreparedBytes(additionalBytes);
            }
        }

        /** Releases this reservation once; repeated calls after cancellation are harmless. */
        @Override
        public void close() {
            synchronized (SnapshotMemoryBudget.this) {
                if (closed) return;
                closed = true;
                held -= permits;
                ExportStats.releaseSnapshotBuildAhead(
                        permits, SnapshotExportEngine.buildAheadReservationBytes(permits));
                SnapshotMemoryBudget.this.notifyAll();
            }
        }
    }
}
