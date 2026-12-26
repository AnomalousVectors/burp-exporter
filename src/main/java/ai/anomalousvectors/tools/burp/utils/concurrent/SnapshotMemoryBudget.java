package ai.anomalousvectors.tools.burp.utils.concurrent;

import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;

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
        return acquire(estimatedBytes, active, SnapshotExportEngine::maxBuildAheadBytes);
    }

    /**
     * Waits for capacity under a live admission envelope within the shared memory owner.
     *
     * <p>An item larger than the tighter envelope is admitted alone, retaining its full estimate.
     * Existing reservations are never shrunk when the envelope decreases. The process-wide
     * capacity and prepared-size reconciliation still apply. Never call on a callback or EDT.</p>
     *
     * @param estimatedBytes estimated retained bytes
     * @param active admission predicate, including originating-owner and optional time checks
     * @param admissionBytes live positive byte envelope, capped by the process-wide capacity
     * @return caller-owned reservation, or {@code null} when admission is no longer eligible
     * @throws InterruptedException if the waiting thread is interrupted
     */
    public synchronized Reservation acquire(
            long estimatedBytes, BooleanSupplier active, LongSupplier admissionBytes) throws InterruptedException {
        while (active.getAsBoolean()) {
            Reservation reservation = tryAcquire(estimatedBytes, active, admissionBytes.getAsLong());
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
        return tryAcquire(estimatedBytes, active, SnapshotExportEngine.maxBuildAheadBytes());
    }

    synchronized Reservation tryAcquire(long estimatedBytes, BooleanSupplier active, LongSupplier admissionBytes) {
        return active.getAsBoolean() ? tryAcquire(estimatedBytes, active, admissionBytes.getAsLong()) : null;
    }

    private Reservation tryAcquire(long estimatedBytes, BooleanSupplier active, long admissionBytes) {
        int permits = SnapshotExportEngine.buildAheadReservationPermits(estimatedBytes);
        if (!active.getAsBoolean() || !fits(permits, admissionBytes)) return null;
        held += permits;
        ExportStats.reserveSnapshotBuildAhead(permits, SnapshotExportEngine.buildAheadReservationBytes(permits));
        return new Reservation(permits);
    }

    private boolean fits(int permits, long admissionBytes) {
        if (held + permits > SnapshotExportEngine.maxBuildAheadPermits()) return false;
        return held == 0 || held + permits <= SnapshotExportEngine.buildAheadReservationPermits(admissionBytes);
    }

    /**
     * Checks the assembly thread's unsent reservations against the current envelope. If any
     * other builder or delivery owns capacity, it may still make progress without a flush.
     */
    synchronized boolean requiresFlush(List<Reservation> chunk, long waitingBytes, long admissionBytes) {
        if (fits(SnapshotExportEngine.buildAheadReservationPermits(waitingBytes), admissionBytes)) return false;
        int owned = 0;
        for (Reservation reservation : chunk) {
            if (!reservation.closed) owned += reservation.permits;
        }
        return owned == held;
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
