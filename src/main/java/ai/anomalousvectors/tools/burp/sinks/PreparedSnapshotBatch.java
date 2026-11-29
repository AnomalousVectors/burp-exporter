package ai.anomalousvectors.tools.burp.sinks;

import java.util.ArrayList;
import java.util.List;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Supplier;

import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotMemoryBudget;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.search.BulkByteBudget;

/**
 * Owns background snapshot reservations through synchronous batch delivery.
 *
 * <p>One background thread owns each instance. Flush held documents before waiting for more
 * capacity, since an oversized next item could otherwise wait on its own partial batch.
 * Closing discards unsent work and releases reservations; it never initiates delivery.</p>
 */
final class PreparedSnapshotBatch implements AutoCloseable {
    private final BooleanSupplier active;
    private final Consumer<List<PreparedExportDocument>> sender;
    private final int target;
    private final List<PreparedExportDocument> documents = new ArrayList<>();
    private final List<SnapshotMemoryBudget.Reservation> reservations = new ArrayList<>();
    private long bytes;

    PreparedSnapshotBatch(int target, BooleanSupplier active, Consumer<List<PreparedExportDocument>> sender) {
        this.target = Math.max(1, target);
        this.active = active;
        this.sender = sender;
    }

    boolean prepare(long estimate, Supplier<PreparedExportDocument> preparer) throws InterruptedException {
        SnapshotMemoryBudget budget = SnapshotMemoryBudget.shared();
        SnapshotMemoryBudget.Reservation reservation = budget.tryAcquire(estimate, active);
        if (reservation == null) {
            flush();
            reservation = budget.acquire(estimate, active);
        }
        if (reservation == null) return false;
        boolean retained = false;
        try {
            if (!active.getAsBoolean()) return false;
            PreparedExportDocument document = preparer.get();
            if (document == null || !active.getAsBoolean()) return false;
            long preparedBytes = document.resolvedBulkBytes();
            reservation.accountPreparedBytes(preparedBytes > Long.MAX_VALUE / 2L
                    ? Long.MAX_VALUE : preparedBytes * 2L);
            documents.add(document);
            reservations.add(reservation);
            retained = true;
            bytes += preparedBytes;
            if (documents.size() >= target || bytes >= BulkByteBudget.currentMaxBytes()) flush();
            return true;
        } finally {
            if (!retained) reservation.close();
        }
    }

    void flush() {
        try {
            if (!documents.isEmpty() && active.getAsBoolean()) sender.accept(List.copyOf(documents));
        } finally {
            close();
        }
    }

    /** Releases all held documents on failure, cancellation or normal delivery. */
    @Override
    public void close() {
        documents.clear();
        reservations.forEach(reservation -> reservation.close());
        reservations.clear();
        bytes = 0L;
    }
}
