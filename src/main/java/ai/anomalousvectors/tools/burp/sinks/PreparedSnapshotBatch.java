package ai.anomalousvectors.tools.burp.sinks;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CancellationException;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotMemoryBudget;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.search.BulkByteBudget;

/**
 * Owns reservations and delivery batches for one periodic poll.
 *
 * <p>One background thread owns each instance. Flush held documents before waiting for more
 * capacity, since an oversized next item could otherwise wait on its own partial batch.
 * Pending keys suppress duplicates only within this batch until sender handoff. Closing
 * discards unsent work and releases reservations; it never initiates delivery.</p>
 */
final class PreparedSnapshotBatch implements AutoCloseable {
    private final BooleanSupplier active;
    private final Consumer<List<PreparedExportDocument>> sender;
    private final int target;
    private final PeriodicExportSeenKeys seenKeys;
    private final Map<String, PreparedExportDocument> pending = new LinkedHashMap<>();
    private final List<SnapshotMemoryBudget.Reservation> reservations = new ArrayList<>();
    private long bytes;
    private int handedOff;
    private int failedItems;
    private String firstFailure;

    PreparedSnapshotBatch(int target, PeriodicExportSeenKeys seenKeys, BooleanSupplier active,
            Consumer<List<PreparedExportDocument>> sender) {
        this.target = Math.max(1, target);
        this.seenKeys = seenKeys;
        this.active = active;
        this.sender = sender;
    }

    /**
     * Isolates work on one source row. Enumeration, admission and delivery failures must
     * escape to the reporter because the remainder of the pass may no longer be safe.
     */
    <T> T readItem(Supplier<T> reader) {
        try {
            return reader.get();
        } catch (RuntimeException failure) {
            if (failure instanceof CancellationException || Thread.currentThread().isInterrupted()) throw failure;
            if (++failedItems == 1) firstFailure = DiagnosticText.exceptionMessage(failure);
            return null;
        }
    }

    boolean prepare(long estimate, Supplier<String> fingerprint, Supplier<PreparedExportDocument> preparer)
            throws InterruptedException {
        return prepare(estimate, fingerprint, Function.identity(), ignored -> preparer.get());
    }

    /** Keeps the identity local to this reservation, including when the key is already known. */
    <T> boolean prepare(long estimate, Supplier<T> reader, Function<T, String> fingerprint,
            Function<T, PreparedExportDocument> preparer) throws InterruptedException {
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
            T identity = readItem(reader);
            if (identity == null) return false;
            String key = readItem(() -> fingerprint.apply(identity));
            if (key == null || pending.containsKey(key) || !seenKeys.isNew(key)) return false;
            PreparedExportDocument document = readItem(() -> preparer.apply(identity));
            if (document == null || !active.getAsBoolean()) return false;
            long preparedBytes = document.resolvedBulkBytes();
            reservation.accountPreparedBytes(preparedBytes > Long.MAX_VALUE / 2L
                    ? Long.MAX_VALUE : preparedBytes * 2L);
            pending.put(key, document);
            reservations.add(reservation);
            retained = true;
            bytes += preparedBytes;
            if (pending.size() >= target || bytes >= BulkByteBudget.currentMaxBytes()) flush();
            return true;
        } finally {
            if (!retained) reservation.close();
        }
    }

    void flush() {
        try {
            if (pending.isEmpty() || !active.getAsBoolean()) return;
            // Once delivery starts, Files may have written and search may own retries,
            // even if the sender throws. Never return those keys to a later poll.
            pending.keySet().removeIf(key -> !seenKeys.claimNew(key));
            if (!pending.isEmpty()) {
                sender.accept(List.copyOf(pending.values()));
                handedOff += pending.size();
            }
        } finally {
            close();
        }
    }

    /** Reports the entire poll, including any earlier capacity-triggered flushes. */
    void finish(String source, String noun, int checked) {
        flush();
        if (!active.getAsBoolean()) return;
        String prefix = "[PeriodicExport] " + source + ": ";
        if (failedItems > 0) {
            Logger.logWarnPanelOnly(prefix + "skipped " + failedItems
                    + " row(s) during selection or preparation; first error: " + firstFailure);
        }
        if (handedOff > 0) {
            Logger.logInfoPanelOnly(prefix + handedOff + " new " + noun + "(s); " + checked + " in-scope checked.");
        } else if (checked > 0 && failedItems == 0) {
            Logger.logDebug(prefix + "no new " + noun + "s; " + checked + " in-scope checked.");
        }
    }

    /** Releases all held documents on failure, cancellation or normal delivery. */
    @Override
    public void close() {
        pending.clear();
        reservations.forEach(reservation -> reservation.close());
        reservations.clear();
        bytes = 0L;
    }
}
