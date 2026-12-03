package ai.anomalousvectors.tools.burp.sinks;

import java.util.Map;
import java.util.List;
import java.util.ArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;

/**
 * One traffic export item prepared once at enqueue time for the live drain path.
 *
 * <p>Spill files preserve prepared entries when possible so overflow/refill does not repeat
 * filtering or NDJSON serialization. Legacy raw-map spill files are still prepared during
 * recovery.</p>
 */
public final class TrafficQueueEntry {

    private final PreparedExportDocument prepared;
    private final FileReceipt fileReceipt;

    /** Shared across memory/spill ownership; payload bytes remain with the original queue owner. */
    static final class FileReceipt {
        private final AtomicBoolean claimed = new AtomicBoolean();

        boolean pending() {
            return !claimed.get();
        }
    }

    private TrafficQueueEntry(PreparedExportDocument prepared) {
        this(prepared, new FileReceipt());
    }

    private TrafficQueueEntry(PreparedExportDocument prepared, FileReceipt fileReceipt) {
        this.prepared = prepared;
        this.fileReceipt = fileReceipt;
    }

    static TrafficQueueEntry fromPrepared(PreparedExportDocument prepared, FileReceipt receipt) {
        return prepared == null ? null : new TrafficQueueEntry(prepared, receipt);
    }

    FileReceipt fileReceipt() {
        return fileReceipt;
    }

    boolean hasPendingFiles() {
        return fileReceipt.pending();
    }

    /**
     * Emits the original sources to Files once across paused and resumed database delivery.
     *
     * <p>Per-entry claims are thread-safe and survive current-run spill/refill. Existing file
     * failure/retry handling owns each claimed append attempt. Performs synchronous file I/O;
     * caller must invoke off the EDT and supply a bounded batch owned by the current run.</p>
     *
     * @param entries bounded queue entries whose Files output may still be pending
     */
    public static void emitFiles(List<TrafficQueueEntry> entries) {
        if (!RuntimeConfig.isAnyFileExportEnabled() || !ExportRunContext.allowsRunMutation()) return;
        List<PreparedExportDocument> documents = new ArrayList<>(entries.size());
        for (TrafficQueueEntry entry : entries) {
            if (!ExportRunContext.allowsRunMutation()) return;
            if (entry != null && entry.fileReceipt.claimed.compareAndSet(false, true)) {
                documents.add(entry.prepared);
            }
        }
        if (!documents.isEmpty()) FileExportService.emitPreparedChunk(documents);
    }

    static TrafficQueueEntry fromPrepared(PreparedExportDocument prepared) {
        if (prepared == null) {
            return null;
        }
        return new TrafficQueueEntry(prepared);
    }

    /**
     * Prepares a traffic document using the route derived from its reporting-tool field.
     *
     * @param document traffic document; {@code null} returns {@code null}
     * @return prepared queue entry, or {@code null} for a null document
     */
    public static TrafficQueueEntry from(Map<String, Object> document) {
        return from(document, TrafficRouteBucket.fromDocument(document));
    }

    static TrafficQueueEntry from(
            Map<String, Object> document, TrafficRouteBucket.Route route) {
        if (document == null) {
            return null;
        }
        TrafficRouteBucket.Route resolved = route == null
                ? TrafficRouteBucket.fromDocument(document)
                : route;
        return new TrafficQueueEntry(ExportDocumentIdentity.prepareWithTrafficRoute(
                TrafficRouteBucket.trafficIndexName(),
                TrafficRouteBucket.INDEX_KEY,
                document,
                resolved.key()));
    }

    /** Returns the immutable prepared operation carried by this entry. */
    public PreparedExportDocument prepared() {
        return prepared;
    }

    /** Returns the filtered traffic document carried by the prepared operation. */
    public Map<String, Object> document() {
        return prepared.document();
    }
}
