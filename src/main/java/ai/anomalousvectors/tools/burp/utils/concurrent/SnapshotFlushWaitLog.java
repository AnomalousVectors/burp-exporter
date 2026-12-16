package ai.anomalousvectors.tools.burp.utils.concurrent;

import java.util.function.Consumer;
import java.util.function.LongSupplier;

import ai.anomalousvectors.tools.burp.utils.ExportPressureLogThrottler;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/**
 * Summarizes slow flush-slot waits for one snapshot pass over one index.
 *
 * <p>The assembly thread owns this instance and finishes it at the pass's bounded drain boundary.
 * Each summary reports cumulative pass counts, which restart on the next pass. Individual waits
 * remain available at DEBUG without changing the Log panel's repeated-message accounting.</p>
 */
final class SnapshotFlushWaitLog {
    private final String prefix;
    private final String indexName;
    private final Consumer<String> detailSink;
    private final ExportPressureLogThrottler summaries;
    private long totalMs;
    private long minMs = Long.MAX_VALUE;
    private long maxMs;
    private long latestMs;
    private int latestInFlight;
    private int latestLimit;

    SnapshotFlushWaitLog(String indexName) {
        this(RuntimeConfig.searchDestinationLogPrefix(), indexName,
                () -> System.nanoTime() / 1_000_000L, Logger::logInfoPanelOnly, Logger::logDebug);
    }

    SnapshotFlushWaitLog(String prefix, String indexName, LongSupplier clockMs,
            Consumer<String> summarySink, Consumer<String> detailSink) {
        this.prefix = prefix;
        this.indexName = indexName;
        this.detailSink = detailSink;
        summaries = new ExportPressureLogThrottler("SnapshotExport",
                ExportPressureLogThrottler.DEFAULT_INTERVAL_MS, clockMs, summarySink,
                "Snapshot flush slot wait summary");
    }

    void record(long waitedMs, int inFlight, int limit) {
        if (waitedMs < SnapshotExportEngine.SLOW_FLUSH_SLOT_WAIT_LOG_MS) return;
        totalMs += waitedMs;
        minMs = Math.min(minMs, waitedMs);
        maxMs = Math.max(maxMs, waitedMs);
        latestMs = waitedMs;
        latestInFlight = inFlight;
        latestLimit = limit;
        detailSink.accept(prefix + " Snapshot flush slot wait: index=" + indexName
                + " waitedMs=" + waitedMs + " inFlightBeforeWait=" + inFlight
                + " maxInFlightFlushes=" + limit + ".");
        summaries.record("slowWaits", 1L, this::context);
    }

    /** Publishes any unreported counts without waiting for another event or interval. */
    void finish() {
        summaries.flush(() -> context() + "; summary=final");
    }

    private String context() {
        return prefix + " index=" + indexName + " scope=pass"
                + " totalWaitMs=" + totalMs + " minWaitMs=" + minMs
                + " maxWaitMs=" + maxMs + " latestWaitMs=" + latestMs
                + " inFlightBeforeWait=" + latestInFlight + " maxInFlightFlushes=" + latestLimit;
    }
}
