package ai.anomalousvectors.tools.burp.utils.concurrent;

import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

import org.apache.hc.core5.http.HttpVersion;
import org.apache.hc.core5.http.ProtocolVersion;

import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.search.OfferedLoadGovernor;

/**
 * Attributes a bulk attempt to its original export session and optional startup step.
 *
 * <p>Capture on the worker before waiting for admission. Record on that same worker.
 * Concurrent calls contribute overlapping durations, not elapsed wall time. The Stats
 * panel can safely read the session totals during delivery and after Stop.</p>
 */
public final class BulkHttpTiming {
    private static final ThreadLocal<Step> CURRENT = new ThreadLocal<>();
    private static volatile Counters session = new Counters();

    private final Counters run = session;
    private final Step step = CURRENT.get();
    private final ExportRunToken owner;

    /** Captures ownership for one permit acquisition and its possible HTTP exchange. */
    public BulkHttpTiming() {
        ExportRunToken token = step == null ? ExportRunContext.captureToken() : step.owner;
        // Unscoped final Stats writes can start after Stop invalidates the active token.
        owner = !token.isValid() && RuntimeConfig.isExportStopping() && ExportRunContext.currentToken() == null
                ? RuntimeConfig.lastInvalidatedExportRunToken() : token;
    }

    private record Step(ExportRunToken owner, Counters counters, StartupSliceTiming slice) {}

    /**
     * Immutable totals for one session or startup step.
     *
     * @param protocols observed response versions, or "-" before a response
     * @param permits completed acquisitions including refits
     * @param permitWaitMs summed acquisition time in milliseconds
     * @param requests finished HTTP attempts including failures
     * @param requestBytes attempted NDJSON bytes after fitting
     * @param httpMs summed client and response handling time in milliseconds
     */
    public record Snapshot(String protocols, long permits, long permitWaitMs,
                           long requests, long requestBytes, long httpMs) {}

    private static final class Counters {
        private final Set<String> protocols = new TreeSet<>();
        private long permits;
        private long permitNanos;
        private long requests;
        private long requestBytes;
        private long httpNanos;

        synchronized void permit(long nanos) {
            permits++;
            permitNanos += nanos;
        }

        synchronized void http(int bytes, long nanos) {
            requests++;
            requestBytes += bytes;
            httpNanos += nanos;
        }

        synchronized boolean observe(String protocol) {
            return protocols.add(protocol);
        }

        synchronized Snapshot snapshot() {
            return new Snapshot(protocols.isEmpty() ? "-" : String.join(", ", protocols),
                    permits, TimeUnit.NANOSECONDS.toMillis(permitNanos),
                    requests, requestBytes, TimeUnit.NANOSECONDS.toMillis(httpNanos));
        }
    }

    /** Replaces the totals at Start so a late completion cannot update the next session. */
    public static void resetForRun() {
        session = new Counters();
    }

    /**
     * Reads the current or most recently stopped session without waiting for network I/O.
     *
     * @return consistent session totals
     */
    public static Snapshot snapshot() {
        return session.snapshot();
    }

    private boolean ownsRun() {
        return run == session && ExportRunContext.allowsRunMutation()
                && (RuntimeConfig.isExportRunActive(owner)
                    || (RuntimeConfig.isExportStopping() && owner.isValid()
                        && owner.equals(RuntimeConfig.lastInvalidatedExportRunToken())));
    }

    static void runStep(ExportRunToken token, Runnable work) {
        CURRENT.set(new Step(token, new Counters(), new StartupSliceTiming()));
        try {
            work.run();
        } finally {
            CURRENT.remove();
        }
    }

    static StartupSliceTiming sliceTiming(ExportRunToken token) {
        Step step = CURRENT.get();
        return step != null && step.owner.equals(token) ? step.slice : null;
    }

    /**
     * Adds prepared document fitting time to the submitting startup step on a flush worker.
     * Calls outside startup have no effect on the step or session totals.
     *
     * @param nanos elapsed fitting time in nanoseconds
     */
    public static void recordFit(long nanos) {
        Step step = CURRENT.get();
        if (step != null && RuntimeConfig.isExportRunActive(step.owner)) {
            step.slice.fitted(nanos);
        }
    }

    /** Carries the submitting step across a snapshot pool boundary, never to unrelated work. */
    static <T> Supplier<T> wrap(ExportRunToken token, Supplier<T> work) {
        Step timing = CURRENT.get();
        if (timing == null || !timing.owner.equals(token)) return work;
        return () -> {
            CURRENT.set(timing);
            try {
                return work.get();
            } finally {
                CURRENT.remove();
            }
        };
    }

    /**
     * Records a completed governor acquisition, including one followed by a budget refit.
     *
     * @param nanos time spent acquiring the permit, in nanoseconds
     */
    public void recordPermit(long nanos) {
        if (!ownsRun()) return;
        run.permit(nanos);
        if (step != null) step.counters.permit(nanos);
    }

    /**
     * Records the response version independently of authentication and HTTP status.
     * Only fixed labels are retained, even for an unexpected or absent protocol.
     *
     * @param version version supplied by the bulk response, possibly null
     * @return the label on its first observation this run, otherwise null
     */
    public String recordResponse(ProtocolVersion version) {
        if (!ownsRun()) return null;
        String protocol = "unknown";
        if (HttpVersion.HTTP_2.equals(version)) protocol = "HTTP/2";
        else if (HttpVersion.HTTP_1_1.equals(version)) protocol = "HTTP/1.1";
        else if (HttpVersion.HTTP_1_0.equals(version)) protocol = "HTTP/1.0";
        if (step != null) step.counters.observe(protocol);
        return run.observe(protocol) ? protocol : null;
    }

    /**
     * Records one attempted bulk exchange, including failures and response handling.
     *
     * @param bytes NDJSON bytes offered to the HTTP client, not acknowledged bytes
     * @param nanos elapsed client call time in nanoseconds, excluding permit acquisition
     */
    public void recordHttp(int bytes, long nanos) {
        if (!ownsRun()) return;
        run.http(bytes, nanos);
        if (step != null) step.counters.http(bytes, nanos);
    }

    static String summary() {
        Step step = CURRENT.get();
        if (step == null || !RuntimeConfig.isExportRunActive(step.owner)) return "";
        Snapshot timing = step.counters.snapshot();
        String transport = timing.permits == 0 ? "" : " permits=" + timing.permits
                + " permitWaitMs=" + timing.permitWaitMs
                + " httpRequests=" + timing.requests
                + " httpBytes=" + timing.requestBytes
                + " httpMs=" + timing.httpMs
                + " bulkProtocol=" + timing.protocols.replace(", ", ",")
                + " endOfferedBytesPerSec=" + OfferedLoadGovernor.currentBytesPerSecond()
                + " endMaxInFlight=" + OfferedLoadGovernor.currentMaxInFlight();
        return transport + step.slice.summary();
    }
}
