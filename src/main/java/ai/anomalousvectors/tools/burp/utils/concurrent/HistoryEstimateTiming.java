package ai.anomalousvectors.tools.burp.utils.concurrent;

import static java.util.concurrent.TimeUnit.NANOSECONDS;

import java.util.function.LongSupplier;

import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;

/**
 * Accumulates elapsed time inside one Proxy History slice's memory estimates.
 *
 * <p>The coordinator obtains this object before starting workers. Only the builder holding
 * the source cursor may update it. The coordinator reads it after the builders settle.
 * No message references or individual samples are retained.</p>
 */
public final class HistoryEstimateTiming {
    /** Consecutive parts of the existing estimate, in accessor order. */
    public enum Phase {
        FIRST_REQUEST("firstRequestMs"),
        URL("urlMs"),
        SCOPE("scopeMs"),
        REPEAT_REQUEST("repeatRequestMs"),
        RESPONSE("responseMs"),
        REQUEST_BODY("requestBodyMs"),
        RESPONSE_BODY("responseBodyMs"),
        REQUEST_LENGTH("requestLengthMs"),
        RESPONSE_LENGTH("responseLengthMs");

        private final String label;

        Phase(String label) {
            this.label = label;
        }
    }

    private final LongSupplier clock;
    private final long[] totals = new long[Phase.values().length];
    private Phase current;
    private long started;

    HistoryEstimateTiming(LongSupplier clock) {
        this.clock = clock;
    }

    /**
     * Gets the estimator timings for the coordinator's current startup step.
     *
     * @param token run that owns the History slice
     * @return slice-local timings, or detached timings outside a matching step
     */
    public static HistoryEstimateTiming forSlice(ExportRunToken token) {
        StartupSliceTiming slice = BulkHttpTiming.sliceTiming(token);
        return slice == null ? new HistoryEstimateTiming(System::nanoTime) : slice.historyEstimates();
    }

    /**
     * Ends the previous phase, if any, and starts timing the next access under the cursor.
     *
     * @param phase part of the estimate about to run
     */
    public void begin(Phase phase) {
        long now = clock.getAsLong();
        if (current != null) totals[current.ordinal()] += now - started;
        current = phase;
        started = now;
    }

    /** Ends this estimate under the cursor, including early rejection or accessor failure. */
    public void finish() {
        begin(null);
    }

    String summary() {
        StringBuilder text = new StringBuilder();
        for (Phase phase : Phase.values()) {
            text.append(' ').append(phase.label).append('=').append(NANOSECONDS.toMillis(totals[phase.ordinal()]));
        }
        return text.toString();
    }
}
