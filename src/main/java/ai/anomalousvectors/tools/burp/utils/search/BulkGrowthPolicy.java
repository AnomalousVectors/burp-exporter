package ai.anomalousvectors.tools.burp.utils.search;

import java.util.concurrent.TimeUnit;

/**
 * Tracks acknowledged demand and recent pressure for one governor run.
 *
 * <p>Access only under the governor monitor. An observation belongs to the window in which
 * its permit was granted. The caller owns pacing, recovery hysteresis and the run boundary.</p>
 */
final class BulkGrowthPolicy {
    static final long CONSERVATIVE_CEILING = 8L * 1024L * 1024L;
    private static final long INITIAL_RAMP = 2L * 1024L * 1024L;
    private static final long FAST_WINDOW = TimeUnit.SECONDS.toNanos(5L);
    private static final long FIRST_HOLD = TimeUnit.MINUTES.toNanos(4L);
    private static final long REPEAT_HOLD = TimeUnit.MINUTES.toNanos(8L);
    private static final long HIGH_RATE_HOLD = TimeUnit.MINUTES.toNanos(15L);

    private final boolean serverless;
    private long window;
    private long completed;
    private long bytes;
    private long serviceNanos;
    private long previousRate = OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND;
    private long limitedRate;
    private long rejectedRate;
    private long holdUntil;
    private boolean awaitingFirstSuccess;

    BulkGrowthPolicy(boolean serverless) {
        this.serverless = serverless;
    }

    long window() {
        return window;
    }

    boolean awaitingFirstSuccess() {
        return awaitingFirstSuccess;
    }

    void acknowledge(long requestWindow, long bodyBytes, long nanos) {
        if (requestWindow == window && bodyBytes > 0 && nanos > 0L) {
            completed++;
            bytes += bodyBytes;
            serviceNanos += nanos;
            awaitingFirstSuccess = false;
        }
    }

    void clearSamples() {
        window++;
        completed = 0L;
        bytes = 0L;
        serviceNanos = 0L;
    }

    void pressure(long now, long rate, boolean hard, boolean alreadyPressured) {
        clearSamples();
        awaitingFirstSuccess = false;
        // Concurrent failures from the same pressure episode must not learn the halved rate.
        if (alreadyPressured && limitedRate != 0L) {
            return;
        }
        boolean repeated = Math.abs(rate - rejectedRate) <= rejectedRate / 20L;
        long hold = rate > CONSERVATIVE_CEILING ? HIGH_RATE_HOLD : repeated ? REPEAT_HOLD : FIRST_HOLD;
        holdUntil = now + hold;
        rejectedRate = rate;
        limitedRate = hard ? Math.min(rate, previousRate) : rate;
    }

    /** Returns at most one growth step, retaining the conservative pace without fresh evidence. */
    long nextRate(long now, long elapsed, long rate, boolean payload) {
        if (elapsed < FAST_WINDOW) {
            return rate;
        }
        if (!payload || completed < 4L) {
            return rate;
        }
        // Compare occupied request time with the time needed to pace the acknowledged bytes.
        // A few small writes or a saturated endpoint cannot establish sustainable throughput.
        double pacedNanos = (double) bytes * TimeUnit.SECONDS.toNanos(1L) / rate;
        if (pacedNanos < 0.50 * elapsed || serviceNanos >= 1.35 * pacedNanos) {
            return rate;
        }
        boolean held = limitedRate != 0L && now - holdUntil < 0L;
        boolean healthy = pacedNanos >= 0.65 * elapsed && serviceNanos < 1.10 * pacedNanos;
        // Require spare capacity in one slot at eight MiB/s to shorten the initial ramp
        // after the first conservative window, or to cross that rate for the first time.
        boolean spare = serviceNanos < 0.85 * pacedNanos * rate / CONSERVATIVE_CEILING;
        boolean early = rate > OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND && rejectedRate == 0L && spare;
        boolean fast = !held && healthy && (serverless || rate >= INITIAL_RAMP || early);
        if (!fast && elapsed < OfferedLoadGovernor.STABLE_GROWTH_WINDOW_NANOS) {
            return rate;
        }
        long ceiling = rate >= CONSERVATIVE_CEILING && healthy && (rate > CONSERVATIVE_CEILING || spare)
                ? OfferedLoadGovernor.MAX_BYTES_PER_SECOND : CONSERVATIVE_CEILING;
        if (held) {
            ceiling = Math.min(ceiling, limitedRate);
        }
        if (rate >= ceiling) {
            return rate;
        }
        previousRate = rate;
        // Test a higher rate with one real payload before allowing overlap at that rate.
        awaitingFirstSuccess = rate >= CONSERVATIVE_CEILING;
        return Math.min(ceiling, rate + rate / 10L);
    }

}
