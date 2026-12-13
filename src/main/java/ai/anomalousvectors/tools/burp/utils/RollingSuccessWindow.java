package ai.anomalousvectors.tools.burp.utils;

import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * Counts successful writes in exact millisecond windows with fixed-size storage.
 *
 * <p>One ring slot aggregates every success in the same millisecond. Reads do not remove samples
 * needed by another window. Methods are synchronized; the clock is sampled under the same lock
 * as slot updates and must advance monotonically. The production clock uses elapsed JVM time,
 * so wall-clock corrections cannot move samples between windows.</p>
 */
final class RollingSuccessWindow {

    private final int retentionMs;
    private final LongSupplier clock;
    private final long[] timestamps;
    private final long[] counts;

    RollingSuccessWindow(int retentionMs) {
        this(retentionMs, () -> TimeUnit.NANOSECONDS.toMillis(System.nanoTime()));
    }

    /** Creates an inclusive window; the supplied clock returns monotonic milliseconds. */
    RollingSuccessWindow(int retentionMs, LongSupplier clock) {
        if (retentionMs < 1 || retentionMs == Integer.MAX_VALUE) {
            throw new IllegalArgumentException("retentionMs must be positive and leave room for a boundary slot");
        }
        this.retentionMs = retentionMs;
        this.clock = Objects.requireNonNull(clock, "clock");
        // Both endpoints count: timestamps exactly retentionMs apart must occupy different slots.
        timestamps = new long[retentionMs + 1];
        counts = new long[retentionMs + 1];
    }

    /** Aggregates a positive count without allocating per-write history entries. */
    synchronized void record(long count) {
        if (count <= 0) return;
        long now = clock.getAsLong();
        int slot = Math.floorMod(now, counts.length);
        if (timestamps[slot] != now) {
            timestamps[slot] = now;
            counts[slot] = 0;
        }
        counts[slot] += count;
    }

    /** Returns a rate for an inclusive window within the retained range. */
    synchronized double ratePerSecond(int windowMs) {
        if (windowMs < 1 || windowMs > retentionMs) {
            throw new IllegalArgumentException("windowMs must be within the retained range");
        }
        long now = clock.getAsLong();
        int slot = Math.floorMod(now, counts.length);
        long sum = 0;
        for (int age = 0; age <= windowMs; age++) {
            if (timestamps[slot] == now - age) sum += counts[slot];
            slot = slot == 0 ? counts.length - 1 : slot - 1;
        }
        return sum / (windowMs / 1000.0);
    }

    /** Clears every retained count at a quiesced export-run boundary. */
    synchronized void reset() {
        Arrays.fill(counts, 0L);
    }
}
