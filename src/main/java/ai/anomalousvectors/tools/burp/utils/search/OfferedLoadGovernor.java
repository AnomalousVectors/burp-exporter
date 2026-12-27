package ai.anomalousvectors.tools.burp.utils.search;

import java.util.concurrent.CancellationException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import java.util.function.ToLongFunction;

import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;

/**
 * Governs aggregate request starts and offered bytes for every remote search bulk path.
 *
 * <p>The single process-wide governor starts at one MiB per second and one in-flight request.
 * Reservations use monotonic time, so wall-clock changes cannot create bursts. Hard destination
 * pressure halves the offered rate down to a bounded floor and immediately serializes requests.
 * Recovery is deliberately slower: full payload successes must be spaced, and capacity grows only
 * after elapsed stable windows. Sustained demand and spare request capacity permit faster
 * growth. Above eight MiB per second each increase requires fresh evidence. At a rate ceiling,
 * eligible payload successes can still earn windows for payload and flush recovery.</p>
 *
 * <p>Thread-safe. A fully acknowledged payload outside pressure can wake writers waiting for
 * a request slot. Every wakeup rechecks ownership, pacing, cooldown and available capacity.
 * Interruption, force-stop or export Stop bypasses the remaining delay for the owning run
 * so the existing Stop drain wall-clock cap remains authoritative.</p>
 */
public final class OfferedLoadGovernor {

    /** Conservative initial offered rate for small hosted search nodes. */
    public static final long INITIAL_BYTES_PER_SECOND = 1024L * 1024L;
    /** Lowest offered rate retained after repeated hard pressure. */
    public static final long MIN_BYTES_PER_SECOND = 256L * 1024L;
    /** Upper bound reached only after sustained stable operation. */
    public static final long MAX_BYTES_PER_SECOND = 24L * 1024L * 1024L;
    /** Full payload successes required to recover from pressure or Soft Outage. */
    public static final int RECOVERY_SUCCESS_STREAK = 8;

    static final long MIN_SUCCESS_SPACING_NANOS = TimeUnit.MILLISECONDS.toNanos(250L);
    static final long STABLE_GROWTH_WINDOW_NANOS = TimeUnit.SECONDS.toNanos(30L);
    static final long MIN_REQUEST_SPACING_NANOS = TimeUnit.MILLISECONDS.toNanos(25L);
    private static final long MAX_PARK_SLICE_NANOS = TimeUnit.MILLISECONDS.toNanos(50L);

    @FunctionalInterface
    interface WaitStrategy {
        /**
         * Waits for up to the requested monotonic duration.
         *
         * @param nanos positive nanoseconds requested by the governor
         */
        void park(long nanos);

        /**
         * Waits under the governor monitor so a release cannot race the start of the wait.
         *
         * @param monitor governor lock held by the caller
         * @param nanos positive fallback timeout in nanoseconds
         * @throws InterruptedException if interrupted while waiting
         */
        default void awaitSlot(Object monitor, long nanos) throws InterruptedException {
            TimeUnit.NANOSECONDS.timedWait(monitor, nanos);
        }
    }

    /**
     * One in-flight request reservation.
     *
     * <p>Close exactly once after the request attempt finishes. Closing is idempotent and may occur
     * on any thread.</p>
     */
    static final class Permit implements AutoCloseable {
        private final OfferedLoadGovernor owner;
        private final long bodyBytes;
        private final long epoch;
        private final long window;
        private final long admittedNanos;
        private boolean closed;
        private boolean acknowledged;

        private Permit(OfferedLoadGovernor owner, long bodyBytes, long epoch, long window, long admittedNanos) {
            this.owner = owner;
            this.bodyBytes = bodyBytes;
            this.epoch = epoch;
            this.window = window;
            this.admittedNanos = admittedNanos;
        }

        /** Records one fully acknowledged payload, excluding pacing and cooldown waits. */
        void acknowledge() {
            acknowledged = ExportRunContext.allowsRunMutation();
        }

        /**
         * Releases the reservation when it belongs to the current governor epoch.
         */
        @Override
        public void close() {
            if (!closed) {
                closed = true;
                if (bodyBytes >= 0L) {
                    owner.release(this);
                }
            }
        }
    }

    /**
     * Result of observing one full-payload success.
     *
     * @param recoveryQualified whether pressure-recovery hysteresis is complete
     * @param growthGeneration stable-window generation visible to byte-budget growth
     */
    record SuccessObservation(boolean recoveryQualified, long growthGeneration) {
    }

    private static final OfferedLoadGovernor PRODUCTION = new OfferedLoadGovernor(
            System::nanoTime,
            LockSupport::parkNanos,
            () -> RuntimeConfig.isExportStopping()
                    || RuntimeConfig.isExportStopForceAbortRequested()
                    || Thread.currentThread().isInterrupted(),
            index -> TimeUnit.MILLISECONDS.toNanos(index == null
                    ? BulkRateLimitBackoff.remainingCooldownMs()
                    : BulkRateLimitBackoff.remainingCooldownMs(index)));

    private static volatile OfferedLoadGovernor shared = PRODUCTION;

    private final Object monitor = new Object();
    private final LongSupplier nanoTime;
    private final WaitStrategy waitStrategy;
    private final BooleanSupplier stopRequested;
    // A named request waits only for its own deadlines. Recovery checks all indexes with null.
    private final ToLongFunction<String> externalDelayNanos;

    private long bytesPerSecond;
    private int maxInFlight;
    private int inFlight;
    private long nextStartNanos;
    private int recoveryStreak;
    private long lastRecoverySuccessNanos;
    private long stableSinceNanos;
    private long lastGrowthNanos;
    private long growthGeneration;
    private BulkGrowthPolicy growth;
    private boolean pressureActive;
    private long epoch;

    private OfferedLoadGovernor(
            LongSupplier nanoTime,
            WaitStrategy waitStrategy,
            BooleanSupplier stopRequested,
            ToLongFunction<String> externalDelayNanos) {
        this.nanoTime = nanoTime;
        this.waitStrategy = waitStrategy;
        this.stopRequested = stopRequested;
        this.externalDelayNanos = externalDelayNanos;
        resetState(nanoTime.getAsLong());
    }

    /**
     * Creates an isolated governor with injectable timing and cancellation collaborators.
     *
     * <p>Suppliers and the wait strategy may be invoked repeatedly from concurrent callers. The
     * clock must be monotonic nanoseconds; external delays use nanoseconds and must be non-negative.
     * Collaborators should not block indefinitely.</p>
     *
     * @param nanoTime monotonic nanosecond clock
     * @param waitStrategy cooperative parking strategy
     * @param stopRequested cancellation/interruption signal
     * @param externalDelayNanos active external cooldown duration supplier
     * @return isolated governor initialized at the supplied current time
     */
    static OfferedLoadGovernor createForTests(
            LongSupplier nanoTime,
            WaitStrategy waitStrategy,
            BooleanSupplier stopRequested,
            LongSupplier externalDelayNanos) {
        return new OfferedLoadGovernor(nanoTime, waitStrategy, stopRequested, index -> externalDelayNanos.getAsLong());
    }

    static Permit acquire(long bytes) {
        return shared.acquirePermit(bytes);
    }

    static Permit acquire(String indexName, long bytes) {
        return shared.acquirePermit(indexName, bytes);
    }

    static SuccessObservation noteFullPayloadSuccess(boolean recoveryEligible, boolean outageActive) {
        if (!ExportRunContext.allowsRunMutation()) {
            return new SuccessObservation(false, shared.growthGenerationForTests());
        }
        return shared.observeFullPayloadSuccess(recoveryEligible, outageActive);
    }

    static void notePartialOrFailedPayload() {
        if (!ExportRunContext.allowsRunMutation()) {
            return;
        }
        shared.observePartialOrFailure();
    }

    static void noteHardPressure() {
        if (!ExportRunContext.allowsRunMutation()) {
            return;
        }
        shared.observeHardPressure();
    }

    static void noteMildPressure() {
        if (!ExportRunContext.allowsRunMutation()) {
            return;
        }
        shared.observeMildPressure();
    }

    static boolean isPressureActive() {
        return shared.pressureActiveValue();
    }

    /**
     * Returns the current aggregate offered byte rate for Stats and diagnostics.
     *
     * @return positive bytes-per-second ceiling
     */
    public static long currentBytesPerSecond() {
        return shared.bytesPerSecondValue();
    }

    /**
     * Returns the current global in-flight request ceiling for Stats and diagnostics.
     *
     * @return positive request-concurrency ceiling
     */
    public static int currentMaxInFlight() {
        return shared.maxInFlightValue();
    }

    /**
     * Returns the current spaced full-payload recovery streak.
     *
     * @return non-negative recovery success count
     */
    public static int currentRecoveryStreak() {
        return shared.recoveryStreakValue();
    }

    /**
     * Resets the shared governor to its conservative Start state.
     *
     * <p>Existing permits from the previous epoch become inert when closed. Lifecycle code should
     * invoke this before new sender work begins.</p>
     */
    public static void resetForStart() {
        shared.resetState(shared.nanoTime.getAsLong(), SearchDeployment.isServerless(
                RuntimeConfig.searchDestinationKind(), RuntimeConfig.searchBaseUrl(),
                RuntimeConfig.searchDeploymentType()));
    }

    /**
     * Replaces the process-wide governor for isolated tests.
     *
     * @param governor replacement governor; {@code null} restores production
     */
    static void setSharedForTests(OfferedLoadGovernor governor) {
        shared = governor == null ? PRODUCTION : governor;
    }

    /** Restores and resets the production governor after an isolated test. */
    static void restoreProductionForTests() {
        shared = PRODUCTION;
        PRODUCTION.resetState(PRODUCTION.nanoTime.getAsLong());
    }

    /**
     * Reserves a slot for an unscoped request using the longest outstanding cooldown.
     *
     * @param bytes request body length
     * @return a permit to close after the request attempt
     * @throws CancellationException if the originating run loses ownership before admission
     */
    Permit acquirePermit(long bytes) {
        return acquirePermit(null, bytes);
    }

    /** All indexes share pacing and slots, including while one index is cooling down. */
    private Permit acquirePermit(String indexName, long bytes) {
        long requestEpoch;
        synchronized (monitor) {
            requestEpoch = epoch;
        }
        long normalizedBytes = Math.max(1L, bytes);
        while (true) {
            long waitNanos;
            synchronized (monitor) {
                if (requestEpoch != epoch || ExportRunContext.isStale()) {
                    throw new CancellationException("Originating export run is no longer active");
                }
                if (stopRequested.getAsBoolean() || Thread.currentThread().isInterrupted()) {
                    return new Permit(this, -1, 0L, 0L, 0L);
                }
                if (inFlight >= availableRequestLimit()) {
                    try {
                        waitStrategy.awaitSlot(monitor, MAX_PARK_SLICE_NANOS);
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                    continue;
                }
                long now = nanoTime.getAsLong();
                long pacingDelay = Math.max(0L, nextStartNanos - now);
                long cooldownDelay = Math.max(0L, externalDelayNanos.applyAsLong(indexName));
                if (pacingDelay == 0L && cooldownDelay == 0L) {
                    inFlight++;
                    long byteSpacing = saturatedMultiplyDivide(
                            normalizedBytes, TimeUnit.SECONDS.toNanos(1L), bytesPerSecond);
                    long spacing = Math.max(MIN_REQUEST_SPACING_NANOS, byteSpacing);
                    nextStartNanos = saturatedAdd(now, spacing);
                    return new Permit(this, Math.max(0L, bytes), epoch, growth.window(), now);
                }
                waitNanos = Math.min(MAX_PARK_SLICE_NANOS, Math.max(pacingDelay, cooldownDelay));
            }
            waitStrategy.park(waitNanos);
        }
    }

    SuccessObservation observeFullPayloadSuccess(
            boolean recoveryEligible,
            boolean outageActive) {
        synchronized (monitor) {
            long now = nanoTime.getAsLong();
            boolean coolingDown = externalDelayNanos.applyAsLong(null) > 0L;
            boolean pressureEpoch = outageActive || pressureActive || coolingDown;
            // Unrelated indexes can keep sending, but cannot prove recovery during a cooldown.
            if (recoveryEligible && !coolingDown
                    && pressureEpoch
                    && (lastRecoverySuccessNanos < 0L
                            || now - lastRecoverySuccessNanos >= MIN_SUCCESS_SPACING_NANOS)) {
                recoveryStreak++;
                lastRecoverySuccessNanos = now;
            }
            boolean recoveryQualified =
                    recoveryEligible && !coolingDown && pressureEpoch && recoveryStreak >= RECOVERY_SUCCESS_STREAK;
            if (pressureEpoch) {
                growth.clearSamples();
                stableSinceNanos = -1L;
                lastGrowthNanos = -1L;
                return new SuccessObservation(recoveryQualified, growthGeneration);
            }
            if (stableSinceNanos < 0L) {
                growth.clearSamples();
                stableSinceNanos = now;
                lastGrowthNanos = now;
                return new SuccessObservation(recoveryQualified, growthGeneration);
            }
            long elapsed = now - lastGrowthNanos;
            long previous = bytesPerSecond;
            bytesPerSecond = growth.nextRate(now, elapsed, previous, recoveryEligible);
            // At any ceiling, exporter retries must leave the window for a payload.
            boolean payloadWindow = recoveryEligible || previous < BulkGrowthPolicy.CONSERVATIVE_CEILING;
            if (bytesPerSecond != previous || (payloadWindow && elapsed >= STABLE_GROWTH_WINDOW_NANOS)) {
                if (bytesPerSecond != previous || BulkByteBudget.needsCeilingRecovery()) {
                    growthGeneration++;
                }
                if (bytesPerSecond != previous) {
                    maxInFlight = 2;
                }
                growth.clearSamples();
                lastGrowthNanos = now;
            }
            return new SuccessObservation(recoveryQualified, growthGeneration);
        }
    }

    void observePartialOrFailure() {
        synchronized (monitor) {
            growth.clearSamples();
            recoveryStreak = 0;
            lastRecoverySuccessNanos = -1L;
            stableSinceNanos = -1L;
            lastGrowthNanos = -1L;
        }
    }

    void observeHardPressure() {
        synchronized (monitor) {
            growth.pressure(nanoTime.getAsLong(), bytesPerSecond, true, pressureActive);
            bytesPerSecond = Math.max(MIN_BYTES_PER_SECOND, bytesPerSecond / 2L);
            maxInFlight = 1;
            pressureActive = true;
            recoveryStreak = 0;
            lastRecoverySuccessNanos = -1L;
            stableSinceNanos = -1L;
            lastGrowthNanos = -1L;
        }
    }

    void observeMildPressure() {
        synchronized (monitor) {
            growth.pressure(nanoTime.getAsLong(), bytesPerSecond, false, pressureActive);
            pressureActive = true;
            recoveryStreak = 0;
            lastRecoverySuccessNanos = -1L;
            stableSinceNanos = -1L;
            lastGrowthNanos = -1L;
        }
    }

    static boolean noteStableRecoveryComplete() {
        OfferedLoadGovernor governor = shared;
        synchronized (governor.monitor) {
            // A failure or a reset may have invalidated the observation before settlement.
            if (!ExportRunContext.allowsRunMutation() || governor.recoveryStreak < RECOVERY_SUCCESS_STREAK) {
                return false;
            }
            governor.completeStableRecovery();
            return true;
        }
    }

    void completeStableRecovery() {
        synchronized (monitor) {
            growth.clearSamples();
            pressureActive = false;
            recoveryStreak = 0;
            lastRecoverySuccessNanos = -1L;
            stableSinceNanos = nanoTime.getAsLong();
            lastGrowthNanos = stableSinceNanos;
        }
    }

    private void release(Permit permit) {
        synchronized (monitor) {
            if (permit.epoch != epoch) {
                return;
            }
            if (inFlight > 0) {
                inFlight--;
            }
            if (permit.acknowledged && !pressureActive && !stopRequested.getAsBoolean()) {
                growth.acknowledge(permit.window, permit.bodyBytes, nanoTime.getAsLong() - permit.admittedNanos);
                // A failed transport can still be publishing backoff after its permit closes.
                monitor.notifyAll();
            }
        }
    }

    long bytesPerSecondValue() {
        synchronized (monitor) {
            return bytesPerSecond;
        }
    }

    int maxInFlightValue() {
        synchronized (monitor) {
            return availableRequestLimit();
        }
    }

    private int availableRequestLimit() {
        return growth.awaitingFirstSuccess() ? 1 : maxInFlight;
    }

    int recoveryStreakValue() {
        synchronized (monitor) {
            return recoveryStreak;
        }
    }

    /**
     * Returns this instance's in-flight count for isolated concurrency tests.
     *
     * @return non-negative current reservation count
     */
    int inFlightValueForTests() {
        synchronized (monitor) {
            return inFlight;
        }
    }

    private boolean pressureActiveValue() {
        synchronized (monitor) {
            return pressureActive;
        }
    }

    /**
     * Returns this instance's stable growth generation for isolated timing tests.
     *
     * @return non-negative generation counter
     */
    long growthGenerationForTests() {
        synchronized (monitor) {
            return growthGeneration;
        }
    }

    void resetState(long now) {
        resetState(now, false);
    }

    void resetState(long now, boolean serverless) {
        synchronized (monitor) {
            epoch++;
            growth = new BulkGrowthPolicy(serverless);
            bytesPerSecond = INITIAL_BYTES_PER_SECOND;
            maxInFlight = 1;
            inFlight = 0;
            nextStartNanos = now;
            recoveryStreak = 0;
            lastRecoverySuccessNanos = -1L;
            stableSinceNanos = -1L;
            lastGrowthNanos = -1L;
            growthGeneration = 0L;
            pressureActive = false;
            monitor.notifyAll();
        }
    }

    private static long saturatedMultiplyDivide(long value, long multiplier, long divisor) {
        if (value <= 0L || multiplier <= 0L) {
            return 0L;
        }
        if (value > Long.MAX_VALUE / multiplier) {
            return Long.MAX_VALUE;
        }
        return (value * multiplier) / Math.max(1L, divisor);
    }

    private static long saturatedAdd(long left, long right) {
        if (right > 0L && left > Long.MAX_VALUE - right) {
            return Long.MAX_VALUE;
        }
        return left + right;
    }
}
