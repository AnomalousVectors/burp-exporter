package ai.anomalousvectors.tools.burp.utils.concurrent;

import java.util.ArrayDeque;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;

/**
 * Runs startup snapshot slices fairly across source lanes.
 *
 * <p>One daemon owns all lane queues and dispatches at most one slice at a time. Each lane receives
 * one turn per rotation in Config Start order: Findings, Sitemap, Proxy History, then historic
 * WebSocket, then captured Repeater tabs. Per-lane byte and wall-time observations predict the next
 * item allowance around a 15-second target. Elapsed-time admission also limits each current turn;
 * accepted work settles before a continuation returns to its lane tail. A single slow build or
 * delivery may exceed the target without being interrupted.</p>
 *
 * <p>All public methods are safe to call from any thread. Submitted work runs serially on the
 * coordinator's daemon thread and must not block the EDT while waiting for completion.</p>
 */
public final class StartupSnapshotCoordinator {

    /** Fair startup lanes in Config Start order. */
    public enum Lane {
        /** Burp Scanner findings backlog. */
        FINDINGS,
        /** Burp site map backlog. */
        SITEMAP,
        /** Proxy HTTP history backlog. */
        PROXY_HISTORY,
        /** Proxy WebSocket history backlog. */
        PROXY_WEBSOCKET,
        /** Captured Repeater tabs, including manual capture after startup. */
        REPEATER_TABS
    }

    /** Processing state of a startup source, independent of destination retry queues. */
    public enum Status {
        /** Selected source awaiting its turn or another list-read attempt. */
        WAITING,
        /** Source capture or backlog processing is active. */
        ACTIVE,
        /** Source processing finished; destination delivery may still be pending. */
        FINISHED,
        /** Source processing failed, including an exhausted initial list read. */
        FAILED,
        /** Stop or source deselection canceled unfinished processing. */
        CANCELED
    }

    private record QueuedStep(Lane lane, ExportRunToken token, String name, Runnable work) {
    }

    private static final Object LOCK = new Object();
    private static final Map<Lane, ArrayDeque<QueuedStep>> QUEUES = new EnumMap<>(Lane.class);
    private static final Map<Lane, Integer> SLICE_TARGETS = new EnumMap<>(Lane.class);
    private static final Map<Lane, SliceProfile> SLICE_PROFILES = new EnumMap<>(Lane.class);
    private static final Map<Lane, Status> STATUS = new EnumMap<>(Lane.class);
    private static final Map<Lane, Integer> READ_ATTEMPTS = new EnumMap<>(Lane.class);
    private static final EnumSet<Lane> CAPTURING = EnumSet.noneOf(Lane.class);
    static final int INITIAL_SLICE_ITEMS = 50;
    static final int MIN_SLICE_ITEMS = 1;
    static final int MAX_SLICE_ITEMS = 250;
    static final long TARGET_SLICE_MS = 15_000L;
    private static final long TARGET_DEADBAND_MS = 2_250L;
    private static final long SEVERE_OVERRUN_MS = TARGET_SLICE_MS * 3L;
    private static final double PROFILE_WEIGHT = 0.25d;
    private static ExecutorService executor;
    private static ExportRunToken activeRun;
    private static boolean runCanceled;
    private static long workerGeneration;
    private static int nextLane;
    private static boolean workerScheduled;
    private static QueuedStep runningStep;
    private static ExportRunToken heldRun;

    static {
        for (Lane lane : Lane.values()) {
            QUEUES.put(lane, new ArrayDeque<>());
            SLICE_TARGETS.put(lane, INITIAL_SLICE_ITEMS);
            SLICE_PROFILES.put(lane, SliceProfile.empty());
        }
    }

    private StartupSnapshotCoordinator() {}

    /**
     * Holds dispatch for a new run while Config submits the first lane rotation.
     *
     * <p>Invalid tokens are ignored. A valid token replaces any previous dispatch hold and resets
     * adaptive lane profiles for the new run.</p>
     *
     * @param token committed Start token
     */
    public static void beginRun(ExportRunToken token) {
        if (token == null || !token.isValid()) {
            return;
        }
        synchronized (LOCK) {
            if (!claimRunLocked(token)) {
                return;
            }
            heldRun = token;
            for (Lane lane : Lane.values()) {
                if (isSelected(lane)) {
                    STATUS.put(lane, Status.WAITING);
                    if (lane == Lane.REPEATER_TABS) CAPTURING.add(lane);
                }
            }
            nextLane = 0;
            resetSliceTargetsLocked();
            removeStaleLocked();
        }
    }

    /**
     * Releases a held first rotation after Config has submitted all enabled startup lanes.
     *
     * <p>A null or nonmatching token leaves the active hold unchanged but still schedules any
     * work that is eligible to run.</p>
     *
     * @param token committed Start token
     */
    public static void activateRun(ExportRunToken token) {
        synchronized (LOCK) {
            if (token != null && token.equals(heldRun)) {
                heldRun = null;
            }
            scheduleWorkerLocked();
        }
    }

    /**
     * Queues one source slice in its fair lane.
     *
     * <p>The coordinator invokes {@code step} on its daemon thread. Runtime exceptions are logged
     * and do not stop later lanes. Null lanes or steps and inactive tokens are ignored.</p>
     *
     * @param lane source lane
     * @param token token captured by the reporter
     * @param stepName short label for failure logs
     * @param step bounded work slice
     */
    public static void submit(
            Lane lane,
            ExportRunToken token,
            String stepName,
            Runnable step) {
        if (lane == null || step == null || !RuntimeConfig.isExportRunActive(token)) {
            return;
        }
        String name = stepName == null || stepName.isBlank() ? lane.name() : stepName.trim();
        synchronized (LOCK) {
            if (!claimRunLocked(token)) {
                return;
            }
            if (STATUS.get(lane) != Status.FAILED) STATUS.put(lane, Status.WAITING);
            QUEUES.get(lane).addLast(new QueuedStep(lane, token, name, step));
            if (!token.equals(heldRun)) {
                scheduleWorkerLocked();
            }
        }
    }

    /**
     * Returns an immutable snapshot of the latest run's source-processing states.
     *
     * <p>Terminal states survive Stop and are replaced at the next Start. An empty map means no
     * startup sources have been scheduled. This method performs no Burp API or destination I/O.</p>
     *
     * @return per-source states in the latest run
     */
    public static Map<Lane, Status> startupStatus() {
        synchronized (LOCK) {
            Map<Lane, Status> snapshot = new EnumMap<>(STATUS);
            if (RuntimeConfig.isExportRunActive(activeRun)) {
                snapshot.replaceAll((lane, status) -> (status == Status.WAITING || status == Status.ACTIVE)
                        && !isSelected(lane) ? Status.CANCELED : status);
            }
            return Map.copyOf(snapshot);
        }
    }

    /**
     * Acquires an initial source list with at most one additional fair-lane attempt.
     *
     * <p>Caller must run on the coordinator worker, before creating backlog state or exporting
     * any list items. Null results and runtime exceptions are unavailable reads, not empty lists.
     * A first failure queues {@code retry}; a second marks the source failed. Valid empty lists
     * return normally. Stop, deselection and stale runs discard the result without retrying.</p>
     *
     * @param lane source lane, excluding the Swing-based Repeater capture
     * @param token owning export run
     * @param source short operator-facing source label
     * @param read initial Burp API list acquisition
     * @param retry continuation that repeats acquisition before exporting
     * @param <T> source item type
     * @return acquired list, or {@code null} when unavailable or canceled
     */
    public static <T> List<T> readInitialList(
            Lane lane, ExportRunToken token, String source, Supplier<List<T>> read, Runnable retry) {
        synchronized (LOCK) {
            if (!ownsActiveRunLocked(token)) return null;
            if (!isSelected(lane)) {
                STATUS.put(lane, Status.CANCELED);
                return null;
            }
            int attempts = READ_ATTEMPTS.getOrDefault(lane, 0);
            if (attempts >= 2) return null;
            READ_ATTEMPTS.put(lane, attempts + 1);
        }
        List<T> result = null;
        String failure = "Burp returned no source list";
        try {
            result = read.get();
        } catch (RuntimeException e) {
            failure = DiagnosticText.exceptionMessage(e);
        }
        synchronized (LOCK) {
            if (!ownsActiveRunLocked(token)) return null;
            if (!isSelected(lane)) {
                STATUS.put(lane, Status.CANCELED);
                return null;
            }
            int attempt = READ_ATTEMPTS.get(lane);
            if (result != null) {
                READ_ATTEMPTS.remove(lane);
                if (attempt > 1) {
                    Logger.logInfoPanelOnly("[StartupExport] " + source + ": initial source read recovered.");
                }
                return result;
            }
            if (attempt < 2) {
                Logger.logInfoPanelOnly("[StartupExport] " + source
                        + ": initial source read unavailable; retrying once in the next lane rotation: " + failure);
                submit(lane, token, source, retry);
            } else {
                STATUS.put(lane, Status.FAILED);
                Logger.logWarnPanelOnly("[StartupExport] " + source
                        + ": initial source read failed after 2 attempts; backlog was not exported: " + failure);
            }
            return null;
        }
    }

    /**
     * Records Repeater's capture phase without changing its Swing-walk scheduling or retry policy.
     *
     * @param token owning export run
     * @param capturing whether the UI capture phase is still active
     * @param failed whether the completed capture remained incomplete after its existing retries
     */
    public static void recordRepeaterCapture(ExportRunToken token, boolean capturing, boolean failed) {
        synchronized (LOCK) {
            if (!ownsActiveRunLocked(token)) return;
            if (capturing) {
                CAPTURING.add(Lane.REPEATER_TABS);
                STATUS.put(Lane.REPEATER_TABS, Status.ACTIVE);
            } else {
                CAPTURING.remove(Lane.REPEATER_TABS);
                if (failed) STATUS.put(Lane.REPEATER_TABS, Status.FAILED);
                finishLaneIfIdleLocked(Lane.REPEATER_TABS);
            }
        }
    }

    /**
     * Marks a reporter-handled processing failure without replaying any exported items.
     *
     * @param lane failed source
     * @param token owning export run
     */
    public static void recordFailure(Lane lane, ExportRunToken token) {
        synchronized (LOCK) {
            if (ownsActiveRunLocked(token)) STATUS.put(lane, Status.FAILED);
        }
    }

    private static boolean ownsActiveRunLocked(ExportRunToken token) {
        return !runCanceled && token != null && token.equals(activeRun) && RuntimeConfig.isExportRunActive(token);
    }

    private static boolean canDispatch(ExportRunToken token) {
        synchronized (LOCK) {
            return ownsActiveRunLocked(token);
        }
    }

    private static boolean isSelected(Lane lane) {
        var config = RuntimeConfig.getState();
        List<String> sources = config.dataSources();
        List<String> tools = config.trafficToolTypes();
        if (sources == null) return false;
        return switch (lane) {
            case FINDINGS -> sources.contains("findings");
            case SITEMAP -> sources.contains("sitemap");
            case PROXY_HISTORY, PROXY_WEBSOCKET -> sources.contains("traffic")
                    && tools != null && tools.contains("proxy_history");
            case REPEATER_TABS -> sources.contains("traffic")
                    && tools != null && tools.contains("repeater_tabs");
        };
    }

    private static void finishLaneIfIdleLocked(Lane lane) {
        if (CAPTURING.contains(lane) || !QUEUES.get(lane).isEmpty()
                || (runningStep != null && runningStep.lane() == lane)) return;
        Status status = STATUS.get(lane);
        if (status == Status.ACTIVE || status == Status.WAITING) STATUS.put(lane, Status.FINISHED);
    }

    /**
     * Returns the current adaptive startup item allowance for a lane.
     *
     * <p>A null lane returns the initial allowance.</p>
     *
     * @param lane startup source lane
     * @return item allowance between {@value #MIN_SLICE_ITEMS} and
     *         {@value #MAX_SLICE_ITEMS}
     */
    public static int nextSliceItemCount(Lane lane) {
        if (lane == null) {
            return INITIAL_SLICE_ITEMS;
        }
        synchronized (LOCK) {
            return SLICE_TARGETS.getOrDefault(lane, INITIAL_SLICE_ITEMS);
        }
    }

    /**
     * Starts an elapsed-time admission budget for one coordinator turn.
     *
     * <p>Create the budget after acquiring any engine gate. Expiration prevents new items from
     * starting; it does not cancel construction or delivery already accepted by that turn.</p>
     *
     * @return monotonic, thread-safe budget using the shared scheduling target
     */
    public static SliceBudget startSlice() {
        return new SliceBudget(System::nanoTime);
    }

    /** Elapsed-time admission for a turn; existing work retains its normal completion owner. */
    public static final class SliceBudget {
        private final LongSupplier nanoTime;
        private final long started;

        SliceBudget(LongSupplier nanoTime) {
            this.nanoTime = nanoTime;
            this.started = nanoTime.getAsLong();
        }

        /**
         * Reports whether another source item may start.
         *
         * <p>The first item is always eligible so a turn makes progress even after a scheduling
         * pause. The caller remains responsible for checking run activity and item availability.</p>
         *
         * @param consumed source items already admitted during this turn
         * @return whether the first-item guarantee or elapsed-time allowance permits admission
         */
        public boolean allowsNext(int consumed) {
            return consumed == 0 || nanoTime.getAsLong() - started < TimeUnit.MILLISECONDS.toNanos(TARGET_SLICE_MS);
        }
    }

    /**
     * Reports the first, slow and final turns of a fingerprint-only baseline.
     *
     * <p>Fast intermediate turns prepare no bytes, so they leave the lane's allowance and
     * throughput profile unchanged. Avoid exporting a DEBUG document for each such turn.
     * Delivery slices still report every turn, including those filtered entirely by scope.</p>
     *
     * @param lane startup source lane
     * @param source operator-facing source label
     * @param startInclusive first source-list index in this turn
     * @param itemCount source entries checked
     * @param elapsedMs elapsed time for this turn in milliseconds
     * @param hasMore whether the baseline has a continuation
     */
    public static void recordBaselineSliceOutcome(
            Lane lane, String source, int startInclusive, int itemCount, long elapsedMs, boolean hasMore) {
        if (startInclusive > 0 && hasMore && elapsedMs < TARGET_SLICE_MS - TARGET_DEADBAND_MS) return;
        recordSliceOutcome(lane, source, startInclusive, itemCount, 0, elapsedMs, hasMore);
    }

    /**
     * Records one completed startup slice, adapts its lane, and emits one scheduling summary.
     *
     * <p>The target is advisory for the next slice only. Prepared-byte and throughput history is
     * isolated per lane and reset at each Start. A measured severe overrun may shrink directly to
     * the predicted target; ordinary changes remain step-bounded. This method never interrupts or
     * cancels the completed slice's transport work. Null lanes and nonpositive item counts are
     * ignored; nonpositive byte or elapsed values do not update the throughput profile.
     * The DEBUG summary includes cumulative worker times for this slice's bulk permit waits
     * and HTTP calls when present. Engine turns also report serialized estimation and memory
     * admission, summed worker preparation and fitting, queue timeouts, final chunk size
     * and time spent draining outstanding deliveries. Proxy History breaks down its
     * estimate time by accessor; those times are already included in {@code estimateMs}.
     * An expired estimate covers a slot that missed admission and will be estimated first
     * on continuation. Partial queue waits are split by outstanding flush ownership;
     * {@code noFlushTimeoutMs} counts only the portion without a flush in polls that
     * timed out. Other sources and destination pacing can still be active during that time.
     * These overlapping durations do not affect scheduling.</p>
     *
     * @param lane startup source lane
     * @param source operator-facing source label
     * @param startInclusive first source-list index in the completed slice
     * @param itemCount source items consumed by the slice
     * @param bytes prepared NDJSON bytes observed by the snapshot engine
     * @param elapsedMs slice wall time
     * @param hasMore whether the lane has a continuation
     */
    public static void recordSliceOutcome(
            Lane lane,
            String source,
            int startInclusive,
            int itemCount,
            long bytes,
            long elapsedMs,
            boolean hasMore) {
        if (lane == null || itemCount <= 0) {
            return;
        }
        int nextTarget;
        String reason;
        synchronized (LOCK) {
            int current = SLICE_TARGETS.getOrDefault(lane, INITIAL_SLICE_ITEMS);
            SliceProfile profile = updateSliceProfile(
                    SLICE_PROFILES.getOrDefault(lane, SliceProfile.empty()),
                    itemCount,
                    bytes,
                    elapsedMs);
            SLICE_PROFILES.put(lane, profile);
            SliceAdjustment adjustment =
                    adaptSliceTarget(current, itemCount, bytes, elapsedMs, hasMore, profile);
            nextTarget = adjustment.nextTarget();
            reason = adjustment.reason();
            SLICE_TARGETS.put(lane, nextTarget);
        }
        String label = source == null || source.isBlank() ? lane.name() : source.trim();
        int endInclusive = startInclusive + itemCount - 1;
        Logger.logDebug("[StartupExport] " + label
                + ": slice lane=" + lane
                + " range=" + startInclusive + "-" + endInclusive
                + " count=" + itemCount
                + " bytes=" + Math.max(0L, bytes)
                + " elapsedMs=" + Math.max(0L, elapsedMs)
                + " nextTarget=" + nextTarget
                + " reason=" + reason + BulkHttpTiming.summary() + ".");
    }

    /**
     * Removes queued startup work and requests cancellation of active engine work for {@code token}.
     *
     * <p>An arbitrary lane {@link Runnable} already executing is not forcibly interrupted.
     * Callers may use {@link #awaitIdle(ExportRunToken, long)} to wait for that step to return.
     * Null or invalid tokens are ignored.</p>
     *
     * @param token run being stopped or aborted
     */
    public static void cancelRun(ExportRunToken token) {
        if (token == null || !token.isValid()) {
            return;
        }
        synchronized (LOCK) {
            if (token.equals(activeRun)) {
                runCanceled = true;
                cancelUnfinishedLocked();
            }
            for (ArrayDeque<QueuedStep> queue : QUEUES.values()) {
                queue.removeIf(step -> token.equals(step.token()));
            }
            if (token.equals(heldRun)) {
                heldRun = null;
            }
            LOCK.notifyAll();
        }
        SnapshotExportEngine.cancelRun(token);
    }

    /**
     * Waits until no queued or running coordinator slice belongs to {@code token}.
     *
     * <p>This method blocks the calling thread. Null or invalid tokens are already idle. A
     * nonpositive timeout performs an immediate check. If interrupted, the method restores the
     * interrupt flag and returns {@code false}.</p>
     *
     * @param token run to observe
     * @param timeoutMs maximum wait in milliseconds
     * @return {@code true} when the run became idle before the deadline
     */
    public static boolean awaitIdle(ExportRunToken token, long timeoutMs) {
        if (token == null || !token.isValid()) {
            return true;
        }
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0L, timeoutMs));
        synchronized (LOCK) {
            while (hasWorkLocked(token)) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0L) {
                    return false;
                }
                try {
                    TimeUnit.NANOSECONDS.timedWait(LOCK, remaining);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return false;
                }
            }
            return true;
        }
    }

    /**
     * Stops the coordinator executor when {@code token} still owns it.
     *
     * <p>Queued work is discarded and a running step is interrupted through executor shutdown.
     * The executor reference is detached before waiting so a later Start can create a fresh worker.
     * Repeated calls are harmless.</p>
     *
     * @param token run whose coordinator should stop
     * @param timeoutMs maximum termination wait in milliseconds
     * @return {@code true} when the retired executor terminated within the budget
     */
    public static boolean shutdownRun(ExportRunToken token, long timeoutMs) {
        ExecutorService retired;
        synchronized (LOCK) {
            if (activeRun == null || token == null || !token.equals(activeRun)) {
                return true;
            }
            activeRun = null;
            cancelUnfinishedLocked();
            heldRun = null;
            for (ArrayDeque<QueuedStep> queue : QUEUES.values()) {
                queue.clear();
            }
            retired = executor;
            executor = null;
            runningStep = null;
            workerScheduled = false;
            workerGeneration++;
            LOCK.notifyAll();
        }
        if (retired == null) {
            return true;
        }
        retired.shutdownNow();
        if (timeoutMs <= 0L) {
            return retired.isTerminated();
        }
        try {
            return retired.awaitTermination(timeoutMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
    }

    /**
     * Stops the executor and clears coordinator state for deterministic tests.
     */
    public static void resetForTests() {
        ExecutorService retired;
        synchronized (LOCK) {
            activeRun = null;
            runCanceled = false;
            STATUS.clear();
            READ_ATTEMPTS.clear();
            CAPTURING.clear();
            for (ArrayDeque<QueuedStep> queue : QUEUES.values()) {
                queue.clear();
            }
            heldRun = null;
            retired = executor;
            executor = null;
            runningStep = null;
            workerScheduled = false;
            workerGeneration++;
            nextLane = 0;
            resetSliceTargetsLocked();
            LOCK.notifyAll();
        }
        Workers.awaitExecutorShutdown(retired, Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS);
        SnapshotFlushExecutor.resetForTests();
    }

    private static void scheduleWorkerLocked() {
        if (workerScheduled
                || runCanceled
                || heldRun != null
                || activeRun == null
                || !RuntimeConfig.isExportRunActive(activeRun)
                || !hasAnyQueuedLocked()) {
            return;
        }
        if (executor == null) {
            executor = newCoordinatorExecutor();
        }
        workerScheduled = true;
        long generation = workerGeneration;
        try {
            executor.execute(() -> drain(generation));
        } catch (RejectedExecutionException e) {
            workerScheduled = false;
            if (RuntimeConfig.isExportRunActive(activeRun)) {
                throw e;
            }
        }
    }

    private static boolean claimRunLocked(ExportRunToken token) {
        if (token.equals(activeRun)) {
            return !runCanceled;
        }
        if (activeRun != null && RuntimeConfig.isExportRunActive(activeRun)) {
            return false;
        }
        ExecutorService retired = executor;
        executor = null;
        for (ArrayDeque<QueuedStep> queue : QUEUES.values()) {
            queue.clear();
        }
        heldRun = null;
        runningStep = null;
        workerScheduled = false;
        workerGeneration++;
        activeRun = token;
        runCanceled = false;
        STATUS.clear();
        READ_ATTEMPTS.clear();
        CAPTURING.clear();
        nextLane = 0;
        resetSliceTargetsLocked();
        if (retired != null) {
            retired.shutdownNow();
        }
        LOCK.notifyAll();
        return true;
    }

    private static void drain(long generation) {
        while (true) {
            QueuedStep step;
            synchronized (LOCK) {
                if (generation != workerGeneration) {
                    return;
                }
                removeStaleLocked();
                if (heldRun != null) {
                    workerScheduled = false;
                    LOCK.notifyAll();
                    return;
                }
                step = pollFairLocked();
                if (step == null) {
                    workerScheduled = false;
                    LOCK.notifyAll();
                    return;
                }
                runningStep = step;
                if (STATUS.get(step.lane()) != Status.FAILED) STATUS.put(step.lane(), Status.ACTIVE);
            }
            awaitAuthorizationRecovery(step.token());
            if (canDispatch(step.token())) {
                try {
                    BulkHttpTiming.runStep(step.token(), step.work());
                } catch (RuntimeException e) {
                    if (canDispatch(step.token())) {
                        String msg = DiagnosticText.exceptionMessage(e);
                        Logger.logWarnPanelOnly("[StartupExport] " + step.name() + " failed: " + msg);
                        recordFailure(step.lane(), step.token());
                    }
                }
            }
            synchronized (LOCK) {
                if (generation != workerGeneration) {
                    return;
                }
                if (runningStep == step) {
                    runningStep = null;
                }
                finishLaneIfIdleLocked(step.lane());
                LOCK.notifyAll();
            }
        }
    }

    private static void cancelUnfinishedLocked() {
        STATUS.replaceAll((lane, status) -> status == Status.WAITING || status == Status.ACTIVE
                ? Status.CANCELED : status);
        CAPTURING.clear();
    }

    private static ExecutorService newCoordinatorExecutor() {
        return Executors.newSingleThreadExecutor(runnable -> {
            Thread thread = new Thread(runnable, "burp-exporter-startup-snapshot");
            thread.setDaemon(true);
            return thread;
        });
    }

    private static void awaitAuthorizationRecovery(ExportRunToken token) {
        while (canDispatch(token)
                && IndexingRetryCoordinator.getInstance().isAuthorizationRecoveryPaused()
                && !RuntimeConfig.isAnyFileExportEnabled()) {
            try {
                TimeUnit.MILLISECONDS.sleep(250L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private static QueuedStep pollFairLocked() {
        Lane[] lanes = Lane.values();
        for (int checked = 0; checked < lanes.length; checked++) {
            int index = (nextLane + checked) % lanes.length;
            ArrayDeque<QueuedStep> queue = QUEUES.get(lanes[index]);
            QueuedStep step = queue.pollFirst();
            if (step != null) {
                nextLane = (index + 1) % lanes.length;
                return step;
            }
        }
        return null;
    }

    private static void removeStaleLocked() {
        for (ArrayDeque<QueuedStep> queue : QUEUES.values()) {
            Iterator<QueuedStep> iterator = queue.iterator();
            while (iterator.hasNext()) {
                if (!RuntimeConfig.isExportRunActive(iterator.next().token())) {
                    iterator.remove();
                }
            }
        }
    }

    private static boolean hasAnyQueuedLocked() {
        for (ArrayDeque<QueuedStep> queue : QUEUES.values()) {
            if (!queue.isEmpty()) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasWorkLocked(ExportRunToken token) {
        if (runningStep != null && token.equals(runningStep.token())) {
            return true;
        }
        for (ArrayDeque<QueuedStep> queue : QUEUES.values()) {
            for (QueuedStep step : queue) {
                if (token.equals(step.token())) {
                    return true;
                }
            }
        }
        return false;
    }

    private static SliceAdjustment adaptSliceTarget(
            int current,
            int itemCount,
            long bytes,
            long elapsedMs,
            boolean hasMore,
            SliceProfile profile) {
        if (!hasMore) {
            return new SliceAdjustment(current, "complete");
        }
        long elapsed = Math.max(1L, elapsedMs);
        if (Math.abs(elapsed - TARGET_SLICE_MS) <= TARGET_DEADBAND_MS) {
            return new SliceAdjustment(current, "hold");
        }
        if (bytes <= 0L && elapsed < TARGET_SLICE_MS) {
            return new SliceAdjustment(current, "hold_no_bytes");
        }
        long idealLong = Math.round(itemCount * (double) TARGET_SLICE_MS / elapsed);
        if (profile.hasObservations()) {
            long predictedByteCap = Math.max(
                    1L,
                    Math.round(profile.bytesPerMs() * TARGET_SLICE_MS));
            long byteIdeal = Math.max(
                    MIN_SLICE_ITEMS,
                    Math.round(predictedByteCap / profile.bytesPerItem()));
            idealLong = Math.min(idealLong, byteIdeal);
        }
        int ideal = (int) Math.max(MIN_SLICE_ITEMS, Math.min(MAX_SLICE_ITEMS, idealLong));
        boolean severeMeasuredOverrun = bytes > 0L && elapsed >= SEVERE_OVERRUN_MS;
        int next;
        if (severeMeasuredOverrun && ideal < current) {
            next = ideal;
        } else {
            int step = Math.max(1, current / 2);
            int lower = Math.max(MIN_SLICE_ITEMS, current - step);
            int upper = Math.min(MAX_SLICE_ITEMS, current + step);
            next = Math.max(lower, Math.min(upper, ideal));
        }
        next = Math.max(MIN_SLICE_ITEMS, Math.min(MAX_SLICE_ITEMS, next));
        String reason;
        if (next > current) {
            reason = next == MAX_SLICE_ITEMS ? "clamp_max" : "grow";
        } else if (next < current) {
            if (next == MIN_SLICE_ITEMS) {
                reason = "clamp_min";
            } else {
                reason = severeMeasuredOverrun ? "shrink_fast" : "shrink";
            }
        } else {
            reason = "hold";
        }
        return new SliceAdjustment(next, reason);
    }

    private static SliceProfile updateSliceProfile(
            SliceProfile current, int itemCount, long bytes, long elapsedMs) {
        if (itemCount <= 0 || bytes <= 0L || elapsedMs <= 0L) {
            return current;
        }
        double observedBytesPerItem = bytes / (double) itemCount;
        double observedBytesPerMs = bytes / (double) elapsedMs;
        if (!current.hasObservations()) {
            return new SliceProfile(observedBytesPerItem, observedBytesPerMs);
        }
        return new SliceProfile(
                weighted(current.bytesPerItem(), observedBytesPerItem),
                weighted(current.bytesPerMs(), observedBytesPerMs));
    }

    private static double weighted(double previous, double observed) {
        return previous * (1.0d - PROFILE_WEIGHT) + observed * PROFILE_WEIGHT;
    }

    private static void resetSliceTargetsLocked() {
        for (Lane lane : Lane.values()) {
            SLICE_TARGETS.put(lane, INITIAL_SLICE_ITEMS);
            SLICE_PROFILES.put(lane, SliceProfile.empty());
        }
    }

    private record SliceAdjustment(int nextTarget, String reason) {
    }

    private record SliceProfile(double bytesPerItem, double bytesPerMs) {
        private static SliceProfile empty() {
            return new SliceProfile(0.0d, 0.0d);
        }

        private boolean hasObservations() {
            return bytesPerItem > 0.0d && bytesPerMs > 0.0d;
        }
    }
}
