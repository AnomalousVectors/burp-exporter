package ai.anomalousvectors.tools.burp.sinks;

import java.io.Serial;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import ai.anomalousvectors.tools.burp.utils.ExportAdmissionController;
import ai.anomalousvectors.tools.burp.utils.ExportPressureLogThrottler;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.SearchDocumentRevision;
import ai.anomalousvectors.tools.burp.utils.search.BatchSizeController;
import ai.anomalousvectors.tools.burp.utils.search.BulkByteBudget;
import ai.anomalousvectors.tools.burp.utils.search.ChunkedBulkSender;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;

/**
 * Offloads prepared traffic documents to bounded memory and spill queues for destination delivery.
 *
 * <p>Documents are prepared once at {@link #offer(Map)} into {@link TrafficQueueEntry}. A
 * dedicated worker drains bounded batches; {@link ChunkedBulkSender} materializes each database
 * NDJSON request body before transport. Callback threads do not wait for destination HTTP
 * completion. Live HTTP and WebSocket offers come from their shared preparation worker; other
 * producers prepare and admit spill on their offering thread. Spill I/O never holds the memory/run
 * admission lock.</p>
 *
 * <p>In-memory capacity is heap-headroom byte-based ({@link ExportAdmissionController}). Memory
 * pressure, Soft Outage, or cooldown routes admitted work to the managed file-backed spill queue,
 * preserving earlier backlog when capacity is exhausted. Batches are limited by count
 * ({@link BatchSizeController}), adaptive payload budget ({@link BulkByteBudget}, initially about
 * 1 MiB and capped at 5 MiB), and a 100-millisecond flush-age target. Shared
 * live HTTP, WebSocket, and streaming-recovery producers use this delivery path.</p>
 *
 * <p>Admission captures its originating run before preparation. The delivery worker retains that
 * context through Files and database completion, so late work cannot consume a later run's queue
 * or apply its delivery outcomes to the later run's counters and adaptive controls.</p>
 */
public final class TrafficExportQueue {
    /** Serializes run-fenced admission with Stop's discard, never document preparation. */
    private static final Object RUN_ADMISSION = new Object();

    private static final int CAPACITY = ExportAdmissionController.MEM_DOC_SAFETY_RAIL;
    private static final long POLL_TIMEOUT_MS = 50;
    private static final long BATCH_MAX_WAIT_MS = 100;
    private static final long STARTUP_GRACE_MAX_MS = 2_000;
    private static final long STARTUP_POLL_MS = 25;
    private static final int START_DRAIN_BACKLOG_DOCS = 64;
    private static final int SPILL_REFILL_TARGET_DOCS = 256;

    private static final MeteredQueue queue = new MeteredQueue(CAPACITY);
    private static final TrafficSpillFileQueue spillQueue = new TrafficSpillFileQueue();
    private static final AtomicBoolean workerStarted = new AtomicBoolean(false);
    private static final AtomicLong workerGeneration = new AtomicLong();
    private static final AtomicLong stopThroughGeneration = new AtomicLong();
    private static final AtomicInteger activeDrainBatches = new AtomicInteger();
    private static final AtomicLong queueBytesHeld = new AtomicLong();
    private static final ExportPressureLogThrottler.RunScoped OVERFLOW_LOGS =
            new ExportPressureLogThrottler.RunScoped("TrafficExportQueue");

    /**
     * Reference to the drain worker so shutdown can interrupt and join it deterministically.
     *
     * <p>Single-owner field; swapped under a class lock in {@link #stopWorker()} and lazily
     * recreated by {@link #startWorkerIfNeeded()} on the next {@link #offer(Map)}.</p>
     */
    private static volatile Thread drainWorker;

    /**
     * When {@code true}, {@link #offer(Map)} may queue documents but does not start the drain worker.
     * Used by unit tests that assert in-memory queue depth without racing the background drainer.
     */
    private static volatile boolean drainDisabledForTests;
    private static final long WORKER_GRACEFUL_SHUTDOWN_TIMEOUT_MS = 30_000;
    private static final long WORKER_INTERRUPT_SHUTDOWN_TIMEOUT_MS = 1_000;

    private TrafficExportQueue() {}

    static {
        long discardedDocs = spillQueue.startupDiscardedCount();
        if (discardedDocs > 0) {
            long discardedBytes = spillQueue.startupDiscardedBytes();
            Logger.logInfoPanelOnly("[TrafficExportQueue] Discarded " + discardedDocs
                    + " abandoned spill docs (" + discardedBytes + " bytes) from "
                    + spillQueue.directoryPath());
        }
    }

    /**
     * Returns the current number of documents in the traffic export queue.
     *
     * @return number of documents currently queued (for stats and Exporter-index observability)
     */
    public static int getCurrentSize() {
        return queue.size();
    }

    /**
     * Suppresses drain-worker startup until reset. For unit tests in this package only.
     *
     * @param disabled {@code true} to keep offers on the in-memory queue without draining
     */
    static void setDrainDisabledForTests(boolean disabled) {
        drainDisabledForTests = disabled;
        if (disabled) {
            stopWorker();
        }
    }

    /**
     * Returns the approximate total bytes of documents currently held in the in-memory queue.
     *
     * <p>Maintained incrementally on offer and dequeue. Does not include spilled documents;
     * those are tracked by {@link #getCurrentSpillBytes()}.</p>
     */
    public static long getCurrentBytesEstimate() {
        return Math.max(0L, queueBytesHeld.get());
    }

    /**
     * Recomputes in-memory queue bytes by walking the queue. Package-private for unit tests that
     * verify the maintained counter matches a full iteration.
     */
    static long computeBytesEstimateByWalk() {
        if (queue.isEmpty()) {
            return 0L;
        }
        long total = 0L;
        for (TrafficQueueEntry entry : queue) {
            total += entry.prepared().estimatedBulkBytes();
        }
        return total;
    }

    private static void recordDequeuedBytes(TrafficQueueEntry entry) {
        if (entry != null) {
            long bytes = entry.prepared().estimatedBulkBytes();
            queueBytesHeld.addAndGet(-bytes);
            ExportAdmissionController.releaseLiveBytes(bytes);
        }
    }

    /** Returns current spill queue depth for StatsPanel observability. */
    public static int getCurrentSpillSize() {
        return spillQueue.size();
    }

    /** Returns current spill queue bytes for StatsPanel observability. */
    public static long getCurrentSpillBytes() {
        return spillQueue.bytes();
    }

    /** Returns oldest spill age in milliseconds (0 when no spilled docs). */
    public static long getCurrentSpillOldestAgeMs() {
        return spillQueue.oldestAgeMs();
    }

    /**
     * Returns the effective Traffic Spill byte budget (disk headroom + absolute ceiling).
     *
     * @return current spill capacity in bytes, always at least one
     */
    public static long currentSpillBudgetBytes() {
        return spillQueue.effectiveBudgetBytes();
    }

    /**
     * Returns whether spill can still accept approximately one more document.
     *
     * <p>This is a non-writing capacity and disk-headroom probe; a later append may still race
     * with other producers or changing disk space.</p>
     *
     * @return {@code true} when spill is not currently at its file, byte, or disk-space limit
     */
    public static boolean isSpillAccepting() {
        return spillQueue.canAcceptBytes(1L);
    }

    /**
     * Returns Overview Traffic Spill status ({@code Ready} / {@code In use} / {@code Full}).
     *
     * @return current operator-facing spill state
     */
    public static ExportAdmissionController.SpillStatus currentSpillStatus() {
        return ExportAdmissionController.currentSpillStatus();
    }

    /** Returns spill documents discarded as abandoned during extension initialization. */
    public static long getStartupDiscardedSpillCount() {
        return spillQueue.startupDiscardedCount();
    }

    /** Returns spill bytes discarded as abandoned during extension initialization. */
    public static long getStartupDiscardedSpillBytes() {
        return spillQueue.startupDiscardedBytes();
    }

    /** Returns currently active drain batches. */
    public static int getActiveDrainBatches() {
        return activeDrainBatches.get();
    }

    /** Returns spill directory path for diagnostics. */
    public static String getSpillDirectoryPath() {
        return spillQueue.directoryPath();
    }

    /**
     * Waits until queued traffic work has drained or the timeout elapses.
     *
     * <p>Idle means the in-memory queue and spill queue are empty and no drain batch is currently
     * applying file or OpenSearch accounting. Callers must not invoke this on the EDT.</p>
     *
     * @param timeoutMs maximum time to wait in milliseconds
     * @return {@code true} if traffic export became idle before the timeout
     */
    public static boolean awaitIdle(long timeoutMs) {
        long deadlineNs = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0L, timeoutMs));
        while (true) {
            if (isIdle()) {
                return true;
            }
            if (System.nanoTime() >= deadlineNs) {
                return false;
            }
            try {
                TimeUnit.MILLISECONDS.sleep(STARTUP_POLL_MS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
    }

    /**
     * Prepares and offers a traffic document without waiting for destination HTTP completion.
     *
     * <p>When memory pressure rises the document is spilled. When spill rejects it (Full / low
     * disk), the new document is rejected so the earliest backlog stays contiguous. Starts the
     * drain worker on first use. Thread-safe, but preparation and spill-file I/O run on the
     * offering thread.</p>
     *
     * @param document the document to enqueue; {@code null} is ignored
     */
    public static void offer(Map<String, Object> document) {
        offerAccepted(document);
    }

    /**
     * Offers a traffic document when export sinks are active.
     *
     * <p>Uses the same synchronous preparation and spill admission as {@link #offer(Map)}.</p>
     * <p>A run change during preparation or admission rejects the retired offer.</p>
     *
     * @param document document to enqueue; {@code null} is ignored
     * @return {@code true} when the document was queued or spilled; {@code false} when it was dropped
     */
    public static boolean offerAccepted(Map<String, Object> document) {
        return offerAccepted(document, null);
    }

    static boolean offerAccepted(
            Map<String, Object> document, TrafficRouteBucket.Route route) {
        var token = ExportRunContext.captureToken();
        return ExportRunContext.call(token, () -> offerForRun(document, route, token));
    }

    static boolean offerForRun(Map<String, Object> document,
            TrafficRouteBucket.Route route, RuntimeConfig.ExportRunToken token) {
        if (document == null || !RuntimeConfig.isExportRunActive(token)) {
            return false;
        }
        TrafficRouteBucket.Route resolvedRoute = route == null
                ? TrafficRouteBucket.fromDocument(document)
                : route;
        if (!RuntimeConfig.isExportRunActive(token) || !isRouteCurrentlyEnabled(resolvedRoute)) {
            return false;
        }
        if (!ExportAdmissionController.memAccepts(queueBytesHeld.get(), 1L)
                && !spillQueue.canAcceptBytes(1L)) {
            if (ExportRunContext.isStale()) return false;
            ExportAdmissionController.noteSpillFullReject();
            ExportStats.recordTrafficQueueDrop(1);
            ExportStats.recordTrafficSpillDrop(1);
            ExportStats.recordTrafficDropReason("spill_full_reject_new", 1);
            OVERFLOW_LOGS.record("spill_full_reject_new", 1, TrafficExportQueue::overflowContext);
            return false;
        }
        TrafficQueueEntry entry = TrafficQueueEntry.from(document, resolvedRoute);
        return offerEntry(entry, () -> RuntimeConfig.isExportRunActive(token)
                && isRouteCurrentlyEnabled(resolvedRoute));
    }

    /**
     * Prepares a live HTTP document, then admits it only while its captured run still owns export.
     *
     * <p>Preparation may outlive Stop. Memory admission shares the discard lock. Spill admission
     * checks ownership under its own queue lock, without holding the memory admission lock during
     * disk I/O, preventing delayed old-run preparation from refilling a stopped or newer run.</p>
     */
    static boolean offerForRun(Map<String, Object> document, RuntimeConfig.ExportRunToken token) {
        return ExportRunContext.call(token, () -> offerForRun(document, null, token));
    }

    /** Transfers an already serialized snapshot to the existing run-fenced queue/spill owner. */
    static boolean offerPreparedForRun(PreparedExportDocument document, RuntimeConfig.ExportRunToken token) {
        if (document == null) return false;
        TrafficRouteBucket.Route route = TrafficRouteBucket.fromPrepared(document);
        return ExportRunContext.call(token, () -> offerEntry(TrafficQueueEntry.fromPrepared(document),
                () -> RuntimeConfig.isExportRunActive(token) && isRouteCurrentlyEnabled(route)));
    }

    private static boolean offerEntry(TrafficQueueEntry entry,
            java.util.function.BooleanSupplier ownerActive) {
        if (entry == null) {
            return false;
        }
        long docBytes = entry.prepared() != null ? entry.prepared().estimatedBulkBytes() : 1L;
        long held = queueBytesHeld.get();
        boolean preferSpill = ExportAdmissionController.shouldForceLiveTrafficToSpill()
                || ExportAdmissionController.shouldPreferSpill(held, docBytes);
        synchronized (RUN_ADMISSION) {
            if (!ownerActive.getAsBoolean()) return false;
            if (!preferSpill && queue.offerWithinBudget(entry)) {
                startWorkerIfNeeded();
                return true;
            }
        }
        // Disk admission owns its own fence. Never hold the memory/run lock during file I/O.
        TrafficSpillFileQueue.OfferResult spillResult = spillQueue.offerDetailed(entry, ownerActive);
        if (spillResult == TrafficSpillFileQueue.OfferResult.REJECTED_STALE
                || !ownerActive.getAsBoolean()) return false;
        if (spillResult == TrafficSpillFileQueue.OfferResult.QUEUED) {
            ExportStats.recordTrafficSpillEnqueued(1);
            OVERFLOW_LOGS.record("spill_queued", 1, TrafficExportQueue::overflowContext);
            startWorkerIfNeeded();
            return true;
        }
        recordSpillRejection(spillResult, false);
        return false;
    }

    // Share classification across new admission, memory refill and retry-to-spill paths.
    static void recordSpillRejection(TrafficSpillFileQueue.OfferResult result, boolean requeue) {
        if (result == TrafficSpillFileQueue.OfferResult.QUEUED
                || result == TrafficSpillFileQueue.OfferResult.REJECTED_STALE) return;
        String kind = switch (result) {
            case REJECTED_LOW_DISK -> "low_disk";
            case REJECTED_LIMIT -> "full";
            case FAILED -> "failure";
            default -> throw new IllegalArgumentException("Unexpected spill outcome: " + result);
        };
        if (result != TrafficSpillFileQueue.OfferResult.FAILED) {
            ExportAdmissionController.noteSpillFullReject();
        }
        ExportStats.recordTrafficQueueDrop(1);
        ExportStats.recordTrafficSpillDrop(1);
        String reason = "spill_" + kind + (requeue ? "_reject_requeue" : "_reject_new");
        ExportStats.recordTrafficDropReason(reason, 1);
        OVERFLOW_LOGS.record(reason, 1, TrafficExportQueue::overflowContext);
    }

    /** Admits a bounded final streaming snapshot only for the exact run being stopped. */
    static boolean offerStreamingObservationForRun(Map<String, Object> document,
            RuntimeConfig.ExportRunToken token, java.util.function.BooleanSupplier ownerActive,
            SearchDocumentRevision revision) {
        TrafficRouteBucket.Route route = TrafficRouteBucket.fromToolType("PROXY");
        TrafficQueueEntry entry = TrafficQueueEntry.fromPrepared(
                ExportDocumentIdentity.prepareStreaming(
                        TrafficRouteBucket.trafficIndexName(), TrafficRouteBucket.INDEX_KEY,
                        document, route.key(), revision));
        return offerEntry(entry, () -> {
            boolean stoppingOwner = token != null && token.isValid()
                    && RuntimeConfig.isExportStopping()
                    && token.equals(RuntimeConfig.lastInvalidatedExportRunToken())
                    && !RuntimeConfig.currentExportRunToken().isValid()
                    && !RuntimeConfig.isExportStopForceAbortRequested()
                    && !RuntimeConfig.isExportStopBudgetExpired();
            return ownerActive.getAsBoolean() && (RuntimeConfig.isExportRunActive(token) || stoppingOwner)
                    && isRouteCurrentlyEnabled(route);
        });
    }

    static boolean offerPreparedForTests(PreparedExportDocument document) {
        TrafficQueueEntry entry = TrafficQueueEntry.fromPrepared(document);
        if (entry == null) {
            return false;
        }
        if (queue.offerWithinBudget(entry)) {
            startWorkerIfNeeded();
            return true;
        }
        return false;
    }

    /**
     * Clears in-memory and spilled traffic backlog.
     *
     * <p>Used when export is intentionally stopped or a Start attempt fails, so queued traffic
     * does not resume behind a stopped UI.</p>
     *
     * @return {@code true} when all tracked spill files were deleted
     */
    public static boolean clearPendingWork() {
        synchronized (RUN_ADMISSION) {
            queue.clear();
        }
        TrafficSpillFileQueue.DiscardResult discarded = spillQueue.clear();
        if (!discarded.complete()) {
            Logger.logWarnPanelOnly("[TrafficExportQueue] Unable to discard all spill files: failures="
                    + discarded.failures() + ". Abandoned files will not be replayed.");
        }
        return discarded.complete();
    }

    /** Flushes and releases pressure totals after this run's final queue/spill discard. */
    static void finishPressureLogs(RuntimeConfig.ExportRunToken token) {
        OVERFLOW_LOGS.finish(token);
        spillQueue.finishPressureLogs(token);
    }

    /** Clears diagnostic ownership when deterministic tests reset runtime generations. */
    static void resetPressureLogsForTests() {
        OVERFLOW_LOGS.resetForTests();
        spillQueue.resetPressureLogsForTests();
    }

    /**
     * Removes deselected queued traffic only while its originating export run remains active.
     *
     * <p>Used for live config deselection. Stop still calls {@link #clearPendingWork()} because
     * all queued traffic is stale after the run ends. Resolves the latest selection under each
     * storage owner's lock, so delayed cleanup cannot discard newly admitted work after reselection
     * or restart. Performs spill-file I/O; caller must invoke off the EDT.</p>
     *
     * @param token run captured before scheduling cleanup
     * @return number of queued or spilled documents removed
     */
    public static int purgeDisabledTraffic(RuntimeConfig.ExportRunToken token) {
        AtomicInteger purged = new AtomicInteger();
        synchronized (RUN_ADMISSION) {
            queue.removeIf(entry -> {
                boolean remove = shouldPurgeEntry(entry, token);
                if (remove) purged.incrementAndGet();
                return remove;
            });
        }
        purged.addAndGet(spillQueue.removeIf(entry -> shouldPurgeEntry(entry, token),
                () -> RuntimeConfig.isExportRunActive(token)));
        return purged.get();
    }

    private static boolean shouldPurgeEntry(TrafficQueueEntry entry, RuntimeConfig.ExportRunToken token) {
        return RuntimeConfig.isExportRunActive(token) && !TrafficRouteBucket.isRouteEnabled(
                TrafficRouteBucket.fromPrepared(entry.prepared()), RuntimeConfig.trafficExportGate());
    }

    private static void startWorkerIfNeeded() {
        var token = RuntimeConfig.currentExportRunToken();
        if (drainDisabledForTests || !RuntimeConfig.isExportRunActive(token)) {
            return;
        }
        if (workerStarted.compareAndSet(false, true)) {
            long generation = workerGeneration.incrementAndGet();
            // Scope the whole worker, not just transport: returned outcomes, Files-only writes
            // and adaptive controls must still belong to this run after a blocking call.
            Thread t = new Thread(() -> ExportRunContext.call(token, () -> {
                drainLoop(generation);
                return null;
            }), "burp-exporter-traffic-export");
            t.setDaemon(true);
            synchronized (TrafficExportQueue.class) {
                drainWorker = t;
            }
            t.start();
        }
    }

    /**
     * Asks the drain worker to stop after the current batch, then joins it.
     *
     * <p>Safe to call from any thread and safe to call more than once. Resets the start flag so
     * the next {@link #offer(Map)} lazily starts a fresh worker. The normal path does not
     * interrupt the worker: if a bulk request is already in flight, it is allowed to complete.
     * If the worker does not stop within the graceful window, interrupt is used as a bounded
     * fallback so extension unload cannot hang indefinitely.</p>
     */
    public static void stopWorker() {
        stopWorker(WORKER_GRACEFUL_SHUTDOWN_TIMEOUT_MS + WORKER_INTERRUPT_SHUTDOWN_TIMEOUT_MS);
    }

    /**
     * Waits for accepted in-memory and spilled traffic work to drain before Stop disables export.
     *
     * <p>This method does not request worker shutdown. The export run must remain ready while the
     * caller waits so the normal drain loop can deliver accepted documents. Interruption is
     * preserved.</p>
     *
     * @param timeoutMs maximum wait in milliseconds
     * @return {@code true} when all accepted work drained within the budget
     */
    public static boolean awaitPendingWorkDrained(long timeoutMs) {
        long deadline = System.nanoTime()
                + TimeUnit.MILLISECONDS.toNanos(Math.max(0L, timeoutMs));
        while (!LiveTrafficPreparation.isIdle()
                || getCurrentSize() > 0
                || getCurrentSpillSize() > 0
                || getActiveDrainBatches() > 0) {
            if (System.nanoTime() >= deadline) {
                return false;
            }
            try {
                TimeUnit.MILLISECONDS.sleep(25L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return true;
    }

    /**
     * Stops the drain worker within one shared wall-clock budget.
     *
     * <p>Most of the budget is graceful; up to the final second is reserved for interrupt and join
     * cleanup. A non-positive budget requests interruption without waiting. Safe to call from any
     * thread and more than once.</p>
     *
     * @param timeoutMs total graceful-plus-interrupt budget in milliseconds
     */
    public static void stopWorker(long timeoutMs) {
        long budgetMs = Math.max(0L, timeoutMs);
        long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMs);
        long generationToStop = workerGeneration.get();
        stopThroughGeneration.updateAndGet(current -> Math.max(current, generationToStop));
        Thread worker;
        synchronized (TrafficExportQueue.class) {
            worker = drainWorker;
        }
        if (worker != null && worker != Thread.currentThread()) {
            long interruptReserveMs = Math.min(WORKER_INTERRUPT_SHUTDOWN_TIMEOUT_MS, budgetMs);
            long gracefulMs = Math.max(0L, budgetMs - interruptReserveMs);
            awaitWorker(worker, gracefulMs, false);
            if (worker.isAlive()) {
                Logger.logWarnPanelOnly("[TrafficExportQueue] Stop timed out waiting for current batch; interrupting worker.");
                long remainingNanos = deadlineNanos - System.nanoTime();
                long remainingMs = remainingNanos <= 0L
                        ? 0L
                        : TimeUnit.NANOSECONDS.toMillis(remainingNanos);
                awaitWorker(worker, remainingMs, true);
            }
        }
        if (worker != null && worker.isAlive()) {
            return;
        }
        boolean currentOwner = false;
        synchronized (TrafficExportQueue.class) {
            if (drainWorker == worker) {
                drainWorker = null;
                currentOwner = true;
            }
        }
        if (currentOwner) {
            workerStarted.set(false);
        }
    }

    private static void drainLoop(long generation) {
        try {
            if (!awaitInitialWarmup(generation)) {
                return;
            }
            BatchSizeController batchController = BatchSizeController.getInstance();
            while (true) {
                if (isStopRequested(generation) || ExportRunContext.isStale()) {
                    break;
                }
                RuntimeConfig.TrafficExportGate trafficGate = RuntimeConfig.trafficExportGate();
                // Stop may invalidate the token before readiness is cleared. The bulk sender
                // skips that run without polling, so wait here rather than retrying in a spin.
                if (!RuntimeConfig.isExportRunActive(RuntimeConfig.currentExportRunToken())
                        || !RuntimeConfig.isExportReady() || !trafficGate.anyTrafficExportEnabled()) {
                    try {
                        TimeUnit.MILLISECONDS.sleep(POLL_TIMEOUT_MS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                    continue;
                }
                boolean openSearchEnabled = RuntimeConfig.isSearchTrafficEnabled();
                String baseUrl = openSearchEnabled ? RuntimeConfig.searchBaseUrl() : "";
                if (IndexingRetryCoordinator.getInstance().isAuthorizationRecoveryPaused()) {
                    if (RuntimeConfig.isAnyFileExportEnabled()) {
                        activeDrainBatches.incrementAndGet();
                        try {
                            emitPendingFiles(batchController.getCurrentBatchSize(), BulkByteBudget.currentMaxBytes());
                        } finally {
                            activeDrainBatches.decrementAndGet();
                        }
                    }
                    try {
                        TimeUnit.MILLISECONDS.sleep(POLL_TIMEOUT_MS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                    continue;
                }
                boolean fileOnly = baseUrl == null || baseUrl.isBlank();
                if (fileOnly && !RuntimeConfig.isAnyFileExportEnabled()) {
                    try {
                        TimeUnit.MILLISECONDS.sleep(POLL_TIMEOUT_MS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        break;
                    }
                    continue;
                }
                int maxBatch = batchController.getCurrentBatchSize();
                long maxBytes = BulkByteBudget.currentMaxBytes();
                refillFromSpill(Math.max(SPILL_REFILL_TARGET_DOCS, maxBatch));
                // An empty-queue wait is not delivery work. Leave the entry queued until the
                // batch is counted so Stop cannot miss the handoff from queued to in-flight.
                try {
                    if (!queue.awaitEntry(BATCH_MAX_WAIT_MS)) {
                        continue;
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                if (isStopRequested(generation) || ExportRunContext.isStale()) {
                    break;
                }
                if (fileOnly) {
                    activeDrainBatches.incrementAndGet();
                    try {
                        FileOnlyDrainResult result = drainToFileOnly(maxBatch, maxBytes);
                        if (result.attemptedCount == 0 || ExportRunContext.isStale()) {
                            continue;
                        }
                        batchController.recordSuccess(result.attemptedCount);
                    } finally {
                        activeDrainBatches.decrementAndGet();
                    }
                    continue;
                }

                long startNs = System.nanoTime();
                activeDrainBatches.incrementAndGet();
                try {
                    ChunkedBulkSender.Result result = ChunkedBulkSender.push(
                            baseUrl, TrafficRouteBucket.trafficIndexName(), TrafficRouteBucket.INDEX_KEY,
                            queue, maxBatch, maxBytes, BATCH_MAX_WAIT_MS);
                    long durationMs = (System.nanoTime() - startNs) / 1_000_000;

                    if (result.attemptedCount == 0 || ExportRunContext.isStale()) {
                        continue;
                    }
                    applyBulkOutcome(result, durationMs, maxBatch);
                    if (result.isFullSuccess()) {
                        batchController.recordSuccess(result.attemptedCount);
                        IndexingRetryCoordinator.getInstance().noteFullPayloadBulkSuccess(
                                TrafficRouteBucket.INDEX_KEY,
                                result.successBytes > 0
                                        ? result.successBytes
                                        : result.attemptedBytes);
                    } else {
                        batchController.recordFailure(result.attemptedCount);
                        BulkByteBudget.recordFailure(result.failedItems);
                    }
                } finally {
                    activeDrainBatches.decrementAndGet();
                }
            }
        } finally {
            boolean currentOwner = false;
            synchronized (TrafficExportQueue.class) {
                if (drainWorker == Thread.currentThread()) {
                    drainWorker = null;
                    currentOwner = true;
                }
            }
            if (currentOwner) {
                workerStarted.set(false);
                if (!queue.isEmpty() && RuntimeConfig.isExportReady() && !drainDisabledForTests) {
                    startWorkerIfNeeded();
                }
            }
        }
    }

    private static boolean isStopRequested(long generation) {
        return generation <= stopThroughGeneration.get();
    }

    private static boolean isIdle() {
        return LiveTrafficPreparation.isIdle() && queue.isEmpty()
                && spillQueue.size() == 0 && activeDrainBatches.get() == 0;
    }

    private static void awaitWorker(Thread worker, long timeoutMs, boolean interrupt) {
        if (interrupt) {
            worker.interrupt();
        }
        if (timeoutMs <= 0L) {
            return;
        }
        try {
            worker.join(timeoutMs);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Applies index-level and per-route accounting for a streaming bulk push outcome.
     *
     * <p>Package-private for unit-test access; production callers invoke it from
     * the run-scoped drain worker once per completed bulk. Delegates index-level counters and the
     * panel-warn/last-error on partial failure to
     * {@link BulkOutcomeRecorder#record(String, String, String, int, int, boolean)}, then
     * layers per-tool-type and per-source counts derived from {@link ChunkedBulkSender.Result}.
     * {@link BulkOutcomeRecorder} already clamps {@code sent} to {@code [0, attempted]}; the
     * per-route failure maps only apply when the clamped success count is below the attempted
     * total. Any acknowledged item updates destination health, including partial successes and
     * final Stop-drain acknowledgments. Only an unsuppressed failure with no acknowledged items
     * advances the consecutive-failure counter; empty and stale-run outcomes do not.</p>
     */
    static void applyBulkOutcome(ChunkedBulkSender.Result result, long durationMs, int targetBatch) {
        if (!ExportRunContext.allowsRunMutation()) {
            return;
        }
        BulkOutcomeRecorder.RecordResult recorded = BulkOutcomeRecorder.recordDetailed(
                TrafficRouteBucket.INDEX_KEY, "Traffic", "Bulk push",
                result.attemptedCount, result.successCount, true, result.breakdown);
        // Streaming sends bypass the prepared/retry coordinator's destination-health accounting.
        if (recorded.sent() > 0) {
            ExportStats.recordDatabaseSuccess();
        } else if (result.attemptedCount > 0 && !recorded.failuresSuppressed()) {
            ExportStats.recordDatabaseFailure();
        }
        ExportStats.recordLastLiveBulkDurationMs(TrafficRouteBucket.INDEX_KEY, durationMs);
        BulkByteBudget.recordBulkLatency(durationMs);
        ExportStats.recordLastLiveBulkShape(targetBatch, result.attemptedCount);
        ExportStats.recordExportedBytes(TrafficRouteBucket.INDEX_KEY, result.successBytes);
        result.trafficToolTypeSuccessCounts.forEach(
                (toolTypeKey, count) -> ExportStats.recordTrafficToolTypeSuccess(toolTypeKey, count.longValue()));
        result.trafficSourceSuccessCounts.forEach(
                (sourceKey, count) -> ExportStats.recordTrafficSourceSuccess(sourceKey, count.longValue()));
        if (!recorded.failuresSuppressed() && recorded.sent() < result.attemptedCount) {
            result.trafficToolTypeFailureCounts.forEach(
                    (toolTypeKey, count) -> ExportStats.recordTrafficToolTypeFailure(toolTypeKey, count.longValue()));
            result.trafficSourceFailureCounts.forEach(
                    (sourceKey, count) -> ExportStats.recordTrafficSourceFailure(sourceKey, count.longValue()));
        }
    }

    /**
     * Moves a bounded number of spilled docs back to memory queue before sending.
     *
     * <p>Drains only while memory queue has room and admission allows refill. Paused under Soft
     * Outage cooldown. Once cooldown expires, bounded refill resumes so spill-only backlog can
     * provide a governor-paced recovery canary. Stops on first enqueue failure.</p>
     *
     * @param targetDocs desired minimum queued docs before bulk send
     */
    private static void refillFromSpill(int targetDocs) {
        if (ExportRunContext.isStale() || !ExportAdmissionController.shouldRefillFromSpill()) {
            return;
        }
        while (queue.size() < targetDocs) {
            if (ExportRunContext.isStale() || !ExportAdmissionController.shouldRefillFromSpill()) {
                return;
            }
            TrafficQueueEntry entry = spillQueue.pollEntry(ExportRunContext::allowsRunMutation);
            if (entry == null) {
                return;
            }
            if (!isEntryCurrentlyEnabled(entry)) {
                continue;
            }
            if (!queue.offerWithinBudget(entry)) {
                TrafficSpillFileQueue.OfferResult spillResult = spillQueue.offerDetailed(
                        entry, ExportRunContext::allowsRunMutation);
                if (ExportRunContext.isStale()) return;
                if (spillResult != TrafficSpillFileQueue.OfferResult.QUEUED) {
                    recordSpillRejection(spillResult, true);
                }
                return;
            }
            if (!ExportRunContext.isStale()) ExportStats.recordTrafficSpillDequeued(1);
        }
    }

    private static String overflowContext() {
        return "queue_depth=" + queue.size()
                + ", queue_bytes=" + getCurrentBytesEstimate()
                + ", mem_budget=" + ExportAdmissionController.memBudgetBytes()
                + ", spill_depth=" + spillQueue.size()
                + ", spill_bytes=" + spillQueue.bytes()
                + ", spill_budget=" + spillQueue.effectiveBudgetBytes()
                + ", oldest_spill_age_ms=" + spillQueue.oldestAgeMs();
    }

    private static FileOnlyDrainResult drainToFileOnly(int maxBatch, long maxBytes) {
        int attempted = 0;
        long exportedBytes = 0;
        List<TrafficQueueEntry> batch = new ArrayList<>(Math.max(1, maxBatch));
        while (!ExportRunContext.isStale() && attempted < maxBatch && exportedBytes < maxBytes) {
            TrafficQueueEntry entry;
            try {
                entry = attempted == 0
                        ? queue.poll(POLL_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                        : queue.poll();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            }
            if (entry == null) {
                break;
            }
            if (!isEntryCurrentlyEnabled(entry)) {
                continue;
            }
            PreparedExportDocument prepared = entry.prepared();
            long docBytes = prepared.estimatedBulkBytes();
            if (attempted > 0 && exportedBytes + docBytes > maxBytes) {
                if (!queue.offerWithinBudget(entry)) {
                    spillRequeuedEntry(entry);
                }
                break;
            }
            batch.add(entry);
            attempted++;
            exportedBytes += docBytes;
        }
        TrafficQueueEntry.emitFiles(batch);
        return new FileOnlyDrainResult(attempted, exportedBytes);
    }

    /** Makes bounded Files progress while the same queue entries still await database delivery. */
    static void emitPendingFiles(int maxItems, long maxBytes) {
        List<TrafficQueueEntry> selected = new ArrayList<>();
        long selectedBytes = 0L;
        for (TrafficQueueEntry entry : queue) {
            if (ExportRunContext.isStale()) return;
            if (!entry.hasPendingFiles() || !isEntryCurrentlyEnabled(entry)) continue;
            long bytes = entry.prepared().resolvedBulkBytes();
            if (selected.size() >= maxItems || (!selected.isEmpty() && selectedBytes + bytes > maxBytes)) break;
            selected.add(entry);
            selectedBytes += bytes;
        }
        TrafficQueueEntry.emitFiles(selected);
        if (!ExportRunContext.isStale()) {
            spillQueue.emitPendingFiles(maxItems, maxBytes, ExportRunContext::allowsRunMutation);
        }
    }

    static boolean isDocumentCurrentlyEnabled(Map<String, Object> document) {
        return isRouteCurrentlyEnabled(TrafficRouteBucket.fromDocument(document));
    }

    private static boolean isEntryCurrentlyEnabled(TrafficQueueEntry entry) {
        return entry != null && isRouteCurrentlyEnabled(
                TrafficRouteBucket.fromPrepared(entry.prepared()));
    }

    private static boolean isRouteCurrentlyEnabled(TrafficRouteBucket.Route route) {
        RuntimeConfig.TrafficExportGate gate = RuntimeConfig.trafficExportGate();
        return RuntimeConfig.isExportRunning()
                && gate.anyTrafficExportEnabled()
                && TrafficRouteBucket.isRouteEnabled(route, gate);
    }

    /**
     * Applies startup grace before first drain while allowing immediate drain under backlog.
     *
     * <p>This keeps the extension responsive at startup when there is little traffic, but avoids
     * fixed-delay throughput penalties during initial backlog loads (for example proxy-history
     * or scanner bursts).</p>
     *
     * @return {@code true} when the worker should continue, {@code false} if interrupted
     */
    private static boolean awaitInitialWarmup(long generation) {
        long deadline = System.currentTimeMillis() + STARTUP_GRACE_MAX_MS;
        while (System.currentTimeMillis() < deadline) {
            if (isStopRequested(generation) || ExportRunContext.isStale()) {
                return false;
            }
            if (!RuntimeConfig.isExportReady()) {
                return true;
            }
            if (queue.size() >= START_DRAIN_BACKLOG_DOCS) {
                return true;
            }
            try {
                long remaining = Math.max(1, deadline - System.currentTimeMillis());
                TimeUnit.MILLISECONDS.sleep(Math.min(STARTUP_POLL_MS, remaining));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return true;
    }

    private static void spillRequeuedEntry(TrafficQueueEntry entry) {
        TrafficSpillFileQueue.OfferResult spillResult = spillQueue.offerDetailed(
                entry, ExportRunContext::allowsRunMutation);
        if (ExportRunContext.isStale()) return;
        if (spillResult == TrafficSpillFileQueue.OfferResult.QUEUED) {
            ExportStats.recordTrafficSpillEnqueued(1);
            return;
        }
        recordSpillRejection(spillResult, true);
    }

    private record FileOnlyDrainResult(int attemptedCount, long exportedBytes) { }

    /**
     * In-memory traffic queue that maintains {@link #queueBytesHeld} on offer, poll, clear, and
     * remove so {@link ChunkedBulkSender} drains stay O(1) for byte observability.
     */
    private static final class MeteredQueue extends LinkedBlockingQueue<TrafficQueueEntry> {
        @Serial private static final long serialVersionUID = 1L;


        private MeteredQueue(int capacity) {
            super(capacity);
        }

        @Override
        public boolean offer(TrafficQueueEntry entry) {
            return offerWithinBudget(entry);
        }

        private boolean offerWithinBudget(TrafficQueueEntry entry) {
            synchronized (RUN_ADMISSION) {
                return !ExportRunContext.isStale() && offerOwned(entry);
            }
        }

        private boolean offerOwned(TrafficQueueEntry entry) {
            long bytes = entryBytes(entry);
            if (!reserveWithinBudget(bytes)) {
                return false;
            }
            if (super.offer(entry)) {
                synchronized (this) {
                    notifyAll();
                }
                return true;
            }
            queueBytesHeld.addAndGet(-bytes);
            ExportAdmissionController.releaseLiveBytes(bytes);
            return false;
        }

        /** Waits without dequeueing so idle polling does not keep the Stop drain gate open. */
        private synchronized boolean awaitEntry(long timeoutMs) throws InterruptedException {
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
            while (isEmpty()) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0L) {
                    return false;
                }
                TimeUnit.NANOSECONDS.timedWait(this, remaining);
            }
            return true;
        }

        @Override
        public TrafficQueueEntry poll() {
            synchronized (RUN_ADMISSION) {
                if (ExportRunContext.isStale()) return null;
                TrafficQueueEntry entry = super.poll();
                recordDequeuedBytes(entry);
                return entry;
            }
        }

        @Override
        public TrafficQueueEntry poll(long timeout, TimeUnit unit) throws InterruptedException {
            // Wait outside the discard lock, then check ownership under the same lock as
            // dequeue. A stopped waiter must never remove a later run's entry.
            long deadline = System.nanoTime() + unit.toNanos(timeout);
            while (!ExportRunContext.isStale()) {
                if (Thread.interrupted()) throw new InterruptedException();
                TrafficQueueEntry entry = poll();
                if (entry != null) return entry;
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0L) return null;
                awaitEntry(Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remaining)));
            }
            return null;
        }

        @Override
        public void clear() {
            List<TrafficQueueEntry> drained = new ArrayList<>();
            super.drainTo(drained);
            for (TrafficQueueEntry entry : drained) {
                recordDequeuedBytes(entry);
            }
        }

        @Override
        public boolean removeIf(java.util.function.Predicate<? super TrafficQueueEntry> filter) {
            return super.removeIf(entry -> {
                boolean remove = filter.test(entry);
                if (remove) {
                    recordDequeuedBytes(entry);
                }
                return remove;
            });
        }

        private static boolean reserveWithinBudget(long bytes) {
            if (!ExportAdmissionController.tryReserveLiveBytes(bytes)) return false;
            queueBytesHeld.addAndGet(bytes);
            return true;
        }

        private static long entryBytes(TrafficQueueEntry entry) {
            return entry == null || entry.prepared() == null
                    ? 0L
                    : Math.max(0L, entry.prepared().estimatedBulkBytes());
        }
    }
}
