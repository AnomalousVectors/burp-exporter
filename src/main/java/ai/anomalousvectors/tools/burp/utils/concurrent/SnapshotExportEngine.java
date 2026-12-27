package ai.anomalousvectors.tools.burp.utils.concurrent;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.IntUnaryOperator;
import java.util.function.ToLongFunction;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.export.BulkOutcomeBreakdown;
import ai.anomalousvectors.tools.burp.utils.export.BulkPushOutcome;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.search.BulkByteBudget;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;

/**
 * Parallel snapshot build and prepare with overlapping bulk flushes.
 *
 * <p>Only one engine run executes at a time so Findings, Sitemap, Proxy History, and WebSocket
 * historic startups cannot materialize multiple prepared-document queues in parallel. Startup
 * reporters also submit through {@link StartupSnapshotCoordinator} so ConfigPanel order
 * (Findings → Sitemap → Proxy History → WebSocket) is preserved under that gate. Build workers fill
 * a count-bounded queue after estimated-memory admission; reservations cover construction,
 * queued data and delivery. The assembly thread chunks prepared documents by the live byte
 * budget and overlaps chunk flushes with continued queue draining. Adaptive {@link BulkByteBudget}
 * starts at one in-flight flush and may raise concurrency after a healthy success streak.</p>
 */
public final class SnapshotExportEngine {

    private static final int MAX_BUILD_WORKERS = 4;
    private static final int MAX_IN_FLIGHT_FLUSHES = 3;
    private static final int MIN_QUEUE_CAPACITY = 64;
    private static final int MAX_QUEUE_CAPACITY = 512;
    /** Estimated-memory admission envelope; an oversized item reserves it alone before building. */
    static final long MAX_BUILD_AHEAD_BYTES = 64L * 1024L * 1024L;
    /** Quantizes byte estimates into integer admission units. */
    private static final long BUILD_AHEAD_PERMIT_BYTES = 64L * 1024L;
    private static final int MAX_BUILD_AHEAD_PERMITS =
            Math.toIntExact(MAX_BUILD_AHEAD_BYTES / BUILD_AHEAD_PERMIT_BYTES);
    private static final Object POISON = new Object();
    private static final Object WAKEUP = new Object();
    private static final Object FLUSH_PARTIAL = new Object();
    private static final long QUEUE_POLL_MS = 100L;
    /** Serializes heavy startup snapshot runs across reporters. */
    private static final Semaphore ENGINE_GATE = new Semaphore(1, true);
    private static final ConcurrentHashMap<Long, RunCancellation> ACTIVE_RUNS = new ConcurrentHashMap<>();

    private static final SnapshotMemoryBudget MEMORY_BUDGET = SnapshotMemoryBudget.shared();

    private record QueuedPreparedDocument(
            PreparedExportDocument document, SnapshotMemoryBudget.Reservation reservation) {}

    /** Minimum completed flush-slot wait included in diagnostics. */
    static final long SLOW_FLUSH_SLOT_WAIT_LOG_MS = 1_000L;
    /** Delay before warning that a live flush is still awaiting its transport-owned outcome. */
    static final long FLUSH_SLOT_WATCHDOG_LOG_MS = 120_000L;

    private SnapshotExportEngine() {}

    private static final class RunCancellation {
        private final AtomicBoolean cancelled = new AtomicBoolean();
        private final Thread owner;
        private volatile ChunkFlushCoordinator flushCoordinator;

        private RunCancellation(Thread owner) {
            this.owner = owner;
        }

        private void cancel() {
            cancelled.set(true);
            ChunkFlushCoordinator coordinator = flushCoordinator;
            if (coordinator != null) {
                coordinator.cancelAll();
            }
            owner.interrupt();
        }
    }

    /**
     * Cancels any active snapshot engine work owned by {@code token}.
     *
     * <p>Safe to call from any thread. Cancellation interrupts assembly and prevents queued
     * flushes from starting. Already-started delivery may settle within the existing Stop budget;
     * this method does not wait for its termination.</p>
     *
     * @param token run being stopped or aborted
     */
    public static void cancelRun(ExportRunToken token) {
        if (token == null || !token.isValid()) {
            return;
        }
        RunCancellation cancellation = ACTIVE_RUNS.get(token.generation());
        if (cancellation != null) {
            cancellation.cancel();
        }
    }

    /**
     * Returns the default snapshot document-builder count.
     *
     * @return {@code max(1, min(4, processors - 2))}
     */
    public static int defaultBuildWorkers() {
        int processors = Runtime.getRuntime().availableProcessors();
        return Math.max(1, Math.min(MAX_BUILD_WORKERS, processors - 2));
    }

    /**
     * Returns the bounded prepared-document queue capacity for one snapshot run.
     *
     * <p>Sized for a few in-flight chunks plus worker slack. A separate byte reservation limits the
     * estimated memory across construction, queued data and delivery.</p>
     *
     * @param buildWorkers requested build worker count
     * @param initialChunkTarget initial chunk target for the snapshot run
     * @return queue capacity in prepared documents
     */
    public static int queueCapacity(int buildWorkers, int initialChunkTarget) {
        int workers = Math.max(1, buildWorkers);
        int chunkTarget = Math.max(1, initialChunkTarget);
        int inFlight = Math.max(1, Math.min(MAX_IN_FLIGHT_FLUSHES, BulkByteBudget.maxInFlightFlushes()));
        long desired = Math.max(
                (long) MIN_QUEUE_CAPACITY,
                Math.max((long) workers * 32L, (long) chunkTarget * inFlight));
        return (int) Math.min(MAX_QUEUE_CAPACITY, desired);
    }

    /**
     * Returns the estimated-memory admission capacity for snapshot work.
     *
     * @return reservation capacity in bytes
     */
    public static long maxBuildAheadBytes() {
        return MAX_BUILD_AHEAD_BYTES;
    }

    /**
     * Returns the permit capacity of the prepared-document build-ahead reservation.
     *
     * @return reservation capacity in quantized permits
     */
    public static int maxBuildAheadPermits() {
        return MAX_BUILD_AHEAD_PERMITS;
    }

    static int buildAheadReservationPermits(long documentBytes) {
        long positiveBytes = Math.max(1L, documentBytes);
        long permits = 1L + ((positiveBytes - 1L) / BUILD_AHEAD_PERMIT_BYTES);
        return (int) Math.min(MAX_BUILD_AHEAD_PERMITS, permits);
    }

    static long buildAheadReservationBytes(int permits) {
        return Math.max(0L, permits) * BUILD_AHEAD_PERMIT_BYTES;
    }

    /**
     * Prepares source items for delivery from the engine's parallel build workers.
     *
     * @param <T> snapshot source item type
     */
    @FunctionalInterface
    public interface ItemPreparer<T> {
        /**
         * Estimates memory before copying, encoding or serializing an item.
         *
         * <p>The default reserves one quantized unit for an unknown source. Estimates are not
         * hard heap limits: public API reads and decoded representations can allocate more.
         * The engine reconciles prepared sizes without blocking an already completed build.</p>
         *
         * @param item source item, possibly null
         * @return positive estimated bytes; values above the envelope reserve it exclusively
         */
        default long estimatedMemoryBytes(T item) {
            return BUILD_AHEAD_PERMIT_BYTES;
        }

        /**
         * Associates a cheap source-size estimator with an item preparer.
         *
         * <p>Both callbacks run on build workers and must support concurrent calls. Estimators
         * must avoid payload copies. An estimator exception reserves the entire envelope rather
         * than skipping otherwise exportable data.</p>
         *
         * @param estimator estimated resident bytes before preparation
         * @param preparer item preparation callback
         * @param <T> source item type
         * @return preparer using the supplied estimate
         * @throws NullPointerException if either callback is null
         */
        static <T> ItemPreparer<T> estimated(ToLongFunction<T> estimator, ItemPreparer<T> preparer) {
            java.util.Objects.requireNonNull(estimator);
            java.util.Objects.requireNonNull(preparer);
            return new ItemPreparer<>() {
                @Override
                public long estimatedMemoryBytes(T item) {
                    try {
                        return estimator.applyAsLong(item);
                    } catch (RuntimeException unavailable) {
                        return MAX_BUILD_AHEAD_BYTES;
                    }
                }

                @Override
                public PreparedExportDocument prepare(T item) {
                    return preparer.prepare(item);
                }
            };
        }

        /**
         * Builds and prepares one snapshot item.
         *
         * <p>The engine invokes this callback on a snapshot build worker. Implementations must
         * support concurrent calls when more than one build worker is configured. A runtime
         * exception skips the item and increments the preparation-failure count.</p>
         *
         * @param item source item assigned to the worker; may be {@code null} when the input list
         *             contains null
         * @return prepared document, or {@code null} to skip
         */
        PreparedExportDocument prepare(T item);
    }

    /**
     * Observes flushed chunks for route statistics and chunk-target tuning.
     *
     * <p>The engine invokes callbacks in chunk submission order on an internal engine thread;
     * callers must not assume the EDT or the original calling thread. Already-started delivery
     * retains its callback during cooperative Stop. Completed Stop, force-abort, an expired Stop
     * budget or a replacement run suppresses the callback.</p>
     */
    @FunctionalInterface
    public interface ChunkObserver {
        /**
         * Observes one completed chunk.
         *
         * @param chunk immutable-by-convention prepared chunk; the observer must not mutate it
         * @param outcome combined sink outcome for the chunk
         * @param nextChunkTarget document-count target selected for the next chunk
         */
        void onChunkFlushed(List<PreparedExportDocument> chunk, BulkPushOutcome outcome, int nextChunkTarget);
    }

    /**
     * Result counters and timings from one parallel snapshot export.
     *
     * @param attempted documents offered to the sinks
     * @param success documents accepted by the enabled sinks
     * @param preparationFailures items skipped because preparation threw
     * @param chunks completed chunk flushes
     * @param totalChunkBytes resolved NDJSON bytes across completed chunks
     * @param buildWallMs wall-clock span from worker start until all workers finish
     * @param buildCpuMs elapsed preparation time summed across workers; may exceed {@code buildWallMs}
     * @param flushMs sum of per-chunk flush wall durations
     * @param fileFlushMs sum of per-chunk file sink durations when recorded
     * @param openSearchFlushMs sum of per-chunk OpenSearch durations when recorded
     * @param finalChunkTarget final adaptive document-count target
     * @param buildWorkers builder threads used by the run
     */
    public record Result(
            int attempted,
            int success,
            int preparationFailures,
            int chunks,
            long totalChunkBytes,
            long buildWallMs,
            long buildCpuMs,
            long flushMs,
            long fileFlushMs,
            long openSearchFlushMs,
            int finalChunkTarget,
            int buildWorkers) {

        /**
         * Creates a result when per-destination flush timings are unavailable.
         *
         * @param attempted documents offered to the sinks
         * @param success documents accepted by the enabled sinks
         * @param preparationFailures items skipped because preparation threw
         * @param chunks completed chunk flushes
         * @param totalChunkBytes resolved NDJSON bytes across completed chunks
         * @param buildWallMs wall-clock builder span
         * @param buildCpuMs elapsed preparation time summed across workers
         * @param flushMs aggregate chunk-flush wall time
         * @param finalChunkTarget final adaptive document-count target
         * @param buildWorkers builder threads used by the run
         */
        public Result(
                int attempted,
                int success,
                int preparationFailures,
                int chunks,
                long totalChunkBytes,
                long buildWallMs,
                long buildCpuMs,
                long flushMs,
                int finalChunkTarget,
                int buildWorkers) {
            this(
                    attempted,
                    success,
                    preparationFailures,
                    chunks,
                    totalChunkBytes,
                    buildWallMs,
                    buildCpuMs,
                    flushMs,
                    -1L,
                    -1L,
                    finalChunkTarget,
                    buildWorkers);
        }
    }

    /**
     * Delivery outcomes and the exact contiguous source prefix consumed by a startup turn.
     *
     * @param result settled delivery counters and timings
     * @param consumed source slots admitted, including filtered and preparation-failure slots
     */
    public record SliceResult(Result result, int consumed) {}

    /**
     * Exports a cooperative startup turn, settling accepted work before yielding.
     *
     * <p>Arguments follow {@link #run(ExportRunToken, List, int, long, int, IntUnaryOperator,
     * ChunkTargetAdjuster, String, String, String, ItemPreparer, ChunkObserver)}. The elapsed-time
     * allowance starts after gate acquisition. Preparation admission uses a live byte envelope
     * for in-flight chunks plus one assembly chunk, accounting for both tree and serialized
     * representations. One oversized item remains eligible alone. A slow accepted item or
     * delivery may exceed the scheduling target; no deadline cancellation is performed.</p>
     *
     * @param token originating run token
     * @param items immutable source range offered for this turn
     * @param buildWorkers requested builder count
     * @param bulkMaxBytes caller bulk-byte ceiling
     * @param initialChunkTarget initial document-count target
     * @param applyBackpressure optional pre-flush target adjustment
     * @param adjustChunkTarget optional post-flush target adjustment
     * @param baseUrl destination base URL
     * @param indexName destination index name
     * @param indexKey accounting index key
     * @param preparer concurrent item-to-document callback
     * @param chunkObserver optional ordered completion observer
     * @param <T> source item type
     * @return delivery result and source prefix; only an active originating run may advance it
     */
    public static <T> SliceResult runStartupSlice(
            ExportRunToken token, List<T> items, int buildWorkers, long bulkMaxBytes,
            int initialChunkTarget, IntUnaryOperator applyBackpressure,
            ChunkTargetAdjuster adjustChunkTarget, String baseUrl, String indexName,
            String indexKey, ItemPreparer<T> preparer, ChunkObserver chunkObserver) {
        AtomicInteger consumed = new AtomicInteger();
        Result result = runInternal(token, items, buildWorkers, bulkMaxBytes, initialChunkTarget,
                applyBackpressure, adjustChunkTarget, baseUrl, indexName, indexKey,
                preparer, chunkObserver, consumed);
        return new SliceResult(result, consumed.get());
    }

    /**
     * Runs a parallel snapshot export on the calling thread (assembly + flush coordination); build
     * uses background worker threads.
     *
     * <p>Acquires a process-wide gate so concurrent startup reporters cannot pile prepared documents
     * onto the heap faster than one destination can drain. The caller must not mutate
     * {@code items} until this method returns. Runtime exceptions from the preparer are counted and
     * skipped; sink and observer behavior follows the token-scoped overload.</p>
     *
     * @param items source snapshot; {@code null} or empty returns an empty result
     * @param buildWorkers requested builder count; values below one use one worker
     * @param bulkMaxBytes caller byte ceiling for non-adaptive destinations
     * @param initialChunkTarget initial document-count target
     * @param applyBackpressure optional per-chunk target adjustment before sending
     * @param adjustChunkTarget optional post-flush target adjustment
     * @param baseUrl search destination base URL
     * @param indexName destination index name
     * @param indexKey exporter index key used for accounting and logs
     * @param preparer concurrent item-to-document callback; {@code null} causes each item to be
     *                 counted as a preparation failure
     * @param chunkObserver optional ordered chunk-completion callback
     * @param <T> source item type
     * @return final counters and timing values; cancellation may return a partial result
     */
    public static <T> Result run(
            List<T> items,
            int buildWorkers,
            long bulkMaxBytes,
            int initialChunkTarget,
            IntUnaryOperator applyBackpressure,
            ChunkTargetAdjuster adjustChunkTarget,
            String baseUrl,
            String indexName,
            String indexKey,
            ItemPreparer<T> preparer,
            ChunkObserver chunkObserver) {
        return run(
                RuntimeConfig.currentExportRunToken(),
                items,
                buildWorkers,
                bulkMaxBytes,
                initialChunkTarget,
                applyBackpressure,
                adjustChunkTarget,
                baseUrl,
                indexName,
                indexKey,
                preparer,
                chunkObserver);
    }

    /**
     * Runs a token-scoped parallel snapshot export.
     *
     * <p>Cancellation or token invalidation interrupts builders, cancels outstanding flush futures,
     * and suppresses all late observer and adaptive-controller callbacks. Waiting for the global
     * engine gate and all assembly work occurs on the calling thread. If the caller is interrupted,
     * the interrupt flag is restored and an empty or partial result is returned.</p>
     *
     * @param token run token captured by the startup reporter
     * @param items source snapshot; {@code null} or empty returns an empty result
     * @param buildWorkers requested builder count; values below one use one worker
     * @param bulkMaxBytes caller byte ceiling for non-adaptive destinations
     * @param initialChunkTarget initial document-count target
     * @param applyBackpressure optional per-chunk target adjustment before sending
     * @param adjustChunkTarget optional post-flush target adjustment
     * @param baseUrl search destination base URL
     * @param indexName destination index name
     * @param indexKey exporter index key used for accounting and logs
     * @param preparer concurrent item-to-document callback; {@code null} causes each item to be
     *                 counted as a preparation failure
     * @param chunkObserver optional ordered chunk-completion callback
     * @param <T> source item type
     * @return final counters and timing values; an inactive token returns an empty result and
     *         cancellation may return a partial result
     */
    public static <T> Result run(
            ExportRunToken token,
            List<T> items,
            int buildWorkers,
            long bulkMaxBytes,
            int initialChunkTarget,
            IntUnaryOperator applyBackpressure,
            ChunkTargetAdjuster adjustChunkTarget,
            String baseUrl,
            String indexName,
            String indexKey,
            ItemPreparer<T> preparer,
            ChunkObserver chunkObserver) {
        return runInternal(token, items, buildWorkers, bulkMaxBytes, initialChunkTarget,
                applyBackpressure, adjustChunkTarget, baseUrl, indexName, indexKey,
                preparer, chunkObserver, null);
    }

    private static <T> Result runInternal(
            ExportRunToken token, List<T> items, int buildWorkers, long bulkMaxBytes,
            int initialChunkTarget, IntUnaryOperator applyBackpressure,
            ChunkTargetAdjuster adjustChunkTarget, String baseUrl, String indexName,
            String indexKey, ItemPreparer<T> preparer, ChunkObserver chunkObserver,
            AtomicInteger sliceConsumed) {
        if (items == null || items.isEmpty()) {
            return new Result(0, 0, 0, 0, 0L, 0L, 0L, 0L, initialChunkTarget, Math.max(1, buildWorkers));
        }
        if (!RuntimeConfig.isExportRunActive(token)) {
            return new Result(0, 0, 0, 0, 0L, 0L, 0L, 0L, initialChunkTarget, Math.max(1, buildWorkers));
        }
        if (!SnapshotFlushExecutor.beginRun(token)) {
            return new Result(0, 0, 0, 0, 0L, 0L, 0L, 0L, initialChunkTarget, Math.max(1, buildWorkers));
        }
        RunCancellation cancellation = new RunCancellation(Thread.currentThread());
        ACTIVE_RUNS.put(token.generation(), cancellation);
        boolean acquired = false;
        try {
            ENGINE_GATE.acquire();
            acquired = true;
            if (!isLive(token, cancellation)) {
                return new Result(0, 0, 0, 0, 0L, 0L, 0L, 0L, initialChunkTarget, Math.max(1, buildWorkers));
            }
            return runExclusive(
                    token,
                    cancellation,
                    items,
                    buildWorkers,
                    bulkMaxBytes,
                    initialChunkTarget,
                    applyBackpressure,
                    adjustChunkTarget,
                    baseUrl,
                    indexName,
                    indexKey,
                    preparer,
                    chunkObserver,
                    sliceConsumed);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Result(0, 0, 0, 0, 0L, 0L, 0L, 0L, initialChunkTarget, Math.max(1, buildWorkers));
        } finally {
            if (acquired) {
                ENGINE_GATE.release();
            }
            ACTIVE_RUNS.remove(token.generation(), cancellation);
            if (cancellation.cancelled.get()) {
                Thread.interrupted();
            }
        }
    }

    private static <T> Result runExclusive(
            ExportRunToken token,
            RunCancellation cancellation,
            List<T> items,
            int buildWorkers,
            long bulkMaxBytes,
            int initialChunkTarget,
            IntUnaryOperator applyBackpressure,
            ChunkTargetAdjuster adjustChunkTarget,
            String baseUrl,
            String indexName,
            String indexKey,
            ItemPreparer<T> preparer,
            ChunkObserver chunkObserver,
            AtomicInteger sliceConsumed) {
        int workers = Math.max(1, buildWorkers);
        StartupSliceTiming timing = sliceConsumed == null ? null : BulkHttpTiming.sliceTiming(token);
        SourceCursor cursor = new SourceCursor(sliceConsumed, timing, bulkMaxBytes);
        BlockingQueue<Object> queue = new ArrayBlockingQueue<>(queueCapacity(workers, initialChunkTarget));
        LongAdder buildNanos = new LongAdder();
        LongAdder preparationFailures = new LongAdder();
        long buildWallStartNs = System.nanoTime();
        boolean buildWallEnded = false;
        long buildWallMs = 0L;
        ExecutorService buildPool = Executors.newFixedThreadPool(workers, r -> {
            Thread thread = new Thread(r, "burp-exporter-snapshot-build");
            thread.setDaemon(true);
            return thread;
        });

        for (int worker = 0; worker < workers; worker++) {
            buildPool.execute(() -> drainWorkerItems(
                    token,
                    cancellation,
                    items,
                    cursor,
                    preparer,
                    buildNanos,
                    preparationFailures,
                    queue));
        }

        ChunkFlushCoordinator flushCoordinator = new ChunkFlushCoordinator(
                token,
                cancellation,
                queue,
                baseUrl,
                indexName,
                indexKey,
                applyBackpressure,
                adjustChunkTarget,
                chunkObserver,
                initialChunkTarget);
        cancellation.flushCoordinator = flushCoordinator;

        int processed = 0;
        int buildersRemaining = workers;
        long drainNanos = 0L;
        long estBytes = 0L;
        List<PreparedExportDocument> chunk = new ArrayList<>(initialChunkTarget);
        List<SnapshotMemoryBudget.Reservation> chunkReservations = new ArrayList<>();

        try {
            // Each builder enqueues its marker after its last document. Once all markers
            // arrive, only flush wakeups can remain; hand the final chunk directly to drain.
            while (buildersRemaining > 0) {
                if (!isLive(token, cancellation)) {
                    chunk.clear();
                    flushCoordinator.cancelAll();
                    break;
                }
                Object taken;
                boolean readyBeforePoll = timing != null && chunk.isEmpty() && flushCoordinator.oldestDone();
                long pollStart = System.nanoTime();
                try {
                    taken = flushCoordinator.pollNext(pollStart, cursor, chunkReservations);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
                if (taken == null || taken == FLUSH_PARTIAL) {
                    // Builders may be waiting for this partial chunk's reservations. Do not
                    // require a full chunk or worker completion before releasing it to delivery.
                    if (!chunk.isEmpty() && isLive(token, cancellation)) {
                        if (timing != null && taken == null) timing.partialTimeout(flushCoordinator.hasPending());
                        flushCoordinator.submit(chunk, chunkReservations);
                        chunk = new ArrayList<>(flushCoordinator.chunkTarget());
                        chunkReservations = new ArrayList<>();
                        estBytes = 0L;
                    } else {
                        if (timing != null && flushCoordinator.oldestDone()) {
                            timing.completedFlushPoll(readyBeforePoll);
                        }
                        flushCoordinator.awaitPending();
                    }
                    continue;
                }
                if (taken == POISON) {
                    if (--buildersRemaining == 0) {
                        buildWallMs = (System.nanoTime() - buildWallStartNs) / 1_000_000L;
                        buildWallEnded = true;
                    }
                    continue;
                }
                QueuedPreparedDocument queued = (QueuedPreparedDocument) taken;
                boolean transferred = false;
                try {
                    PreparedExportDocument prepared = queued.document();
                    if (!isLive(token, cancellation)) break;
                    SnapshotPacing.paceItem(processed);
                    processed++;
                    long maxBytes = effectiveBulkMaxBytes(bulkMaxBytes);
                    long docBytes = prepared.resolvedBulkBytes();
                    // Oversized singles retain full Files output; the search sender fits a
                    // derived copy and enforces its own live bulk-byte postcondition.
                    boolean countCapReached = chunk.size() >= flushCoordinator.chunkTarget();
                    boolean wouldExceedBytes = !chunk.isEmpty() && (estBytes + docBytes) > maxBytes;
                    boolean oversizedSingle = docBytes > maxBytes;
                    if (wouldExceedBytes || countCapReached || (oversizedSingle && !chunk.isEmpty())) {
                        flushCoordinator.submit(chunk, chunkReservations);
                        chunk = new ArrayList<>(flushCoordinator.chunkTarget());
                        chunkReservations = new ArrayList<>();
                        estBytes = 0L;
                    }
                    chunk.add(prepared);
                    chunkReservations.add(queued.reservation());
                    transferred = true;
                    estBytes += docBytes;
                } finally {
                    if (!transferred) queued.reservation().close();
                }
            }
            if (!chunk.isEmpty() && isLive(token, cancellation)) {
                if (timing != null) timing.finalChunk(chunk.size());
                flushCoordinator.submit(chunk, chunkReservations);
                chunkReservations = new ArrayList<>();
            }
            if (isLive(token, cancellation)) {
                long drainStart = System.nanoTime();
                flushCoordinator.awaitAll();
                drainNanos = System.nanoTime() - drainStart;
            } else {
                flushCoordinator.cancelAll();
            }
        } finally {
            chunkReservations.forEach(reservation -> reservation.close());
            flushCoordinator.cancelAll();
            buildPool.shutdownNow();
            try {
                buildPool.awaitTermination(Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS, TimeUnit.MILLISECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            Object abandoned;
            while ((abandoned = queue.poll()) != null) {
                if (abandoned instanceof QueuedPreparedDocument prepared) {
                    prepared.reservation().close();
                }
            }
            flushCoordinator.awaitAccepted();
            flushCoordinator.finishWaitLog();
            if (!buildWallEnded) {
                buildWallMs = (System.nanoTime() - buildWallStartNs) / 1_000_000L;
            }
        }

        long buildCpuMs = buildNanos.sum() / 1_000_000L;
        int failedPreparations = preparationFailures.intValue();
        if (failedPreparations > 0 && RuntimeConfig.isExportRunActive(token)) {
            Logger.logWarnPanelOnly("[SnapshotExport] "
                    + (indexKey == null || indexKey.isBlank() ? "Snapshot" : indexKey)
                    + ": skipped " + failedPreparations
                    + " item(s) whose document preparation failed; remaining items continued.");
        }
        Result result = new Result(
                flushCoordinator.attempted(),
                flushCoordinator.success(),
                failedPreparations,
                flushCoordinator.chunks(),
                flushCoordinator.totalChunkBytes(),
                buildWallMs,
                buildCpuMs,
                flushCoordinator.flushMs(),
                flushCoordinator.fileFlushMs(),
                flushCoordinator.openSearchFlushMs(),
                flushCoordinator.chunkTarget(),
                workers);
        if (timing != null) timing.finish(result, drainNanos);
        return result;
    }

    /**
     * Resolves the per-chunk byte ceiling for assembly.
     *
     * <p>Adaptive destinations always use the live {@link BulkByteBudget} so Soft Outage shrinks
     * apply to new chunks immediately. Non-adaptive paths may honor a tighter caller cap (tests).
     * </p>
     */
    private static long effectiveBulkMaxBytes(long callerMaxBytes) {
        long live = Math.max(1L, BulkByteBudget.currentMaxBytes());
        if (!BulkByteBudget.isAdaptiveDestination() && callerMaxBytes > 0L) {
            return Math.min(live, callerMaxBytes);
        }
        return live;
    }

    private static long sumResolvedBulkBytes(List<PreparedExportDocument> documents) {
        if (documents == null || documents.isEmpty()) {
            return 0L;
        }
        long total = 0L;
        for (PreparedExportDocument document : documents) {
            if (document != null) {
                total += document.resolvedBulkBytes();
            }
        }
        return total;
    }

    private static boolean isLive(ExportRunToken token, RunCancellation cancellation) {
        return cancellation != null
                && !cancellation.cancelled.get()
                && RuntimeConfig.isExportRunActive(token)
                && !Thread.currentThread().isInterrupted();
    }

    /** Claims contiguous source slots only after memory admission, including skipped slots. */
    private static final class SourceCursor {
        private final AtomicInteger consumed;
        private final StartupSnapshotCoordinator.SliceBudget budget;
        private final StartupSliceTiming timing;
        private final long callerMaxBytes;
        private volatile long waitingBytes;

        private SourceCursor(AtomicInteger sliceConsumed, StartupSliceTiming timing, long callerMaxBytes) {
            this.timing = timing;
            this.callerMaxBytes = callerMaxBytes;
            consumed = sliceConsumed == null ? new AtomicInteger() : sliceConsumed;
            budget = sliceConsumed == null ? null : StartupSnapshotCoordinator.startSlice();
        }

        private boolean allowsNext(int size) {
            int count = consumed.get();
            return count < size && (budget == null || budget.allowsNext(count));
        }

        // The cursor serializes admission, so at most one builder can be waiting for memory.
        private SnapshotMemoryBudget.Reservation acquire(long estimate, BooleanSupplier active,
                BlockingQueue<Object> queue) throws InterruptedException {
            var reservation = MEMORY_BUDGET.tryAcquire(estimate, active, this::admissionBytes);
            if (reservation != null || !active.getAsBoolean()) return reservation;
            waitingBytes = Math.max(1L, estimate);
            try {
                if (queue.isEmpty()) queue.offer(WAKEUP);
                return MEMORY_BUDGET.acquire(estimate, active, this::admissionBytes);
            } finally {
                waitingBytes = 0L;
            }
        }

        private boolean requiresFlush(List<SnapshotMemoryBudget.Reservation> chunk) {
            long waiting = waitingBytes;
            return waiting > 0L && !chunk.isEmpty() && MEMORY_BUDGET.requiresFlush(chunk, waiting, admissionBytes());
        }

        private long admissionBytes() {
            if (budget == null) return MAX_BUILD_AHEAD_BYTES;
            // Two representations per chunk; one assembly chunk overlaps the live flush slots.
            long chunks = 1L + Math.min(MAX_IN_FLIGHT_FLUSHES, BulkByteBudget.maxInFlightFlushes());
            long bytes = effectiveBulkMaxBytes(callerMaxBytes);
            long multiplier = 2L * chunks;
            return bytes > MAX_BUILD_AHEAD_BYTES / multiplier
                    ? MAX_BUILD_AHEAD_BYTES : bytes * multiplier;
        }
    }

    private static <T> void drainWorkerItems(
            ExportRunToken token,
            RunCancellation cancellation,
            List<T> items,
            SourceCursor cursor,
            ItemPreparer<T> preparer,
            LongAdder buildNanos,
            LongAdder preparationFailures,
            BlockingQueue<Object> queue) {
        try {
            while (isLive(token, cancellation)) {
                int index;
                SnapshotMemoryBudget.Reservation reservation;
                // A builder cannot claim a later slot while an earlier slot awaits admission.
                // Expiration therefore leaves one exact, unprocessed suffix for continuation.
                synchronized (cursor) {
                    if (!cursor.allowsNext(items.size())) break;
                    index = cursor.consumed.get();
                    long estimatedBytes;
                    long estimateStart = cursor.timing == null ? 0L : System.nanoTime();
                    try {
                        estimatedBytes = preparer.estimatedMemoryBytes(items.get(index));
                    } catch (RuntimeException unavailable) {
                        estimatedBytes = MAX_BUILD_AHEAD_BYTES;
                    }
                    long admissionStart = cursor.timing == null ? 0L : System.nanoTime();
                    reservation = cursor.acquire(estimatedBytes,
                            () -> isLive(token, cancellation) && cursor.allowsNext(items.size()), queue);
                    if (cursor.timing != null) {
                        // Under the cursor a live slot can lose admission only to the turn budget.
                        cursor.timing.admission(index, admissionStart - estimateStart, System.nanoTime() - admissionStart,
                                reservation == null && isLive(token, cancellation));
                    }
                    if (reservation == null) break;
                    cursor.consumed.incrementAndGet();
                }
                boolean queued = false;
                try {
                    long buildStartNs = System.nanoTime();
                    PreparedExportDocument prepared;
                    try {
                        prepared = preparer.prepare(items.get(index));
                    } finally {
                        long elapsed = System.nanoTime() - buildStartNs;
                        buildNanos.add(elapsed);
                        if (cursor.timing != null) cursor.timing.prepared(elapsed);
                    }
                    if (prepared != null && isLive(token, cancellation)) {
                        long bytes = prepared.resolvedBulkBytes();
                        // Account for both serialized bytes and the retained document tree.
                        reservation.accountPreparedBytes(bytes > Long.MAX_VALUE / 2L ? Long.MAX_VALUE : bytes * 2L);
                        while (isLive(token, cancellation)
                                && !(queued = queue.offer(new QueuedPreparedDocument(prepared, reservation),
                                        QUEUE_POLL_MS, TimeUnit.MILLISECONDS))) {
                            // Stop and cancellation remain observable behind a full queue.
                        }
                    }
                } catch (RuntimeException e) {
                    preparationFailures.increment();
                    Logger.logDebug("[SnapshotExport] Item preparation failed for "
                            + (items.get(index) == null ? "null" : items.get(index).getClass().getSimpleName())
                            + ": " + DiagnosticText.exceptionMessage(e));
                } finally {
                    if (!queued) reservation.close();
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            while (!cancellation.cancelled.get()) {
                try {
                    if (queue.offer(POISON, QUEUE_POLL_MS, TimeUnit.MILLISECONDS)) {
                        break;
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    private static FlushOutcome flushChunkSync(
            ExportRunToken token,
            RunCancellation cancellation,
            String baseUrl,
            String indexName,
            String indexKey,
            List<PreparedExportDocument> snapshot,
            IntUnaryOperator applyBackpressure,
            ChunkTargetAdjuster adjustChunkTarget,
            int chunkTarget) {
        if (!isLive(token, cancellation)) {
            return null;
        }
        int adjustedTarget = applyBackpressure == null ? chunkTarget : applyBackpressure.applyAsInt(chunkTarget);
        if (!isLive(token, cancellation)) {
            return null;
        }
        int attemptedChunk = snapshot.size();
        long chunkBytes = sumResolvedBulkBytes(snapshot);
        long flushStartNs = System.nanoTime();
        BulkPushOutcome outcome = ExportRunContext.call(
                token,
                () -> SearchClientWrapper.pushPreparedBulk(baseUrl, indexName, indexKey, snapshot));
        long chunkFlushMs = (System.nanoTime() - flushStartNs) / 1_000_000L;
        if (!allowsFlushCompletion(token)) {
            return null;
        }
        long fileFlushMs = outcome.fileFlushMs();
        long openSearchFlushMs = outcome.openSearchFlushMs();
        if (fileFlushMs < 0L && openSearchFlushMs < 0L) {
            openSearchFlushMs = chunkFlushMs;
        }
        int sent = outcome.successCount();
        int nextTarget = adjustChunkTarget == null
                ? adjustedTarget
                : adjustChunkTarget.adjust(adjustedTarget, attemptedChunk, sent, chunkBytes);
        return new FlushOutcome(
                attemptedChunk, sent, chunkBytes, chunkFlushMs, fileFlushMs, openSearchFlushMs, nextTarget, snapshot, outcome);
    }

    /**
     * Adjusts the document-count target after a chunk flush.
     *
     * <p>Flushes may complete concurrently, so implementations must be thread-safe. A runtime
     * exception is treated as a failed flush by the asynchronous coordinator.</p>
     */
    @FunctionalInterface
    public interface ChunkTargetAdjuster {
        /**
         * @param currentTarget active doc-count target before the flush
         * @param attemptedChunk documents in the flushed chunk
         * @param succeededChunk documents accepted by sinks
         * @param chunkBytes estimated prepared NDJSON bytes in the flushed chunk
         * @return next doc-count target
         */
        int adjust(int currentTarget, int attemptedChunk, int succeededChunk, long chunkBytes);
    }

    private record FlushOutcome(
            int attempted,
            int success,
            long chunkBytes,
            long flushMs,
            long fileFlushMs,
            long openSearchFlushMs,
            int nextChunkTarget,
            List<PreparedExportDocument> snapshot,
            BulkPushOutcome bulkOutcome) {
    }

    private static boolean allowsFlushCompletion(ExportRunToken token) {
        return !RuntimeConfig.isExportStopForceAbortRequested()
                && !RuntimeConfig.isExportStopBudgetExpired()
                && ExportRunContext.callForDrain(token, ExportRunContext::allowsRunMutation);
    }

    private static final class ChunkFlushCoordinator {
        private final ExportRunToken token;
        private final RunCancellation cancellation;
        private final BlockingQueue<Object> queue;
        private final String baseUrl;
        private final String indexName;
        private final String indexKey;
        private final IntUnaryOperator applyBackpressure;
        private final ChunkTargetAdjuster adjustChunkTarget;
        private final ChunkObserver chunkObserver;
        private final SnapshotFlushWaitLog flushWaitLog;
        private final List<PendingFlush> inFlight = new CopyOnWriteArrayList<>();
        private int chunkTarget;
        private int attempted;
        private int success;
        private int chunks;
        private long totalChunkBytes;
        private long flushMs;
        private long fileFlushMs;
        private long openSearchFlushMs;

        ChunkFlushCoordinator(
                ExportRunToken token,
                RunCancellation cancellation,
                BlockingQueue<Object> queue,
                String baseUrl,
                String indexName,
                String indexKey,
                IntUnaryOperator applyBackpressure,
                ChunkTargetAdjuster adjustChunkTarget,
                ChunkObserver chunkObserver,
                int initialChunkTarget) {
            this.token = token;
            this.cancellation = cancellation;
            this.queue = queue;
            this.baseUrl = baseUrl;
            this.indexName = indexName;
            this.indexKey = indexKey;
            this.applyBackpressure = applyBackpressure;
            this.adjustChunkTarget = adjustChunkTarget;
            this.chunkObserver = chunkObserver;
            this.flushWaitLog = new SnapshotFlushWaitLog(indexName);
            this.chunkTarget = initialChunkTarget;
        }

        int chunkTarget() {
            return chunkTarget;
        }

        private void finishWaitLog() {
            if (allowsFlushCompletion(token)) {
                ExportRunContext.callForDrain(token, () -> {
                    flushWaitLog.finish();
                    return null;
                });
            }
        }

        int attempted() {
            return attempted;
        }

        int success() {
            return success;
        }

        int chunks() {
            return chunks;
        }

        long totalChunkBytes() {
            return totalChunkBytes;
        }

        long flushMs() {
            return flushMs;
        }

        long fileFlushMs() {
            return fileFlushMs;
        }

        long openSearchFlushMs() {
            return openSearchFlushMs;
        }

        /**
         * Hands a completed chunk to the async flusher.
         *
         * <p>The caller must not mutate {@code snapshot} after this call. {@link #run} satisfies
         * that by allocating a fresh chunk list for subsequent documents, which avoids an extra
         * per-chunk defensive copy on large WebSocket/history snapshots.</p>
         */
        void submit(List<PreparedExportDocument> snapshot,
                List<SnapshotMemoryBudget.Reservation> reservations) {
            if (snapshot.isEmpty() || !isLive(token, cancellation)) {
                reservations.forEach(reservation -> reservation.close());
                return;
            }
            while (isLive(token, cancellation)
                    && inFlight.size() >= BulkByteBudget.maxInFlightFlushes()) {
                awaitOldest();
            }
            if (!isLive(token, cancellation)) {
                reservations.forEach(reservation -> reservation.close());
                return;
            }
            int currentTarget = chunkTarget;
            PendingFlush pending = new PendingFlush(reservations);
            CompletableFuture<FlushOutcome> future;
            try {
                future = SnapshotFlushExecutor.supplyFlushAsync(
                        token,
                        () -> {
                            if (!pending.start()) return null;
                            try {
                                return flushChunkSync(
                                        token,
                                        cancellation,
                                        baseUrl,
                                        indexName,
                                        indexKey,
                                        snapshot,
                                        applyBackpressure,
                                        adjustChunkTarget,
                                        currentTarget);
                            } finally {
                                pending.finish();
                            }
                        });
            } catch (RuntimeException submissionFailure) {
                pending.abandon();
                throw submissionFailure;
            }
            future = future.exceptionally(error -> allowsFlushCompletion(token)
                    ? failureFlushOutcome(snapshot, currentTarget, error)
                    : null);
            pending.future = future;
            inFlight.add(pending);
            // Wake assembly only. It owns ordered observation and release, including on Stop.
            future.whenComplete((outcome, error) -> {
                if (queue.isEmpty()) queue.offer(WAKEUP);
            });
        }

        void awaitAll() {
            while (!inFlight.isEmpty() && isLive(token, cancellation)) {
                awaitOldest();
            }
            if (!isLive(token, cancellation)) cancelAll();
        }

        void awaitPending() {
            if (hasPending() && isLive(token, cancellation)) awaitOldest();
        }

        boolean hasPending() {
            return !inFlight.isEmpty();
        }

        boolean oldestDone() {
            return hasPending() && inFlight.get(0).future.isDone();
        }

        /** Accepts ready outcomes in order without extending the partial chunk's timeout. */
        Object pollNext(long started, SourceCursor cursor, List<SnapshotMemoryBudget.Reservation> chunk)
                throws InterruptedException {
            long timeout = TimeUnit.MILLISECONDS.toNanos(QUEUE_POLL_MS);
            StartupSliceTiming partial = chunk.isEmpty() ? null : cursor.timing;
            if (partial != null) partial.beginPartialPoll();
            while (isLive(token, cancellation)) {
                Object next = queue.poll();
                if (next != null && next != WAKEUP) return next;
                // A busy queue needs no wakeup. Recheck before blocking because builders may
                // need a completed chunk's reservations to produce the next item.
                if (oldestDone()) {
                    awaitOldest();
                    continue;
                }
                if (!hasPending() && cursor.requiresFlush(chunk)) return FLUSH_PARTIAL;
                long waitStart = System.nanoTime();
                long remaining = timeout - (waitStart - started);
                if (remaining <= 0L) return null;
                next = queue.poll(remaining, TimeUnit.NANOSECONDS);
                if (partial != null) partial.partialWait(System.nanoTime() - waitStart, hasPending());
                if (next != WAKEUP) return next;
            }
            return null;
        }

        void cancelAll() {
            cancellation.cancelled.set(true);
            for (PendingFlush pending : inFlight) {
                pending.abandon();
                pending.cancelIfQueued();
            }
        }

        /** Settles admitted flushes in submission order before the engine owner retires. */
        void awaitAccepted() {
            boolean interrupted = Thread.interrupted();
            long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(
                    RuntimeConfig.limitToExportStopBudgetMs(RuntimeConfig.EXPORT_STOP_UX_WALL_CLOCK_MS));
            try {
                while (!inFlight.isEmpty() && allowsFlushCompletion(token)) {
                    PendingFlush pending = inFlight.get(0);
                    long remaining = Math.min(deadline - System.nanoTime(), TimeUnit.MILLISECONDS.toNanos(
                            RuntimeConfig.limitToExportStopBudgetMs(RuntimeConfig.EXPORT_STOP_UX_WALL_CLOCK_MS)));
                    if (remaining <= 0L) break;
                    try {
                        FlushOutcome outcome = pending.future.get(
                                Math.min(remaining, TimeUnit.MILLISECONDS.toNanos(25L)), TimeUnit.NANOSECONDS);
                        inFlight.remove(pending);
                        acceptOutcome(outcome);
                    } catch (InterruptedException cancellationInterrupt) {
                        interrupted = true;
                    } catch (TimeoutException timeout) {
                        // Recheck force-abort and ownership without interrupting accepted I/O.
                    } catch (java.util.concurrent.ExecutionException | java.util.concurrent.CancellationException error) {
                        inFlight.remove(pending);
                    }
                }
            } finally {
                if (interrupted) Thread.currentThread().interrupt();
            }
        }

        private void acceptOutcome(FlushOutcome outcome) {
            if (outcome == null || !allowsFlushCompletion(token)) return;
            ExportRunContext.callForDrain(token, () -> {
                merge(outcome);
                if (chunkObserver != null) {
                    chunkObserver.onChunkFlushed(
                            outcome.snapshot(), outcome.bulkOutcome(), outcome.nextChunkTarget());
                }
                chunkTarget = outcome.nextChunkTarget();
                return null;
            });
        }

        private void awaitOldest() {
            int inFlightBeforeWait = inFlight.size();
            long startedNanos = System.nanoTime();
            PendingFlush pending = inFlight.get(0);
            CompletableFuture<FlushOutcome> oldest = pending.future;
            FlushOutcome outcome = null;
            try {
                // The HTTP transport owns its response timeout and retry hand-off. Waiting for the
                // same future preserves one authoritative outcome instead of abandoning a live
                // request that may still index or enqueue its own retry.
                outcome = oldest.get(FLUSH_SLOT_WATCHDOG_LOG_MS, TimeUnit.MILLISECONDS);
            } catch (TimeoutException timeout) {
                long waitedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedNanos);
                if (isLive(token, cancellation)) {
                    ExportStats.recordFlushSlotWaitMs(waitedMs);
                    Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                            + " Snapshot flush slot watchdog: index=" + indexName
                            + " waitedMs=" + waitedMs
                            + " limitMs=" + FLUSH_SLOT_WATCHDOG_LOG_MS
                            + " inFlightBeforeWait=" + inFlightBeforeWait
                            + " maxInFlightFlushes=" + BulkByteBudget.maxInFlightFlushes()
                            + " action=await_transport_outcome.");
                }
                try {
                    outcome = oldest.get();
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                } catch (Exception error) {
                    // Failure outcomes are already merged via exceptionally; ignore join noise.
                }
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
            } catch (Exception error) {
                // Failure outcomes are already merged via exceptionally; ignore join noise.
            }
            if (!oldest.isDone()) return;
            if (outcome == null && !oldest.isCompletedExceptionally()) {
                outcome = oldest.getNow(null);
            }
            inFlight.remove(pending);
            // Completion accounting and reservation handback have one owner. The observer sees
            // ordered outcomes before another builder can reuse this chunk's memory allowance.
            try {
                acceptOutcome(outcome);
            } finally {
                pending.abandon();
            }
            long waitedMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedNanos);
            if (!isLive(token, cancellation)) {
                return;
            }
            ExportStats.recordFlushSlotWaitMs(waitedMs);
            flushWaitLog.record(waitedMs, inFlightBeforeWait, BulkByteBudget.maxInFlightFlushes());
        }

        // Started delivery retains its result future and memory charge until the supplier exits.
        // Queued cancellation prevents entry; abandoning completed work releases immediately.
        private static final class PendingFlush {
            private final List<SnapshotMemoryBudget.Reservation> reservations;
            private CompletableFuture<FlushOutcome> future;
            private boolean started;
            private boolean finished;
            private boolean abandoned;

            private PendingFlush(List<SnapshotMemoryBudget.Reservation> reservations) {
                this.reservations = reservations;
            }

            synchronized boolean start() {
                if (abandoned) return false;
                started = true;
                return true;
            }

            synchronized void finish() {
                finished = true;
                if (abandoned) release();
            }

            synchronized void abandon() {
                abandoned = true;
                if (!started || finished) release();
            }

            synchronized void cancelIfQueued() {
                if (!started) future.cancel(false);
            }

            private void release() {
                reservations.forEach(reservation -> reservation.close());
                reservations.clear();
            }
        }

        private void merge(FlushOutcome outcome) {
            attempted += outcome.attempted();
            success += outcome.success();
            totalChunkBytes += outcome.chunkBytes();
            flushMs += outcome.flushMs();
            ExportStats.recordSnapshotChunkFlushMs(outcome.flushMs());
            if (outcome.fileFlushMs() >= 0L) {
                fileFlushMs += outcome.fileFlushMs();
            }
            if (outcome.openSearchFlushMs() >= 0L) {
                openSearchFlushMs += outcome.openSearchFlushMs();
            }
            chunks++;
        }

        private FlushOutcome failureFlushOutcome(
                List<PreparedExportDocument> snapshot,
                int adjustedTarget,
                Throwable error) {
            if (!allowsFlushCompletion(token)) {
                return null;
            }
            int attemptedChunk = snapshot.size();
            long chunkBytes = sumResolvedBulkBytes(snapshot);
            String message = DiagnosticText.exceptionMessage(error);
            Logger.logWarnPanelOnly("[SnapshotExport] Chunk flush failed for "
                    + indexName + ": " + message
                    + " action=bulk_sender_owns_retry.");
            // The bulk/retry layer is the sole enqueue owner. The async wrapper reports the failed
            // chunk but must not duplicate the sender's normal retry hand-off.
            BulkPushOutcome bulkOutcome = new BulkPushOutcome(
                    attemptedChunk,
                    0,
                    BulkOutcomeBreakdown.classified(0, attemptedChunk));
            return new FlushOutcome(
                    attemptedChunk,
                    0,
                    chunkBytes,
                    0L,
                    -1L,
                    -1L,
                    adjustedTarget,
                    snapshot,
                    bulkOutcome);
        }
    }
}
