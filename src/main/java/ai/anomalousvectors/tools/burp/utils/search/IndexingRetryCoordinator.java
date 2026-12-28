package ai.anomalousvectors.tools.burp.utils.search;

import java.io.IOException;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.SearchRecoveryBootstrap;
import ai.anomalousvectors.tools.burp.sinks.TrafficRouteBucket;
import ai.anomalousvectors.tools.burp.sinks.SingleDocOutcomeRecorder;
import ai.anomalousvectors.tools.burp.utils.ControlStatusBridge;
import ai.anomalousvectors.tools.burp.utils.ExportAdmissionController;
import ai.anomalousvectors.tools.burp.utils.ExportControlBridge;
import ai.anomalousvectors.tools.burp.utils.ExportPressureLogThrottler;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.Workers;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.config.TrafficToolCatalog;
import ai.anomalousvectors.tools.burp.utils.config.TrafficToolCatalog.Tool;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.export.BulkOutcomeBreakdown;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.export.SearchBodyPrefixFitter;

/**
 * Coordinates search-database retries and bounded fallback queues for failed writes.
 *
 * <p>Single-document writes make one immediate attempt and then offer the document to a retry
 * queue. Bulk writes retry with backoff before queueing only the failed items. A dedicated drain
 * thread periodically retries queued work.</p>
 *
 * <p>Thread-safe. Public push methods may block on offered-load pacing, retry backoff, and HTTP
 * completion. Lifecycle methods coordinate the background drain through an ownership lock.
 * Canceled push outcomes do not become destination failures; Stop separately accounts for
 * undrained retry work discarded at the run boundary.</p>
 */
public final class IndexingRetryCoordinator {

    /** Document-count safety rail; byte budget from {@link ExportAdmissionController} is primary. */
    private static final int MAX_QUEUE_SIZE_PER_INDEX =
            ExportAdmissionController.RETRY_DOC_SAFETY_RAIL;
    private static final int CONSECUTIVE_FAILURES_BEFORE_CHECK = 3;
    private static final int DRAIN_INTERVAL_MS_NORMAL = 5_000;
    private static final int DRAIN_INTERVAL_MS_OUTAGE = 30_000;
    private static final int BULK_RETRY_ATTEMPTS = 3;
    private static final long BACKOFF_BASE_MS = 1_000;
    private static final int BACKOFF_MULTIPLIER = 2;
    private static final int OUTAGE_LOG_THROTTLE_MS = 30_000;
    private static final long[] AUTHORIZATION_PROBE_BACKOFF_MS = {
            5_000L, 15_000L, 30_000L, 60_000L
    };

    private static final long DRAIN_SHUTDOWN_TIMEOUT_MS = 1_000;
    /**
     * Join budget for export Stop when the background drain may still be blocked on an in-flight
     * bulk HTTP call.
     *
     * <p>Stop should return quickly after the operator clicks Stop. Interrupt the drain thread and
     * wait briefly; remaining work is either finished by the short Stop retry drain or discarded as
     * Permanent Drops. Do not wait out the full classic bulk response timeout.</p>
     */
    public static final long STOP_DRAIN_THREAD_JOIN_MS = 20_000L;

    /**
     * Maximum wall time Stop spends actively retrying the database retry queue before discarding
     * what remains.
     *
     * <p>Kept short so Stop feels responsive. Transient failures keep retrying while export is
     * running; Stop is allowed to abandon leftovers as Permanent Drops.</p>
     */
    public static final long STOP_RETRY_DRAIN_TIMEOUT_MS = 20_000L;

    private static final ExportPressureLogThrottler.RunScoped RETRY_PRESSURE_LOGS =
            new ExportPressureLogThrottler.RunScoped("SearchRetry");

    /**
     * Outcome of a Stop-time retry drain attempt.
     *
     * @param attempted documents dequeued for at least one push attempt
     * @param recovered documents successfully indexed during the drain
     * @param remaining documents still queued when the drain budget ended
     */
    public record StopDrainResult(int attempted, int recovered, int remaining) {
    }

    private final RetryQueue queue;
    private final AtomicInteger consecutiveFailures = new AtomicInteger(0);
    private final AtomicBoolean outageMode = new AtomicBoolean(false);
    private final AtomicBoolean authorizationRecoveryPaused = new AtomicBoolean(false);
    private final AtomicInteger authorizationProbeAttempts = new AtomicInteger();
    private volatile long lastOutageLogTime = 0;
    private volatile long authorizationPausedAtMs;
    private volatile long nextAuthorizationProbeAtMs;
    private volatile String authorizationFailureDetail = "";
    private volatile Thread drainThread;
    private volatile String lastDrainBaseUrl = "";
    private final Object drainThreadLock = new Object();
    private final Object retryOwnershipLock = new Object();
    private long retryGeneration;
    private ExportRunToken retiredRetryRun;
    private final AtomicReference<DrainInFlight> drainInFlight = new AtomicReference<>();
    private volatile AuthorizationProbe authorizationProbe =
            IndexingRetryCoordinator::testConnectionWithRuntimeConfig;
    private volatile RecoveryPreparer recoveryPreparer =
            SearchRecoveryBootstrap::ensureSelectedIndexes;

    @FunctionalInterface
    interface AuthorizationProbe {
        /**
         * Tests whether current runtime credentials can reach the destination.
         *
         * @param baseUrl effective destination URL
         * @return non-null connection status
         * @throws RuntimeException if probe setup cannot produce a status
         */
        SearchConnectionStatus test(String baseUrl);
    }

    @FunctionalInterface
    interface RecoveryPreparer {
        /**
         * Revalidates selected indexes after authorization returns.
         *
         * @param baseUrl effective destination URL
         * @param token export run that owns the recovery attempt
         * @return non-null recovery preparation result
         */
        SearchRecoveryBootstrap.RecoveryPreparation prepare(
                String baseUrl,
                ExportRunToken token);
    }

    /** Captured before failure processing; final discard invalidates all prior admissions. */
    private record RetryOwnership(ExportRunToken token, long generation) {}

    private record DrainInFlight(
            String indexName,
            String indexKey,
            List<PreparedExportDocument> documents,
            LogDelivery diagnostics) {
    }

    /** Stop-local scheduling never retains payloads or delays another index's first attempt. */
    private record StopRetryDelay(int failures, long nextAttemptNanos) {}

    /**
     * Creates a coordinator with a fresh bounded retry queue.
     *
     * <p>Production code should normally use {@link #getInstance()}. This constructor remains
     * public so focused tests can create isolated coordinators.</p>
     */
    public IndexingRetryCoordinator() {
        this.queue = new RetryQueue(MAX_QUEUE_SIZE_PER_INDEX);
    }

    /**
     * Returns the shared coordinator used by production export paths.
     *
     * @return process-wide coordinator instance
     */
    public static IndexingRetryCoordinator getInstance() {
        return Holder.INSTANCE;
    }

    private static final class Holder {
        private static final IndexingRetryCoordinator INSTANCE = new IndexingRetryCoordinator();
    }

    /**
     * Pushes a single document with one immediate destination attempt.
     *
     * <p>On failure, offers to the retry queue; if the queue is full, the document is dropped and
     * this method returns {@code false}.</p>
     *
     * @param baseUrl search-database base URL
     * @param indexName target index name
     * @param document the document to index
     * @param indexKey short index key for stats (e.g. {@code "traffic"})
     * @return {@code true} if indexed successfully, {@code false} otherwise
     */
    SearchClientWrapper.SingleDocPushResult pushDocumentWithResult(
            String baseUrl,
            String indexName,
            Map<String, Object> document,
            String indexKey) {
        if (document == null) {
            return new SearchClientWrapper.SingleDocPushResult(false, BulkOutcomeBreakdown.empty(), null);
        }
        return pushPreparedDocumentWithResult(
                baseUrl, ExportDocumentIdentity.prepare(indexName, indexKey, document));
    }

    /**
     * Pushes one already-prepared document and queues the same prepared entry if retry is needed.
     *
     * <p>Initial failure accounting and retry handoff finish inside accepted run ownership, including
     * cooperative Stop. Permanent rejection is counted immediately; retries retain operation identity.</p>
     *
     * @param baseUrl search-database base URL
     * @param document prepared document to index
     * @return structured single-document outcome
     */
    SearchClientWrapper.SingleDocPushResult pushPreparedDocumentWithResult(
            String baseUrl,
            PreparedExportDocument document) {
        if (document == null) {
            return new SearchClientWrapper.SingleDocPushResult(false, BulkOutcomeBreakdown.empty(), null);
        }
        RetryOwnership ownership = captureRetryOwnership();
        ExportRunToken operationToken = ownership.token();
        // The facade admits delivery before preparing and writing Files. Stop may invalidate
        // the run between those steps and this database handoff; retain its explicit drain owner.
        if (!RuntimeConfig.isExportRunActive(operationToken)
                && (ExportRunContext.currentToken() == null || ExportRunContext.isStale())) {
            return new SearchClientWrapper.SingleDocPushResult(false, BulkOutcomeBreakdown.empty(), null);
        }
        return ExportRunContext.callForDrain(operationToken,
                () -> pushAcceptedDocument(baseUrl, document, ownership));
    }

    /** Checks the original admission again after Files, before either kind of one-shot write. */
    private boolean canPushAccepted(RetryOwnership ownership, List<PreparedExportDocument> documents) {
        if (!ExportRunContext.allowsRunMutation() || !isRetryOwnershipCurrent(ownership)) {
            return false;
        }
        String indexKey = documents.getFirst().indexKey();
        if ((!RuntimeConfig.isExportReady() && !RuntimeConfig.isExportStopping())
                || !RuntimeConfig.isSearchExportEnabled()) {
            recordCurrentPermanentDrops(indexKey, documents, "search destination not ready");
            return false;
        }
        if (!canContinueSingleDelivery()) {
            recordCurrentPermanentDrops(indexKey, documents, "export stopped before initial push");
            return false;
        }
        ensureDrainThreadStarted();
        return true;
    }

    /** Log events share a request, but never train payload growth or earn extra inline attempts. */
    void pushAcceptedLogBatch(String baseUrl, List<PreparedExportDocument> documents) {
        RetryOwnership ownership = captureRetryOwnership();
        if (!canPushAccepted(ownership, documents)) return;
        PreparedExportDocument first = documents.getFirst();
        String indexKey = first.indexKey();
        if (isAuthorizationRecoveryPaused()) {
            ExportStats.recordFailure(indexKey, documents.size());
            ExportStats.recordLastError(indexKey, "Authorization recovery paused");
            queueAcceptedRetry(ownership, first, documents);
            return;
        }
        String activeBaseUrl = resolveBaseUrlForOperation(baseUrl);
        var result = pushOnceWithCompleteOutcomes(activeBaseUrl, first.indexName(), documents);
        if (!ExportRunContext.allowsRunMutation() || !isRetryOwnershipCurrent(ownership)) return;
        ExportStats.recordBulkBreakdown(indexKey, result.breakdown());
        if (result.successCount() > 0) {
            consecutiveFailures.set(0);
            ExportStats.recordDatabaseSuccess();
            long bytes = 0L;
            for (var document : documents) bytes += document.estimatedBulkBytes();
            for (var failure : result.failedItems) bytes -= documents.get(failure.index()).estimatedBulkBytes();
            for (int noop : result.noopIndexes) bytes -= documents.get(noop).estimatedBulkBytes();
            ExportStats.recordExportedBytes(indexKey, bytes);
        }
        if (result.breakdown().failed() > 0) {
            ExportStats.recordLastError(indexKey, result.failedItems.getFirst().reason());
            handleAcceptedFailures(ownership, activeBaseUrl, documents, result.failedItems, result.successCount());
        }
    }

    /** Finishes one admitted initial attempt before its facade releases delivery ownership. */
    private SearchClientWrapper.SingleDocPushResult pushAcceptedDocument(
            String baseUrl, PreparedExportDocument document, RetryOwnership ownership) {
        if (!canPushAccepted(ownership, List.of(document))) {
            return new SearchClientWrapper.SingleDocPushResult(false, BulkOutcomeBreakdown.empty(), null);
        }
        if (isAuthorizationRecoveryPaused()) {
            SingleDocOutcomeRecorder.record(
                    document.indexKey(), false, true, "Authorization recovery paused");
            queueAcceptedRetry(ownership, document, List.of(document));
            return new SearchClientWrapper.SingleDocPushResult(
                    false,
                    BulkOutcomeBreakdown.empty(),
                    "authorization_recovery_paused");
        }
        String activeBaseUrl = resolveBaseUrlForOperation(baseUrl);

        // Always attempt once; shared cooldown in PreparedBulkSender paces capacity pressure.
        // Soft outage must not skip live pushes entirely or Start-time singles (settings) stall
        // until the drain interval while export looks failed.
        SearchClientWrapper.SingleDocPushResult result =
                SearchClientWrapper.doPushPreparedDocument(activeBaseUrl, document);
        if (!ExportRunContext.allowsRunMutation() || !isRetryOwnershipCurrent(ownership)) {
            return result;
        }
        if (result.success()) {
            consecutiveFailures.set(0);
            ExportStats.recordDatabaseSuccess();
            return result;
        }
        // Empty outcomes represent cancellation/admission refusal, not a rejected document.
        if (result.breakdown().failed() == 0) return result;
        SingleDocOutcomeRecorder.record(
                document.indexKey(), false, true, result.failureDetail());
        handleAcceptedFailures(ownership, activeBaseUrl, List.of(document), result.failedItems, 0);
        return result;
    }

    private void handleAcceptedFailures(RetryOwnership ownership, String activeBaseUrl,
            List<PreparedExportDocument> documents, List<SearchClientWrapper.FailedItem> failures, int successes) {
        if (successes == 0) ExportStats.recordDatabaseFailure();
        PreparedExportDocument document = documents.getFirst();
        List<PreparedExportDocument> retry = filterCurrentFailures(ownership,
                documents, failures, successes, document.indexName(), document.indexKey());
        if (retry.isEmpty()) return;
        if (RuntimeConfig.isExportRunning()) {
            if (BulkRateLimitBackoff.isCoolingDown()) {
                enterSoftCapacityOutageFromBulk();
            } else if (successes == 0) {
                int fails = consecutiveFailures.incrementAndGet();
                if (maybeEnterOutageMode(activeBaseUrl, fails)) {
                    recordCurrentPermanentDrops(
                            document.indexKey(), retry, "search destination auto-disabled");
                    return;
                }
            }
        }

        queueAcceptedRetry(ownership, document, retry);
    }

    /** Applies the same remaining-budget and ownership checks to singles and grouped log events. */
    private void queueAcceptedRetry(RetryOwnership ownership,
            PreparedExportDocument document, List<PreparedExportDocument> retry) {
        if (!ExportRunContext.allowsRunMutation() || !isRetryOwnershipCurrent(ownership)) return;
        boolean deliveryAllowed = canContinueSingleDelivery();
        boolean stopDrain = RuntimeConfig.isExportStopping() && deliveryAllowed;
        if (!deliveryAllowed || (!RuntimeConfig.isExportReady() && !stopDrain)) {
            recordCurrentPermanentDrops(
                    document.indexKey(), retry, "export stopped before retry enqueue");
            return;
        }

        offerAllAccountingDrops(ownership, document.indexName(), document.indexKey(), retry);
        if (isRetryOwnershipCurrent(ownership) && authorizationRecoveryPaused.get()) {
            postAuthorizationPauseStatus();
        }
    }

    /** The initial handoff and retry enqueue share the original Stop deadline and cancellation. */
    private static boolean canContinueSingleDelivery() {
        return !RuntimeConfig.isExportStopForceAbortRequested()
                && !Thread.currentThread().isInterrupted()
                && (!RuntimeConfig.isExportStopping() || RuntimeConfig.remainingExportStopBudgetMs() > 0L);
    }

    /**
     * One-shot push for Stop/unload final documents when {@link RuntimeConfig#isExportReady()} is false.
     *
     * <p>Does not enqueue retries; callers must finish before {@link SearchConnector#closeAll()}.</p>
     *
     * @param baseUrl search database base URL passed by the caller
     * @param document prepared document to index
     * @return push outcome with optional root failure detail
     */
    SearchClientWrapper.SingleDocPushResult pushPreparedDocumentDuringShutdown(
            String baseUrl,
            PreparedExportDocument document) {
        if (document == null) {
            return new SearchClientWrapper.SingleDocPushResult(
                    false, BulkOutcomeBreakdown.empty(), "document is null");
        }
        if (!RuntimeConfig.isSearchExportEnabled()) {
            recordCurrentPermanentDrops(
                    document.indexKey(), List.of(document), "search destination disabled during shutdown");
            return new SearchClientWrapper.SingleDocPushResult(
                    false, BulkOutcomeBreakdown.empty(),
                    RuntimeConfig.searchDestinationDisplayName() + " export disabled");
        }
        String activeBaseUrl = resolveBaseUrlForOperation(baseUrl);
        if (activeBaseUrl == null || activeBaseUrl.isBlank()) {
            recordCurrentPermanentDrops(
                    document.indexKey(), List.of(document), "search URL unavailable during shutdown");
            return new SearchClientWrapper.SingleDocPushResult(
                    false, BulkOutcomeBreakdown.empty(), RuntimeConfig.searchDestinationDisplayName() + " URL not configured");
        }
        SearchClientWrapper.SingleDocPushResult result = SearchClientWrapper.doPushPreparedDocument(
                activeBaseUrl, document);
        if (result.success()) {
            consecutiveFailures.set(0);
            ExportStats.recordDatabaseSuccess();
        } else if (result.breakdown().failed() > 0) {
            ExportStats.recordDatabaseFailure();
            ExportStats.recordBulkBreakdown(document.indexKey(), result.breakdown());
            recordCurrentPermanentDrops(
                    document.indexKey(), List.of(document), "shutdown push failed without retry ownership");
        }
        return result;
    }

    /**
     * Pushes one document and queues it for bounded retry when the initial attempt fails.
     *
     * <p>The call may block on pacing and HTTP completion. It returns {@code false} when the
     * document is rejected, queued, dropped, cancelled, or belongs to a stale export run.</p>
     *
     * @param baseUrl destination URL; live runtime configuration takes precedence when available
     * @param indexName full target index name
     * @param document document to prepare and send; {@code null} is treated as failed
     * @param indexKey logical index key used for accounting
     * @return {@code true} only when the initial push indexes the document
     */
    public boolean pushDocument(String baseUrl, String indexName, Map<String, Object> document, String indexKey) {
        return pushDocumentWithResult(baseUrl, indexName, document, indexKey).success();
    }

    /**
     * Pushes documents in bulk. Up to 3 attempts with exponential backoff.
     *
     * <p>On partial failure, queues only the failed items. On full failure after retries, queues
     * the whole batch if within queue capacity.</p>
     *
     * @param baseUrl search-database base URL
     * @param indexName target index name
     * @param documents documents to index
     * @param indexKey short index key for stats (e.g. {@code "traffic"})
     * @return number of documents successfully indexed
     */
    public int pushBulk(String baseUrl, String indexName, List<Map<String, Object>> documents, String indexKey) {
        if (documents == null || documents.isEmpty()) {
            return 0;
        }
        List<PreparedExportDocument> prepared = new ArrayList<>(documents.size());
        for (Map<String, Object> document : documents) {
            prepared.add(ExportDocumentIdentity.prepare(indexName, indexKey, document));
        }
        return pushPreparedBulkWithResult(baseUrl, indexName, prepared, indexKey).successCount();
    }

    /**
     * Pushes prepared documents in bulk using pre-serialized NDJSON when available.
     *
     * <p>The method may block for retries and HTTP completion. Failed documents retain their
     * prepared identity when accepted by the bounded retry queue. A batch consisting entirely
     * of throttled items goes directly to that queue for retry after the index cooldown.</p>
     *
     * @param baseUrl destination URL; live runtime configuration takes precedence when available
     * @param indexName full target index name
     * @param documents prepared documents; {@code null} or empty returns zero
     * @param indexKey logical index key used for accounting and retry routing
     * @return number of documents indexed during this call
     * @see #pushBulk
     */
    public int pushPreparedBulk(
            String baseUrl,
            String indexName,
            List<PreparedExportDocument> documents,
            String indexKey) {
        return pushPreparedBulkWithResult(baseUrl, indexName, documents, indexKey).successCount();
    }

    SearchClientWrapper.BulkResult pushPreparedBulkWithResult(
            String baseUrl,
            String indexName,
            List<PreparedExportDocument> documents,
            String indexKey) {
        if (documents == null || documents.isEmpty()) {
            return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of());
        }
        RetryOwnership ownership = captureRetryOwnership();
        ExportRunToken operationToken = ownership.token();
        if (!RuntimeConfig.isExportRunActive(operationToken)) {
            return transientFailureResult(documents.size(), "stale_export_run");
        }
        if (!ExportRunContext.allowsRunMutation()) {
            return transientFailureResult(documents.size(), "stale_export_run");
        }
        if (!RuntimeConfig.isExportReady() || !RuntimeConfig.isSearchExportEnabled()) {
            recordCurrentPermanentDrops(indexKey, documents, "search destination not ready");
            return transientFailureResult(documents.size(), "search_destination_not_ready");
        }
        ensureDrainThreadStarted();
        if (isAuthorizationRecoveryPaused()) {
            offerAllAccountingDrops(ownership, indexName, indexKey, documents);
            if (isRetryOwnershipCurrent(ownership)) postAuthorizationPauseStatus();
            return transientFailureResult(documents.size(), "authorization_recovery_paused");
        }
        String activeBaseUrl = resolveBaseUrlForOperation(baseUrl);

        SearchClientWrapper.BulkResult lastResult =
                new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of());
        List<PreparedExportDocument> toQueue = new ArrayList<>();
        boolean failurePartitioned = false;
        boolean inOutage = outageMode.get();
        int maxAttempts = inOutage ? 1 : BULK_RETRY_ATTEMPTS;
        for (int attempt = 1; attempt <= maxAttempts; attempt++) {
            SearchClientWrapper.BulkResult result = SearchClientWrapper.doPushPreparedBulkWithDetails(
                    activeBaseUrl, indexName, documents);
            lastResult = result;
            if (!ExportRunContext.allowsRunMutation()
                    || !RuntimeConfig.isExportRunActive(operationToken)) {
                return result;
            }
            if (isOnlyDocumentTooLargeOutcome(documents, result)) {
                // Local size gate — not destination capacity. Permanent-drop and return without
                // Soft Outage / AIMD shrink.
                consecutiveFailures.set(0);
                if (result.successCount() > 0) {
                    ExportStats.recordDatabaseSuccess();
                    BatchSizeController.getInstance().recordSuccess(result.successCount());
                    BulkByteBudget.recordFailure(result.failedItems);
                }
                filterCurrentFailures(ownership,
                        documents, result.failedItems, result.successCount(), indexName, indexKey);
                return result;
            }
            if (result.successCount() == documents.size()) {
                consecutiveFailures.set(0);
                ExportStats.recordDatabaseSuccess();
                BatchSizeController.getInstance().recordSuccess(result.successCount());
                noteFullPayloadBulkSuccess(
                        indexKey, result.maxSuccessfulRequestBytes());
                return result;
            }
            if (result.successCount() > 0) {
                BatchSizeController.getInstance().recordPartialSuccess(result.successCount(), documents.size());
                BulkByteBudget.recordFailure(result.failedItems);
                consecutiveFailures.set(0);
                ExportStats.recordDatabaseSuccess();
                toQueue = filterCurrentFailures(ownership,
                        documents, result.failedItems, result.successCount(), indexName, indexKey);
                failurePartitioned = true;
                break;
            }
            // HTTP pressure already set a shared cooldown. A fully throttled HTTP 200 needs
            // partitioning now so the next attempt respects the index cooldown.
            if (BulkRateLimitBackoff.isCoolingDown() || attempt == maxAttempts
                    || (result.failedItems.size() == documents.size()
                            && result.failedItems.stream().allMatch(item -> item.policy().retryableItemPressure()))) {
                if (!SearchPushCancellation.shouldSuppressFailureAccounting()) {
                    BatchSizeController.getInstance().recordFailure(documents.size());
                    BulkByteBudget.recordFailure(result.failedItems);
                    ExportStats.recordDatabaseFailure();
                }
                toQueue = filterCurrentFailures(ownership,
                        documents, result.failedItems, result.successCount(), indexName, indexKey);
                failurePartitioned = true;
                break;
            }
            if (!waitBackoffDelay(attempt)) {
                toQueue = new ArrayList<>(documents);
                failurePartitioned = true;
                break;
            }
        }

        if (!isRetryOwnershipCurrent(ownership)) return lastResult;
        if (!SearchPushCancellation.shouldSuppressFailureAccounting()) {
            if (BulkRateLimitBackoff.isCoolingDown()) {
                enterSoftCapacityOutageFromBulk();
            } else {
                int fails = consecutiveFailures.incrementAndGet();
                if (maybeEnterOutageMode(activeBaseUrl, fails)) {
                    recordCurrentPermanentDrops(
                            indexKey,
                            failurePartitioned ? toQueue : documents,
                            "search destination auto-disabled");
                    return lastResult;
                }
            }
        }

        if (!RuntimeConfig.isExportReady()) {
            recordCurrentPermanentDrops(
                    indexKey,
                    failurePartitioned ? toQueue : documents,
                    "export stopped before retry enqueue");
            return lastResult;
        }

        if (!toQueue.isEmpty()) {
            if (toQueue.size() <= MAX_QUEUE_SIZE_PER_INDEX) {
                offerAllAccountingDrops(ownership, indexName, indexKey, toQueue);
            } else {
                recordRetryQueueDrops(indexKey, toQueue);
                RETRY_PRESSURE_LOGS.record(
                        "retry_batch_too_large." + indexKey, toQueue.size(), this::retryPressureContext);
            }
        }
        if (isRetryOwnershipCurrent(ownership) && authorizationRecoveryPaused.get()) {
            postAuthorizationPauseStatus();
        }
        return lastResult;
    }

    /**
     * Clears queued retry state and resets outage/failure tracking without touching successful stats.
     *
     * <p>Used when export is intentionally stopped or a Start attempt fails, so queued retries do
     * not continue behind a stopped UI. Discarded documents are counted as
     * {@link ExportStats#recordPermanentDrop(String, long)} and logged as WARN so Permanent Drops
     * and outstanding Failures stay honest after Stop.</p>
     */
    public void clearPendingWork() {
        clearPendingWork(captureRetryOwnership().token());
    }

    /**
     * Publishes changed retry-pressure totals after the run's final drain/discard.
     *
     * <p>Caller must invoke outside retry ownership locks. Repeated completion is silent and
     * cannot retire summaries belonging to a replacement run.</p>
     *
     * @param token completed run
     */
    public static void finishPressureLogs(ExportRunToken token) {
        RETRY_PRESSURE_LOGS.finish(token);
    }

    /**
     * Resets retry retirement and diagnostics after test lifecycle cleanup.
     *
     * <p>Caller must retire workers and clear pending work first. Runtime tests reuse run numbers;
     * invalidate earlier retry ownership and clear its retired token before a new test starts.</p>
     */
    public static void resetForTests() {
        IndexingRetryCoordinator coordinator = getInstance();
        synchronized (coordinator.retryOwnershipLock) {
            coordinator.retryGeneration++;
            coordinator.retiredRetryRun = null;
        }
        RETRY_PRESSURE_LOGS.resetForTests();
    }

    /**
     * Retires retry admission and discards queued/in-flight work for the specified run.
     *
     * <p>A delayed cleanup for another run is ignored. Admission, dequeue publication and discard
     * share a short ownership lock; HTTP, backoff and document preparation remain outside it.</p>
     *
     * @param token run being stopped or disabled; {@code null} is ignored
     */
    public void clearPendingWork(ExportRunToken token) {
        Map<String, List<PreparedExportDocument>> discardedByIndex;
        synchronized (retryOwnershipLock) {
            if (!isRelevantRetryRun(token)) return;
            retryGeneration++;
            retiredRetryRun = token;
            discardedByIndex = queue.drainAll();
            DrainInFlight inFlight = drainInFlight.getAndSet(null);
            if (inFlight != null && !inFlight.documents().isEmpty()) {
                discardedByIndex.computeIfAbsent(inFlight.indexName(), ignored -> new ArrayList<>())
                        .addAll(inFlight.documents());
            }
            consecutiveFailures.set(0);
            outageMode.set(false);
            authorizationRecoveryPaused.set(false);
            authorizationProbeAttempts.set(0);
            authorizationPausedAtMs = 0L;
            nextAuthorizationProbeAtMs = 0L;
            authorizationFailureDetail = "";
            lastOutageLogTime = 0;
            lastDrainBaseUrl = "";
            BulkRateLimitBackoff.clear();
        }
        int discarded = 0;
        StringBuilder detail = new StringBuilder();
        for (Map.Entry<String, List<PreparedExportDocument>> entry : discardedByIndex.entrySet()) {
            List<PreparedExportDocument> docs = entry.getValue();
            if (docs == null || docs.isEmpty()) {
                continue;
            }
            int count = docs.size();
            discarded += count;
            String indexKey = docs.get(0).indexKey();
            if (indexKey == null || indexKey.isBlank()) {
                indexKey = shortIndexKeyFromFullName(entry.getKey());
            }
            ExportStats.recordPermanentDrop(indexKey, count);
            ExportStats.recordPermanentDropReason(ExportStats.PERMANENT_DROP_REASON_STOP, count);
            attributeTrafficRoutePermanentDrops(indexKey, docs);
            if (detail.length() > 0) {
                detail.append(", ");
            }
            detail.append(indexKey).append('=').append(count);
        }
        if (discarded > 0) {
            Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Discarded " + discarded
                    + " queued retry document(s) on Stop (not recovered; counted as Permanent Drops"
                    + (detail.length() > 0 ? ": " + detail : "")
                    + ").");
        }
    }

    /**
     * Actively retries queued documents during Stop while search connections are still open.
     *
     * <p>Call after {@link #stopDrainThread()} so this method owns the queue without racing the
     * background drain. Bypasses {@link RuntimeConfig#isExportReady()} because Stop has already
     * cleared the running flag. The background worker returns unresolved operations from its
     * last accepted batch to the same queue before it exits. Honors {@code timeoutMs} as a
     * wall-clock budget including cooldown waits. Remaining documents are left queued for
     * {@link #clearPendingWork()} to discard and warn about.</p>
     *
     * <p>Repeated transient failures back off per index within the same deadline. Ready indexes
     * precede those in cooldown. The bounded cooldown wait leaves documents queued so a newly
     * ready index can proceed. Waits hold no ownership lock and remain responsive to interruption,
     * force-stop and run replacement. Caller must not use the EDT.</p>
     *
     * @param timeoutMs maximum milliseconds to spend draining; values {@code <= 0} skip pushes
     * @return drain counters; never {@code null}
     */
    public StopDrainResult drainPendingRetriesDuringShutdown(long timeoutMs) {
        RetryOwnership ownership = captureRetryOwnership();
        int started = queue.totalSize();
        if (started == 0) {
            return new StopDrainResult(0, 0, 0);
        }
        if (!RuntimeConfig.isSearchExportEnabled()) {
            Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Search export disabled; skipping Stop retry drain ("
                    + started + " queued).");
            return new StopDrainResult(0, 0, started);
        }
        if (authorizationRecoveryPaused.get()) {
            Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Authorization recovery is still paused; skipping Stop retry drain ("
                    + started + " queued).");
            return new StopDrainResult(0, 0, started);
        }
        String baseUrl = resolveBaseUrlForOperation("");
        if (baseUrl == null || baseUrl.isBlank()) {
            Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " No search URL; skipping Stop retry drain ("
                    + started + " queued).");
            return new StopDrainResult(0, 0, started);
        }
        long budgetMs = Math.max(0L, timeoutMs);
        Logger.logInfoPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Stop drain: retrying " + started
                + " queued document(s) (budget " + budgetMs + " ms).");
        if (budgetMs == 0L) {
            return new StopDrainResult(0, 0, started);
        }
        long deadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMs);
        int recovered = 0;
        int attempted = 0;
        Map<String, StopRetryDelay> retryDelays = new LinkedHashMap<>();
        while (queue.totalSize() > 0 && System.nanoTime() < deadlineNanos) {
            if (!isRetryOwnershipCurrent(ownership)) break;
            if (RuntimeConfig.isExportStopForceAbortRequested() || Thread.currentThread().isInterrupted()) {
                Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                        + " Stop drain interrupted by force-stop (attempted=" + attempted
                        + " recovered=" + recovered + " remaining=" + queue.totalSize() + ").");
                break;
            }
            // Cap cooldown wait so a 60s shared deadline cannot consume the Stop budget unused.
            long remainingBudgetMs = TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime());
            if (remainingBudgetMs <= 0L) {
                break;
            }
            String indexName = null;
            long shortestCooldownMs = Long.MAX_VALUE;
            long nextAttemptNanos = deadlineNanos;
            for (String candidate : queue.nonEmptyIndexesByOldest(false)) {
                StopRetryDelay delay = retryDelays.get(candidate);
                if (delay != null && System.nanoTime() < delay.nextAttemptNanos()) {
                    nextAttemptNanos = Math.min(nextAttemptNanos, delay.nextAttemptNanos());
                    continue;
                }
                long cooldownMs = BulkRateLimitBackoff.remainingCooldownMs(candidate);
                if (cooldownMs < shortestCooldownMs) {
                    indexName = candidate;
                    shortestCooldownMs = cooldownMs;
                    if (cooldownMs == 0L) break;
                }
            }
            if (indexName == null) {
                awaitStopRetry(ownership, nextAttemptNanos);
                continue;
            }
            if (shortestCooldownMs > 0L && !BulkRateLimitBackoff.awaitIfNeeded(indexName,
                    Math.min(BulkRateLimitBackoff.STOP_DRAIN_MAX_COOLDOWN_WAIT_MS, remainingBudgetMs),
                    () -> shouldReselectStopIndex(ownership, retryDelays))) continue;
            // A cap rounded down to the remaining whole milliseconds can leave a fraction
            // of a millisecond. Apply the same minimum as the start of the loop.
            if (TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime()) <= 0L) break;
            int batchSize = Math.max(1, BatchSizeController.getInstance().getCurrentBatchSize());
            DrainInFlight polled = takeRetryBatch(ownership, indexName, batchSize);
            if (polled == null) {
                // Filtering a disabled source may have emptied this queue. Try the next one now.
                if (!queue.isEmpty(indexName)) awaitStopRetry(ownership, nextAttemptNanos);
                continue;
            }
            if (System.nanoTime() >= deadlineNanos || RuntimeConfig.isExportStopForceAbortRequested()
                    || Thread.currentThread().isInterrupted() || !isRetryOwnershipCurrent(ownership)) {
                // Re-queue the polled batch so Stop cleanup can discard it as Permanent Drops.
                completeRetryBatch(ownership, polled, polled.documents());
                break;
            }
            List<PreparedExportDocument> batch = polled.documents();
            attempted += batch.size();
            String indexKey = batch.get(0).indexKey();
            int requeued;
            var scope = polled.diagnostics().install();
            try (scope) {
                noteRetryDrainPush(indexKey, indexName, batch.size());
                var result = pushOnceWithCompleteOutcomes(baseUrl, indexName, batch);
                requeued = settleStopRetry(ownership, polled, result);
                if (requeued >= 0) {
                    recovered += result.successCount();
                    if (result.successCount() == 0) {
                        logRetryDrainFailure(indexKey, indexName, batch.size(), requeued, result);
                    }
                }
            }
            if (requeued < 0) break;
            if (requeued == 0) {
                retryDelays.remove(indexName);
            } else {
                StopRetryDelay previous = retryDelays.get(indexName);
                int failures = previous == null ? 1 : Math.min(4, previous.failures() + 1);
                long delayMs = Math.min(DRAIN_INTERVAL_MS_NORMAL, backoffDelayMs(failures));
                retryDelays.put(indexName, new StopRetryDelay(failures,
                        System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(delayMs)));
            }
        }
        if (!isRetryOwnershipCurrent(ownership)) {
            return new StopDrainResult(attempted, recovered, 0);
        }
        int remaining = queue.totalSize();
        Logger.logInfoPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Stop drain finished: recovered=" + recovered
                + " (evidence=bulk_item_success)"
                + " remaining=" + remaining
                + (remaining > 0
                        ? " (will discard as Permanent Drops on Stop cleanup)"
                        : "")
                + ".");
        return new StopDrainResult(attempted, recovered, remaining);
    }

    private static SearchClientWrapper.BulkResult pushOnceWithCompleteOutcomes(
            String baseUrl, String indexName, List<PreparedExportDocument> documents) {
        var result = SearchClientWrapper.doPushPreparedBulkWithDetails(baseUrl, indexName, documents);
        // Stop can cancel a later part of a split request. Without a complete set of outcomes
        // the partitioner retries all original IDs, so crediting a prefix would count it twice.
        if (result.successCount() + result.breakdown().failed() != documents.size()) {
            return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of());
        }
        return result;
    }

    /** Settles one accepted batch for either Stop owner. A retired owner returns {@code -1}. */
    private int settleStopRetry(RetryOwnership ownership, DrainInFlight inFlight,
            SearchClientWrapper.BulkResult result) {
        if (!isRetryOwnershipCurrent(ownership)) return -1;
        List<PreparedExportDocument> batch = inFlight.documents();
        int sent = result.successCount();
        FailurePartition partition = partitionFailures(batch, result.failedItems, sent);
        int requeued = completeRetryBatch(ownership, inFlight, partition);
        if (requeued < 0 || sent == 0) return requeued;
        if (!isRetryOwnershipCurrent(ownership)) return -1;
        recordSettledRecovery(inFlight, result, requeued);
        return requeued;
    }

    private void recordSettledRecovery(DrainInFlight inFlight, SearchClientWrapper.BulkResult result, int requeued) {
        List<PreparedExportDocument> batch = inFlight.documents();
        int sent = result.successCount();
        String indexKey = inFlight.indexKey();
        String indexName = inFlight.indexName();
        if (sent == batch.size()) {
            noteFullPayloadBulkSuccess(indexKey, result.maxSuccessfulRequestBytes());
        } else {
            BulkByteBudget.recordFailure(result.failedItems);
        }
        recordRetryRecovery(indexKey, batch, result);
        logRetryRecovery(indexKey, indexName, batch.size(), requeued, result);
        // Successes only: failures were already counted when first queued.
        ExportStats.recordRetryDrainBulkSuccess(indexKey, result.breakdown());
        ExportStats.recordExportedBytes(indexKey, estimateSuccessfulBytes(batch, result.breakdown().exportedCount()));
        ExportStats.recordDatabaseSuccess();
        if (sent == batch.size() && queue.size(indexName) == 0) {
            ExportStats.clearLastError(indexKey);
        }
    }

    /** A newly queued index or an expired retry delay can make a shorter Stop wait possible. */
    private boolean shouldReselectStopIndex(RetryOwnership ownership, Map<String, StopRetryDelay> retryDelays) {
        if (!isRetryOwnershipCurrent(ownership) || RuntimeConfig.isExportStopForceAbortRequested()) return true;
        if (BulkRateLimitBackoff.isCoolingDown()) return false;
        for (String index : queue.nonEmptyIndexesByOldest(false)) {
            StopRetryDelay delay = retryDelays.get(index);
            if ((delay == null || System.nanoTime() >= delay.nextAttemptNanos())
                    && !BulkRateLimitBackoff.isCoolingDown(index)) return true;
        }
        return false;
    }

    /** Polls only cancellation/ownership state while keeping failed work in the existing queue. */
    private void awaitStopRetry(RetryOwnership ownership, long nextAttemptNanos) {
        long remainingNanos = nextAttemptNanos - System.nanoTime();
        if (queue.totalSize() > 0 && isRetryOwnershipCurrent(ownership)
                && !RuntimeConfig.isExportStopForceAbortRequested()
                && !Thread.currentThread().isInterrupted()
                && remainingNanos > 0L) {
            // Recheck newly admitted indexes and changed source selections between short waits.
            LockSupport.parkNanos(Math.min(remainingNanos, TimeUnit.MILLISECONDS.toNanos(25L)));
        }
    }

    /**
     * Logs a WARN when Stats still show outstanding (unrecovered) exported failures after Stop.
     *
     * <p>Complements {@link #clearPendingWork()} discard warnings: outstanding can remain even when
     * the retry queue is empty (for example documents never queued, or permanent drops already
     * counted separately).</p>
     */
    public static void warnIfOutstandingFailuresRemain() {
        long total = ExportStats.getTotalOutstandingFailureCount();
        if (total <= 0L) {
            return;
        }
        StringBuilder message = new StringBuilder(128);
        message.append(RuntimeConfig.searchDestinationLogPrefix())
                .append(" Stop finished with ")
                .append(total)
                .append(" outstanding exported failure(s)");
        List<String> parts = new ArrayList<>();
        for (String key : ExportStats.getIndexKeys()) {
            long count = ExportStats.getOutstandingFailureCount(key);
            if (count > 0L) {
                parts.add(key + "=" + count);
            }
        }
        if (!parts.isEmpty()) {
            message.append(": ").append(String.join(", ", parts));
        }
        message.append('.');
        Logger.logWarnPanelOnly(message.toString());
    }

    /**
     * Returns the total number of documents currently waiting in all retry queues.
     *
     * @return non-negative queue depth
     */
    public int getTotalQueueSize() {
        return queue.totalSize();
    }

    /**
     * Removes pending traffic retries whose sources are no longer selected in the active run.
     *
     * <p>Caller must invoke off the EDT. Cleanup uses the latest selections, preserves retained
     * retry identities and byte accounting, and cannot affect a replacement run or an in-flight batch.
     * Selection changes are intentional skips, not retry-capacity or permanent delivery drops.</p>
     *
     * @param token active run that scheduled the cleanup
     * @return number of pending traffic retries removed; zero for an inactive run
     */
    public int purgeDisabledTraffic(ExportRunToken token) {
        synchronized (retryOwnershipLock) {
            if (!RuntimeConfig.isExportRunActive(token)) return 0;
            return queue.removeIf(document -> RuntimeConfig.isExportRunActive(token)
                    && !isRetrySourceSelected(document));
        }
    }

    /**
     * Offers failed prepared documents to the retry queue after a chunked (or other) bulk path
     * already recorded the failure.
     *
     * <p>Applies the same transient/permanent partition as prepared-bulk retries. Starts the drain
     * thread when needed. Safe to call from the traffic drain worker.</p>
     *
     * @param indexName target index name
     * @param indexKey short index key for stats (e.g. {@code "traffic"})
     * @param documents documents that were attempted in the failed bulk; {@code null}/empty ignored
     * @param failedItems per-item failures when available
     * @param knownSuccessCount aggregate successes for the same attempt
     * @return number of documents accepted into the retry queue
     */
    public int enqueueFailedPreparedDocuments(
            String indexName,
            String indexKey,
            List<PreparedExportDocument> documents,
            List<SearchClientWrapper.FailedItem> failedItems,
            int knownSuccessCount) {
        RetryOwnership ownership = captureRetryOwnership();
        if (documents == null || documents.isEmpty()) {
            return 0;
        }
        if (!ExportRunContext.allowsRunMutation()) {
            return 0;
        }
        List<PreparedExportDocument> toQueue = filterCurrentFailures(ownership,
                documents, failedItems, knownSuccessCount, indexName, indexKey);
        if (!isRetryOwnershipCurrent(ownership)) return 0;
        if (toQueue.isEmpty()) {
            return 0;
        }
        if (!RuntimeConfig.isSearchExportEnabled()) {
            recordCurrentPermanentDrops(indexKey, toQueue, "search destination disabled before retry enqueue");
            return 0;
        }
        // Allow enqueue while Stop is draining an in-flight chunked bulk (exportRunning already false).
        if (!RuntimeConfig.isExportReady() && !RuntimeConfig.isExportStopping()) {
            recordCurrentPermanentDrops(indexKey, toQueue, "export stopped before retry enqueue");
            return 0;
        }
        ensureDrainThreadStarted();
        int added;
        if (toQueue.size() <= MAX_QUEUE_SIZE_PER_INDEX) {
            added = offerAllAccountingDrops(ownership, indexName, indexKey, toQueue);
        } else {
            recordRetryQueueDrops(indexKey, toQueue);
            RETRY_PRESSURE_LOGS.record(
                    "retry_batch_too_large." + indexKey, toQueue.size(), this::retryPressureContext);
            added = 0;
        }
        if (added > 0) {
            Logger.logInfoPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Queued " + added + " document(s) for retry"
                    + " (index=" + indexName + ").");
        }
        return added;
    }

    /**
     * Exposes drain-thread liveness for lifecycle and unload-termination tests.
     *
     * @return {@code true} when the drain thread reference is non-null and still alive
     */
    public boolean isDrainThreadAlive() {
        Thread worker = drainThread;
        return worker != null && worker.isAlive();
    }

    /**
     * Interrupts and joins the drain thread with the short unload budget.
     *
     * <p>Prefer {@link #stopDrainThread(long)} from export Stop so an in-flight bulk can finish and
     * re-queue before the synchronous Stop drain runs.</p>
     *
     * @return {@code true} when no owner remains, {@code false} when the existing owner is still alive
     */
    public boolean stopDrainThread() {
        return stopDrainThread(DRAIN_SHUTDOWN_TIMEOUT_MS);
    }

    /**
     * Interrupts and joins the drain thread so callers own the retry queue without a poll race.
     *
     * <p>Safe to call from any thread and safe to call more than once. The owner reference remains
     * installed until termination, preventing a replacement drain from competing for the queue.
     * Callers must not begin a synchronous Stop drain when this method returns {@code false}.</p>
     *
     * @param joinTimeoutMs maximum milliseconds to wait for the drain thread to exit; {@code <= 0}
     *                      interrupts without waiting
     * @return {@code true} when no owner remains, {@code false} when the existing owner is still alive
     */
    public boolean stopDrainThread(long joinTimeoutMs) {
        Thread worker;
        synchronized (drainThreadLock) {
            worker = drainThread;
        }
        Workers.awaitThreadJoin(worker, joinTimeoutMs);
        if (worker != null && worker.isAlive()) {
            return false;
        }
        synchronized (drainThreadLock) {
            if (drainThread == worker) {
                drainThread = null;
            }
        }
        return true;
    }

    private boolean maybeEnterOutageMode(String baseUrl, int consecutiveFails) {
        if (consecutiveFails != CONSECUTIVE_FAILURES_BEFORE_CHECK) {
            return false;
        }
        Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Repeated push failures detected; testing destination health.");
        SearchConnectionStatus status = testConnectionWithRuntimeConfig(baseUrl);
        if (status.success()) {
            consecutiveFailures.set(0);
            return false;
        }
        SearchDestinationFailureKind kind = SearchDestinationFailureKind.classify(status);
        if (kind == SearchDestinationFailureKind.AUTH) {
            enterAuthorizationRecoveryPause(status);
            return false;
        }
        if (kind == SearchDestinationFailureKind.HARD) {
            outageMode.set(true);
            logOutageOnce();
            return handlePersistentDestinationFailure(status, kind);
        }
        if (!outageMode.getAndSet(true)) {
            ExportStats.recordSoftOutageEntry();
        }
        logOutageOnce();
        enterSoftCapacityOutage(status);
        return false;
    }

    /**
     * Keeps export enabled under gateway/transport pressure: queue + escalated backoff, no disable.
     *
     * @param status failed health probe classified as capacity pressure
     */
    private void enterSoftCapacityOutage(SearchConnectionStatus status) {
        consecutiveFailures.set(0);
        String detail = status == null || status.message() == null || status.message().isBlank()
                ? "capacity pressure"
                : DiagnosticText.singleLine(status.message(), 180);
        BulkRateLimitBackoff.noteCapacityProbeFailure(detail);
        int queued = queue.totalSize();
        Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Soft outage: capacity probe failed"
                + " queued=" + queued
                + " byteBudget=" + BulkByteBudget.currentMaxBytes()
                + " inFlightFlushes=" + BulkByteBudget.maxInFlightFlushes()
                + " cooldownActive=" + BulkRateLimitBackoff.isCoolingDown()
                + " pressureStreak=" + BulkRateLimitBackoff.pressureStreak()
                + " detail=" + detail + ".");
    }

    /**
     * Enters soft capacity outage when bulk capacity symptoms are already active without probing.
     */
    private void enterSoftCapacityOutageFromBulk() {
        if (!outageMode.getAndSet(true)) {
            ExportStats.recordSoftOutageEntry();
            Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Soft outage: entering from bulk pressure"
                    + " queued=" + queue.totalSize()
                    + " byteBudget=" + BulkByteBudget.currentMaxBytes()
                    + " inFlightFlushes=" + BulkByteBudget.maxInFlightFlushes()
                    + " cooldownActive=" + BulkRateLimitBackoff.isCoolingDown()
                    + " pressureStreak=" + BulkRateLimitBackoff.pressureStreak() + ".");
        }
        consecutiveFailures.set(0);
        logOutageOnce();
    }

    /**
     * Returns whether soft capacity outage mode is active.
     *
     * <p>When {@code true}, export stays enabled and the retry drain paces work under shared
     * capacity backoff. Surfaced on the Misc Stats {@code Soft Outage} row.</p>
     *
     * @return {@code true} while soft capacity outage is active
     */
    public boolean isSoftCapacityOutage() {
        return outageMode.get();
    }

    /**
     * Returns whether database sends are paused while authorization is re-probed.
     *
     * @return {@code true} after repeated 401/403 responses until recovery or Stop
     */
    public boolean isAuthorizationRecoveryPaused() {
        return authorizationRecoveryPaused.get();
    }

    /**
     * Returns when the current authorization pause began.
     *
     * @return epoch milliseconds, or {@code 0} when not paused
     */
    public long getAuthorizationPausedAtMs() {
        return authorizationPausedAtMs;
    }

    /**
     * Returns the latest authorization probe failure.
     *
     * @return concise failure detail; empty when not paused
     */
    public String getAuthorizationFailureDetail() {
        return authorizationFailureDetail;
    }

    /**
     * Returns when the next authorization probe may run.
     *
     * @return epoch milliseconds, or {@code 0} when not paused
     */
    public long getNextAuthorizationProbeAtMs() {
        return nextAuthorizationProbeAtMs;
    }

    /**
     * Contributes a live chunked-bulk 401/403 to the shared authorization-failure threshold.
     *
     * <p>Prepared snapshot paths already flow through this coordinator. Traffic's chunked sender
     * calls this hook so traffic-only runs receive the same recoverable pause policy.</p>
     *
     * @param baseUrl active destination URL
     * @param httpStatus HTTP response status
     */
    public void noteHttpAuthorizationFailure(String baseUrl, int httpStatus) {
        if ((httpStatus != 401 && httpStatus != 403)
                || authorizationRecoveryPaused.get()
                || !RuntimeConfig.isExportRunning()) {
            return;
        }
        int failures = consecutiveFailures.incrementAndGet();
        maybeEnterOutageMode(resolveBaseUrlForOperation(baseUrl), failures);
    }

    /**
     * Sets soft-outage state without producing pressure side effects.
     *
     * <p>Intended for isolated tests; callers must use a non-shared coordinator or restore the
     * previous state before allowing production work.</p>
     *
     * @param active replacement soft-outage state
     */
    void setSoftCapacityOutageForTests(boolean active) {
        outageMode.set(active);
    }

    /** Clears the consecutive-failure counter for isolated recovery tests. */
    void noteReachableProbeForTests() {
        consecutiveFailures.set(0);
    }

    /**
     * Replaces authorization-recovery collaborators for isolated tests.
     *
     * <p>Each {@code null} collaborator restores its production implementation. Hooks run on the
     * retry-drain thread and must honor the supplied run token, avoid blocking indefinitely, and
     * return non-null results.</p>
     *
     * @param probe replacement credential probe, or {@code null} for production behavior
     * @param preparer replacement index preparer, or {@code null} for production behavior
     */
    void setAuthorizationRecoveryHooksForTests(
            AuthorizationProbe probe,
            RecoveryPreparer preparer) {
        authorizationProbe = probe == null
                ? IndexingRetryCoordinator::testConnectionWithRuntimeConfig
                : probe;
        recoveryPreparer = preparer == null
                ? SearchRecoveryBootstrap::ensureSelectedIndexes
                : preparer;
    }

    /**
     * Enters authorization pause immediately and makes its first probe eligible.
     *
     * @param status failed status used for operator detail
     */
    void enterAuthorizationRecoveryPauseForTests(SearchConnectionStatus status) {
        enterAuthorizationRecoveryPause(status);
        nextAuthorizationProbeAtMs = 0L;
    }

    /**
     * Runs one eligible authorization-recovery probe synchronously.
     *
     * @param token active export run that owns resulting state mutations
     */
    void probeAuthorizationRecoveryForTests(ExportRunToken token) {
        maybeProbeAuthorizationRecovery(token);
    }

    /**
     * Records one fully successful payload bulk for shared recovery hysteresis.
     *
     * <p>Live traffic, prepared snapshots, and retry drains use this method. Single exporter,
     * logging, Stats, and health-probe requests do not, so they cannot clear Soft Outage. A partial
     * success must call {@link BulkByteBudget#recordFailure(List)} instead.</p>
     *
     * @param indexKey logical payload index key
     * @param bulkBytes successful NDJSON bytes
     */
    public void noteFullPayloadBulkSuccess(String indexKey, long bulkBytes) {
        boolean recoveryQualified = BulkByteBudget.recordFullPayloadSuccess(
                bulkBytes, canClearSoftOutageFromIndex(indexKey));
        if (!recoveryQualified || !outageMode.compareAndSet(true, false)) {
            return;
        }
        consecutiveFailures.set(0);
        Logger.logInfoPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Soft outage cleared: full payload recovery streak="
                + OfferedLoadGovernor.RECOVERY_SUCCESS_STREAK
                + " queued=" + queue.totalSize()
                + " byteBudget=" + BulkByteBudget.currentMaxBytes()
                + " offeredBytesPerSecond=" + OfferedLoadGovernor.currentBytesPerSecond()
                + " inFlightRequests=" + OfferedLoadGovernor.currentMaxInFlight() + ".");
    }

    private void enterAuthorizationRecoveryPause(SearchConnectionStatus status) {
        long now = System.currentTimeMillis();
        authorizationFailureDetail = conciseStatusDetail(status);
        if (authorizationRecoveryPaused.compareAndSet(false, true)) {
            authorizationPausedAtMs = now;
            authorizationProbeAttempts.set(0);
            nextAuthorizationProbeAtMs = now + AUTHORIZATION_PROBE_BACKOFF_MS[0];
            outageMode.set(false);
            Logger.logErrorPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Authorization recovery paused after repeated 401/403 responses."
                    + " Database sends and snapshot production are paused; queued work is retained."
                    + " Automatic probe in " + AUTHORIZATION_PROBE_BACKOFF_MS[0] / 1_000L
                    + "s. detail=" + authorizationFailureDetail + ".");
        }
        postAuthorizationPauseStatus();
    }

    private void maybeProbeAuthorizationRecovery(ExportRunToken token) {
        if (!authorizationRecoveryPaused.get()
                || !RuntimeConfig.isExportRunActive(token)
                || System.currentTimeMillis() < nextAuthorizationProbeAtMs) {
            return;
        }
        String baseUrl = resolveBaseUrlForOperation("");
        int attempt = authorizationProbeAttempts.incrementAndGet();
        Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Authorization recovery probe starting: attempt=" + attempt
                + " retainedRetryDocs=" + queue.totalSize() + ".");
        SearchConnectionStatus status = authorizationProbe.test(baseUrl);
        if (!RuntimeConfig.isExportRunActive(token) || !authorizationRecoveryPaused.get()) {
            return;
        }
        if (!status.success()) {
            authorizationFailureDetail = conciseStatusDetail(status);
            scheduleNextAuthorizationProbe(attempt);
            Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Authorization recovery probe failed: attempt=" + attempt
                    + " nextProbeInMs=" + Math.max(0L, nextAuthorizationProbeAtMs - System.currentTimeMillis())
                    + " detail=" + authorizationFailureDetail + ".");
            postAuthorizationPauseStatus();
            return;
        }

        SearchRecoveryBootstrap.RecoveryPreparation preparation =
                recoveryPreparer.prepare(baseUrl, token);
        if (!RuntimeConfig.isExportRunActive(token) || !authorizationRecoveryPaused.get()) {
            return;
        }
        if (!preparation.ready()) {
            authorizationFailureDetail = DiagnosticText.singleLine(preparation.detail(), 180);
            scheduleNextAuthorizationProbe(attempt);
            Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Authorization returned, but index revalidation is not ready:"
                    + " detail=" + authorizationFailureDetail
                    + " nextProbeInMs=" + Math.max(0L, nextAuthorizationProbeAtMs - System.currentTimeMillis())
                    + ".");
            postAuthorizationPauseStatus();
            return;
        }
        long pausedMs = Math.max(0L, System.currentTimeMillis() - authorizationPausedAtMs);
        authorizationRecoveryPaused.set(false);
        authorizationProbeAttempts.set(0);
        nextAuthorizationProbeAtMs = 0L;
        authorizationFailureDetail = "";
        authorizationPausedAtMs = 0L;
        consecutiveFailures.set(0);
        outageMode.set(false);
        Logger.logInfoPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Authorization recovery completed: pausedMs=" + pausedMs
                + " retainedRetryDocs=" + queue.totalSize() + ".");
        ControlStatusBridge.post(runningDestinationStatus());
    }

    private void scheduleNextAuthorizationProbe(int completedAttempt) {
        int delayIndex = Math.min(
                Math.max(0, completedAttempt),
                AUTHORIZATION_PROBE_BACKOFF_MS.length - 1);
        nextAuthorizationProbeAtMs =
                System.currentTimeMillis() + AUTHORIZATION_PROBE_BACKOFF_MS[delayIndex];
    }

    private void postAuthorizationPauseStatus() {
        long pausedSeconds = authorizationPausedAtMs <= 0L
                ? 0L
                : Math.max(0L, (System.currentTimeMillis() - authorizationPausedAtMs) / 1_000L);
        long retrySeconds = Math.max(
                0L,
                (nextAuthorizationProbeAtMs - System.currentTimeMillis() + 999L) / 1_000L);
        String paused = "Paused (authorization recovery"
                + "; " + pausedSeconds + "s"
                + "; retained retry=" + queue.totalSize()
                + "; traffic=" + ai.anomalousvectors.tools.burp.sinks.TrafficExportQueue.getCurrentSize()
                + "; next probe=" + retrySeconds + "s"
                + "; " + authorizationFailureDetail + ")";
        String files = RuntimeConfig.isAnyFileExportEnabled() ? "Files: Running\n" : "";
        ControlStatusBridge.post(files + RuntimeConfig.searchDestinationDisplayName() + ": " + paused);
    }

    private static String runningDestinationStatus() {
        String files = RuntimeConfig.isAnyFileExportEnabled() ? "Files: Running\n" : "";
        return files + RuntimeConfig.searchDestinationDisplayName() + ": Running";
    }

    private static String conciseStatusDetail(SearchConnectionStatus status) {
        if (status == null || status.message() == null || status.message().isBlank()) {
            return "authorization rejected";
        }
        return DiagnosticText.singleLine(status.message(), 180);
    }

    private boolean handlePersistentDestinationFailure(
            SearchConnectionStatus status,
            SearchDestinationFailureKind kind) {
        if (!RuntimeConfig.disableDatabaseDestination()) {
            return false;
        }
        clearPendingWork();
        boolean authFailure = kind == SearchDestinationFailureKind.AUTH
                || "Failed".equals(status.authenticationStatus());
        String failureKind = authFailure ? "authentication failures" : "connectivity failures";
        if (kind == SearchDestinationFailureKind.HARD && !authFailure) {
            failureKind = "configuration failures";
        }
        String detail = status.message() == null || status.message().isBlank()
                ? failureKind
                : failureKind + " (" + status.message() + ")";
        String recoveryHint = authFailure
                ? " Update credentials in Config (bearer/API key/session token may have expired), then Stop and Start."
                : " Fix the destination configuration, then Stop and Start.";
        if (RuntimeConfig.isAnyFileExportEnabled()) {
            String destination = RuntimeConfig.searchDestinationDisplayName();
            String message = destination + " export disabled after repeated " + detail
                    + ". Files export will continue." + recoveryHint;
            Logger.logErrorPanelOnly(RuntimeConfig.searchDestinationLogPrefix() + " " + message);
            ControlStatusBridge.post(message);
            return true;
        }
        String destination = RuntimeConfig.searchDestinationDisplayName();
        String message = destination + " export disabled after repeated " + detail
                + ". No destinations remain; export stopped." + recoveryHint;
        Logger.logErrorPanelOnly(RuntimeConfig.searchDestinationLogPrefix() + " " + message);
        ControlStatusBridge.post(message);
        ExportReporterLifecycle.stopAndClearPendingExportWork();
        ExportReporterLifecycle.releaseRunResourcesAsync();
        Logger.logInfoPanelOnly("[Export] Forced stop after destination auto-disable; syncing Start/Stop controls.");
        ExportControlBridge.notifyForcedStopped();
        return true;
    }

    private void logOutageOnce() {
        if (queue.totalSize() == 0) {
            return;
        }
        if (System.currentTimeMillis() - lastOutageLogTime < OUTAGE_LOG_THROTTLE_MS) {
            return;
        }
        lastOutageLogTime = System.currentTimeMillis();
        StringBuilder sb = new StringBuilder(RuntimeConfig.searchDestinationLogPrefix())
                .append(outageMode.get()
                        ? " Soft outage: queue snapshot "
                        : " Unreachable: queue snapshot ");
        for (String key : ExportStats.getIndexKeys()) {
            String indexName = indexNameFromKey(key);
            int size = queue.size(indexName);
            if (size > 0) {
                sb.append(key).append("=").append(size).append(" ");
            }
        }
        sb.append("byteBudget=").append(BulkByteBudget.currentMaxBytes())
                .append(" cooldownActive=").append(BulkRateLimitBackoff.isCoolingDown())
                .append(" pressureStreak=").append(BulkRateLimitBackoff.pressureStreak())
                .append('.');
        Logger.logWarnPanelOnly(sb.toString().replaceAll("  +", " ").strip());
    }

    private static boolean canClearSoftOutageFromIndex(String indexKey) {
        if (indexKey == null || indexKey.isBlank()) {
            return false;
        }
        return !"exporter".equals(indexKey);
    }

    private record RetryCandidate(String index, long cooldownMs, boolean exporterLast, long oldest) {}

    /**
     * Returns queued indexes in order of eligibility, then oldest retry age.
     *
     * <p>Under Soft Outage, equally eligible payloads precede {@code exporter} retries.</p>
     */
    private List<RetryCandidate> fairDrainIndexes() {
        List<RetryCandidate> candidates = new ArrayList<>();
        boolean outage = outageMode.get();
        for (String key : ExportStats.getIndexKeys()) {
            String index = indexNameFromKey(key);
            long oldest = queue.oldestEnqueuedAtMs(index);
            if (oldest < 0L) continue;
            long cooldownMs = BulkRateLimitBackoff.remainingCooldownMs(index);
            // Leave long waits queued for the next pass instead of occupying the only worker.
            if (cooldownMs >= DRAIN_INTERVAL_MS_NORMAL) continue;
            candidates.add(new RetryCandidate(index, cooldownMs, outage && "exporter".equals(key), oldest));
        }
        candidates.sort(Comparator.comparingLong((RetryCandidate c) -> c.cooldownMs())
                .thenComparing(c -> c.exporterLast()).thenComparingLong(c -> c.oldest()));
        return candidates;
    }

    /**
     * Logs an INFO panel line when the retry drain recovers previously failed documents.
     *
     * <p>Recovery is claimed only after a prepared bulk returns per-item success for those
     * documents ({@code evidence=bulk_item_success}). This is not a Stats-only bookkeeping line.</p>
     *
     * @param indexKey short index key
     * @param indexName full index name
     * @param attemptedCount all operations in this drain batch, including permanent rejections
     * @param stillQueuedCount documents from this batch re-queued after partial success
     * @param result acknowledged writes, no-ops and failures from the prepared bulk response
     */
    private static void logRetryRecovery(
            String indexKey,
            String indexName,
            int attemptedCount,
            int stillQueuedCount,
            SearchClientWrapper.BulkResult result) {
        int recoveredCount = result.successCount();
        if (recoveredCount <= 0) {
            return;
        }
        StringBuilder message = new StringBuilder(200);
        message.append(RuntimeConfig.searchDestinationLogPrefix())
                .append(" Recovered previously failed documents:")
                .append(" index=")
                .append(indexName == null || indexName.isBlank() ? indexKey : indexName)
                .append(" recovered=")
                .append(recoveredCount)
                .append(" successCount=")
                .append(recoveredCount)
                .append('/')
                .append(attemptedCount)
                .append(" evidence=bulk_item_success")
                .append(" exported=").append(result.breakdown().exportedCount())
                .append(" noop=").append(result.breakdown().noop())
                .append(" countedInRecoveredFailures=true");
        if (stillQueuedCount > 0) {
            message.append(" stillQueued=").append(stillQueuedCount);
        }
        message.append('.');
        LogDelivery.logRetryInfo(message.toString());
    }

    /**
     * Records a retry-drain push and emits an INFO start line so operators can see progress.
     *
     * @param indexKey short index key
     * @param indexName full index name
     * @param docs documents in this push batch
     */
    private void noteRetryDrainPush(String indexKey, String indexName, int docs) {
        if (docs <= 0) {
            return;
        }
        ExportStats.recordRetryAttempt(indexKey, docs);
        LogDelivery.logRetryInfo(RuntimeConfig.searchDestinationLogPrefix()
                + " Retry drain push starting:"
                + " index=" + (indexName == null || indexName.isBlank() ? indexKey : indexName)
                + " docs=" + docs
                + " queueRemainingBeforePush=" + queue.totalSize()
                + " softOutage=" + outageMode.get()
                + " cooldownActive=" + BulkRateLimitBackoff.isCoolingDown(indexName)
                + " byteBudget=" + BulkByteBudget.currentMaxBytes()
                + " inFlightFlushes=" + BulkByteBudget.maxInFlightFlushes()
                + " pressureStreak=" + BulkRateLimitBackoff.pressureStreak() + ".");
    }

    /**
     * Logs when a retry-drain push recovers nothing and documents are re-queued.
     *
     * @param indexKey short index key
     * @param indexName full index name
     * @param attemptedDocs documents pushed in this batch
     * @param requeuedDocs documents returned to the retry queue
     * @param result bulk result; may be {@code null}
     */
    private static void logRetryDrainFailure(
            String indexKey,
            String indexName,
            int attemptedDocs,
            int requeuedDocs,
            SearchClientWrapper.BulkResult result) {
        if (attemptedDocs <= 0) {
            return;
        }
        String cause = "unknown";
        if (result != null && result.failedItems != null && !result.failedItems.isEmpty()) {
            SearchClientWrapper.FailedItem first = result.failedItems.get(0);
            String type = DiagnosticText.singleLine(first.type(), 80);
            String reason = DiagnosticText.singleLine(first.reason(), 160);
            cause = type.isEmpty() ? reason : (reason.isEmpty() ? type : type + ": " + reason);
            cause = DiagnosticText.singleLine(cause, 160);
        } else if (result != null && result.breakdown() != null && result.breakdown().failed() > 0) {
            cause = "bulk_item_failures=" + result.breakdown().failed();
        } else {
            cause = "transport_or_empty_success";
        }
        Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Retry drain push failed:"
                + " index=" + (indexName == null || indexName.isBlank() ? indexKey : indexName)
                + " docs=" + attemptedDocs
                + " requeued=" + Math.max(0, requeuedDocs)
                + " recoveredThisPush=0"
                + " cooldownActive=" + BulkRateLimitBackoff.isCoolingDown(indexName)
                + " byteBudget=" + BulkByteBudget.currentMaxBytes()
                + " pressureStreak=" + BulkRateLimitBackoff.pressureStreak()
                + " cause=" + cause + ".");
    }

    private static String indexNameFromKey(String indexKey) {
        return RuntimeConfig.indexNameForKey(indexKey);
    }

    /**
     * Best-effort short index key when a queued document has no {@code indexKey}.
     *
     * @param fullIndexName full index name from the retry queue
     * @return matching {@link ExportStats} key, or {@code unknown}
     */
    private static String shortIndexKeyFromFullName(String fullIndexName) {
        if (fullIndexName == null || fullIndexName.isBlank()) {
            return "unknown";
        }
        for (String key : ExportStats.getIndexKeys()) {
            if (fullIndexName.equals(RuntimeConfig.indexNameForKey(key))) {
                return key;
            }
        }
        String lower = fullIndexName.toLowerCase(java.util.Locale.ROOT);
        for (String key : ExportStats.getIndexKeys()) {
            if (lower.endsWith("-" + key) || lower.endsWith("_" + key) || lower.equals(key)) {
                return key;
            }
        }
        return "unknown";
    }

    private void ensureDrainThreadStarted() {
        if (drainThread != null && drainThread.isAlive()) {
            return;
        }
        synchronized (drainThreadLock) {
            if (drainThread != null && drainThread.isAlive()) {
                return;
            }
            ExportRunToken token = RuntimeConfig.currentExportRunToken();
            drainThread = new Thread(
                    () -> ExportRunContext.call(token, () -> {
                        drainLoop(token);
                        return null;
                    }),
                    "SearchRetryDrain");
            drainThread.setDaemon(true);
            drainThread.start();
        }
    }

    private void drainLoop(ExportRunToken token) {
        drainLoopUntilStopped(token);
    }

    private void drainLoopUntilStopped(ExportRunToken token) {
        RetryOwnership ownership = captureRetryOwnership();
        while (true) {
            if (!RuntimeConfig.isExportRunActive(token)) {
                break;
            }
            // Soft capacity outage still has a reachable destination — drain at the normal cadence
            // so findings/sitemap recovery is not parked for 30s between attempts. Use the longer
            // interval only when outage mode is active and there is nothing queued yet.
            long interval = (outageMode.get() && queue.allEmpty())
                    ? DRAIN_INTERVAL_MS_OUTAGE
                    : DRAIN_INTERVAL_MS_NORMAL;
            if (!waitInterval(interval)) {
                break;
            }

            // Exit if ownership changed; Stop otherwise retains this reference until termination.
            if (drainThread != Thread.currentThread()) {
                break;
            }

            if (!RuntimeConfig.isExportRunActive(token) || !RuntimeConfig.isExportReady()) {
                break;
            }

            if (authorizationRecoveryPaused.get()) {
                maybeProbeAuthorizationRecovery(token);
                continue;
            }

            if (outageMode.get() && queue.totalSize() > 0) {
                if (System.currentTimeMillis() - lastOutageLogTime >= OUTAGE_LOG_THROTTLE_MS) {
                    lastOutageLogTime = System.currentTimeMillis();
                    Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix() + " Still unreachable. Queued: "
                            + queue.totalSize() + ". Will retry.");
                }
            }

            String baseUrl = resolveBaseUrlForOperation("");
            if (baseUrl.isBlank()) {
                continue;
            }
            maybeLogDestinationChange(baseUrl);

            if (!drainActivePass(ownership, baseUrl)) return;
        }
    }

    /** Attempts one byte-bounded batch per eligible index before the next drain interval. */
    private boolean drainActivePass(RetryOwnership ownership, String baseUrl) {
        for (RetryCandidate candidate : fairDrainIndexes()) {
            String indexName = candidate.index();
            // Leave the batch queued during a short wait. A new or extended deadline
            // belongs to a later pass and must not hold up this pass's other indexes.
            long delay = BulkRateLimitBackoff.remainingCooldownMs(indexName);
            if (delay > candidate.cooldownMs()) continue;
            if (!waitInterval(delay) || !RuntimeConfig.isExportRunActive(ownership.token())) return false;
            if (BulkRateLimitBackoff.isCoolingDown(indexName)) continue;
            int batchSize = BatchSizeController.getInstance().getCurrentBatchSize();
            DrainInFlight inFlight = takeRetryBatch(ownership, indexName, batchSize);
            if (inFlight != null && !drainActiveBatch(ownership, inFlight, baseUrl)) return false;
        }
        return true;
    }

    /** Returns false when the background worker has lost ownership or handed off to Stop. */
    private boolean drainActiveBatch(RetryOwnership ownership, DrainInFlight inFlight, String baseUrl) {
        var scope = inFlight.diagnostics().install();
        try (scope) {
            return pushAndSettleActiveBatch(ownership, inFlight, baseUrl);
        }
    }

    private boolean pushAndSettleActiveBatch(RetryOwnership ownership, DrainInFlight inFlight, String baseUrl) {
        ExportRunToken token = ownership.token();
        String indexName = inFlight.indexName();
        String indexKey = inFlight.indexKey();
        List<PreparedExportDocument> batch = inFlight.documents();
        noteRetryDrainPush(indexKey, indexName, batch.size());
        var result = pushOnceWithCompleteOutcomes(baseUrl, indexName, batch);
        if (!RuntimeConfig.isExportRunActive(token)) {
            // Stop joins this worker before draining the queue. Leaving this batch published
            // would prevent every subsequent dequeue, even on other indexes.
            ExportRunContext.callForDrain(token, () -> settleStopRetry(ownership, inFlight, result));
            return false;
        }
        if (!isRetryOwnershipCurrent(ownership)) return false;
        noteAuthorizationFailureFromResult(baseUrl, result);
        if (authorizationRecoveryPaused.get()) return completeRetryBatch(ownership, inFlight, batch);
        int sent = result.successCount();
        FailurePartition partition = partitionFailures(batch, result.failedItems, sent);
        int requeued = completeRetryBatch(ownership, inFlight, partition);
        if (requeued < 0) return false;
        boolean onlyTooLarge = isOnlyDocumentTooLargeOutcome(batch, result);
        if (sent == 0) {
            if (onlyTooLarge) return true;
            if (!SearchPushCancellation.shouldSuppressFailureAccounting()) {
                BatchSizeController.getInstance().recordFailure(batch.size());
                BulkByteBudget.recordFailure(result.failedItems);
                ExportStats.recordDatabaseFailure();
            }
            logRetryDrainFailure(indexKey, indexName, batch.size(), requeued, result);
            return true;
        }
        if (sent == batch.size() || onlyTooLarge) BatchSizeController.getInstance().recordSuccess(sent);
        else BatchSizeController.getInstance().recordPartialSuccess(sent, batch.size());
        recordSettledRecovery(inFlight, result, requeued);
        return true;
    }

    /**
     * Returns the currently effective destination URL for retries.
     *
     * <p>Retry and drain paths should honor live runtime destination changes. This method
     * prefers runtime config and falls back to call-site URL when runtime has not been set.</p>
     */
    static String resolveBaseUrlForOperation(String fallbackBaseUrl) {
        String runtimeBaseUrl = RuntimeConfig.searchBaseUrl();
        if (runtimeBaseUrl != null && !runtimeBaseUrl.isBlank()) {
            return runtimeBaseUrl.trim();
        }
        if (fallbackBaseUrl == null) {
            return "";
        }
        return fallbackBaseUrl.trim();
    }

    private void noteAuthorizationFailureFromResult(
            String baseUrl,
            SearchClientWrapper.BulkResult result) {
        if (result == null || result.failedItems == null || result.failedItems.isEmpty()) {
            return;
        }
        for (SearchClientWrapper.FailedItem item : result.failedItems) {
            String reason = item.reason() == null ? "" : item.reason();
            if (reason.contains("status 401")) {
                noteHttpAuthorizationFailure(baseUrl, 401);
                return;
            }
            if (reason.contains("status 403")) {
                noteHttpAuthorizationFailure(baseUrl, 403);
                return;
            }
        }
    }

    private static SearchConnectionStatus testConnectionWithRuntimeConfig(String baseUrl) {
        try {
            return SearchConnectionTester.safeTestConnection(SearchConnectionSettings.runtime(baseUrl));
        } catch (IOException e) {
            return new SearchConnectionStatus(RuntimeConfig.searchDestinationDisplayName(), false, "", "",
                    e.getMessage(), "Failed", "Not tested", "Not tested");
        }
    }

    private void maybeLogDestinationChange(String baseUrl) {
        String previous = lastDrainBaseUrl;
        if (baseUrl.equals(previous)) {
            return;
        }
        lastDrainBaseUrl = baseUrl;
        if (previous != null && !previous.isBlank() && queue.totalSize() > 0) {
            Logger.logInfoPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Retry drain destination updated while backlog exists: "
                    + DiagnosticText.value(previous) + " -> " + DiagnosticText.value(baseUrl));
        }
    }

    private String retryPressureContext() {
        return "retry_queue_total=" + queue.totalSize();
    }

    /**
     * Returns retry-queue depth for an index.
     *
     * @param indexName full index name
     * @return current non-negative document count
     */
    public int getQueueSize(String indexName) {
        return queue.size(indexName);
    }

    /**
     * Returns a non-destructive snapshot of documents currently queued for {@code indexName}.
     *
     * <p>Used by Stats traffic-source rows to attribute live Queued depth without dequeuing.</p>
     *
     * @param indexName full index name
     * @return immutable document list (never {@code null})
     */
    public List<PreparedExportDocument> snapshotQueuedDocuments(String indexName) {
        return queue.snapshotDocuments(indexName);
    }

    /**
     * Returns the enqueue timestamp (epoch ms) of the oldest queued document for the given index,
     * or {@code -1} when the queue is empty. Used by {@link ExportStats#getOldestQueuedAgeMs(String)}
     * to surface the {@code Oldest Queued Age} row on the Misc Stats panel.
     *
     * @param indexName full index name
     * @return enqueue epoch milliseconds, or {@code -1} when empty
     */
    public long getOldestQueuedEnqueuedAtMs(String indexName) {
        return queue.oldestEnqueuedAtMs(indexName);
    }

    /**
     * Returns the approximate total bytes of documents currently queued for retry on the given
     * index. Maintained incrementally on offer and dequeue; intended for low-frequency
     * observability callers (StatsPanel).
     *
     * @param indexName full index name
     * @return non-negative estimated bytes currently retained
     */
    public long getQueueBytesEstimate(String indexName) {
        return queue.bytesEstimate(indexName);
    }

    private static boolean waitBackoffDelay(int attempt) {
        return waitInterval(backoffDelayMs(attempt));
    }

    private static long backoffDelayMs(int attempt) {
        return BACKOFF_BASE_MS * (long) Math.pow(BACKOFF_MULTIPLIER, attempt - 1);
    }

    private static boolean waitInterval(long delayMs) {
        if (delayMs <= 0) {
            return !Thread.currentThread().isInterrupted();
        }
        long remainingNanos = TimeUnit.MILLISECONDS.toNanos(delayMs);
        long deadline = System.nanoTime() + remainingNanos;
        while (remainingNanos > 0) {
            LockSupport.parkNanos(remainingNanos);
            if (Thread.currentThread().isInterrupted()) {
                Thread.currentThread().interrupt();
                return false;
            }
            remainingNanos = deadline - System.nanoTime();
        }
        return true;
    }

    private static void recordRetryRecovery(
            String indexKey,
            List<PreparedExportDocument> batch,
            SearchClientWrapper.BulkResult result) {
        if (result == null) {
            ExportStats.recordRetryRecovery(indexKey, 0);
            return;
        }
        int recovered = result.successCount();
        ExportStats.recordRetryRecovery(indexKey, recovered);
        if (!TrafficRouteBucket.INDEX_KEY.equals(indexKey) || recovered <= 0) {
            return;
        }
        RouteRecoveryAttribution attribution =
                recordTrafficRouteRecoveries(batch, result.failedItems, recovered, result.noopIndexes);
        if (attribution.attributed() != recovered) {
            Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Traffic route attribution incomplete:"
                    + " recovered=" + recovered
                    + " attributed=" + attribution.attributed()
                    + " batch=" + (batch == null ? 0 : batch.size()) + ".");
        } else if (!attribution.routeSummary().isBlank()) {
            Logger.logInfoPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Traffic route retry acknowledgments:"
                    + " " + attribution.routeSummary() + ".");
        }
    }

    /**
     * Attributes successful traffic retry items to the same source rows as their failed attempts.
     *
     * <p>Per-item failure indices identify successful request positions by exclusion. A whole-batch
     * success has no failure list and attributes every document. Ambiguous partial results are left
     * unattributed instead of guessing.</p>
     *
     * <p>Each acknowledgment resolves a Recovered Failure on its route. Only created/updated
     * documents increment Exported; already-present or superseded revisions do not add writes.</p>
     *
     * @return attribution result with count and operator-facing route summary
     */
    static RouteRecoveryAttribution recordTrafficRouteRecoveries(
            List<PreparedExportDocument> batch,
            List<SearchClientWrapper.FailedItem> failedItems,
            int expectedRecovered) {
        return recordTrafficRouteRecoveries(batch, failedItems, expectedRecovered, List.of());
    }

    private static RouteRecoveryAttribution recordTrafficRouteRecoveries(
            List<PreparedExportDocument> batch, List<SearchClientWrapper.FailedItem> failedItems,
            int expectedRecovered, List<Integer> noopIndexes) {
        if (batch == null || batch.isEmpty() || expectedRecovered <= 0) {
            return RouteRecoveryAttribution.none();
        }
        boolean[] failed = new boolean[batch.size()];
        int validFailed = 0;
        if (failedItems != null) {
            for (SearchClientWrapper.FailedItem item : failedItems) {
                int index = item.index();
                if (index >= 0 && index < failed.length && !failed[index]) {
                    failed[index] = true;
                    validFailed++;
                }
            }
        }
        if (batch.size() - validFailed != expectedRecovered) {
            return RouteRecoveryAttribution.none();
        }
        Map<String, Integer> byRouteLabel = new LinkedHashMap<>();
        var noopPositions = new java.util.HashSet<>(noopIndexes);
        int attributed = 0;
        for (int i = 0; i < batch.size(); i++) {
            if (!failed[i]) {
                TrafficRouteBucket.Route route = TrafficRouteBucket.fromPrepared(batch.get(i));
                TrafficRouteBucket.recordDatabaseRecovery(route, 1);
                // A resolved retry is not necessarily a new indexed write.
                if (!noopPositions.contains(i)) TrafficRouteBucket.recordDatabaseSuccess(route, 1);
                byRouteLabel.merge(trafficRouteLabel(route), 1, (left, right) -> left + right);
                attributed++;
            }
        }
        return new RouteRecoveryAttribution(attributed, formatRouteCounts(byRouteLabel));
    }

    /**
     * Result of attributing retry-drain recoveries to traffic source / tool-type rows.
     *
     * @param attributed number of documents attributed to routes
     * @param routeSummary compact {@code label=count} list for logs; empty when none
     */
    record RouteRecoveryAttribution(int attributed, String routeSummary) {
        static RouteRecoveryAttribution none() {
            return new RouteRecoveryAttribution(0, "");
        }
    }

    private static String trafficRouteLabel(TrafficRouteBucket.Route route) {
        if (route == null) {
            return "unknown";
        }
        if (route.kind() == TrafficRouteBucket.Kind.SOURCE) {
            return switch (route.key()) {
                case TrafficRouteBucket.SOURCE_PROXY_HISTORY_SNAPSHOT -> Tool.PROXY_HISTORY.displayLabel() + " (HTTP)";
                case TrafficRouteBucket.SOURCE_PROXY_WEBSOCKET_HISTORY -> Tool.PROXY_HISTORY.displayLabel() + " (WebSocket)";
                case TrafficRouteBucket.SOURCE_PROXY_WEBSOCKET_LIVE -> Tool.PROXY.displayLabel() + " (WebSocket)";
                default -> route.key();
            };
        }
        String key = route.key() == null ? "UNKNOWN" : route.key().trim();
        var tool = TrafficToolCatalog.findByStatisticsKey(key);
        if (tool.isPresent()) {
            return tool.get().displayLabel();
        }
        if (key.isEmpty()) {
            return "unknown";
        }
        String[] parts = key.toLowerCase(Locale.ROOT).split("_");
        StringBuilder label = new StringBuilder();
        for (String part : parts) {
            if (part.isEmpty()) {
                continue;
            }
            if (label.length() > 0) {
                label.append(' ');
            }
            label.append(Character.toUpperCase(part.charAt(0)));
            if (part.length() > 1) {
                label.append(part.substring(1));
            }
        }
        return label.length() == 0 ? key : label.toString();
    }

    private static String formatRouteCounts(Map<String, Integer> byRouteLabel) {
        if (byRouteLabel == null || byRouteLabel.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, Integer> entry : byRouteLabel.entrySet()) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(entry.getKey()).append('=').append(entry.getValue());
        }
        return sb.toString();
    }

    /**
     * Returns whether every unsuccessful document in {@code result} is a permanent local/server
     * size failure (no HTTP capacity signal).
     *
     * <p>A temporary live byte limit remains retryable. Only absolute fitting failures and
     * permanent document size rejections qualify here.</p>
     */
    static boolean isOnlyDocumentTooLargeOutcome(
            List<PreparedExportDocument> documents,
            SearchClientWrapper.BulkResult result) {
        if (documents == null || documents.isEmpty() || result == null) {
            return false;
        }
        int success = result.successCount();
        if (success >= documents.size()) {
            return false;
        }
        List<SearchClientWrapper.FailedItem> failedItems = result.failedItems;
        if (failedItems == null || failedItems.isEmpty()) {
            return false;
        }
        int expectedFailures = documents.size() - success;
        if (failedItems.size() < expectedFailures) {
            return false;
        }
        for (SearchClientWrapper.FailedItem item : failedItems) {
            if (item.policy().classification() != BulkErrorClassification.PERMANENT
                    || !item.policy().sizeFailure()) {
                return false;
            }
        }
        return true;
    }

    /**
     * Partitions failed bulk items into transient (re-queued) and permanent (dropped) sets.
     *
     * <p>Transient failures (cluster backpressure, 429s, timeouts, unknown types) are returned as
     * the re-queue list so the drain thread tries them again. Permanent failures (mapping and
     * parse errors - see {@link BulkErrorClassification}) are counted via
     * {@link ExportStats#recordPermanentDrop(String, long)} and otherwise discarded.</p>
     *
     * <p>When per-item detail is absent or does not exactly identify every claimed failure, the
     * whole batch is transient. Stable operation IDs make retrying all documents idempotent, while
     * guessing which aggregate successes occurred could lose data.</p>
     *
     * <p>Package-private for direct testing of the poison-pill branch.</p>
     */
    static List<PreparedExportDocument> filterTransientFailures(
            List<PreparedExportDocument> batch,
            List<SearchClientWrapper.FailedItem> failedItems,
            int knownSuccessCount,
            String indexName,
            String indexKey) {
        FailurePartition partition = partitionFailures(batch, failedItems, knownSuccessCount);
        recordFailurePartition(partition, indexName, indexKey);
        return partition.retry();
    }

    private List<PreparedExportDocument> filterCurrentFailures(RetryOwnership ownership,
            List<PreparedExportDocument> batch, List<SearchClientWrapper.FailedItem> failedItems,
            int knownSuccessCount, String indexName, String indexKey) {
        FailurePartition partition = partitionFailures(batch, failedItems, knownSuccessCount);
        if (!isRetryOwnershipCurrent(ownership)) return List.of();
        recordCurrentPartition(ownership, partition, indexName, indexKey);
        return partition.retry();
    }

    /** Separates retained work from diagnostics so discard never owns an already classified drop. */
    private record FailurePartition(List<PreparedExportDocument> retry,
            List<PreparedExportDocument> permanent, List<PreparedExportDocument> maximumFit,
            int mappingCount, String capacityDetail) {}

    /** Classifies owned inputs without changing counters, queue ownership, cooldowns or logs. */
    private static FailurePartition partitionFailures(
            List<PreparedExportDocument> batch, List<SearchClientWrapper.FailedItem> failedItems,
            int knownSuccessCount) {
        if (batch == null || batch.isEmpty()) {
            return new FailurePartition(List.of(), List.of(), List.of(), 0, null);
        }
        int clampedSuccess = Math.max(0, Math.min(batch.size(), knownSuccessCount));
        int expectedFailures = batch.size() - clampedSuccess;
        if (expectedFailures == 0) {
            return new FailurePartition(List.of(), List.of(), List.of(), 0, null);
        }
        if (!hasCompleteExactFailureSet(failedItems, expectedFailures, batch.size())) {
            return new FailurePartition(new ArrayList<>(batch), List.of(), List.of(), 0, null);
        }
        List<PreparedExportDocument> toRetry = new ArrayList<>();
        int mappingCount = 0;
        List<PreparedExportDocument> permanentDocs = new ArrayList<>();
        List<PreparedExportDocument> maximumFitDocs = new ArrayList<>();
        String capacityDetail = null;
        for (SearchClientWrapper.FailedItem item : failedItems) {
            int idx = item.index();
            if (item.policy().classification() == BulkErrorClassification.PERMANENT) {
                PreparedExportDocument document = batch.get(idx);
                permanentDocs.add(document);
                if (item.policy().maximumFit()) {
                    maximumFitDocs.add(document);
                } else {
                    mappingCount++;
                }
            } else {
                toRetry.add(batch.get(idx));
                if (capacityDetail == null
                        && item.policy().capacityPressure()) {
                    capacityDetail = item.type() + ": " + item.reason();
                }
            }
        }
        return new FailurePartition(toRetry, permanentDocs, maximumFitDocs, mappingCount, capacityDetail);
    }

    private void recordCurrentPartition(RetryOwnership ownership, FailurePartition partition,
            String indexName, String indexKey) {
        synchronized (retryOwnershipLock) {
            if (!ownsRetryAdmission(ownership)) return;
            accountFailurePartition(partition, indexKey);
        }
        if (isRetryOwnershipCurrent(ownership)) describeFailurePartition(partition, indexName, indexKey);
    }

    private static void recordFailurePartition(FailurePartition partition, String indexName, String indexKey) {
        accountFailurePartition(partition, indexKey);
        describeFailurePartition(partition, indexName, indexKey);
    }

    /** Counts prepared metadata only; payload fitting and diagnostics must remain outside locks. */
    private static void accountFailurePartition(FailurePartition partition, String indexKey) {
        int permanentCount = partition.permanent().size();
        int maximumFitCount = partition.maximumFit().size();
        int mappingCount = partition.mappingCount();
        if (permanentCount > 0) {
            ExportStats.recordPermanentDrop(indexKey, permanentCount);
            attributeTrafficRoutePermanentDrops(indexKey, partition.permanent());
            if (maximumFitCount > 0) {
                ExportStats.recordPermanentDropReason(
                        ExportStats.PERMANENT_DROP_REASON_MAX_FIT, maximumFitCount);
            }
            if (mappingCount > 0) {
                ExportStats.recordPermanentDropReason(
                        ExportStats.PERMANENT_DROP_REASON_MAPPING, mappingCount);
            }
        }
    }

    private static void describeFailurePartition(FailurePartition partition, String indexName, String indexKey) {
        if (partition.mappingCount() > 0) {
            Logger.logErrorPanelOnly(RuntimeConfig.searchDestinationLogPrefix() + " Dropped " + partition.mappingCount()
                    + " permanently rejected document(s) from retry for index " + indexName + ".");
        }
        if (partition.capacityDetail() != null) {
            // An HTTP 200 with throttled items applies a cooldown to the affected index.
            BulkRateLimitBackoff.noteItemCapacityPressure(indexName, "Bulk item", partition.capacityDetail());
        }
        for (PreparedExportDocument document : partition.maximumFit()) {
            logMaximumFitPermanentDrop(indexName, indexKey, document);
        }
    }

    private static boolean hasCompleteExactFailureSet(
            List<SearchClientWrapper.FailedItem> failedItems,
            int expectedFailures,
            int attemptedCount) {
        if (failedItems == null || failedItems.size() != expectedFailures) {
            return false;
        }
        boolean[] seen = new boolean[Math.max(0, attemptedCount)];
        for (SearchClientWrapper.FailedItem item : failedItems) {
            if (item == null
                    || item.index() < 0
                    || item.index() >= attemptedCount
                    || seen[item.index()]) {
                return false;
            }
            seen[item.index()] = true;
        }
        return true;
    }

    private static void recordCurrentPermanentDrops(
            String indexKey,
            List<PreparedExportDocument> documents,
            String reason) {
        if (documents == null || documents.isEmpty()) {
            return;
        }
        List<PreparedExportDocument> nonNull = new ArrayList<>(documents.size());
        for (PreparedExportDocument document : documents) {
            if (document != null) {
                nonNull.add(document);
            }
        }
        if (nonNull.isEmpty()) {
            return;
        }
        String key = indexKey;
        if (key == null || key.isBlank()) {
            key = nonNull.get(0).indexKey();
        }
        if (key == null || key.isBlank()) {
            key = "unknown";
        }
        ExportStats.recordPermanentDrop(key, nonNull.size());
        ExportStats.recordPermanentDropReason(
                permanentDropReasonForLifecycle(reason), nonNull.size());
        attributeTrafficRoutePermanentDrops(key, nonNull);
        Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Accounted " + nonNull.size()
                + " current failed document(s) as Permanent Drops: "
                + (reason == null || reason.isBlank() ? "retry unavailable" : reason) + ".");
    }

    private static void logMaximumFitPermanentDrop(
            String indexName,
            String indexKey,
            PreparedExportDocument document) {
        PreparedExportDocument fitted = SearchBodyPrefixFitter.fitToBudget(
                document, BulkByteBudget.ADAPTIVE_MAX_BYTES);
        String resolvedIndex = indexName == null || indexName.isBlank()
                ? document.indexName()
                : indexName;
        String resolvedKey = indexKey == null || indexKey.isBlank()
                ? document.indexKey()
                : indexKey;
        Logger.logErrorPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Permanently rejected search document that cannot fit the absolute bulk ceiling:"
                + " index=" + (resolvedIndex == null || resolvedIndex.isBlank() ? "unknown" : resolvedIndex)
                + " indexKey=" + (resolvedKey == null || resolvedKey.isBlank() ? "unknown" : resolvedKey)
                + " operationId="
                + (document.operationId() == null || document.operationId().isBlank()
                        ? "unknown"
                        : document.operationId())
                + " requestUrl=" + SearchBodyPrefixFitter.diagnosticRequestUrl(document)
                + " originalBytes=" + document.resolvedBulkBytes()
                + " fittedBytes=" + fitted.resolvedBulkBytes()
                + " absoluteMaxBytes=" + BulkByteBudget.ADAPTIVE_MAX_BYTES
                + " reason=" + ExportStats.PERMANENT_DROP_REASON_MAX_FIT
                + " (search path only; Files copy remains unchanged).");
    }

    private static String permanentDropReasonForLifecycle(String detail) {
        String normalized = detail == null ? "" : detail.toLowerCase(Locale.ROOT);
        if (normalized.contains("stop") || normalized.contains("shutdown")) {
            return ExportStats.PERMANENT_DROP_REASON_STOP;
        }
        if (normalized.contains("destination")
                || normalized.contains("search url")
                || normalized.contains("not ready")) {
            return ExportStats.PERMANENT_DROP_REASON_DESTINATION;
        }
        return ExportStats.PERMANENT_DROP_REASON_OTHER;
    }

    private static SearchClientWrapper.BulkResult transientFailureResult(
            int attemptedCount, String reason) {
        List<SearchClientWrapper.FailedItem> failedItems =
                new ArrayList<>(Math.max(0, attemptedCount));
        for (int index = 0; index < attemptedCount; index++) {
            failedItems.add(new SearchClientWrapper.FailedItem(
                    index, "transient_lifecycle_failure", reason));
        }
        return new SearchClientWrapper.BulkResult(
                BulkOutcomeBreakdown.classified(0, attemptedCount), failedItems);
    }

    /**
     * Offers documents to the retry queue and records Retry Drops (index + traffic route) for any
     * that are rejected when the queue is full.
     */
    private int offerAllAccountingDrops(RetryOwnership ownership,
            String indexName, String indexKey, List<PreparedExportDocument> documents) {
        return Math.max(0, admitRetryDocuments(ownership, indexName, indexKey, documents, null, null));
    }

    private int admitRetryDocuments(RetryOwnership ownership, String indexName, String indexKey,
            List<PreparedExportDocument> documents, DrainInFlight completed, FailurePartition partition) {
        if (documents == null || documents.isEmpty()) {
            documents = List.of();
        }
        // Materialize caller-owned collections before the lifecycle lock, never during Stop.
        documents = new ArrayList<>(documents);
        int added;
        synchronized (retryOwnershipLock) {
            if (!ownsRetryAdmission(ownership)
                    || (completed != null && !drainInFlight.compareAndSet(completed, null))) return -1;
            documents.removeIf(document -> !isRetrySourceSelected(document));
            LogDelivery diagnostics = completed != null ? completed.diagnostics()
                    : "exporter".equals(indexKey) ? LogDelivery.capture() : LogDelivery.ORIGINAL;
            added = queue.offerAll(indexName, documents, diagnostics);
            if (partition != null) accountFailurePartition(partition, indexKey);
        }
        if (!isRetryOwnershipCurrent(ownership)) return added;
        if (partition != null) describeFailurePartition(partition, indexName, indexKey);
        if (added < documents.size()) {
            List<PreparedExportDocument> dropped = documents.subList(added, documents.size());
            recordRetryQueueDrops(indexKey, dropped);
            RETRY_PRESSURE_LOGS.record(
                    "retry_queue_full." + indexKey, dropped.size(), this::retryPressureContext);
        }
        return added;
    }

    /** Publishes a dequeue before releasing the same lock used by final discard. */
    private DrainInFlight takeRetryBatch(RetryOwnership ownership, String indexName, int maxSize) {
        synchronized (retryOwnershipLock) {
            if (!ownsRetryAdmission(ownership) || drainInFlight.get() != null) return null;
            while (ownsRetryAdmission(ownership)) {
                var polled = queue.pollForDelivery(indexName, maxSize, BulkByteBudget.currentMaxBytes());
                if (polled == null) return null;
                List<PreparedExportDocument> documents = polled.documents();
                documents.removeIf(document -> !isRetrySourceSelected(document));
                // A disabled-only batch must not hide later selected work or another index.
                if (documents.isEmpty()) continue;
                DrainInFlight batch = new DrainInFlight(
                        polled.indexName(), documents.getFirst().indexKey(), documents, polled.diagnostics());
                drainInFlight.set(batch);
                return batch;
            }
            return null;
        }
    }

    /** Source intent remains available during Stop even though export readiness is false. */
    private static boolean isRetrySourceSelected(PreparedExportDocument document) {
        return document == null || !TrafficRouteBucket.INDEX_KEY.equalsIgnoreCase(document.indexKey())
                || TrafficRouteBucket.isRouteEnabled(
                        TrafficRouteBucket.fromPrepared(document), RuntimeConfig.trafficExportGate());
    }

    /** Removes in-flight ownership and admits its transient remainder as one transition. */
    private boolean completeRetryBatch(RetryOwnership ownership, DrainInFlight batch,
            List<PreparedExportDocument> retry) {
        return admitRetryDocuments(ownership, batch.indexName(), batch.indexKey(), retry, batch, null) >= 0;
    }

    /** Returns the admitted remainder count, or {@code -1} when this run no longer owns the batch. */
    private int completeRetryBatch(RetryOwnership ownership, DrainInFlight batch,
            FailurePartition partition) {
        return admitRetryDocuments(ownership, batch.indexName(), batch.indexKey(),
                partition.retry(), batch, partition);
    }

    private RetryOwnership captureRetryOwnership() {
        ExportRunToken token = ExportRunContext.captureToken();
        // Unscoped shutdown finishes the last invalidated run, not a replacement run.
        if (!token.isValid() && ExportRunContext.currentToken() == null) {
            token = RuntimeConfig.lastInvalidatedExportRunToken();
        }
        synchronized (retryOwnershipLock) {
            return new RetryOwnership(token, retryGeneration);
        }
    }

    private boolean isRetryOwnershipCurrent(RetryOwnership ownership) {
        synchronized (retryOwnershipLock) {
            return ownsRetryAdmission(ownership);
        }
    }

    /** Caller holds the ownership lock; the last stopped run may drain until final discard. */
    private boolean ownsRetryAdmission(RetryOwnership ownership) {
        return ownership != null && ownership.generation() == retryGeneration
                && !(ownership.token().isValid() && ownership.token().equals(retiredRetryRun))
                && (RuntimeConfig.isExportRunActive(ownership.token()) || RuntimeConfig.isExportStopping())
                && isRelevantRetryRun(ownership.token());
    }

    private static boolean isRelevantRetryRun(ExportRunToken token) {
        ExportRunToken active = RuntimeConfig.currentExportRunToken();
        return token != null && (RuntimeConfig.isExportRunActive(token)
                || (!active.isValid() && token.equals(RuntimeConfig.lastInvalidatedExportRunToken())));
    }

    /**
     * Records index-level and traffic-route Retry Drops for documents rejected from the retry queue.
     *
     * @param indexKey short index key
     * @param dropped documents that were not accepted; {@code null}/empty ignored
     */
    static void recordRetryQueueDrops(String indexKey, List<PreparedExportDocument> dropped) {
        if (dropped == null || dropped.isEmpty()) {
            return;
        }
        ExportStats.recordRetryQueueDrop(indexKey, dropped.size());
        if (!"traffic".equalsIgnoreCase(indexKey)) {
            return;
        }
        for (PreparedExportDocument doc : dropped) {
            if (doc == null) {
                continue;
            }
            TrafficRouteBucket.recordDatabaseRetryQueueDrop(
                    TrafficRouteBucket.fromPrepared(doc), 1);
        }
    }

    /**
     * Attributes permanent drops to traffic display sources when {@code indexKey} is traffic.
     *
     * @param indexKey short index key
     * @param docs permanently dropped documents; {@code null}/empty ignored
     */
    static void attributeTrafficRoutePermanentDrops(String indexKey, List<PreparedExportDocument> docs) {
        if (!"traffic".equalsIgnoreCase(indexKey) || docs == null || docs.isEmpty()) {
            return;
        }
        for (PreparedExportDocument doc : docs) {
            if (doc == null) {
                continue;
            }
            TrafficRouteBucket.recordDatabasePermanentDrop(
                    TrafficRouteBucket.fromPrepared(doc), 1);
        }
    }

    private static long estimateSuccessfulBytes(List<PreparedExportDocument> batch, int successCount) {
        if (batch == null || batch.isEmpty() || successCount <= 0) {
            return 0;
        }
        long total = 0;
        for (PreparedExportDocument doc : batch) {
            total += doc.estimatedBulkBytes();
        }
        return Math.round((double) total * successCount / batch.size());
    }
}
