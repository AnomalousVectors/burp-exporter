package ai.anomalousvectors.tools.burp.sinks;

import ai.anomalousvectors.tools.burp.utils.BurpRuntimeMetadata;
import ai.anomalousvectors.tools.burp.utils.ControlStatusBridge;
import ai.anomalousvectors.tools.burp.utils.DiskSpaceGuard;
import ai.anomalousvectors.tools.burp.utils.ExportControlBridge;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotFlushExecutor;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.concurrent.Workers;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnector;
import ai.anomalousvectors.tools.burp.utils.search.SearchBodyTruncationLog;
import ai.anomalousvectors.tools.burp.utils.search.AmazonOpenSearchSigV4;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Coordinates intentional shutdown and reset of long-lived export reporters.
 *
 * <p>This helper centralizes lifecycle transitions so UI stop actions, test teardown, and other
 * reset paths do not need to duplicate per-reporter cleanup logic. Safe to call multiple times.
 * Not all export paths maintain a scheduler, so this class stops only the reporters that own
 * recurring background work or session-scoped reporter state.</p>
 */
public final class ExportReporterLifecycle {

    /** Max wait for {@link #releaseRunResourcesAsync()} before the Stop UI shows Stopped. */
    public static final long STOP_UI_RECLAIM_TIMEOUT_MS = 10_000L;

    private ExportReporterLifecycle() {}

    /**
     * Holds the most recent {@link #releaseRunResourcesAsync()} worker so test teardown can join
     * it deterministically. Production callers do not need to await; the daemon thread completes
     * on its own. Tests must await before issuing further OpenSearch traffic in the same JVM,
     * because {@link SearchConnector#closeAll()} closes pooled clients that other tests may
     * still hold references to.
     */
    private static final AtomicReference<Thread> lastStopReclaimThread = new AtomicReference<>();

    /**
     * Stops recurring background reporters and clears their in-memory session state.
     *
     * <p>Caller must run off the EDT. Accepted destination work may finish within the shared Stop
     * deadline. Callers close live request intake first so no response-complete document is
     * stranded during shutdown.</p>
     */
    public static void stopBackgroundReporters() {
        ParameterIntegritySessionLog.flushStopDebugValidation();
        ExporterIndexStatsReporter.stop();
        SettingsIndexReporter.stop();
        FindingsIndexReporter.stop();
        SitemapIndexReporter.stop();
        ProxyWebSocketIndexReporter.stop();
        ProxyWebSocketLiveHandler.clearRunState();
        ProxyHistoryIndexReporter.stop();
        StreamingProxyRecovery.stop();
        TrafficHttpHandlerSupport.stop();
        TrafficStartupBacklogSummary.clearRunState();
        UrlParameterTruncationLog.clearRunState();
        BodyParameterTruncationLog.clearRunState();
        BodyEnumerationSkippedLog.stopPeriodicFlusher();
        CompressedWireBodyParamsLog.stopPeriodicFlusher();
        ParameterIntegrityDetailReporter.stopAndDrain(RuntimeConfig.isExportStopping()
                ? RuntimeConfig.remainingExportStopBudgetMs()
                : Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS);
    }

    /**
     * Clears repeater tab and live-metadata state held for the current export run.
     *
     * <p>Call after {@link TrafficExportQueue#stopWorker()} so in-flight traffic indexing can
     * finish before run-scoped repeater caches are discarded.</p>
     */
    public static void clearRepeaterRunState() {
        RepeaterTabsIndexReporter.clearRunState();
        RepeaterLiveMetadataTracker.clear();
    }

    /**
     * Stops recurring reporters and clears queued export work that would otherwise keep retrying.
     *
     * <p>Use when the UI transitions to a stopped state, including failed Start attempts, so the
     * runtime matches what the Start/Stop controls show.</p>
     */
    public static void stopAndClearPendingExportWork() {
        boolean failedStart = RuntimeConfig.isExportStarting() && !RuntimeConfig.isExportStopping();
        if (failedStart) RuntimeConfig.setExportStopping(true);
        try {
            ExportRunToken token = RuntimeConfig.currentExportRunToken();
            if (!token.isValid()) {
                token = RuntimeConfig.lastInvalidatedExportRunToken();
            }
            if (RuntimeConfig.isExportRunning()) {
                TrafficExportQueue.awaitPendingWorkDrained(RuntimeConfig.limitToExportStopBudgetMs(
                        RuntimeConfig.EXPORT_STOP_UX_WALL_CLOCK_MS));
                ParameterIntegrityDetailReporter.stopAndDrain(RuntimeConfig.limitToExportStopBudgetMs(
                        Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS));
            }
            RuntimeConfig.setExportRunning(false);
            StartupSnapshotCoordinator.cancelRun(token);
            stopBackgroundReporters();
            StartupSnapshotCoordinator.awaitIdle(token, RuntimeConfig.limitToExportStopBudgetMs(
                    RuntimeConfig.EXPORT_STOP_UX_WALL_CLOCK_MS));
            TrafficLiveAttributionSummary.clearRunState();
            clearRepeaterRunState();
            TrafficExportQueue.stopWorker(RuntimeConfig.limitToExportStopBudgetMs(
                    Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS));
            shutdownSnapshotWorkers(token, Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS);
            discardPendingRunState(RuntimeConfig.limitToExportStopBudgetMs(
                    Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS));
            FileExportService.validateRunArtifacts();
            FileExportService.resetForRuntime();
        } finally {
            // Failed startup owns its cleanup phase; an ordinary Stop keeps its existing owner.
            if (failedStart) RuntimeConfig.setExportStopping(false);
        }
    }

    /**
     * Discards all unfinished state owned by the current export run.
     *
     * <p>This is the common non-replay boundary for ordinary Stop, forced Stop, failed Start, and
     * extension unload. It clears memory queues even if a disk artifact cannot be deleted; failed
     * artifacts remain ineligible for replay and a later load attempts deletion again.</p>
     *
     * @param timeoutMs maximum wait for retry-drain ownership to terminate
     * @return {@code true} when retry ownership stopped and run-owned files were deleted completely
     */
    public static boolean discardPendingRunState(long timeoutMs) {
        ExportRunToken retryRun = ExportRunContext.captureToken();
        if (!retryRun.isValid()) retryRun = RuntimeConfig.lastInvalidatedExportRunToken();
        AmazonOpenSearchSigV4.closeProfileProvider();
        long deadline = System.nanoTime()
                + TimeUnit.MILLISECONDS.toNanos(Math.max(0L, timeoutMs));
        boolean trafficDiscarded = TrafficExportQueue.clearPendingWork();
        IndexingRetryCoordinator retryCoordinator = IndexingRetryCoordinator.getInstance();
        boolean retryStopped = retryCoordinator.stopDrainThread(remainingMillis(deadline));
        retryCoordinator.clearPendingWork(retryRun);
        TrafficExportQueue.finishPressureLogs(retryRun);
        IndexingRetryCoordinator.finishPressureLogs(retryRun);
        LiveTrafficPreparation.finishPressureLogs(retryRun);
        SearchBodyTruncationLog.flushAndClear();
        ParameterIntegritySessionLog.flushFormDecodingSummary();
        ParameterIntegritySessionLog.startForCurrentRun();
        return trafficDiscarded && retryStopped;
    }

    /**
     * Stops all run-scoped snapshot executors within one shared termination budget.
     *
     * <p>The coordinator retires first so it cannot submit more chunk work while the two flush
     * pools are stopping. Repeated calls and calls for a run that no longer owns the workers are
     * harmless. An active Stop deadline also caps the supplied budget; an expired deadline
     * requests cancellation without waiting.</p>
     *
     * @param token run whose snapshot workers should stop
     * @param timeoutMs total termination budget in milliseconds
     * @return {@code true} when the coordinator and both flush pools terminated in time
     */
    public static boolean shutdownSnapshotWorkers(ExportRunToken token, long timeoutMs) {
        long deadline = System.nanoTime()
                + TimeUnit.MILLISECONDS.toNanos(RuntimeConfig.limitToExportStopBudgetMs(timeoutMs));
        boolean coordinatorStopped = StartupSnapshotCoordinator.shutdownRun(
                token,
                remainingMillis(deadline));
        boolean flushPoolsStopped = SnapshotFlushExecutor.shutdownRun(
                token,
                remainingMillis(deadline));
        return coordinatorStopped && flushPoolsStopped;
    }

    private static long remainingMillis(long deadlineNanos) {
        long remaining = deadlineNanos - System.nanoTime();
        if (remaining <= 0L) {
            return 0L;
        }
        return Math.max(1L, TimeUnit.NANOSECONDS.toMillis(remaining));
    }

    /**
     * Releases run-scoped resources off-thread so the user-Stop click path stays responsive.
     *
     * <p>Closes the cached OpenSearch transport and classic HTTP client pools. Apache HC5 pool
     * shutdown can briefly block while pending connections drain, so the call runs on a
     * short-lived daemon thread rather than the EDT or the start-abort worker.</p>
     *
     * <p>Intentionally NOT invoked from auto-abort paths: a failed Start did not establish a
     * running export, and synchronously closing pools mid-abort can starve the EDT during the
     * abort acknowledgement. The unload path performs the same closure synchronously via
     * {@link ai.anomalousvectors.tools.burp.utils.search.SearchConnector#closeAll()}.</p>
     */
    public static void releaseRunResourcesAsync() {
        Thread t = new Thread(
                SearchConnector::closeAll,
                "burp-exporter-stop-reclaim");
        t.setDaemon(true);
        lastStopReclaimThread.set(t);
        t.start();
    }

    /**
     * Awaits completion of the most recent {@link #releaseRunResourcesAsync()} worker, if any.
     *
     * <p>Intended for test teardown so a Stop-triggered async
     * {@link SearchConnector#closeAll()} cannot race with a subsequent integration test that
     * fetches a cached client. Returns once the thread terminates or the wait expires; thread
     * interruption is preserved. This method blocks the caller and must not be invoked on the
     * EDT.</p>
     *
     * @param timeoutMillis maximum time to wait, in milliseconds; {@code 0} waits indefinitely
     * @throws IllegalArgumentException if {@code timeoutMillis} is negative and a worker is present
     */
    public static void awaitStopReclaim(long timeoutMillis) {
        awaitStopReclaimComplete(timeoutMillis);
    }

    /**
     * Awaits completion of the most recent connection-reclaim worker.
     *
     * <p>This method blocks the caller and must not be invoked on the EDT. If interrupted, it
     * restores the interrupt flag and returns {@code false}.</p>
     *
     * @param timeoutMillis maximum wait in milliseconds; {@code 0} waits indefinitely
     * @return {@code true} when no worker exists or the worker terminated within the timeout
     * @throws IllegalArgumentException if {@code timeoutMillis} is negative and a worker is present
     */
    public static boolean awaitStopReclaimComplete(long timeoutMillis) {
        Thread t = lastStopReclaimThread.get();
        if (t == null) {
            return true;
        }
        try {
            t.join(timeoutMillis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        }
        boolean complete = !t.isAlive();
        if (complete) {
            lastStopReclaimThread.compareAndSet(t, null);
        }
        return complete;
    }

    /**
     * Stops recurring reporters and clears process-local exporter session state.
     *
     * <p>Used by extension unload and test teardown so reloads start from a clean
     * in-memory baseline.</p>
     */
    public static void stopAndClearSessionState() {
        stopAndClearPendingExportWork();
        ProxyWebSocketLiveHandler.clearSessionState();
        ToolWebSocketLiveHandler.clearSessionState();
        RepeaterTabsIndexReporter.clearSessionState();
        BurpRuntimeMetadata.clear();
        MontoyaApiProvider.set(null);
        SecureCredentialStore.clearAll();
    }

    /**
     * Resets reporter-related process state for test teardown.
     *
     * <p>In addition to stopping background reporters, this clears session-only credential state,
     * cached Burp metadata, the Montoya API provider, and the export-running flag so subsequent
     * tests start from a clean process-local baseline.</p>
     */
    public static void resetForTests() {
        // Wait for any in-flight Stop-triggered async closeAll() worker to finish before clearing
        // session state. Otherwise the daemon can close cached OpenSearch clients while a later
        // test is mid-call, surfacing as "Connection pool shut down" or "Socket closed".
        awaitStopReclaim(5_000L);
        stopAndClearSessionState();
        TrafficHttpHandlerSupport.clearPendingOrphansForTest();
        ControlStatusBridge.clear();
        ExportControlBridge.clear();
        DiskSpaceGuard.resetForTests();
        ExportStats.resetForTests();
        FileExportService.resetForTests();
        StartupSnapshotCoordinator.resetForTests();
        RuntimeConfig.resetExportRunForTests();
        TrafficExportQueue.resetPressureLogsForTests();
        IndexingRetryCoordinator.resetForTests();
        LiveTrafficPreparation.resetPressureLogsForTests();
        ParameterIntegrityDetailReporter.resetForTests();
    }
}
