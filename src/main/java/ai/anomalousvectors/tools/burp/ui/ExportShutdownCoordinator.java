package ai.anomalousvectors.tools.burp.ui;

import java.util.Objects;
import java.util.function.Consumer;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexStatsReporter;
import ai.anomalousvectors.tools.burp.sinks.ExporterStatsPushOutcome;
import ai.anomalousvectors.tools.burp.sinks.FileExportService;
import ai.anomalousvectors.tools.burp.sinks.ParameterIntegritySessionLog;
import ai.anomalousvectors.tools.burp.sinks.TrafficExportQueue;
import ai.anomalousvectors.tools.burp.sinks.TrafficLiveAttributionSummary;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.concurrent.Workers;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;

/**
 * Shares cooperative export shutdown between Config controls and extension unload.
 *
 * <p>One registered worker retires producers, settles accepted delivery, publishes final statistics
 * and releases run resources within the existing Stop deadline. Progress and completion callbacks run
 * on that worker; view owners marshal them to the EDT and fence callbacks after unload.</p>
 */
public final class ExportShutdownCoordinator {

    private static final Object START_LOCK = new Object();

    private ExportShutdownCoordinator() {}

    /**
     * Starts shutdown unless another Stop worker already owns it.
     *
     * <p>The caller establishes Stop state and its deadline before calling. Worker registration and
     * start are serialized with unload, including the interval before the new thread becomes alive.
     * This method does not wait and may be invoked on the EDT.</p>
     *
     * @param snapshot queue depths captured when Stop was requested
     * @param progress receives progress messages on the worker thread
     * @param onComplete receives whether shutdown was forced, on the worker thread
     * @throws NullPointerException if any argument is null
     */
    public static void start(
            ExportShutdownStatus.Snapshot snapshot,
            Consumer<String> progress,
            Consumer<Boolean> onComplete) {
        Objects.requireNonNull(snapshot, "snapshot");
        Objects.requireNonNull(progress, "progress");
        Objects.requireNonNull(onComplete, "onComplete");
        synchronized (START_LOCK) {
            startWorker(snapshot, progress, onComplete, false);
        }
    }

    /**
     * Finishes an active export through the same shutdown worker used by the Stop button.
     *
     * <p>Caller must run off the EDT after closing Config callbacks. An existing Stop keeps its
     * original deadline; an active run without a worker gets the normal Stop budget. Once that
     * deadline expires, force-abort interrupts the owner and a final bounded handoff is attempted.
     * No additional final snapshot is emitted after a completed Stop. Interruption is preserved.</p>
     *
     * @return whether the registered Stop owner terminated before session cleanup
     */
    public static boolean finishForUnload() {
        synchronized (START_LOCK) {
            if (RuntimeConfig.isExportRunning() && RuntimeConfig.awaitExportStopWorker(0L)) {
                if (!RuntimeConfig.isExportStopping()) {
                    RuntimeConfig.beginExportStop();
                    RuntimeConfig.setExportStopping(true);
                }
                startWorker(ExportShutdownStatus.capture(),
                        message -> Logger.logInfoPanelOnly("[Export] " + message),
                        ignored -> { }, true);
            }
        }
        long gracefulWaitMs = RuntimeConfig.isExportStopForceAbortRequested()
                ? 0L : RuntimeConfig.limitToExportStopBudgetMs(RuntimeConfig.EXPORT_STOP_UX_WALL_CLOCK_MS);
        if (RuntimeConfig.awaitExportStopWorker(gracefulWaitMs)) {
            return true;
        }
        RuntimeConfig.requestExportStopForceAbort();
        return RuntimeConfig.awaitExportStopWorker(Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS);
    }

    /** Caller holds START_LOCK; the registered worker owns all run cleanup until completion. */
    private static void startWorker(
            ExportShutdownStatus.Snapshot snapshot,
            Consumer<String> progress,
            Consumer<Boolean> onComplete,
            boolean unloading) {
        if (!RuntimeConfig.awaitExportStopWorker(0L)) return;
        Thread stopThread = new Thread(() -> {
            boolean forceAborted = false;
            RuntimeConfig.ExportRunToken stoppedRun = RuntimeConfig.currentExportRunToken();
            if (!stoppedRun.isValid()) stoppedRun = RuntimeConfig.lastInvalidatedExportRunToken();
            try {
                progress.accept(ExportShutdownStatus.waitingForBatchMessage());
                ParameterIntegritySessionLog.flushStopDebugValidation();
                StartupSnapshotCoordinator.cancelRun(stoppedRun);
                ExportReporterLifecycle.stopBackgroundReporters();
                if (!isStopForceAbortRequested() && !RuntimeConfig.isExportStopBudgetExpired()) {
                    boolean startupIdle = StartupSnapshotCoordinator.awaitIdle(
                            stoppedRun,
                            RuntimeConfig.remainingExportStopBudgetMs());
                    if (!startupIdle) {
                        forceAborted = true;
                        RuntimeConfig.requestExportStopForceAbort();
                        Logger.logWarnPanelOnly(
                                    "[Export] Startup snapshot cancellation exceeded the Stop UX budget.");
                    }
                }
                boolean trafficDrained = isStopForceAbortRequested()
                        || TrafficExportQueue.awaitPendingWorkDrained(
                                RuntimeConfig.remainingExportStopBudgetMs());
                if (!trafficDrained) {
                    Logger.logWarnPanelOnly(
                            "[Export] Accepted traffic did not drain before the Stop deadline: "
                                    + "memoryQueue=" + TrafficExportQueue.getCurrentSize()
                                    + ", spillQueue=" + TrafficExportQueue.getCurrentSpillSize()
                                    + ", activeBatches=" + TrafficExportQueue.getActiveDrainBatches()
                                    + "; remaining traffic will be cleared.");
                }
                // Queued logs still need the live token. Reserve most of Stop for payload
                // retries and final Stats; already admitted writes are joined below.
                if (!isStopForceAbortRequested()) {
                    Logger.awaitPendingLogs(Math.min(1_000L, RuntimeConfig.remainingExportStopBudgetMs() / 10));
                }
                RuntimeConfig.setExportRunning(false);
                TrafficExportQueue.stopWorker(RuntimeConfig.remainingExportStopBudgetMs());
                if (!ExportReporterLifecycle.shutdownSnapshotWorkers(
                        stoppedRun, RuntimeConfig.remainingExportStopBudgetMs())) {
                    forceAborted = true;
                    RuntimeConfig.requestExportStopForceAbort();
                    Logger.logWarnPanelOnly(
                            "[Export] Snapshot workers did not terminate within the shutdown budget.");
                }
                TrafficLiveAttributionSummary.logAndClearForCurrentRun();
                progress.accept(ExportShutdownStatus.clearingQueuedTrafficMessage(snapshot));
                ExportReporterLifecycle.clearRepeaterRunState();
                // Reporters and snapshot producers are retired; normal admission is closed.
                // Settle accepted singles before final Stats observes their acknowledgement counts.
                if (!isStopForceAbortRequested() && !RuntimeConfig.isExportStopBudgetExpired()
                        && !SearchClientWrapper.awaitPendingSingleDocuments(stoppedRun, 0L)) {
                    progress.accept(ExportShutdownStatus.waitingForSingleDocumentsMessage());
                    if (!SearchClientWrapper.awaitPendingSingleDocuments(
                            stoppedRun, RuntimeConfig.remainingExportStopBudgetMs())) {
                        forceAborted = true;
                        RuntimeConfig.requestExportStopForceAbort();
                        Logger.logWarnPanelOnly(
                                "[Export] In-flight single-document writes did not settle within the Stop "
                                        + "budget; skipping final exporter stats.");
                    }
                }
                IndexingRetryCoordinator retryCoordinator = IndexingRetryCoordinator.getInstance();
                // Entire Stop UX shares one wall-clock budget (EXPORT_STOP_UX_WALL_CLOCK_MS).
                if (RuntimeConfig.isSearchExportEnabled()
                        && !isStopForceAbortRequested()
                        && !RuntimeConfig.isExportStopBudgetExpired()) {
                    progress.accept(ExportShutdownStatus.waitingForInFlightRetryMessage());
                }
                boolean retryOwnerReleased = true;
                if (!isStopForceAbortRequested() && !RuntimeConfig.isExportStopBudgetExpired()) {
                    long joinMs = Math.min(
                            IndexingRetryCoordinator.STOP_DRAIN_THREAD_JOIN_MS,
                            RuntimeConfig.remainingExportStopBudgetMs());
                    retryOwnerReleased = retryCoordinator.stopDrainThread(Math.max(0L, joinMs));
                }
                if (!retryOwnerReleased) {
                    forceAborted = true;
                    RuntimeConfig.requestExportStopForceAbort();
                    Logger.logWarnPanelOnly(
                            "[Export] Retry drain worker did not stop within the Stop UX budget; "
                                    + "skipping the competing synchronous retry drain.");
                    retryCoordinator.clearPendingWork(stoppedRun);
                } else if (isStopForceAbortRequested()) {
                    forceAborted = true;
                    logForceAbortSkip("in-flight retry join / retry drain / final stats");
                    retryCoordinator.clearPendingWork(stoppedRun);
                } else if (RuntimeConfig.isExportStopBudgetExpired()) {
                    Logger.logWarnPanelOnly(
                            "[Export] Stop UX budget exhausted before retry drain; discarding remaining retries.");
                    retryCoordinator.clearPendingWork(stoppedRun);
                } else {
                    drainRetriesDuringStop(progress, retryCoordinator);
                    if (isStopForceAbortRequested()) {
                        forceAborted = true;
                        logForceAbortSkip("final exporter stats");
                        retryCoordinator.clearPendingWork(stoppedRun);
                    } else if (RuntimeConfig.remainingExportStopBudgetMs() >= 500L) {
                        retryCoordinator.clearPendingWork(stoppedRun);
                        if (!unloading || ExporterIndexStatsReporter.shouldAttemptFinalPushOnUnload()) {
                            progress.accept(ExportShutdownStatus.pushingFinalStatsMessage());
                            ExporterStatsPushOutcome finalPush = ExporterIndexStatsReporter.pushFinalSnapshotNow();
                            ParameterIntegritySessionLog.logFinalExporterStatsPush(finalPush);
                        }
                        // Brief second pass only if budget remains (no stacked 20s drains).
                        if (RuntimeConfig.remainingExportStopBudgetMs() >= 500L
                                && !isStopForceAbortRequested()) {
                            drainRetriesDuringStop(progress, retryCoordinator);
                        }
                        if (isStopForceAbortRequested()) {
                            forceAborted = true;
                            logForceAbortSkip("connection reclaim wait");
                            retryCoordinator.clearPendingWork(stoppedRun);
                        } else {
                            retryCoordinator.clearPendingWork(stoppedRun);
                        }
                    } else {
                        Logger.logWarnPanelOnly(
                                "[Export] Stop UX budget exhausted; skipping final exporter stats.");
                        retryCoordinator.clearPendingWork(stoppedRun);
                    }
                }
                retryCoordinator.clearPendingWork(stoppedRun);
                if (!ExportReporterLifecycle.discardPendingRunState(
                        RuntimeConfig.remainingExportStopBudgetMs())) {
                    forceAborted = true;
                    RuntimeConfig.requestExportStopForceAbort();
                    Logger.logWarnPanelOnly(
                            "[Export] Run-state discard exceeded the Stop budget or left "
                                    + "undeleted temporary artifacts.");
                }
                IndexingRetryCoordinator.warnIfOutstandingFailuresRemain();
                if (FileExportService.hasTrackedArtifacts()) {
                    progress.accept(ExportShutdownStatus.validatingFileArtifactsMessage());
                    FileExportService.validateRunArtifacts();
                }
                StatsClipboardSnapshot.logSessionStopSummary();
                FileExportService.resetForRuntime();
                progress.accept(ExportShutdownStatus.closingConnectionsMessage());
                ExportReporterLifecycle.releaseRunResourcesAsync();
                long reclaimMs = forceAborted || isStopForceAbortRequested()
                        ? Math.min(500L, RuntimeConfig.remainingExportStopBudgetMs())
                        : RuntimeConfig.remainingExportStopBudgetMs();
                boolean connectionsClosed = reclaimMs > 0L
                        && ExportReporterLifecycle.awaitStopReclaimComplete(reclaimMs);
                if (!connectionsClosed) {
                    forceAborted = true;
                    RuntimeConfig.requestExportStopForceAbort();
                    Logger.logWarnPanelOnly(
                            "[Export] Connection close exceeded the Stop UX budget; marking Stop forced.");
                }
                if (forceAborted || isStopForceAbortRequested()) {
                    Logger.logWarnPanelOnly("[Export] Force-stopped.");
                } else {
                    Logger.logInfoPanelOnly("[Export] Stopped.");
                }
            } finally {
                FileExportService.resetForRuntime();
                RuntimeConfig.endExportStopWorker(Thread.currentThread());
                boolean forced = forceAborted || RuntimeConfig.isExportStopForceAbortRequested();
                onComplete.accept(forced);
            }
        }, "burp-exporter-stop");
        stopThread.setDaemon(true);
        RuntimeConfig.beginExportStopWorker(stopThread);
        try {
            stopThread.start();
        } catch (RuntimeException | Error e) {
            RuntimeConfig.endExportStopWorker(stopThread);
            throw e;
        }
    }

    private static boolean isStopForceAbortRequested() {
        return RuntimeConfig.isExportStopForceAbortRequested()
                || Thread.currentThread().isInterrupted();
    }

    private static void logForceAbortSkip(String remainingSteps) {
        // Clear interrupt so cleanup (clearPendingWork / close) can proceed after force-abort.
        Thread.interrupted();
        Logger.logWarnPanelOnly("[Export] Force-stop: skipping " + remainingSteps + ".");
    }

    /**
     * Runs the bounded Stop-time retry drain when search export is enabled and the queue is non-empty.
     *
     * @param progress receives shutdown progress on the worker thread
     * @param retryCoordinator shared retry coordinator
     */
    private static void drainRetriesDuringStop(
            Consumer<String> progress,
            IndexingRetryCoordinator retryCoordinator) {
        if (!RuntimeConfig.isSearchExportEnabled()) {
            return;
        }
        int retryQueued = retryCoordinator.getTotalQueueSize();
        if (retryQueued <= 0) {
            return;
        }
        long budgetMs = RuntimeConfig.remainingExportStopBudgetMs();
        if (budgetMs <= 0L) {
            Logger.logWarnPanelOnly(
                    "[Export] Stop UX budget exhausted; skipping retry drain ("
                            + retryQueued + " queued).");
            return;
        }
        progress.accept(ExportShutdownStatus.drainingRetriesMessage(retryQueued));
        retryCoordinator.drainPendingRetriesDuringShutdown(budgetMs);
    }

}
