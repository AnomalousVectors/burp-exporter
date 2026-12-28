package ai.anomalousvectors.tools.burp.sinks;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CancellationException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import ai.anomalousvectors.tools.burp.sinks.SnapshotExportFingerprints.FindingIdentity;
import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.ScopeFilter;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.concurrent.LazyScheduler;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotExportEngine;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotPacing;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotScopeCache;
import ai.anomalousvectors.tools.burp.utils.search.BatchSizeController;
import ai.anomalousvectors.tools.burp.utils.search.BulkByteBudget;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.collaborator.DnsDetails;
import burp.api.montoya.collaborator.HttpDetails;
import burp.api.montoya.collaborator.Interaction;
import burp.api.montoya.collaborator.SmtpDetails;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;

/**
 * Pushes Burp Scanner audit issues to the {@code findings} index when export is running and
 * {@code findings} is selected.
 *
 * <p>Existing exports the initial snapshot. New polls every 30 seconds for unseen issue keys.
 * With New alone the initial snapshot only establishes those keys. Null and false-positive
 * severities never export and count as {@code skipped_non_exportable} during backlog export.</p>
 *
 * <p>With Existing selected, unavailable issue types or descriptions use best-effort output.
 * A later poll can export a corrected copy. New-only requires complete comparisons.</p>
 *
 * <p>Does not start a new run while the previous push is still in progress.</p>
 */
public final class FindingsIndexReporter {

    private static final String SCHEMA_VERSION = "1";
    private static final String REPORTING_TOOL = "Scanner";

    /**
     * Single-owner scheduler for periodic findings polling.
     *
     * <p>Startup backlog slices run through {@link StartupSnapshotCoordinator}. This scheduler is
     * created only for recurring polling and is torn down by {@link #stop()} during UI stop or
     * extension unload.</p>
     */
    private static final LazyScheduler SCHEDULER =
            new LazyScheduler("burp-exporter-findings-reporter");
    private static final PeriodicExportSeenKeys PERIODIC_EXPORT_SEEN_KEYS =
            new PeriodicExportSeenKeys();
    private static final AtomicBoolean issuesAccessFailureLogged = new AtomicBoolean();
    private static final AtomicReference<ExportRunToken> incompleteIdentityRun = new AtomicReference<>();
    private static final Object STARTUP_BACKLOG_LOCK = new Object();
    private static volatile StartupBacklogState startupBacklog;
    private static final ReporterRunActivity RUN_ACTIVITY = new ReporterRunActivity();
    private static final PeriodicSnapshotPolling<AuditIssue> POLLING = new PeriodicSnapshotPolling<>(
            StartupSnapshotCoordinator.Lane.FINDINGS, "Findings", SCHEDULER, FindingsIndexReporter::pushNewIssuesOnly,
            siteMap -> siteMap.issues(), FindingsIndexReporter::eligible, SnapshotMemoryEstimate::findingKey,
            issue -> SnapshotExportFingerprints.findingItemKey(issue, true), PERIODIC_EXPORT_SEEN_KEYS);

    private FindingsIndexReporter() {}

    private static String findingsIndexName() {
        return RuntimeConfig.indexNameForKey("findings");
    }

    /**
     * Queues startup export or baseline capture of current Burp Scanner audit issues.
     *
     * <p>Safe to call from any thread. No-op when export is stopped, no sink is enabled, or
     * Issues is not selected.</p>
     *
     * <p>Captures the issue list once, then uses the shared adaptive
     * {@link StartupSnapshotCoordinator} item allowance so Sitemap, Proxy History, and WebSocket
     * can run between slices.</p>
     */
    public static void pushSnapshotNow() {
        try {
            if (!RuntimeConfig.isExportRunning()) {
                return;
            }
            if (!RuntimeConfig.isAnySinkEnabled()) {
                return;
            }
            if (!RuntimeConfig.isDataSourceEnabled(ConfigKeys.SRC_FINDINGS)) {
                return;
            }
            MontoyaApi api = MontoyaApiProvider.get();
            ExportRunToken token = ExportRunContext.captureToken();
            if (!POLLING.begin(token)) return;
            // Ordered with other startup snapshots; slices re-submit so Sitemap/Proxy can interleave.
            StartupSnapshotCoordinator.submit(
                    StartupSnapshotCoordinator.Lane.FINDINGS,
                    token,
                    "Findings",
                    () -> runStartupBacklogSlice(api, token));
        } catch (RuntimeException e) {
            String msg = DiagnosticText.exceptionMessage(e);
            Logger.logWarnPanelOnly("[SnapshotExport] Findings: push failed: " + msg);
        }
    }

    /**
     * Requests 30-second periodic polling after initial capture if New is selected.
     *
     * <p>Does not perform an initial push; callers must call {@link #pushSnapshotNow()} once on
     * Start. Safe to call from any thread.</p>
     */
    public static void start() {
        POLLING.start(ExportRunContext.captureToken());
    }

    /** Applies New selection changes without replaying the startup backlog. Safe on the EDT. */
    public static void refreshScheduleForCurrentState() {
        POLLING.refresh();
    }

    /**
     * Stops the periodic scheduler and clears per-session reporter state.
     *
     * <p>Caller must run off the EDT. Cooperative Stop settles accepted delivery within the
     * shared deadline; other teardown cancels immediately. A later Start creates a fresh worker.</p>
     */
    public static void stop() {
        SCHEDULER.stopAfterAcceptedWork();
        issuesAccessFailureLogged.set(false);
        incompleteIdentityRun.set(null);
        RUN_ACTIVITY.clear();
        POLLING.clear();
        clearStartupBacklog();
        PERIODIC_EXPORT_SEEN_KEYS.clear();
    }

    static void pushNewIssuesOnly() {
        ExportRunContext.run(ExportRunContext.captureToken(), FindingsIndexReporter::pushNewIssuesOnlyForRun);
    }

    private static void pushNewIssuesOnlyForRun() {
        try {
            if (!RuntimeConfig.isExportRunning()) {
                return;
            }
            if (!RuntimeConfig.isAnySinkEnabled()) {
                return;
            }
            if (!RuntimeConfig.isDataSourceEnabled(ConfigKeys.SRC_FINDINGS) || !POLLING.canPoll()) {
                return;
            }
            MontoyaApi api = MontoyaApiProvider.get();
            if (api == null) {
                return;
            }
            pushIssues(api, false);
        } catch (RuntimeException e) {
            if (ExportRunContext.isStale()) return;
            String msg = DiagnosticText.exceptionMessage(e);
            Logger.logWarnPanelOnly("[PeriodicExport] Findings: push failed: " + msg);
        }
    }

    private static void pushIssues(MontoyaApi api, boolean pushAll) {
        if (!RUN_ACTIVITY.tryEnter()) {
            return;
        }
        try {
            List<AuditIssue> issues = safeIssues(api);
            if (issues == null) {
                return;
            }
            var state = RuntimeConfig.getState();
            if (pushAll) {
                // Legacy full-list path kept for direct tests; Start uses sliced coordinator path.
                pushAllIssuesParallel(api, issues, state);
            } else {
                pushIncrementalIssues(api, issues, state);
            }
        } finally {
            RUN_ACTIVITY.exit();
        }
    }

    private record FindingWorkItem(AuditIssue issue, String url, boolean burpInScope) {
    }

    /**
     * One cooperative Findings startup slice on the startup coordinator thread.
     *
     * <p>Captures the Burp issue list once, exports one shared adaptive allowance through
     * {@link SnapshotExportEngine}, then re-queues a continuation so Sitemap / Proxy History can
     * run before the next Findings slice. Marks startup finished only after the last slice.</p>
     */
    private static void runStartupBacklogSlice(MontoyaApi api, ExportRunToken token) {
        ExportRunContext.run(token, () -> runStartupBacklogSliceForRun(api, token));
    }

    private static void runStartupBacklogSliceForRun(MontoyaApi api, ExportRunToken token) {
        if (!RuntimeConfig.isExportRunActive(token)) {
            finishStartupBacklog(false);
            return;
        }
        StartupBacklogState state;
        List<AuditIssue> slice;
        int sliceStart;
        if (startupBacklog == null) {
            var config = RuntimeConfig.getState();
            List<AuditIssue> issues = StartupSnapshotCoordinator.readInitialList(
                    StartupSnapshotCoordinator.Lane.FINDINGS, token, "Findings",
                    () -> api == null || api.siteMap() == null ? null : api.siteMap().issues(),
                    () -> runStartupBacklogSlice(api, token));
            if (issues == null || !RuntimeConfig.isExportRunActive(token)) return;
            // Preserve null issue slots for skipped_non_exportable accounting.
            StartupBacklogState initial = new StartupBacklogState(
                    Collections.unmodifiableList(new ArrayList<>(issues)), config, new SnapshotScopeCache(api),
                    SnapshotSummary.forIndexKey("findings"), token);
            synchronized (STARTUP_BACKLOG_LOCK) {
                if (!RuntimeConfig.isExportRunActive(token)) return;
                if (startupBacklog == null) {
                    startupBacklog = initial;
                    Logger.logInfoPanelOnly("[StartupExport] Findings: exporting backlog: "
                            + issues.size() + " issue(s) with adaptive startup slices.");
                    SnapshotPacing.resetCountersForSnapshot();
                }
            }
        }
        synchronized (STARTUP_BACKLOG_LOCK) {
            state = startupBacklog;
            if (state == null || !token.equals(state.token) || !RuntimeConfig.isExportRunActive(token)) return;
            if (state.offset >= state.issues.size()) {
                finishStartupBacklogLocked(true);
                return;
            }
            int sliceTarget = StartupSnapshotCoordinator.nextSliceItemCount(
                    StartupSnapshotCoordinator.Lane.FINDINGS);
            sliceStart = state.offset;
            int end = Math.min(state.offset + sliceTarget, state.issues.size());
            slice = state.issues.subList(state.offset, end);
        }

        if (!RUN_ACTIVITY.tryEnter()) {
            // Another Findings push is active; re-queue so we do not drop the remainder.
            StartupSnapshotCoordinator.submit(
                    StartupSnapshotCoordinator.Lane.FINDINGS,
                    token,
                    "Findings",
                    () -> runStartupBacklogSlice(api, token));
            return;
        }
        SnapshotExportEngine.SliceResult sliceResult;
        long sliceStartedNanos = System.nanoTime();
        try {
            sliceResult = exportStartupSlice(state, slice);
        } catch (RuntimeException e) {
            if (ExportRunContext.isStale()) return;
            String msg = DiagnosticText.exceptionMessage(e);
            Logger.logWarnPanelOnly("[SnapshotExport] Findings: push failed: " + msg);
            StartupSnapshotCoordinator.recordFailure(StartupSnapshotCoordinator.Lane.FINDINGS, token);
            finishStartupBacklog(true);
            return;
        } finally {
            RUN_ACTIVITY.exit();
        }

        boolean more;
        synchronized (STARTUP_BACKLOG_LOCK) {
            if (startupBacklog != state || !RuntimeConfig.isExportRunActive(token)) {
                return;
            }
            state.addEngineResult(sliceResult.result());
            state.offset += sliceResult.consumed();
            more = state.offset < state.issues.size() && RuntimeConfig.isExportRunActive(token);
            if (!more) {
                finishStartupBacklogLocked(true);
            }
        }
        long elapsedMs = (System.nanoTime() - sliceStartedNanos) / 1_000_000L;
        StartupSnapshotCoordinator.recordSliceOutcome(
                StartupSnapshotCoordinator.Lane.FINDINGS,
                "Findings",
                sliceStart,
                sliceResult.consumed(),
                sliceResult.result().totalChunkBytes(),
                elapsedMs,
                more);
        if (more) {
            StartupSnapshotCoordinator.submit(
                    StartupSnapshotCoordinator.Lane.FINDINGS,
                    token,
                    "Findings",
                    () -> runStartupBacklogSlice(api, token));
        }
    }

    private static SnapshotExportEngine.SliceResult exportStartupSlice(
            StartupBacklogState state,
            List<AuditIssue> slice) {
        boolean openSearchActive = RuntimeConfig.isSearchActive();
        String indexName = findingsIndexName();
        String activeBaseUrl = RuntimeConfig.searchBaseUrl();
        int batchSize = SnapshotBatchTuning.initialTarget();
        int buildWorkers = SnapshotExportEngine.defaultBuildWorkers();

        return SnapshotExportEngine.runStartupSlice(
                state.token,
                slice,
                buildWorkers,
                BulkByteBudget.currentMaxBytes(),
                batchSize,
                SnapshotBatchTuning::applyLiveBackpressure,
                SnapshotBatchTuning.chunkTargetAdjuster(),
                activeBaseUrl,
                indexName,
                "findings",
                SnapshotExportEngine.ItemPreparer.estimated(SnapshotMemoryEstimate::finding, issue -> {
                    FindingWorkItem work = toStartupWorkItem(
                            issue,
                            state.config,
                            state.scopeCache,
                            state.processed,
                            state.skippedNonExportable,
                            state.skippedScope);
                    return work == null ? null : prepareStartupFinding(indexName, work);
                }),
                (chunk, outcome, nextChunkTarget) ->
                        BulkOutcomeRecorder.record(
                                "findings", "Findings", "Bulk push", outcome, openSearchActive));
    }

    /**
     * Acquires the startup lock and completes or abandons the current backlog.
     */
    private static void finishStartupBacklog(boolean logSummary) {
        synchronized (STARTUP_BACKLOG_LOCK) {
            finishStartupBacklogLocked(logSummary);
        }
    }

    /**
     * Finalizes startup state while {@link #STARTUP_BACKLOG_LOCK} is held.
     *
     * <p>Only an active run may publish summary counters or enable periodic polling.</p>
     */
    private static void finishStartupBacklogLocked(boolean logSummary) {
        if (ExportRunContext.isStale()) return;
        StartupBacklogState state = startupBacklog;
        startupBacklog = null;
        if (logSummary && state != null && RuntimeConfig.isExportRunActive(state.token)) {
            long durationMs = (System.nanoTime() - state.startNs) / 1_000_000L;
            boolean openSearchActive = RuntimeConfig.isSearchActive();
            boolean fileActive = RuntimeConfig.isAnyFileExportEnabled();
            ExportStats.recordSnapshotLastRun(
                    ExportStats.SNAPSHOT_FINDINGS,
                    state.attempted,
                    state.success,
                    durationMs,
                    state.finalChunkTarget,
                    state.chunks,
                    state.totalChunkBytes,
                    state.buildWallMs,
                    state.buildCpuMs,
                    state.flushMs,
                    state.fileFlushMs,
                    state.openSearchFlushMs,
                    state.buildWorkers);
            SnapshotSummary.logInfo(
                    "Findings",
                    state.baseline,
                    state.attempted,
                    durationMs,
                    state.buildWallMs,
                    state.flushMs,
                    openSearchActive,
                    fileActive);
            Logger.logInfoPanelOnly("[SnapshotExport] Findings: backlog filters: seen=" + state.issues.size()
                    + " exported=" + state.attempted
                    + " skipped_scope=" + state.skippedScope.get()
                    + " skipped_non_exportable=" + state.skippedNonExportable.get()
                    + " in " + durationMs + "ms.");
        }
        if (state != null && RuntimeConfig.isExportRunActive(state.token)) {
            POLLING.complete(state.token);
        }
    }

    private static void clearStartupBacklog() {
        synchronized (STARTUP_BACKLOG_LOCK) {
            startupBacklog = null;
        }
    }

    /**
     * Mutable aggregate owned by the serialized Findings coordinator lane.
     *
     * <p>Offset and lifecycle transitions are guarded by {@link #STARTUP_BACKLOG_LOCK}; result
     * accumulation occurs on the lane owner before the next slice is submitted.</p>
     */
    private static final class StartupBacklogState {
        private final List<AuditIssue> issues;
        private final ConfigState.State config;
        private final SnapshotScopeCache scopeCache;
        private final SnapshotSummary.Baseline baseline;
        private final ExportRunToken token;
        private final AtomicInteger processed = new AtomicInteger();
        private final AtomicInteger skippedNonExportable = new AtomicInteger();
        private final AtomicInteger skippedScope = new AtomicInteger();
        private final long startNs = System.nanoTime();
        private int offset;
        private int attempted;
        private int success;
        private int chunks;
        private long totalChunkBytes;
        private long buildWallMs;
        private long buildCpuMs;
        private long flushMs;
        private long fileFlushMs;
        private long openSearchFlushMs;
        private int finalChunkTarget;
        private int buildWorkers;

        private StartupBacklogState(
                List<AuditIssue> issues,
                ConfigState.State config,
                SnapshotScopeCache scopeCache,
                SnapshotSummary.Baseline baseline,
                ExportRunToken token) {
            this.issues = issues;
            this.config = config;
            this.scopeCache = scopeCache;
            this.baseline = baseline;
            this.token = token;
        }

        private void addEngineResult(SnapshotExportEngine.Result exportResult) {
            attempted += exportResult.attempted();
            success += exportResult.success();
            chunks += exportResult.chunks();
            totalChunkBytes += exportResult.totalChunkBytes();
            buildWallMs += exportResult.buildWallMs();
            buildCpuMs += exportResult.buildCpuMs();
            flushMs += exportResult.flushMs();
            fileFlushMs += exportResult.fileFlushMs();
            openSearchFlushMs += exportResult.openSearchFlushMs();
            finalChunkTarget = exportResult.finalChunkTarget();
            buildWorkers = exportResult.buildWorkers();
        }
    }

    private static void pushAllIssuesParallel(
            MontoyaApi api,
            List<AuditIssue> issues,
            ConfigState.State state) {
        SnapshotScopeCache scopeCache = new SnapshotScopeCache(api);
        AtomicInteger processed = new AtomicInteger();
        AtomicInteger skippedNonExportable = new AtomicInteger();
        AtomicInteger skippedScope = new AtomicInteger();
        SnapshotSummary.Baseline baseline = SnapshotSummary.forIndexKey("findings");
        boolean openSearchActive = RuntimeConfig.isSearchActive();
        boolean fileActive = RuntimeConfig.isAnyFileExportEnabled();
        long startNs = System.nanoTime();
        String indexName = findingsIndexName();
        String activeBaseUrl = RuntimeConfig.searchBaseUrl();
        int batchSize = SnapshotBatchTuning.initialTarget();
        int buildWorkers = SnapshotExportEngine.defaultBuildWorkers();
        Logger.logInfoPanelOnly("[StartupExport] Findings: exporting backlog: " + issues.size() + " issue(s).");
        SnapshotPacing.resetCountersForSnapshot();

        SnapshotExportEngine.Result exportResult = SnapshotExportEngine.run(
                issues,
                buildWorkers,
                BulkByteBudget.currentMaxBytes(),
                batchSize,
                SnapshotBatchTuning::applyLiveBackpressure,
                SnapshotBatchTuning.chunkTargetAdjuster(),
                activeBaseUrl,
                indexName,
                "findings",
                SnapshotExportEngine.ItemPreparer.estimated(SnapshotMemoryEstimate::finding, issue -> {
                    FindingWorkItem work = toStartupWorkItem(
                            issue,
                            state,
                            scopeCache,
                            processed,
                            skippedNonExportable,
                            skippedScope);
                    return work == null ? null : prepareStartupFinding(indexName, work);
                }),
                (chunk, outcome, nextChunkTarget) ->
                        BulkOutcomeRecorder.record(
                                "findings", "Findings", "Bulk push", outcome, openSearchActive));

        long durationMs = (System.nanoTime() - startNs) / 1_000_000L;
        ExportStats.recordSnapshotLastRun(
                ExportStats.SNAPSHOT_FINDINGS,
                exportResult.attempted(),
                exportResult.success(),
                durationMs,
                exportResult.finalChunkTarget(),
                exportResult.chunks(),
                exportResult.totalChunkBytes(),
                exportResult.buildWallMs(),
                exportResult.buildCpuMs(),
                exportResult.flushMs(),
                exportResult.fileFlushMs(),
                exportResult.openSearchFlushMs(),
                exportResult.buildWorkers());
        SnapshotSummary.logInfo(
                "Findings",
                baseline,
                exportResult.attempted(),
                durationMs,
                exportResult.buildWallMs(),
                exportResult.flushMs(),
                openSearchActive,
                fileActive);
        Logger.logInfoPanelOnly("[SnapshotExport] Findings: backlog filters: seen=" + issues.size()
                + " exported=" + exportResult.attempted()
                + " skipped_scope=" + skippedScope.get()
                + " skipped_non_exportable=" + skippedNonExportable.get()
                + " in " + durationMs + "ms.");
    }

    private static boolean eligible(AuditIssue issue) {
        AuditIssueSeverity severity = issue == null ? null : issue.severity();
        return severity != null && severity != AuditIssueSeverity.FALSE_POSITIVE;
    }

    private static FindingWorkItem toStartupWorkItem(
            AuditIssue issue,
            ConfigState.State state,
            SnapshotScopeCache scopeCache,
            AtomicInteger processed,
            AtomicInteger skippedNonExportable,
            AtomicInteger skippedScope) {
        SnapshotPacing.paceItem(processed.getAndIncrement());
        if (!eligible(issue)) {
            skippedNonExportable.incrementAndGet();
            return null;
        }
        String issueUrl = SnapshotExportFingerprints.findingUrl(issue);
        boolean burpInScope = scopeCache.isInScope(issueUrl);
        if (!ScopeFilter.shouldExport(state, issueUrl, burpInScope)) {
            skippedScope.incrementAndGet();
            return null;
        }
        return new FindingWorkItem(issue, issueUrl, burpInScope);
    }

    private static PreparedExportDocument prepareStartupFinding(String indexName, FindingWorkItem work) {
        FindingIdentity identity = SnapshotExportFingerprints.findingIdentity(work.issue(), work.url(), false);
        String key = identity.key();
        Map<String, Object> doc = buildFindingDoc(work, identity);
        PreparedExportDocument prepared = ExportDocumentIdentity.prepare(indexName, "findings", doc);
        PERIODIC_EXPORT_SEEN_KEYS.recordSeen(key);
        return prepared;
    }

    private static FindingWorkItem toPeriodicWorkItem(MontoyaApi api, ConfigState.State state, AuditIssue issue) {
        if (!eligible(issue)) return null;
        String url = SnapshotExportFingerprints.findingUrl(issue);
        boolean burpInScope = safeBurpInScope(api, url);
        return ScopeFilter.shouldExport(state, url, burpInScope) ? new FindingWorkItem(issue, url, burpInScope) : null;
    }

    private static void pushIncrementalIssues(
            MontoyaApi api,
            List<AuditIssue> issues,
            ConfigState.State state) {
        int batchSize = BatchSizeController.getInstance().getCurrentBatchSize();
        boolean requireComplete = !state.snapshotOptions().issues().contains("existing");
        int checked = 0;

        try (var batch = new PreparedSnapshotBatch(batchSize, PERIODIC_EXPORT_SEEN_KEYS,
                () -> RuntimeConfig.isExportRunning() && !ExportRunContext.isStale(),
                FindingsIndexReporter::flushPreparedBatch)) {
            for (AuditIssue issue : issues) {
                if (!RuntimeConfig.isExportRunning() || RuntimeConfig.isExportStopping()
                        || ExportRunContext.isStale() || !POLLING.canPoll()) {
                    break;
                }
                FindingWorkItem work = batch.readItem(() -> toPeriodicWorkItem(api, state, issue));
                if (work == null) continue;
                checked++;
                batch.prepare(
                        SnapshotMemoryEstimate.periodic(() -> SnapshotMemoryEstimate.findingKey(issue)),
                        () -> SnapshotExportFingerprints.findingIdentity(issue, work.url(), requireComplete),
                        identity -> identity.key(),
                        identity -> SnapshotMemoryEstimate.finding(issue, identity::detail),
                        identity -> ExportDocumentIdentity.prepare(
                                findingsIndexName(), "findings", buildFindingDoc(work, identity)));
            }
            batch.finish("Findings", "issue", checked);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    /** Returns current Burp issues, tolerating transient lifecycle nulls. */
    private static List<AuditIssue> safeIssues(MontoyaApi api) {
        try {
            if (api == null) {
                return null;
            }
            var siteMap = api.siteMap();
            if (siteMap == null) {
                return null;
            }
            return siteMap.issues();
        } catch (RuntimeException t) {
            logIssuesAccessFailureOnce(t);
            return null;
        }
    }

    private static void logIssuesAccessFailureOnce(Throwable t) {
        if (ExportRunContext.isStale()) return;
        if (!issuesAccessFailureLogged.compareAndSet(false, true)) {
            return;
        }
        String msg = DiagnosticText.exceptionMessage(t);
        Logger.logDebug("[SnapshotExport] Findings: siteMap().issues() unavailable; skipping export until access succeeds: "
                + msg);
    }

    private static boolean safeBurpInScope(MontoyaApi api, String url) {
        if (url == null) {
            return false;
        }
        try {
            if (api == null) {
                return false;
            }
            var scope = api.scope();
            return scope != null && scope.isInScope(url);
        } catch (RuntimeException ignored) {
            return false;
        }
    }

    private static void flushPreparedBatch(List<PreparedExportDocument> batchDocs) {
        String activeBaseUrl = RuntimeConfig.searchBaseUrl();
        boolean openSearchActive = RuntimeConfig.isSearchActive();
        String indexName = findingsIndexName();
        var outcome = SearchClientWrapper.pushPreparedBulk(activeBaseUrl, indexName, "findings", batchDocs);
        BulkOutcomeRecorder.record("findings", "Findings", "Bulk push", outcome, openSearchActive);
    }

    /**
     * Builds a findings document for {@code issue} with {@code burp.in_scope=false}.
     *
     * <p>Package-visible for integration tests and partial-field OpenSearch ITs.</p>
     *
     * @param issue Montoya audit issue
     * @return document map before field filtering and bulk prepare
     */
    static Map<String, Object> buildFindingDoc(AuditIssue issue) {
        String url = SnapshotExportFingerprints.findingUrl(issue);
        return buildFindingDoc(new FindingWorkItem(issue, url, false),
                SnapshotExportFingerprints.findingIdentity(issue, url, false));
    }

    private static Map<String, Object> buildFindingDoc(FindingWorkItem work, FindingIdentity identity) {
        AuditIssue issue = work.issue();
        Map<String, Object> doc = new LinkedHashMap<>();
        HttpService svc = issue.httpService();
        doc.put("burp", buildRootBurpDoc(work.burpInScope()));
        doc.put("issue", buildIssueDoc(issue, identity));
        doc.put("target", buildTargetDoc(identity.url(), svc));

        List<HttpRequestResponse> reqResList = issue.requestResponses();
        boolean missingReqRes = reqResList == null || reqResList.isEmpty();
        List<Map<String, Object>> requestResponsesList = new ArrayList<>();
        if (!missingReqRes && reqResList != null) {
            for (HttpRequestResponse rr : reqResList) {
                if (rr == null) {
                    continue;
                }
                HttpRequest req = rr.request();
                if (req == null) {
                    continue;
                }
                HttpResponse resp = rr.hasResponse() ? rr.response() : null;
                HttpService pairService = pairHttpService(rr, svc);
                Map<String, Object> reqDoc = RequestResponseDocBuilder.buildTrafficRequestDoc(req);
                putPairRequestServiceFields(reqDoc, req, pairService);
                Map<String, Object> respDoc = resp != null
                        ? RequestResponseDocBuilder.buildTrafficResponseDoc(resp)
                        : emptyTrafficResponseDoc();
                // Scanner-attached pair-level markers (issue evidence) take precedence over the
                // per-message marker slots filled by RequestResponseDocBuilder, since for
                // scanner-produced findings the per-message markers are essentially always empty
                // and the evidence highlights live on the HttpRequestResponse pair itself.
                TrafficPairMarkers.overlayPairMarkers(reqDoc, respDoc, rr);
                Map<String, Object> pair = new LinkedHashMap<>();
                pair.put("burp", buildPairBurpDoc(rr));
                pair.put("request", reqDoc);
                pair.put("response", respDoc);
                requestResponsesList.add(pair);
            }
        }
        doc.put("requests_responses", requestResponsesList);
        doc.put("collaborator", buildCollaboratorInteractionsList(issue));

        doc.put("meta", ExportMetaFields.meta(SCHEMA_VERSION));
        return doc;
    }

    private static Map<String, Object> buildRootBurpDoc(boolean burpInScope) {
        Map<String, Object> burp = new LinkedHashMap<>();
        burp.put("is_in_scope", burpInScope);
        burp.put("reporting_tool", REPORTING_TOOL);
        return burp;
    }

    private static Map<String, Object> buildIssueDoc(AuditIssue issue, FindingIdentity identity) {
        Map<String, Object> issueDoc = new LinkedHashMap<>();
        issueDoc.put("name", identity.name());
        AuditIssueSeverity severity = issue.severity();
        issueDoc.put("severity", severity != null ? severity.name() : "");
        AuditIssueConfidence confidence = issue.confidence();
        issueDoc.put("confidence", confidence != null ? confidence.name() : "");

        Map<String, Object> remediation = new LinkedHashMap<>();
        if (identity.typeId() == null || identity.detail() == null) warnIncompleteIdentityOnce();
        var def = identity.definition();
        issueDoc.put("type_id", identity.typeId() == null ? 0 : identity.typeId());
        AuditIssueSeverity typical = def == null ? null : optionalMetadata(def::typicalSeverity);
        issueDoc.put("typical_severity", typical != null ? typical.name() : "");
        issueDoc.put("background", def == null ? "" : nullToEmpty(optionalMetadata(def::background)));
        remediation.put("background", def == null ? "" : nullToEmpty(optionalMetadata(def::remediation)));
        issueDoc.put("description", nullToEmpty(identity.detail()));
        remediation.put("detail", nullToEmpty(issue.remediation()));
        issueDoc.put("remediation", remediation);
        return issueDoc;
    }

    private static <T> T optionalMetadata(Supplier<T> reader) {
        try {
            return reader.get();
        } catch (RuntimeException failure) {
            if (failure instanceof CancellationException || Thread.currentThread().isInterrupted()
                    || ExportRunContext.isStale()) throw failure;
            return null;
        }
    }

    private static void warnIncompleteIdentityOnce() {
        ExportRunToken token = ExportRunContext.captureToken();
        var previous = incompleteIdentityRun.getAndUpdate(value ->
                RuntimeConfig.isExportRunActive(token) ? token : value);
        if (RuntimeConfig.isExportRunActive(token) && !token.equals(previous)) {
            Logger.logWarnPanelOnly("[Findings] Issue type or description unavailable after retry; "
                    + "using 0 for unavailable types and empty text for unavailable descriptions. "
                    + "A later poll may export a corrected copy.");
        }
    }

    private static Map<String, Object> buildTargetDoc(String url, HttpService svc) {
        Map<String, Object> target = new LinkedHashMap<>();
        target.put("url", url);
        target.put("host", svc != null ? svc.host() : "");
        target.put("port", svc != null ? svc.port() : 0);

        Map<String, Object> protocol = new LinkedHashMap<>();
        protocol.put("scheme", svc != null ? (svc.secure() ? "https" : "http") : "");
        target.put("protocol", protocol);
        return target;
    }

    private static void putPairRequestServiceFields(
            Map<String, Object> reqDoc, HttpRequest request, HttpService service) {
        if (reqDoc == null) {
            return;
        }
        String url = RequestResponseDocBuilder.buildBestEffortUrl(request, service, reqDoc, "Findings");
        reqDoc.put("url", HttpMessageDocSupport.urlObject(nullToEmpty(url), service));
        reqDoc.put("protocol", TrafficProtocolFields.requestProtocol(
                RequestResponseDocBuilder.safeRequestHttpVersion(request)));
    }

    private static HttpService pairHttpService(HttpRequestResponse rr, HttpService fallback) {
        try {
            HttpService service = rr.httpService();
            return service != null ? service : fallback;
        } catch (RuntimeException ignored) {
            return fallback;
        }
    }

    /** Builds the pair-level Burp metadata sub-document for one {@link HttpRequestResponse}. */
    private static Map<String, Object> buildPairBurpDoc(HttpRequestResponse rr) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("timing", BurpTimingFields.from(rr));
        Annotations ann = rr == null ? null : rr.annotations();
        if (ann == null) {
            m.put("notes", null);
            m.put("highlight", null);
            return m;
        }
        m.put("notes", ann.hasNotes() ? ann.notes() : null);
        HighlightColor hl = ann.hasHighlightColor() ? ann.highlightColor() : null;
        m.put("highlight", hl != null ? hl.name() : null);
        return m;
    }

    /**
     * Captures Burp Collaborator interactions associated with the issue, including the
     * forensic-preserving raw HTTP request/response bytes for HTTP pingbacks.
     *
     * <p>HTTP request/response bodies for collaborator pingbacks are typically small (the
     * payload Burp Suite's mock listener returns) and base64-encoding them preserves the
     * original bytes verbatim for downstream forensic analysis without requiring the
     * findings mapping to enumerate the full HTTP document shape twice. Larger or richer
     * parsed representations can be added later if specific queries require them.</p>
     */
    private static List<Map<String, Object>> buildCollaboratorInteractionsList(AuditIssue issue) {
        List<Interaction> interactions;
        try {
            interactions = issue.collaboratorInteractions();
        } catch (RuntimeException ignored) {
            return List.of();
        }
        if (interactions == null || interactions.isEmpty()) {
            return List.of();
        }
        List<Map<String, Object>> out = new ArrayList<>(interactions.size());
        for (Interaction i : interactions) {
            if (i == null) {
                continue;
            }
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("id", i.id() != null ? i.id().toString() : null);
            entry.put("type", i.type() != null ? i.type().name() : null);
            entry.put("time", i.timeStamp() != null ? i.timeStamp().toInstant().toString() : null);
            InetAddress ip = i.clientIp();
            entry.put("client_ip", ip != null ? ip.getHostAddress() : null);
            entry.put("client_port", i.clientPort());

            Map<String, Object> dns = new LinkedHashMap<>();
            Optional<DnsDetails> dnsOpt = i.dnsDetails();
            if (dnsOpt.isPresent()) {
                DnsDetails d = dnsOpt.get();
                dns.put("query_type", d.queryType() != null ? d.queryType().name() : null);
                ByteArray q = d.query();
                dns.put("query_b64", q != null ? Base64.getEncoder().encodeToString(q.getBytes()) : null);
            }
            entry.put("dns", dns);

            Map<String, Object> http = new LinkedHashMap<>();
            Optional<HttpDetails> httpOpt = i.httpDetails();
            if (httpOpt.isPresent()) {
                HttpDetails h = httpOpt.get();
                http.put("protocol", h.protocol() != null ? h.protocol().name() : null);
                HttpRequestResponse hrr = h.requestResponse();
                if (hrr != null) {
                    Map<String, Object> requestDoc = null;
                    Map<String, Object> responseDoc;
                    HttpRequest hreq = hrr.request();
                    if (hreq != null) {
                        ByteArray bytes = hreq.toByteArray();
                        http.put("request_b64", bytes != null ? Base64.getEncoder().encodeToString(bytes.getBytes()) : null);
                        requestDoc = RequestResponseDocBuilder.buildTrafficRequestDoc(hreq);
                        putPairRequestServiceFields(requestDoc, hreq, pairHttpService(hrr, null));
                    }
                    HttpResponse hresp = hrr.hasResponse() ? hrr.response() : null;
                    if (hresp != null) {
                        responseDoc = RequestResponseDocBuilder.buildTrafficResponseDoc(hresp);
                        Object body = responseDoc.get("body");
                        boolean omitted = body instanceof Map<?, ?> fields && Boolean.TRUE.equals(fields.get("omitted"));
                        ByteArray bytes = omitted ? null : hresp.toByteArray();
                        http.put("response_b64", bytes != null ? Base64.getEncoder().encodeToString(bytes.getBytes()) : null);
                    } else {
                        responseDoc = emptyTrafficResponseDoc();
                    }
                    TrafficPairMarkers.overlayPairMarkers(requestDoc, responseDoc, hrr);
                    if (requestDoc != null) {
                        http.put("request", requestDoc);
                    }
                    http.put("response", responseDoc);
                }
            }
            entry.put("http", http);

            Map<String, Object> smtp = new LinkedHashMap<>();
            Optional<SmtpDetails> smtpOpt = i.smtpDetails();
            if (smtpOpt.isPresent()) {
                SmtpDetails s = smtpOpt.get();
                smtp.put("protocol", s.protocol() != null ? s.protocol().name() : null);
                smtp.put("conversation", s.conversation());
            }
            entry.put("smtp", smtp);

            Optional<String> custom = i.customData();
            entry.put("custom_data", custom.orElse(null));
            out.add(entry);
        }
        return out;
    }

    private static Map<String, Object> emptyTrafficResponseDoc() {
        Map<String, Object> response = new LinkedHashMap<>();

        Map<String, Object> status = new LinkedHashMap<>();
        status.put("code", null);
        status.put("code_class", null);
        status.put("description", null);
        response.put("status", status);

        Map<String, Object> protocol = new LinkedHashMap<>();
        protocol.put("http_version", null);
        response.put("protocol", protocol);

        response.put("headers", List.of());
        response.put("cookies", List.of());
        response.put("mime_type", HttpMessageDocSupport.responseMimeType(List.of(), null));

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("length", 0);
        body.put("offset", 0);
        body.put("b64", null);
        body.put("text", null);
        body.put("markers", List.of());
        response.put("body", body);

        return response;
    }

    private static String nullToEmpty(String s) {
        return s == null ? "" : s;
    }
}
