package ai.anomalousvectors.tools.burp.sinks;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Records URL-parameter truncation for operator logs with startup backlog deduplication and live
 * first-seen DEBUG notices.
 *
 * <p>Startup/backlog truncations accumulate by original {@code request.url} until
 * {@link #flushStartupSummary()} runs. Live truncations emit a DEBUG notice the first time each
 * URL is seen during the active export run; additional unique URLs beyond
 * {@link #LIVE_UNIQUE_URL_LOG_CAP} roll into a throttled overflow summary.</p>
 */
public final class UrlParameterTruncationLog {

    /** Maximum distinct live URLs logged individually before switching to overflow summary lines. */
    static final int LIVE_UNIQUE_URL_LOG_CAP = 50;

    private static final Object LOCK = new Object();
    private static volatile State state = new State();

    /** Owns exact diagnostic keys and counters for one reset generation. */
    private static final class State {
        private Set<String> liveLoggedUrls = ConcurrentHashMap.newKeySet();
        private Map<String, Integer> startupUrlDroppedTotals = new LinkedHashMap<>();

        private int liveUniqueUrlLogsEmitted;
        private long liveOverflowUniqueUrls;
        private long liveOverflowUniqueUrlsLastLogged;
        private int startupTruncatedDocCount;
        private boolean startupSummaryEmitted;
        /** When {@code true}, truncations accumulate for the startup/backlog summary line. */
        private boolean startupAccumulationActive;

    }

    private UrlParameterTruncationLog() {}

    /** Releases old containers even when a paused producer still holds the old state object. */
    private static void replaceStateLocked() {
        state.liveLoggedUrls = Set.of();
        state.startupUrlDroppedTotals = Map.of();
        state = new State();
    }

    /** Clears per-run aggregation state without logging. */
    public static void startForCurrentRun() {
        synchronized (LOCK) {
            replaceStateLocked();
            state.startupAccumulationActive = true;
        }
    }

    /** Clears state without emitting; used during test and lifecycle resets. */
    public static void clearRunState() {
        startForCurrentRun();
    }

    /**
     * Records one document whose URL parameters were truncated.
     *
     * @param request source request
     * @param service optional HTTP service for URL reconstruction when {@code request.url()} is unavailable
     * @param requestDoc built request sub-document (may already contain narrowed path/query fields)
     * @param droppedUrlParams number of URL parameter entries dropped by the cap
     */
    public static void record(
            HttpRequest request,
            HttpService service,
            Map<String, Object> requestDoc,
            int droppedUrlParams) {
        State observed = state;
        if (ExportRunContext.isStale()) return;
        if (droppedUrlParams <= 0) {
            return;
        }
        ExportStats.recordUrlParamsTruncated(droppedUrlParams);
        String dedupeUrl = dedupeUrl(request, service, requestDoc);
        synchronized (LOCK) {
            if (observed != state || ExportRunContext.isStale()) return;
            if (state.startupAccumulationActive) {
                recordStartupLocked(dedupeUrl, droppedUrlParams);
                return;
            }
        }
        recordLive(observed, dedupeUrl, droppedUrlParams);
    }

    /**
     * Emits a deduplicated startup/backlog summary when any startup truncations were recorded.
     *
     * <p>Safe to call multiple times; only the first emission logs.</p>
     */
    public static void flushStartupSummary() {
        String line;
        int docCount;
        Map<String, Integer> urlDroppedTotals;
        synchronized (LOCK) {
            if (ExportRunContext.isStale()) return;
            state.startupAccumulationActive = false;
            if (state.startupSummaryEmitted || state.startupUrlDroppedTotals.isEmpty()) {
                return;
            }
            state.startupSummaryEmitted = true;
            line = formatStartupSummaryLocked();
            docCount = state.startupTruncatedDocCount;
            urlDroppedTotals = state.startupUrlDroppedTotals;
            state.startupUrlDroppedTotals = new LinkedHashMap<>();
        }
        ParameterIntegrityDetailReporter.report(
                "startup_backlog",
                "url_params_truncated",
                docCount,
                urlDroppedTotals,
                Map.of("dropped_url_params", droppedTotal(urlDroppedTotals)),
                "request.parameters and derived path/query fields may omit URL rows beyond the cap; request.url retains the original URL when Montoya exposes it",
                ParameterIntegrityDetailReporter.UrlListPolicy.FULL);
        Logger.logDebug(line);
    }

    /**
     * Emits any final live overflow summary not reached by the periodic threshold.
     *
     * <p>This method is thread-safe. It updates the live overflow watermark before logging so a
     * repeated Stop flush does not duplicate the same summary.</p>
     */
    public static void flushStopSummary() {
        long additional;
        synchronized (LOCK) {
            if (ExportRunContext.isStale()) return;
            additional = state.liveOverflowUniqueUrls - state.liveOverflowUniqueUrlsLastLogged;
            if (additional <= 0) {
                return;
            }
            state.liveOverflowUniqueUrlsLastLogged = state.liveOverflowUniqueUrls;
        }
        Logger.logDebug(formatOverflowSummary(additional));
    }

    static String formatStartupSummaryForTests(Map<String, Integer> urlDroppedTotals) {
        synchronized (LOCK) {
            Map<String, Integer> previous = new LinkedHashMap<>(state.startupUrlDroppedTotals);
            try {
                state.startupUrlDroppedTotals.clear();
                state.startupUrlDroppedTotals.putAll(urlDroppedTotals);
                return formatStartupSummaryLocked();
            } finally {
                state.startupUrlDroppedTotals.clear();
                state.startupUrlDroppedTotals.putAll(previous);
            }
        }
    }

    /** Records startup state while the caller holds {@link #LOCK}. */
    private static void recordStartupLocked(String url, int droppedUrlParams) {
        state.startupUrlDroppedTotals.compute(url, (k, v) -> v == null ? droppedUrlParams : v + droppedUrlParams);
        state.startupTruncatedDocCount++;
    }

    private static void recordLive(State observed, String url, int droppedUrlParams) {
        boolean firstForUrl;
        String logLine = null;
        synchronized (LOCK) {
            if (observed != state || ExportRunContext.isStale()) return;
            firstForUrl = state.liveLoggedUrls.add(url);
            if (!firstForUrl) {
                return;
            }
            if (state.liveUniqueUrlLogsEmitted < LIVE_UNIQUE_URL_LOG_CAP) {
                state.liveUniqueUrlLogsEmitted++;
                logLine = formatLiveLine(droppedUrlParams);
            } else {
                state.liveOverflowUniqueUrls++;
                logLine = overflowSummaryIfDueLocked();
            }
        }
        ParameterIntegrityDetailReporter.report(
                "live",
                "url_params_truncated",
                1,
                Map.of(url, 1),
                Map.of("dropped_url_params", droppedUrlParams),
                "request.parameters and derived path/query fields may omit URL rows beyond the cap; request.url retains the original URL when Montoya exposes it",
                ParameterIntegrityDetailReporter.UrlListPolicy.FULL);
        if (logLine != null) {
            Logger.logDebug(logLine);
        }
    }

    /** Returns a periodic overflow summary while the caller holds {@link #LOCK}. */
    private static String overflowSummaryIfDueLocked() {
        if (state.liveOverflowUniqueUrls <= 0 || state.liveOverflowUniqueUrls % 25 != 0) {
            return null;
        }
        long additional = state.liveOverflowUniqueUrls - state.liveOverflowUniqueUrlsLastLogged;
        if (additional <= 0) {
            return null;
        }
        state.liveOverflowUniqueUrlsLastLogged = state.liveOverflowUniqueUrls;
        return formatOverflowSummary(additional);
    }

    private static String formatOverflowSummary(long additionalUniqueUrls) {
        return "[ParameterCardinality] URL parameters truncated for "
                + additionalUniqueUrls
                + " additional unique request.url value(s) this run (cap="
                + RequestResponseParametersSupport.URL_PARAMETERS_CAP
                + "); see Stats for session totals. "
                + ParameterIntegrityDetailReporter.detailPointer("url_params_truncated")
                + ".";
    }

    private static String formatLiveLine(int droppedUrlParams) {
        return "[ParameterCardinality] URL parameters truncated to "
                + RequestResponseParametersSupport.URL_PARAMETERS_CAP
                + "; dropped_url_params="
                + droppedUrlParams
                + " (index query/path/parameters may be incomplete). "
                + ParameterIntegrityDetailReporter.detailPointer("url_params_truncated")
                + ".";
    }

    private static String formatStartupSummaryLocked() {
        long totalDropped = 0L;
        for (int dropped : state.startupUrlDroppedTotals.values()) {
            totalDropped += dropped;
        }
        StringBuilder sb = new StringBuilder(220);
        sb.append("[StartupExport] URL parameters truncated for ")
                .append(state.startupUrlDroppedTotals.size())
                .append(" unique request.url(s); cap=")
                .append(RequestResponseParametersSupport.URL_PARAMETERS_CAP)
                .append("; dropped_url_params=")
                .append(totalDropped);
        sb.append("; ")
                .append(ParameterIntegrityDetailReporter.detailPointer("url_params_truncated"));
        sb.append('.');
        return sb.toString();
    }

    private static long droppedTotal(Map<String, Integer> urlDroppedTotals) {
        long totalDropped = 0L;
        for (int dropped : urlDroppedTotals.values()) {
            totalDropped += dropped;
        }
        return totalDropped;
    }

    private static String dedupeUrl(HttpRequest request, HttpService service, Map<String, Object> requestDoc) {
        String direct = RequestResponseDocBuilder.safeRequestUrl(request, "UrlParameterCap");
        if (direct != null) {
            return direct;
        }
        String rebuilt = RequestResponseDocBuilder.buildBestEffortUrl(request, service, requestDoc, "UrlParameterCap");
        if (rebuilt != null) {
            return rebuilt;
        }
        String path = RequestResponseDocBuilder.requestPathWithQuery(requestDoc);
        return path == null ? "unknown" : path;
    }

}
