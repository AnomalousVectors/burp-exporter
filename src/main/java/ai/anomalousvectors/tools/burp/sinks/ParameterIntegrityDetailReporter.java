package ai.anomalousvectors.tools.burp.sinks;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.ExportPressureLogThrottler;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.concurrent.LazyScheduler;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;

import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;

/**
 * Delivers structured Parameter Integrity drill-down events off source callbacks.
 *
 * <p>Rollup loggers use this helper when they have complete per-phase URL buckets. The LogPanel
 * remains a concise alert surface, while these documents carry the full or sampled URL lists
 * needed for database queries and dashboard validation. One run-owned worker coalesces pending
 * reports by category, phase and originating thread while preserving exact occurrence totals
 * and full required URL coverage. Pending URL buckets grow with distinct affected URLs, just
 * like the diagnostic rollups; there is no task or retained request payload per occurrence.</p>
 */
final class ParameterIntegrityDetailReporter {

    static final String EVENT_TYPE = "parameter_integrity_detail";
    static final int URL_CHUNK_SIZE = 100;
    static final int SAMPLE_URL_CAP = 10;

    private static final String SCHEMA_VERSION = "1";
    private static final String WIKI_REFERENCE_URL =
            "https://github.com/AnomalousVectors/burp-exporter/wiki/Reference";

    enum UrlListPolicy {
        FULL,
        SAMPLE_ONLY
    }

    private static final Object DELIVERY_LOCK = new Object();
    private static Delivery delivery;
    private static ExportRunToken retiredRun;

    private record Key(String phase, String category, String impact,
            UrlListPolicy policy, String thread) { }

    /** Coalesces unsent metadata rather than retaining a task or document for every occurrence. */
    private static final class Bucket {
        private long documents;
        private long reports;
        private final Map<String, Integer> urls = new LinkedHashMap<>();
        private final Map<String, Object> metrics = new LinkedHashMap<>();
    }

    /** Owns a fixed number of worker tasks and the pending URL evidence for one run. */
    private static final class Delivery {
        private final ExportRunToken token;
        private final LazyScheduler scheduler =
                new LazyScheduler("burp-exporter-parameter-details", 0L);
        private Map<Key, Bucket> pending = new LinkedHashMap<>();
        private boolean closed;
        private java.util.concurrent.Future<?> finalDrain;
        private final ExportPressureLogThrottler failures = new ExportPressureLogThrottler(
                "ParameterIntegrity", ExportPressureLogThrottler.DEFAULT_INTERVAL_MS,
                System::currentTimeMillis, Logger::logWarnPanelOnly, "Detail delivery failures");

        private Delivery(ExportRunToken token) {
            this.token = token;
        }
    }

    private ParameterIntegrityDetailReporter() {}

    static void report(
            String phase,
            String category,
            long docCount,
            Map<String, Integer> urlCounts,
            Map<String, Object> metrics,
            String impact,
            UrlListPolicy urlListPolicy) {
        if (docCount <= 0 || category == null || category.isBlank() || !shouldPush()
                || ExportRunContext.isStale()) return;
        ExportRunToken token = ExportRunContext.captureToken();
        synchronized (DELIVERY_LOCK) {
            if (ExportRunContext.isStale()) return;
            if (!token.isValid() && ExportRunContext.currentToken() == null
                    && RuntimeConfig.isExportStopping()) {
                token = RuntimeConfig.lastInvalidatedExportRunToken();
            }
            if (token.equals(retiredRun)) return;
            if (delivery == null || !delivery.token.equals(token)) {
                // Only active producers may create an owner. Unscoped final summaries use
                // the existing owner for the last invalidated run during cooperative Stop.
                if (RuntimeConfig.isExportRunActive(token)
                        || (RuntimeConfig.isExportStopping() && token.isValid()
                        && token.equals(RuntimeConfig.lastInvalidatedExportRunToken()))) {
                    if (delivery != null) delivery.scheduler.stop();
                    delivery = new Delivery(token);
                    Delivery owner = delivery;
                    owner.scheduler.getOrStart().scheduleWithFixedDelay(
                            () -> ExportRunContext.callForDrain(owner.token, () -> {
                                drain(owner);
                                return null;
                            }), 100L, 100L, TimeUnit.MILLISECONDS);
                } else return;
            }
            Delivery owner = delivery;
            if (owner.closed) return;
            Key key = new Key(safe(phase), category, safe(impact),
                    urlListPolicy == null ? UrlListPolicy.FULL : urlListPolicy,
                    Thread.currentThread().getName());
            Bucket bucket = owner.pending.computeIfAbsent(key, ignored -> new Bucket());
            bucket.documents += docCount;
            bucket.reports++;
            if (urlCounts != null) {
                urlCounts.forEach((url, count) -> bucket.urls.putIfAbsent(
                        url == null ? "unknown" : url, count));
            }
            if (metrics != null) {
                metrics.forEach((name, value) -> {
                    Object previous = bucket.metrics.get(name);
                    if (previous instanceof Number left && value instanceof Number right) {
                        bucket.metrics.put(name, left.longValue() + right.longValue());
                    } else {
                        bucket.metrics.put(name, value);
                    }
                });
            }
        }
    }

    /**
     * Drains accepted details within the caller's remaining Stop budget, then releases the owner.
     *
     * <p>Caller must not invoke on the EDT. Repeated calls are harmless. No later producer or
     * worker can attach this run's URL evidence to a new run.</p>
     *
     * @param timeoutMs remaining shutdown budget in milliseconds
     * @return whether accepted diagnostic work finished before the deadline
     */
    static boolean stopAndDrain(long timeoutMs) {
        Delivery owner;
        java.util.concurrent.Future<?> finalDrain;
        synchronized (DELIVERY_LOCK) {
            owner = delivery;
            if (owner == null) return true;
            owner.closed = true;
            retiredRun = owner.token;
            if (owner.finalDrain == null) {
                owner.finalDrain = owner.scheduler.getOrStart().submit(() ->
                        ExportRunContext.callForDrain(owner.token, () -> {
                            drain(owner);
                            return null;
                        }));
            }
            finalDrain = owner.finalDrain;
        }
        boolean completed = false;
        try {
            finalDrain.get(Math.max(0L, timeoutMs), TimeUnit.MILLISECONDS);
            completed = true;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (TimeoutException timeout) {
            Logger.logWarnPanelOnly("[ParameterIntegrity] Detail delivery exceeded the Stop budget; "
                    + "unfinished diagnostic details were discarded.");
        } catch (ExecutionException failure) {
            Logger.logWarnPanelOnly("[ParameterIntegrity] Detail delivery failed during Stop: "
                    + DiagnosticText.exceptionMessage(failure));
        } finally {
            synchronized (DELIVERY_LOCK) {
                if (delivery == owner) delivery = null;
                owner.pending.clear();
            }
            owner.scheduler.stop();
            owner.failures.flush(null);
        }
        return completed;
    }

    /** Clears the terminal token after test teardown resets runtime generation numbering. */
    static void resetForTests() {
        stopAndDrain(0L);
        synchronized (DELIVERY_LOCK) {
            retiredRun = null;
        }
    }

    private static void drain(Delivery owner) {
        Map<Key, Bucket> pending;
        synchronized (DELIVERY_LOCK) {
            if (delivery != owner || ExportRunContext.isStale() || owner.pending.isEmpty()) return;
            pending = owner.pending;
            owner.pending = new LinkedHashMap<>();
        }
        for (var entry : pending.entrySet()) {
            if (ExportRunContext.isStale()) return;
            Key key = entry.getKey();
            Bucket bucket = entry.getValue();
            try {
                List<Map<String, Object>> docs = buildDetailDocs(key.phase(), key.category(),
                        bucket.documents, bucket.urls, bucket.metrics, key.impact(), key.policy());
                for (Map<String, Object> doc : docs) {
                    eventThread(doc, key.thread(), bucket.reports);
                }
                pushDocs(owner, docs);
            } catch (RuntimeException failure) {
                owner.failures.record("batch_failed", bucket.reports,
                        () -> "error=" + DiagnosticText.exceptionMessage(failure));
            }
        }
    }

    private static void eventThread(Map<String, Object> doc, String thread, long reports) {
        // Rebuild typed maps at this boundary rather than casting erased document children.
        Map<String, Object> event = new LinkedHashMap<>();
        if (doc.get("event") instanceof Map<?, ?> original) {
            original.forEach((key, value) -> event.put(String.valueOf(key), value));
        }
        event.put("thread", thread);
        if (event.get("data") instanceof Map<?, ?> original) {
            Map<String, Object> data = new LinkedHashMap<>();
            original.forEach((key, value) -> data.put(String.valueOf(key), value));
            data.put("report_count", reports);
            event.put("data", data);
        }
        doc.put("event", event);
    }

    static List<Map<String, Object>> buildDetailDocs(
            String phase,
            String category,
            long docCount,
            Map<String, Integer> urlCounts,
            Map<String, Object> metrics,
            String impact,
            UrlListPolicy urlListPolicy) {
        List<String> urls = urls(urlCounts);
        UrlListPolicy effectivePolicy = urlListPolicy == null ? UrlListPolicy.FULL : urlListPolicy;
        if (effectivePolicy == UrlListPolicy.SAMPLE_ONLY) {
            return List.of(buildDoc(phase, category, docCount, urls, null, 1, 1, true, metrics, impact));
        }

        int chunkCount = Math.max(1, (urls.size() + URL_CHUNK_SIZE - 1) / URL_CHUNK_SIZE);
        List<Map<String, Object>> docs = new ArrayList<>(chunkCount);
        for (int chunkIndex = 0; chunkIndex < chunkCount; chunkIndex++) {
            int from = chunkIndex * URL_CHUNK_SIZE;
            int to = Math.min(urls.size(), from + URL_CHUNK_SIZE);
            List<String> chunkUrls = from >= to ? List.of() : urls.subList(from, to);
            docs.add(buildDoc(
                    phase,
                    category,
                    docCount,
                    urls,
                    chunkUrls,
                    chunkIndex + 1,
                    chunkCount,
                    chunkCount > 1,
                    metrics,
                    impact));
        }
        return docs;
    }

    static String detailPointer(String category) {
        return bluf(category) + " Wiki: " + wikiUrl(category);
    }

    static String compressedWireSummaryPointer() {
        return "No raw body data was lost; derived BODY parameters were corrected or protected. Wiki: "
                + wikiUrl("compressed_wire_body_params");
    }

    private static String wikiUrl(String anchor) {
        return WIKI_REFERENCE_URL + "#" + anchor;
    }

    private static String bluf(String category) {
        return switch (category) {
            case "body_params_truncated" ->
                    "No raw request data was lost; request.parameters was capped.";
            case "url_params_truncated" ->
                    "No request body data was lost; parameter rows and path/query helpers were capped.";
            case "misgate_binary" ->
                    "No raw body data was lost; the exporter avoided indexing likely binary content as form parameters.";
            case "wire_dropped" ->
                    "No raw body data was lost; suspect Burp-derived BODY rows were dropped.";
            case "supplemental_rejected_non_form" ->
                    "No raw body data was lost; non-form data was not converted into fake form parameters.";
            case "wire_replaced" ->
                    "No raw body data was lost; derived BODY parameters were corrected.";
            case "supplemental_added" ->
                    "No raw body data was lost; derived BODY parameters were supplemented from safe form data.";
            case "skip_path_rescued" ->
                    "No raw body data was lost; safe form parameters were recovered.";
            default -> "Review this derived-field detail only if the affected endpoint matters.";
        };
    }

    private static void pushDocs(Delivery owner, List<Map<String, Object>> docs) {
        if (docs.isEmpty() || !shouldPush() || ExportRunContext.isStale()) {
            return;
        }
        String baseUrl = RuntimeConfig.searchBaseUrl();
        String indexName = RuntimeConfig.indexNameForKey("exporter");
        boolean bypassReadyGate = !RuntimeConfig.isExportReady() || RuntimeConfig.isExportStopping();
        for (Map<String, Object> doc : docs) {
            synchronized (DELIVERY_LOCK) {
                if (delivery != owner || ExportRunContext.isStale()) return;
            }
            SearchClientWrapper.ShutdownDocumentPushResult result =
                    SearchClientWrapper.pushDocumentDuringShutdown(
                            baseUrl, indexName, "exporter", doc, bypassReadyGate);
            SingleDocOutcomeRecorder.record(
                    "exporter",
                    result.success(),
                    RuntimeConfig.isSearchActive(),
                    "Parameter Integrity detail push failed");
        }
    }

    private static boolean shouldPush() {
        return RuntimeConfig.isDataSourceEnabled(ConfigKeys.SRC_EXPORTER)
                && RuntimeConfig.isAnySinkEnabled()
                && RuntimeConfig.isExportRunning();
    }

    private static Map<String, Object> buildDoc(
            String phase,
            String category,
            long docCount,
            List<String> allUrls,
            List<String> chunkUrls,
            int chunk,
            int chunkCount,
            boolean logTruncated,
            Map<String, Object> metrics,
            String impact) {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("phase", safe(phase));
        data.put("category", category);
        data.put("doc_count", docCount <= Integer.MAX_VALUE ? (Object) (int) docCount : docCount);
        data.put("unique_url_count", allUrls.size());
        data.put("sample_urls", sampleUrls(allUrls));
        if (chunkUrls != null) {
            data.put("urls", List.copyOf(chunkUrls));
        }
        data.put("chunk", chunk);
        data.put("chunk_count", chunkCount);
        data.put("log_truncated", logTruncated);
        data.put("impact", safe(impact));
        data.put("query_hints", Map.of(
                "lucene", "event.type:" + EVENT_TYPE + " AND event.data.category:" + category));
        if (metrics != null && !metrics.isEmpty()) {
            data.putAll(metrics);
        }

        Map<String, Object> event = new LinkedHashMap<>();
        event.put("level", "DEBUG");
        event.put("source", "burp-exporter");
        event.put("thread", Thread.currentThread().getName());
        event.put("type", EVENT_TYPE);
        event.put("summary", EVENT_TYPE + " category=" + category + " phase=" + safe(phase)
                + " count=" + docCount);
        event.put("data", data);

        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("event", event);
        doc.put("meta", ExportMetaFields.meta(SCHEMA_VERSION));
        return doc;
    }

    private static List<String> urls(Map<String, Integer> urlCounts) {
        if (urlCounts == null || urlCounts.isEmpty()) {
            return List.of();
        }
        List<String> urls = new ArrayList<>(urlCounts.size());
        for (String url : urlCounts.keySet()) {
            urls.add(url == null ? "unknown" : url);
        }
        return urls;
    }

    private static List<String> sampleUrls(List<String> urls) {
        if (urls.isEmpty()) {
            return List.of();
        }
        int to = Math.min(SAMPLE_URL_CAP, urls.size());
        return List.copyOf(urls.subList(0, to));
    }

    private static String safe(String value) {
        return value == null ? "" : value;
    }
}
