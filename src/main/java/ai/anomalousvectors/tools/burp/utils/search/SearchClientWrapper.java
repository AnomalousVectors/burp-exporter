package ai.anomalousvectors.tools.burp.utils.search;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.RejectedExecutionException;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotFlushExecutor;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.sinks.FileExportService;
import ai.anomalousvectors.tools.burp.utils.export.BulkOutcomeBreakdown;
import ai.anomalousvectors.tools.burp.utils.export.BulkPushOutcome;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;

import ai.anomalousvectors.tools.burp.utils.Logger;

/**
 * Wraps search-database connection tests and document push operations for the exporter.
 *
 * <p>This facade coordinates database writes with file export, retry handling, and runtime
 * authentication settings so callers can use a small API surface.</p>
 *
 * <p>Static operations are safe for concurrent callers. Connection tests and push operations may
 * block on credential loading, pacing, retry delays, file output, and network I/O.</p>
 */
public class SearchClientWrapper {

    /**
     * Tests OpenSearch connectivity without authentication.
     *
     * @param baseUrl search-database base URL
     * @return structured connection status
     */
    public static SearchConnectionStatus testConnection(String baseUrl) {
        return testConnection(baseUrl, null, null);
    }

    private static final ObjectMapper JSON = JsonMapper.builderWithJackson2Defaults().build();

    /**
     * Tests connectivity with optional basic auth. Performs a raw GET / so logs show the actual
     * HTTP version and status line from the wire; on 200 parses the response body for version and
     * distribution.
     *
     * @param baseUrl search-database base URL
     * @param username optional basic-auth username
     * @param password optional basic-auth password
     * @return structured connection status
     */
    public static SearchConnectionStatus testConnection(String baseUrl, String username, String password) {
        return testConnection(baseUrl, SearchAuth.basicOrNone(username, password));
    }

    /**
     * Tests connectivity with a selected authentication mode.
     *
     * <p>Performs blocking credential/TLS setup and network I/O on the calling thread. Expected
     * protocol failures are returned as unsuccessful status values.</p>
     *
     * @param baseUrl database base URL
     * @param auth authentication descriptor; {@code null} selects no authentication
     * @return structured connection status
     * @throws RuntimeException if client-side setup fails before a status can be produced
     */
    public static SearchConnectionStatus testConnection(String baseUrl, SearchAuth auth) {
        return testConnection(SearchConnectionSettings.capture(
                ai.anomalousvectors.tools.burp.utils.config.ConfigState.SearchDestination.OPEN_SEARCH,
                baseUrl, auth == null ? SearchAuth.none() : auth));
    }

    static SearchConnectionStatus testConnection(SearchConnectionSettings settings) {
        return settings.withDiagnostics(() -> testCapturedConnection(settings));
    }

    private static SearchConnectionStatus testCapturedConnection(SearchConnectionSettings settings) {
        String baseUrl = settings.baseUrl();
        SearchAuth resolvedAuth = settings.auth();
        boolean credentialsProvided = resolvedAuth.mode() != SearchAuth.Mode.NONE && resolvedAuth.isComplete();
        Logger.logDebug("[OpenSearch] Testing connection: url=" + DiagnosticText.value(baseUrl)
                + ", tlsMode=" + settings.tlsMode()
                + ", pinnedCertificateLoaded=" + (settings.pin().encodedBytes().length > 0)
                + ", credentialsProvided=" + credentialsProvided);
        SearchRawGet.RawGetResult result = SearchRawGet.performRawGet(settings);

        // Log request/response only when we actually got an HTTP response from the server.
        // No HTTP was exchanged for client-side failures such as an incomplete SSL handshake, so
        // do not log a reconstructed request or response.
        if (result.statusCode() > 0) {
            Logger.logDebug("[OpenSearch] Request:\n" + SearchLogFormat.indentRaw(result.requestForLog()));
            String responseLog = SearchLogFormat.buildResponsePreviewWithHeaders(
                    result.body(), result.protocol(), result.statusCode(),
                    result.reasonPhrase() != null ? result.reasonPhrase() : "",
                    result.responseHeaderLines());
            Logger.logDebug("[OpenSearch] Response:\n" + SearchLogFormat.indentRaw(responseLog));
        }

        if (result.statusCode() == 200) {
            String version = "";
            String distribution = "";
            String clusterUuid = "";
            if (result.body() != null && !result.body().isBlank()) {
                try {
                    JsonNode root = JSON.readTree(result.body());
                    JsonNode ver = root.path("version");
                    version = ver.path("number").asString("");
                    distribution = ver.path("distribution").asString("");
                    clusterUuid = root.path("cluster_uuid").asString("");
                } catch (RuntimeException ignored) {
                    // Version JSON is optional; connection still succeeds with blank version fields.
                }
            }
            SearchConnectionStatus status = new SearchConnectionStatus(
                    "OpenSearch",
                    true,
                    distribution,
                    version,
                    clusterUuid,
                    "Connection successful",
                    "Success",
                    credentialsProvided ? "Successful" : "Not used",
                    SearchTlsSupport.successTrustSummary(settings)
            );
            Logger.logDebug("[OpenSearch] Connection test succeeded: auth=" + status.authenticationStatus()
                    + ", trust=" + status.trustStatus()
                    + ", version=" + status.version());
            return status;
        }

        String rawMessage = result.statusCode() == 0
                ? (result.reasonPhrase() != null ? result.reasonPhrase() : "Connection failed")
                : "HTTP " + result.statusCode() + (result.reasonPhrase() != null && !result.reasonPhrase().isBlank() ? " " + result.reasonPhrase() : "");
        String msg = DiagnosticText.singleLine(rawMessage, 1_024);
        String trustStatus = SearchTlsSupport.failureTrustSummary(settings, msg);
        Logger.logDebug("[OpenSearch] Connection failed for " + DiagnosticText.value(baseUrl) + ": " + msg
                + " | tlsMode=" + settings.tlsMode()
                + " | trust=" + trustStatus);
        String authStatus = switch (result.statusCode()) {
            case 401, 403 -> "Failed";
            case 0 -> "Not tested";
            default -> credentialsProvided ? "Attempted" : "Not used";
        };
        return new SearchConnectionStatus(
                "OpenSearch",
                false,
                "",
                "",
                msg,
                "Failed",
                authStatus,
                trustStatus
        );
    }

    /**
     * Tests OpenSearch connectivity without authentication, converting runtime failures into a
     * failed status result.
     *
     * @param baseUrl search-database base URL
     * @return structured connection status
     */
    public static SearchConnectionStatus safeTestConnection(String baseUrl) {
        return safeTestConnection(baseUrl, null, null);
    }

    /**
     * Tests OpenSearch connectivity and converts runtime failures into a failed status result.
     *
     * @param baseUrl search-database base URL
     * @param username optional basic-auth username
     * @param password optional basic-auth password
     * @return structured connection status
     */
    public static SearchConnectionStatus safeTestConnection(String baseUrl, String username, String password) {
        return safeTestConnection(baseUrl, SearchAuth.basicOrNone(username, password));
    }

    /**
     * Tests connectivity and converts runtime failures into a failed status result.
     *
     * <p>A bounded exception-chain summary is logged at DEBUG without a complete stack trace.
     * The caller owns the operator result, including its level and stale-result checks.
     * Authentication values are represented only by redacted labels; callers must not include
     * credentials in {@code baseUrl}.</p>
     *
     * @param baseUrl database base URL
     * @param auth authentication descriptor; {@code null} selects no authentication
     * @return non-null structured connection status
     */
    public static SearchConnectionStatus safeTestConnection(String baseUrl, SearchAuth auth) {
        return safeTestConnection(SearchConnectionSettings.capture(
                ai.anomalousvectors.tools.burp.utils.config.ConfigState.SearchDestination.OPEN_SEARCH,
                baseUrl, auth == null ? SearchAuth.none() : auth));
    }

    static SearchConnectionStatus safeTestConnection(SearchConnectionSettings settings) {
        return settings.withDiagnostics(() -> safeTestCapturedConnection(settings));
    }

    private static SearchConnectionStatus safeTestCapturedConnection(SearchConnectionSettings settings) {
        String baseUrl = settings.baseUrl();
        try {
            return testConnection(settings);
        } catch (RuntimeException e) {
            String msg = DiagnosticText.singleLine(
                    e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage(),
                    1_024);
            String trustStatus = SearchTlsSupport.failureTrustSummary(settings, msg);
            Logger.logDebug("[OpenSearch] safeTestConnection threw for " + DiagnosticText.value(baseUrl)
                    + ": " + SearchLogFormat.describeExceptionChain(e)
                    + " | tlsMode=" + settings.tlsMode()
                    + " | trust=" + trustStatus);
            return new SearchConnectionStatus(
                    "OpenSearch",
                    false,
                    "",
                    "",
                    msg,
                    "Failed",
                    "Not tested",
                    trustStatus
            );
        }
    }

    /**
     * Pushes a single document. Delegates to the retry coordinator (one attempt, then queue on failure).
     *
     * <p>Documents are filtered to include only fields enabled in the Fields panel before push.</p>
     *
     * @param baseUrl search-database base URL
     * @param indexName target index name
     * @param indexKey logical index key for stats and retry routing
     * @param document document to index, filtered by
     *                 {@link ai.anomalousvectors.tools.burp.utils.config.ExportFieldFilter}
     * @return {@code true} if indexed successfully, {@code false} otherwise
     */
    public static boolean pushDocument(String baseUrl, String indexName, String indexKey, Map<String, Object> document) {
        return pushDocumentDuringShutdown(baseUrl, indexName, indexKey, document, false).success();
    }

    /**
     * Delivers one bounded group of independent log events from the forwarder's worker.
     *
     * <p>Requires the originating run context. Delivery may block on Files or search I/O;
     * Stop waits for admitted groups through the same registration as individual writes.
     * Preparation exceptions propagate after releasing registration. Empty groups are ignored.</p>
     *
     * @param documents same-run events in queue order, each filtered and identified separately
     * @param delivery shared diagnostic origin captured by the forwarder for this group
     */
    public static void pushExporterLogs(List<Map<String, Object>> documents, LogDelivery delivery) {
        var token = ExportRunContext.currentToken();
        if (documents.isEmpty() || !RuntimeConfig.isExportRunActive(token)) return;
        String indexName = RuntimeConfig.indexNameForKey("exporter");
        String baseUrl = RuntimeConfig.searchBaseUrl();
        if (!SingleDocumentDelivery.begin(token, false)) return;
        try {
            ExportRunContext.callForDrain(token, () -> {
                if (ExportRunContext.isStale()) return null;
                List<PreparedExportDocument> prepared = new ArrayList<>(documents.size());
                for (var document : documents) {
                    prepared.add(ExportDocumentIdentity.prepare(indexName, "exporter", document));
                }
                delivery.writeFiles(() -> {
                    if (prepared.size() == 1) FileExportService.emit(prepared.getFirst());
                    else FileExportService.emitPreparedChunk(prepared);
                });
                if (baseUrl != null && !baseUrl.isBlank()) {
                    delivery.writeSearch(() ->
                            IndexingRetryCoordinator.getInstance().pushAcceptedLogBatch(baseUrl, prepared));
                }
                return null;
            });
        } finally {
            SingleDocumentDelivery.finish(token);
        }
    }

    /**
     * Pushes one document during export Stop or unload when {@code exportRunning} is already false.
     *
     * <p>Uses a one-shot database index attempt (no retry queue) so final exporter stats can be
     * written after the UI sets export stopped but before connectors close.</p>
     *
     * <p>Captures the originating run before file or network I/O. Already-started delivery may
     * acknowledge during that run's cooperative Stop; completed Stop or a replacement Start
     * revokes accounting permission. Normal database admission still requires export readiness.
     * Explicit unscoped shutdown calls remain available before connector teardown.</p>
     *
     * @param baseUrl search-database base URL
     * @param indexName target index name
     * @param indexKey logical index key for stats
     * @param document document to index
     * @param duringShutdown when {@code true}, bypasses {@link RuntimeConfig#isExportReady()}
     * @return structured outcome including failure detail when available
     */
    public static ShutdownDocumentPushResult pushDocumentDuringShutdown(
            String baseUrl,
            String indexName,
            String indexKey,
            Map<String, Object> document,
            boolean duringShutdown) {
        if (ExportRunContext.isStale()) {
            return new ShutdownDocumentPushResult(false, "Originating export run is no longer active");
        }
        var token = ExportRunContext.captureToken();
        if (token.isValid()) {
            return ExportRunContext.callForDrain(token, () -> {
                if (!SingleDocumentDelivery.begin(token, duringShutdown)) {
                    return new ShutdownDocumentPushResult(false, "Originating export run is no longer active");
                }
                try {
                    return pushCapturedDocument(baseUrl, indexName, indexKey, document, duringShutdown);
                } finally {
                    SingleDocumentDelivery.finish(token);
                }
            });
        }
        return pushCapturedDocument(baseUrl, indexName, indexKey, document, duringShutdown);
    }

    /**
     * Awaits already-started single-document and grouped log delivery, including accounting.
     *
     * <p>Caller must run off the EDT after closing normal run admission and joining diagnostic
     * producers. Waits only for the supplied run, within both {@code timeoutMs} and the remaining
     * Stop budget. An idle run returns immediately. Interruption preserves the interrupt flag;
     * timeout, force-abort or replacement ownership returns without cancelling delivery.</p>
     *
     * @param token run whose accepted writes must settle before final statistics are built
     * @param timeoutMs maximum wait in milliseconds; nonpositive values never wait
     * @return {@code true} when no such writes remain for this run
     */
    public static boolean awaitPendingSingleDocuments(RuntimeConfig.ExportRunToken token, long timeoutMs) {
        return SingleDocumentDelivery.awaitIdle(token, timeoutMs);
    }

    private static ShutdownDocumentPushResult pushCapturedDocument(
            String baseUrl,
            String indexName,
            String indexKey,
            Map<String, Object> document,
            boolean duringShutdown) {
        if (ExportRunContext.isStale()) {
            return new ShutdownDocumentPushResult(false, "Originating export run is no longer active");
        }
        PreparedExportDocument prepared = ExportDocumentIdentity.prepare(indexName, indexKey, document);
        FileExportService.emit(prepared);
        if (!RuntimeConfig.isSearchExportEnabled() || baseUrl == null || baseUrl.isBlank()) {
            boolean ok = RuntimeConfig.isAnyFileExportEnabled();
            return new ShutdownDocumentPushResult(ok, ok ? null : "file sink write failed");
        }
        SingleDocPushResult result = duringShutdown
                ? IndexingRetryCoordinator.getInstance().pushPreparedDocumentDuringShutdown(baseUrl, prepared)
                : IndexingRetryCoordinator.getInstance().pushPreparedDocumentWithResult(baseUrl, prepared);
        if (ExportRunContext.isStale()) {
            return new ShutdownDocumentPushResult(false, "Originating export run is no longer active");
        }
        if (result.success()) {
            ExportStats.recordBulkBreakdown(indexKey, result.breakdown());
            ExportStats.recordExportedBytes(indexKey, prepared.estimatedBulkBytes());
        }
        return new ShutdownDocumentPushResult(result.success(), result.failureDetail());
    }

    /**
     * Outcome of a shutdown-tolerant single-document push.
     *
     * @param success whether the document reached the configured sink
     * @param failureDetail root failure message when unsuccessful; may be {@code null}
     */
    public record ShutdownDocumentPushResult(boolean success, String failureDetail) {

        /**
         * Returns whether the push succeeded.
         *
         * @return {@code true} when indexed or written to file sink
         */
        public boolean succeeded() {
            return success;
        }

        /**
         * Returns a non-blank failure reason.
         *
         * <p>The stored detail passes through the shared destination-diagnostic boundary.</p>
         *
         * @return detail string or a generic fallback when blank
         */
        public String resolvedFailureDetail() {
            if (failureDetail == null || failureDetail.isBlank()) {
                return "Database push returned false";
            }
            return DiagnosticText.singleLine(failureDetail, 1_024);
        }
    }

    /**
     * Pushes already-prepared documents in bulk without re-filtering or re-estimating payload size.
     *
     * <p>Scoped asynchronous work retains its exact {@link ExportRunContext} token and is rejected
     * when stale. Ordinary unscoped live work captures the currently active run. Once admitted,
     * delivery retains acknowledgement accounting during that run's bounded cooperative Stop.</p>
     *
     * @param baseUrl search-database base URL
     * @param indexName target index name
     * @param indexKey logical index key for stats and retry routing
     * @param preparedDocuments sink-ready documents from {@link ExportDocumentIdentity#prepare}
     * @return structured sink outcome; never {@code null}
     */
    public static BulkPushOutcome pushPreparedBulk(
            String baseUrl,
            String indexName,
            String indexKey,
            List<PreparedExportDocument> preparedDocuments) {
        RuntimeConfig.ExportRunToken scopedToken = ExportRunContext.currentToken();
        RuntimeConfig.ExportRunToken token = scopedToken != null
                ? scopedToken
                : RuntimeConfig.currentExportRunToken();
        if (!RuntimeConfig.isExportRunActive(token)) {
            return BulkPushOutcome.empty();
        }
        return ExportRunContext.callForDrain(
                token,
                () -> pushPreparedBulkForRun(
                        token, baseUrl, indexName, indexKey, preparedDocuments));
    }

    private static BulkPushOutcome pushPreparedBulkForRun(
            RuntimeConfig.ExportRunToken token,
            String baseUrl,
            String indexName,
            String indexKey,
            List<PreparedExportDocument> preparedDocuments) {
        if (preparedDocuments == null || preparedDocuments.isEmpty()) {
            return BulkPushOutcome.empty();
        }
        int attempted = preparedDocuments.size();
        boolean fileActive = RuntimeConfig.isAnyFileExportEnabled();
        boolean openSearchActive = RuntimeConfig.isSearchExportEnabled()
                && baseUrl != null
                && !baseUrl.isBlank();
        if (fileActive && openSearchActive) {
            return pushPreparedBulkDualSink(
                    token, baseUrl, indexName, indexKey, preparedDocuments, attempted);
        }
        if (fileActive) {
            long fileStartNs = System.nanoTime();
            FileExportService.emitPreparedChunk(preparedDocuments);
            long fileFlushMs = (System.nanoTime() - fileStartNs) / 1_000_000L;
            return BulkPushOutcome.fileOnly(attempted, fileFlushMs);
        }
        return pushPreparedBulkDatabaseOnly(baseUrl, indexName, indexKey, preparedDocuments, attempted);
    }

    private static BulkPushOutcome pushPreparedBulkDualSink(
            RuntimeConfig.ExportRunToken token,
            String baseUrl,
            String indexName,
            String indexKey,
            List<PreparedExportDocument> preparedDocuments,
            int attempted) {
        RuntimeConfig.ExportRunToken scopedToken = ExportRunContext.currentToken();
        if (scopedToken != null) {
            long fileStartNs = System.nanoTime();
            FileExportService.emitPreparedChunk(preparedDocuments);
            long fileFlushMs = (System.nanoTime() - fileStartNs) / 1_000_000L;
            if (!ExportRunContext.allowsRunMutation()) {
                return BulkPushOutcome.empty();
            }
            BulkPushOutcome openSearchOutcome =
                    pushPreparedBulkDatabaseOnly(baseUrl, indexName, indexKey, preparedDocuments, attempted);
            if (!ExportRunContext.allowsRunMutation()) {
                return BulkPushOutcome.empty();
            }
            return new BulkPushOutcome(
                    openSearchOutcome.attempted(),
                    openSearchOutcome.exportedCount(),
                    openSearchOutcome.breakdown(),
                    fileFlushMs,
                    openSearchOutcome.openSearchFlushMs());
        }
        CompletableFuture<Long> fileFuture;
        CompletableFuture<BulkPushOutcome> openSearchFuture;
        try {
            fileFuture = SnapshotFlushExecutor.supplyDualSinkAsync(token, () -> {
                long startNs = System.nanoTime();
                FileExportService.emitPreparedChunk(preparedDocuments);
                return (System.nanoTime() - startNs) / 1_000_000L;
            });
            openSearchFuture = SnapshotFlushExecutor.supplyDualSinkAsync(
                    token,
                    () -> pushPreparedBulkDatabaseOnly(
                            baseUrl, indexName, indexKey, preparedDocuments, attempted));
        } catch (RejectedExecutionException e) {
            if (!RuntimeConfig.isExportRunActive(token)) {
                return BulkPushOutcome.empty();
            }
            throw e;
        }
        try {
            long fileFlushMs = fileFuture.get();
            BulkPushOutcome openSearchOutcome = openSearchFuture.get();
            return new BulkPushOutcome(
                    openSearchOutcome.attempted(),
                    openSearchOutcome.exportedCount(),
                    openSearchOutcome.breakdown(),
                    fileFlushMs,
                    openSearchOutcome.openSearchFlushMs());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            fileFuture.cancel(true);
            openSearchFuture.cancel(true);
            return BulkPushOutcome.empty();
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (!ExportRunContext.isStale()) {
                logPushOutcome(
                        indexName,
                        "Dual-sink bulk push",
                        cause instanceof Exception exception ? exception : e);
            }
            return BulkPushOutcome.empty();
        }
    }

    /**
     * Logs a failed push without disguising real transport failures as routine shutdown noise.
     */
    private static void logPushOutcome(String indexName, String operation, Exception failure) {
        String prefix = RuntimeConfig.searchDestinationLogPrefix();
        if (SearchPushCancellation.shouldSuppressPushFailure(failure)) {
            Logger.logTrace(prefix + " " + operation + " cancelled for " + indexName + " ("
                    + SearchPushCancellation.cancelledPushLogSuffix(failure) + ")");
            return;
        }
        String reason = failure == null || failure.getMessage() == null || failure.getMessage().isBlank()
                ? (failure == null ? "unknown failure" : failure.getClass().getSimpleName())
                : failure.getMessage();
        reason = DiagnosticText.singleLine(reason, 1_024);
        Logger.logWarnPanelOnly(prefix + " " + operation + " failed for " + indexName + ": " + reason);
    }

    private static BulkPushOutcome pushPreparedBulkDatabaseOnly(
            String baseUrl,
            String indexName,
            String indexKey,
            List<PreparedExportDocument> preparedDocuments,
            int attempted) {
        long totalEstimatedBytes = 0;
        for (PreparedExportDocument preparedDoc : preparedDocuments) {
            totalEstimatedBytes += preparedDoc.estimatedBulkBytes();
        }
        long osStartNs = System.nanoTime();
        BulkResult bulkResult = IndexingRetryCoordinator.getInstance()
                .pushPreparedBulkWithResult(baseUrl, indexName, preparedDocuments, indexKey);
        long openSearchFlushMs = (System.nanoTime() - osStartNs) / 1_000_000L;
        if (!ExportRunContext.allowsRunMutation()) {
            return BulkPushOutcome.empty();
        }
        BulkOutcomeBreakdown breakdown = bulkResult.breakdown();
        int exported = breakdown.exportedCount();
        if (exported > 0) {
            long estimatedSuccessBytes = Math.round(
                    (double) totalEstimatedBytes * exported / attempted);
            ExportStats.recordExportedBytes(indexKey, estimatedSuccessBytes);
        }
        return new BulkPushOutcome(attempted, exported, breakdown, -1L, openSearchFlushMs);
    }

    /**
     * One-shot prepared bulk using pre-serialized NDJSON bytes when present. Used by the retry
     * coordinator.
     */
    static BulkResult doPushPreparedBulkWithDetails(
            String baseUrl,
            String indexName,
            List<PreparedExportDocument> documents) {
        if (documents == null || documents.isEmpty()) {
            return new BulkResult(BulkOutcomeBreakdown.empty(), List.of());
        }
        List<PreparedExportDocument> sendable = new ArrayList<>(documents.size());
        for (PreparedExportDocument document : documents) {
            byte[] bytes = document.bulkNdjsonBytes();
            if (bytes == null || bytes.length == 0) {
                sendable.add(ExportDocumentIdentity.reprepareDerived(document, document.document()));
            } else {
                sendable.add(document);
            }
        }
        BulkResult result = PreparedBulkSender.push(baseUrl, indexName, sendable);
        return result;
    }

    /**
     * Pushes documents in bulk after prepare. Delegates to the retry coordinator.
     *
     * <p>Snapshot reporters use {@link #pushPreparedBulk} directly when documents are already
     * prepared. Live traffic uses {@link ChunkedBulkSender#push} instead.</p>
     *
     * @param baseUrl database base URL
     * @param indexName full target index name
     * @param indexKey logical index key for stats and retry routing
     * @param documents source documents; {@code null} or empty returns zero
     * @return number of documents successfully exported
     */
    public static int pushBulk(String baseUrl, String indexName, String indexKey, List<Map<String, Object>> documents) {
        if (documents == null || documents.isEmpty()) {
            return 0;
        }
        List<PreparedExportDocument> prepared = new ArrayList<>(documents.size());
        for (Map<String, Object> doc : documents) {
            prepared.add(ExportDocumentIdentity.prepare(indexName, indexKey, doc));
        }
        return pushPreparedBulk(baseUrl, indexName, indexKey, prepared).successCount();
    }

    /** One-shot prepared document push using the shared Bulk API path. */
    static SingleDocPushResult doPushPreparedDocument(String baseUrl, PreparedExportDocument document) {
        if (document == null) {
            return new SingleDocPushResult(false, BulkOutcomeBreakdown.empty(), "document is null");
        }
        BulkResult bulkResult = doPushPreparedBulkWithDetails(baseUrl, document.indexName(), List.of(document));
        boolean success = bulkResult.successCount() > 0;
        String detail = success || bulkResult.failedItems.isEmpty()
                ? null
                : bulkResult.failedItems.get(0).reason();
        return new SingleDocPushResult(success, bulkResult.breakdown(), detail, bulkResult.failedItems);
    }

    /**
     * One-shot bulk with per-item failure details. Response items match request order.
     */
    static BulkResult doPushBulkWithDetails(String baseUrl, String indexName, List<Map<String, Object>> documents) {
        if (documents == null || documents.isEmpty()) {
            // Search databases reject empty bulk requests with "request body is required"; short-circuit
            // here so every reporter/bulk entry point shares the same guard as the chunked path.
            return new BulkResult(BulkOutcomeBreakdown.empty(), List.of());
        }
        List<PreparedExportDocument> prepared = new ArrayList<>(documents.size());
        for (Map<String, Object> document : documents) {
            prepared.add(ExportDocumentIdentity.prepare(indexName, "unknown", document));
        }
        // Keep the compatibility fallback on the same byte-budgeted, globally governed wire path.
        return doPushPreparedBulkWithDetails(baseUrl, indexName, prepared);
    }

    /**
     * Formats one per-item bulk failure as a single structured DEBUG log line.
     *
     * <p>Format is line-stable so log greps and tests can rely on it. Reason is clamped to
     * avoid a single pathological document flooding the log panel. Known credentials and common
     * echoed-value patterns pass through the shared destination-diagnostic boundary.</p>
     */
    static String formatBulkItemFailure(String indexName, int opIndex, String type, String reason) {
        String safeIndex = DiagnosticText.singleLine(indexName, 256);
        String safeType = DiagnosticText.singleLine(type, 128);
        String safeReason = DiagnosticText.singleLine(reason, 500);
        return RuntimeConfig.searchDestinationLogPrefix() + " Bulk item failure: index="
                + (safeIndex.isBlank() ? "unknown" : safeIndex)
                + " op=" + opIndex
                + " type=" + (safeType.isBlank() ? "unknown" : safeType)
                + " reason=" + (safeReason.isBlank() ? "unknown" : safeReason);
    }

    /**
     * Describes one failed bulk item.
     *
     * @param index zero-based request position
     * @param type search-database error type; {@code null} becomes {@code unknown}
     * @param reason server or local failure reason; {@code null} becomes {@code unknown}
     * @param policy retry decisions captured before diagnostic redaction; null derives them
     */
    public record FailedItem(int index, String type, String reason, BulkErrorClassification.Policy policy) {
        /**
         * Captures retry policy and safe diagnostics from an original error.
         * @param index zero-based request position
         * @param type original error type
         * @param reason original failure reason
         */
        public FailedItem(int index, String type, String reason) {
            this(index, type, reason, null);
        }

        /** Captures semantic policy before normalizing and redacting retained diagnostic text. */
        public FailedItem {
            policy = policy == null ? BulkErrorClassification.policy(type, reason) : policy;
            type = DiagnosticText.singleLine(type == null ? "unknown" : type, 256);
            reason = DiagnosticText.singleLine(reason == null ? "unknown" : reason, 1_024);
        }

        /**
         * Changes only request position, preserving the original retry policy.
         * @param position remapped request position
         * @return detached diagnostic with the same semantic outcome
         */
        public FailedItem atIndex(int position) {
            return new FailedItem(position, type, reason, policy);
        }
    }

    static final class BulkResult {
        final BulkOutcomeBreakdown breakdown;
        final List<FailedItem> failedItems;
        final List<Integer> noopIndexes;
        private final long maxSuccessfulRequestBytes;

        BulkResult(BulkOutcomeBreakdown breakdown, List<FailedItem> failedItems) {
            this(breakdown, failedItems, 0L);
        }

        BulkResult(
                BulkOutcomeBreakdown breakdown,
                List<FailedItem> failedItems,
                long maxSuccessfulRequestBytes) {
            this(breakdown, failedItems, maxSuccessfulRequestBytes, List.of());
        }

        BulkResult(BulkOutcomeBreakdown breakdown, List<FailedItem> failedItems,
                long maxSuccessfulRequestBytes, List<Integer> noopIndexes) {
            BulkOutcomeBreakdown resolved =
                    breakdown != null ? breakdown : BulkOutcomeBreakdown.empty();
            List<FailedItem> resolvedFailures =
                    failedItems != null ? new ArrayList<>(failedItems) : List.of();
            int successes = resolved.successTotal();
            int failures = resolved.failed();
            int attempted = successes + failures;
            if (failures > 0
                    && !hasCompleteExactFailureSet(resolvedFailures, failures, attempted)) {
                int normalizedFailures = successes > 0 ? attempted : failures;
                List<FailedItem> synthetic = new ArrayList<>(normalizedFailures);
                for (int index = 0; index < normalizedFailures; index++) {
                    synthetic.add(new FailedItem(
                            index,
                            "ambiguous_partial_bulk_result",
                            "Bulk result omitted a complete exact failed-item set"));
                }
                this.breakdown = BulkOutcomeBreakdown.classified(0, normalizedFailures);
                this.failedItems = List.copyOf(synthetic);
            } else {
                this.breakdown = resolved;
                this.failedItems = failures == 0 ? List.of() : List.copyOf(resolvedFailures);
            }
            this.maxSuccessfulRequestBytes =
                    this.breakdown.successTotal() > 0 ? Math.max(0L, maxSuccessfulRequestBytes) : 0L;
            this.noopIndexes = this.breakdown.noop() == resolved.noop()
                    ? List.copyOf(noopIndexes) : List.of();
        }

        int successCount() {
            return breakdown.successTotal();
        }

        BulkOutcomeBreakdown breakdown() {
            return breakdown;
        }

        long maxSuccessfulRequestBytes() {
            return maxSuccessfulRequestBytes;
        }

        private static boolean hasCompleteExactFailureSet(
                List<FailedItem> items, int expectedFailures, int attemptedCount) {
            if (items.size() != expectedFailures) {
                return false;
            }
            boolean[] seen = new boolean[attemptedCount];
            for (FailedItem item : items) {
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
    }

    static final class SingleDocPushResult {
        final boolean success;
        final BulkOutcomeBreakdown breakdown;
        final String failureDetail;
        final List<FailedItem> failedItems;

        SingleDocPushResult(boolean success, BulkOutcomeBreakdown breakdown, String failureDetail) {
            this(success, breakdown, failureDetail, List.of());
        }

        SingleDocPushResult(boolean success, BulkOutcomeBreakdown breakdown, String failureDetail,
                List<FailedItem> failedItems) {
            this.success = success;
            this.breakdown = breakdown != null ? breakdown : BulkOutcomeBreakdown.empty();
            this.failureDetail = failureDetail;
            this.failedItems = List.copyOf(failedItems);
        }

        boolean success() {
            return success;
        }

        BulkOutcomeBreakdown breakdown() {
            return breakdown;
        }

        String failureDetail() {
            return failureDetail;
        }
    }
}
