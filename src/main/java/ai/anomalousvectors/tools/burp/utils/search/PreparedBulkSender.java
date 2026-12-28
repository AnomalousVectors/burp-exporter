package ai.anomalousvectors.tools.burp.utils.search;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.ParseException;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.concurrent.BulkHttpTiming;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.export.BulkOutcomeBreakdown;
import ai.anomalousvectors.tools.burp.utils.export.PreparedBulkBodies;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.export.SearchBodyPrefixFitter;

/**
 * Posts pre-serialized snapshot bulk NDJSON without rebuilding document maps on the flush thread.
 *
 * <p>Stateless and safe for concurrent callers. Sends block on offered-load pacing and HTTP
 * completion. Stale-run cancellation returns an empty outcome without mutating current-run
 * stats.</p>
 */
public final class PreparedBulkSender {

    private static final int MAX_POST_WAIT_REFITS = 3;

    private PreparedBulkSender() {}

    /**
     * Sends one or more bulk requests built from prepared NDJSON bytes.
     *
     * <p>When the concatenated body would exceed the live {@link BulkByteBudget}, splits into
     * sub-batches so callers that batch by document count (retry drain) cannot slam Hosted with
     * multi-tens-of-MiB HTTP bodies. Documents that individually exceed the live budget are
     * structurally prefix-truncated via {@link SearchBodyPrefixFitter}; HTTP is refused if the
     * fitted NDJSON still exceeds the latest live budget. If pacing observes a smaller budget
     * before HTTP starts, the derived search copies are fitted and split again. Original list
     * entries are never mutated; dual-sink Files output retains the original prepared source
     * after capture policy and field selection.</p>
     *
     * @param baseUrl search database base URL
     * @param indexName target index name
     * @param documents prepared documents for the chunk
     * @return per-item bulk outcome; never {@code null}
     */
    static SearchClientWrapper.BulkResult push(
            String baseUrl,
            String indexName,
            List<PreparedExportDocument> documents) {
        if (documents == null || documents.isEmpty()) {
            return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of());
        }
        if (!ExportRunContext.allowsRunMutation()) {
            return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of());
        }
        long maxBytes = Math.max(1L, BulkByteBudget.currentMaxBytes());
        List<PreparedExportDocument> sendable = new ArrayList<>(documents.size());
        List<Integer> sendableOriginalIndex = new ArrayList<>(documents.size());
        List<SearchClientWrapper.FailedItem> localFailures = new ArrayList<>();
        int truncatedCount = 0;
        for (int i = 0; i < documents.size(); i++) {
            PreparedExportDocument document = documents.get(i);
            if (document == null) {
                continue;
            }
            PreparedExportDocument toSend = document;
            if (BulkByteBudget.exceedsLiveBudget(document.resolvedBulkBytes())) {
                long liveBudget = Math.max(1L, BulkByteBudget.currentMaxBytes());
                toSend = timedFit(document, liveBudget);
                if (toSend.resolvedBulkBytes() > liveBudget) {
                    String type = toSend.resolvedBulkBytes() > BulkByteBudget.ADAPTIVE_MAX_BYTES
                            ? BulkErrorClassification.SEARCH_MAX_BUDGET_EXCEEDED_TYPE
                            : "live_bulk_budget_exceeded";
                    localFailures.add(new SearchClientWrapper.FailedItem(
                            i,
                            type,
                            fitFailureReason(
                                    document.resolvedBulkBytes(),
                                    toSend.resolvedBulkBytes(),
                                    liveBudget)));
                    continue;
                }
                if (SearchBodyPrefixFitter.didTruncate(document, toSend)) {
                    recordSearchTruncation(document);
                    truncatedCount++;
                }
            }
            sendable.add(toSend);
            sendableOriginalIndex.add(i);
        }
        if (truncatedCount > 0) {
            logSearchTruncations(indexName, truncatedCount, maxBytes);
        }
        if (sendable.isEmpty()) {
            return new SearchClientWrapper.BulkResult(
                    BulkOutcomeBreakdown.classified(0, localFailures.size()), localFailures);
        }

        List<List<PreparedExportDocument>> parts = splitByByteBudget(sendable);
        BulkOutcomeBreakdown breakdown = BulkOutcomeBreakdown.classified(0, localFailures.size());
        List<SearchClientWrapper.FailedItem> failedItems = new ArrayList<>(localFailures);
        List<Integer> noopIndexes = new ArrayList<>();
        long maxSuccessfulRequestBytes = 0L;
        int sendableOffset = 0;
        for (List<PreparedExportDocument> part : parts) {
            if (!ExportRunContext.allowsRunMutation()) {
                break;
            }
            SearchClientWrapper.BulkResult partResult = pushOne(baseUrl, indexName, part);
            breakdown = breakdown.plus(partResult.breakdown());
            maxSuccessfulRequestBytes =
                    Math.max(maxSuccessfulRequestBytes, partResult.maxSuccessfulRequestBytes());
            for (SearchClientWrapper.FailedItem item : partResult.failedItems) {
                int local = item.index();
                if (local < 0 || local >= part.size()) {
                    continue;
                }
                int sendableIndex = sendableOffset + local;
                int originalIndex = sendableOriginalIndex.get(sendableIndex);
                failedItems.add(item.atIndex(originalIndex));
            }
            sendableOffset += part.size();
            int partStart = sendableOffset - part.size();
            for (int position : partResult.noopIndexes) {
                noopIndexes.add(sendableOriginalIndex.get(partStart + position));
            }
        }
        return new SearchClientWrapper.BulkResult(
                breakdown, failedItems, maxSuccessfulRequestBytes, noopIndexes);
    }

    private static void logSearchTruncations(String indexName, int count, long maxBytes) {
        if (!ExportRunContext.allowsRunMutation()) {
            return;
        }
        SearchBodyTruncationLog.record(count, maxBytes);
    }

    private static List<List<PreparedExportDocument>> splitByByteBudget(
            List<PreparedExportDocument> documents) {
        long maxBytes = Math.max(1L, BulkByteBudget.currentMaxBytes());
        List<List<PreparedExportDocument>> parts = new ArrayList<>();
        List<PreparedExportDocument> current = new ArrayList<>();
        long bytes = 0L;
        for (PreparedExportDocument document : documents) {
            if (document == null) {
                continue;
            }
            PreparedExportDocument toAdd = document;
            long docBytes = toAdd.resolvedBulkBytes();
            // Budget may have shrunk since fit; re-fit rather than skip/drop.
            if (docBytes > maxBytes) {
                toAdd = fitForSearch(toAdd);
                docBytes = toAdd.resolvedBulkBytes();
            }
            if (!current.isEmpty() && bytes + docBytes > maxBytes) {
                parts.add(current);
                current = new ArrayList<>();
                bytes = 0L;
            }
            current.add(toAdd);
            bytes += docBytes;
        }
        if (!current.isEmpty()) {
            parts.add(current);
        }
        return parts;
    }

    private static SearchClientWrapper.BulkResult pushOne(
            String baseUrl,
            String indexName,
            List<PreparedExportDocument> documents) {
        return pushOne(baseUrl, indexName, documents, 0);
    }

    private static SearchClientWrapper.BulkResult pushOne(
            String baseUrl,
            String indexName,
            List<PreparedExportDocument> documents,
            int postWaitRefits) {
        return DiagnosticText.withCredentials(List.of(),
                () -> pushOneWithDiagnostics(baseUrl, indexName, documents, postWaitRefits));
    }

    private static SearchClientWrapper.BulkResult pushOneWithDiagnostics(
            String baseUrl, String indexName, List<PreparedExportDocument> documents, int postWaitRefits) {
        if (!ExportRunContext.allowsRunMutation()) {
            return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of());
        }
        RefittedPart refitted = refitPartToLiveBudget(documents);
        List<PreparedExportDocument> fitted = refitted.documents();
        if (refitted.truncatedCount() > 0) {
            logSearchTruncations(indexName, refitted.truncatedCount(), refitted.liveBudget());
        }
        byte[] body = PreparedBulkBodies.concatenate(fitted);
        if (body.length == 0) {
            return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of());
        }
        long maxBytes = Math.max(1L, BulkByteBudget.currentMaxBytes());
        if (body.length > maxBytes && fitted.size() > 1) {
            BulkOutcomeBreakdown breakdown = BulkOutcomeBreakdown.empty();
            List<SearchClientWrapper.FailedItem> failedItems = new ArrayList<>();
            List<Integer> noopIndexes = new ArrayList<>();
            long maxSuccessfulRequestBytes = 0L;
            int offset = 0;
            for (List<PreparedExportDocument> part : splitByByteBudget(fitted)) {
                SearchClientWrapper.BulkResult partResult = pushOne(baseUrl, indexName, part);
                breakdown = breakdown.plus(partResult.breakdown());
                maxSuccessfulRequestBytes =
                        Math.max(maxSuccessfulRequestBytes, partResult.maxSuccessfulRequestBytes());
                for (SearchClientWrapper.FailedItem item : partResult.failedItems) {
                    int local = item.index();
                    if (local < 0 || local >= part.size()) {
                        continue;
                    }
                    failedItems.add(item.atIndex(offset + local));
                }
                for (int position : partResult.noopIndexes) noopIndexes.add(offset + position);
                offset += part.size();
            }
            return new SearchClientWrapper.BulkResult(
                    breakdown, failedItems, maxSuccessfulRequestBytes, noopIndexes);
        }
        if (body.length > maxBytes) {
            String type = body.length > BulkByteBudget.ADAPTIVE_MAX_BYTES
                    ? BulkErrorClassification.SEARCH_MAX_BUDGET_EXCEEDED_TYPE
                    : "live_bulk_budget_exceeded";
            if (!BulkErrorClassification.SEARCH_MAX_BUDGET_EXCEEDED_TYPE.equals(type)) {
                Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                        + " Refused over-budget prepared bulk before HTTP:"
                        + " index=" + (indexName == null || indexName.isBlank() ? "unknown" : indexName)
                        + " bytes=" + body.length
                        + " liveBudget=" + maxBytes
                        + " documents=" + fitted.size() + ".");
            }
            return failedBulkResult(
                    fitted.size(),
                    type,
                    fitFailureReason(
                            documents.get(0).resolvedBulkBytes(),
                            body.length,
                            maxBytes));
        }
        ExportStats.BulkInFlightTicket ticket = ExportStats.openBulk();
        try (ticket) {
            SearchClientWrapper.BulkResult result = SearchBulkHttpExecutor.executeBulkPost(
                    baseUrl,
                    indexName,
                    body,
                    SearchResponseBodies.bulkLimit(fitted.size()),
                    (response, requestId) ->
                            handleBulkResponse(response, indexName, fitted, requestId));
            long successfulRequestBytes = result.successCount() > 0 ? body.length : 0L;
            return new SearchClientWrapper.BulkResult(
                    result.breakdown(), result.failedItems, successfulRequestBytes, result.noopIndexes);
        } catch (SearchBulkHttpExecutor.LiveBudgetChangedException e) {
            if (postWaitRefits < MAX_POST_WAIT_REFITS) {
                return pushOne(baseUrl, indexName, documents, postWaitRefits + 1);
            }
            Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Refused prepared bulk after repeated live-budget changes:"
                    + " index=" + (indexName == null || indexName.isBlank() ? "unknown" : indexName)
                    + " documents=" + fitted.size()
                    + " liveBudget=" + e.liveBudget()
                    + " refits=" + postWaitRefits + ".");
            return failedBulkResult(
                    fitted.size(),
                    "live_bulk_budget_exceeded",
                    "Live bulk budget changed repeatedly while waiting to send"
                            + " fittedBytes=" + body.length
                            + " liveBudget=" + e.liveBudget()
                            + " refits=" + postWaitRefits);
        } catch (IOException | RuntimeException e) {
            if (ExportRunContext.isStale()) {
                // A retired permit waiter has no destination outcome. Stop owns any retry.
                return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of());
            }
            boolean hardPressure = logPushFailure(indexName, e);
            // Teardown cancellation has no destination outcome. Preserve that distinction before
            // diagnostic redaction, rather than inferring cancellation from a later error string.
            if (SearchPushCancellation.isUserStopInProgress()
                    && SearchPushCancellation.isBenignShutdownCause(e)) {
                return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of());
            }
            String reason = DiagnosticText.singleLine(
                    e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage(),
                    1_024);
            return failedBulkResult(fitted.size(), "transport_exception", reason, hardPressure);
        }
    }

    private static RefittedPart refitPartToLiveBudget(
            List<PreparedExportDocument> documents) {
        if (documents == null || documents.isEmpty()) {
            return new RefittedPart(List.of(), 0, Math.max(1L, BulkByteBudget.currentMaxBytes()));
        }
        long maxBytes = Math.max(1L, BulkByteBudget.currentMaxBytes());
        List<PreparedExportDocument> fitted = new ArrayList<>(documents.size());
        int truncatedCount = 0;
        for (PreparedExportDocument document : documents) {
            if (document == null) {
                continue;
            }
            if (document.resolvedBulkBytes() > maxBytes) {
                PreparedExportDocument fit = fitForSearch(document, maxBytes);
                if (fit.resolvedBulkBytes() <= maxBytes
                        && SearchBodyPrefixFitter.didTruncate(document, fit)) {
                    truncatedCount++;
                }
                fitted.add(fit);
            } else {
                fitted.add(document);
            }
        }
        return new RefittedPart(fitted, truncatedCount, maxBytes);
    }

    private static SearchClientWrapper.BulkResult handleBulkResponse(
            ClassicHttpResponse response,
            String indexName,
            List<PreparedExportDocument> documents,
            long requestId) throws IOException {
        int attemptedCount = documents.size();
        int status = response.getCode();
        String responseBody;
        try {
            responseBody = SearchResponseBodies.read(response, SearchResponseBodies.bulkLimit(attemptedCount));
        } catch (ParseException e) {
            throw new IOException("Failed to parse bulk response body for " + indexName, e);
        }
        if (!ExportRunContext.allowsRunMutation()) {
            return new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of());
        }
        if (status >= 200 && status < 300) {
            return parseBulkResponse(responseBody, attemptedCount, indexName, requestId, documents);
        }
        Logger.logDebug(RuntimeConfig.searchDestinationLogPrefix()
                + " PreparedBulkSender bulk request failed: "
                + SearchLogFormat.formatStatusAndBodyPreview(status, responseBody));
        String detail = responseBody != null && responseBody.contains("request body is required")
                ? " Search database reported an empty bulk request body."
                : "";
        if (status == 401 || status == 403) {
            detail += " Authentication rejected - verify credentials"
                    + " (bearer/API key/session token may have expired).";
        }
        boolean hardPressure = BulkRateLimitBackoff.isRateLimited(status);
        if (hardPressure) {
            BulkRateLimitBackoff.noteRateLimited(status, response, indexName, "Prepared bulk");
        } else {
            Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                    + " Prepared bulk request failed for "
                    + indexName + ": HTTP " + status + "." + detail);
            AmazonOpenSearchPressureLog.maybeNoteHttpPressure(status, indexName, "Prepared bulk");
        }
        return failedBulkResult(
                attemptedCount,
                "http_failure",
                "Bulk HTTP request failed with status " + status, hardPressure);
    }

    /**
     * Parses a prepared-bulk response for isolated callers and tests.
     *
     * <p>Malformed, blank, or incomplete responses become explicit failed-item outcomes; the
     * method does not throw parse failures. Excess response items make the entire attempted
     * batch transient because its positional acknowledgments cannot be trusted.</p>
     *
     * @param responseBody raw response body
     * @param attemptedCount number of request items expected
     * @param indexName target index used in diagnostics
     * @return normalized bulk result with request-order failure indexes
     */
    static SearchClientWrapper.BulkResult parseBulkResponse(
            String responseBody,
            int attemptedCount,
            String indexName) {
        return parseBulkResponse(responseBody, attemptedCount, indexName, -1L, null);
    }

    private static SearchClientWrapper.BulkResult parseBulkResponse(
            String responseBody,
            int attemptedCount,
            String indexName,
            long requestId,
            List<PreparedExportDocument> documents) {
        BulkNdjsonResponseParser.ParsedBulk parsed =
                BulkNdjsonResponseParser.parseAttempted(responseBody, attemptedCount, indexName, requestId, documents);
        return new SearchClientWrapper.BulkResult(parsed.breakdown(), parsed.failedItems(),
                0L, parsed.noopIndexes());
    }

    private static SearchClientWrapper.BulkResult failedBulkResult(
            int attemptedCount, String type, String reason) {
        return failedBulkResult(attemptedCount, type, reason, false);
    }

    private static SearchClientWrapper.BulkResult failedBulkResult(
            int attemptedCount, String type, String reason, boolean hardPressure) {
        var policy = hardPressure ? BulkErrorClassification.HARD_PRESSURE : BulkErrorClassification.policy(type, reason);
        List<SearchClientWrapper.FailedItem> failedItems =
                new ArrayList<>(Math.max(0, attemptedCount));
        for (int index = 0; index < attemptedCount; index++) {
            failedItems.add(new SearchClientWrapper.FailedItem(index, type, reason, policy));
        }
        return new SearchClientWrapper.BulkResult(
                BulkOutcomeBreakdown.classified(0, attemptedCount), failedItems);
    }

    private static PreparedExportDocument fitForSearch(PreparedExportDocument document) {
        long liveBudget = Math.max(1L, BulkByteBudget.currentMaxBytes());
        return fitForSearch(document, liveBudget);
    }

    private static PreparedExportDocument timedFit(PreparedExportDocument document, long liveBudget) {
        long start = System.nanoTime();
        try {
            return SearchBodyPrefixFitter.fitToBudget(document, Math.max(1L, liveBudget));
        } finally {
            BulkHttpTiming.recordFit(System.nanoTime() - start);
        }
    }

    private static PreparedExportDocument fitForSearch(
            PreparedExportDocument document, long liveBudget) {
        PreparedExportDocument fitted = timedFit(document, liveBudget);
        if (SearchBodyPrefixFitter.didTruncate(document, fitted)
                && fitted.resolvedBulkBytes() <= liveBudget
                && ExportRunContext.allowsRunMutation()) {
            recordSearchTruncation(document);
        }
        return fitted;
    }

    private static void recordSearchTruncation(PreparedExportDocument document) {
        if (!ExportRunContext.allowsRunMutation()) {
            return;
        }
        String indexKey = document.indexKey() == null || document.indexKey().isBlank()
                ? "unknown"
                : document.indexKey();
        ExportStats.recordSearchBodyPrefixTruncationOnce(document.operationId(), indexKey);
    }

    private static String fitFailureReason(
            long originalBytes, long fittedBytes, long liveBudget) {
        return "Prepared NDJSON remained over budget after structural fitting"
                + " originalBytes=" + originalBytes
                + " fittedBytes=" + fittedBytes
                + " liveBudget=" + liveBudget
                + " absoluteMax=" + BulkByteBudget.ADAPTIVE_MAX_BYTES;
    }

    private static boolean logPushFailure(String indexName, Exception e) {
        if (!ExportRunContext.allowsRunMutation()) {
            return false;
        }
        if (SearchPushCancellation.shouldSuppressPushFailure(e)) {
            Logger.logTrace(RuntimeConfig.searchDestinationLogPrefix() + " Prepared bulk cancelled for " + indexName + " ("
                    + SearchPushCancellation.cancelledPushLogSuffix(e) + ")");
            return false;
        }
        String msg = DiagnosticText.singleLine(
                e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage(),
                1_024);
        Logger.logWarnPanelOnly(RuntimeConfig.searchDestinationLogPrefix()
                + " Prepared bulk failed for " + indexName + ": " + msg);
        AmazonOpenSearchPressureLog.maybeNoteTransportPressure(msg, indexName, "Prepared bulk");
        return BulkRateLimitBackoff.noteTransportPressure(msg, indexName, "Prepared bulk");
    }

    private record RefittedPart(
            List<PreparedExportDocument> documents, int truncatedCount, long liveBudget) {
    }
}
