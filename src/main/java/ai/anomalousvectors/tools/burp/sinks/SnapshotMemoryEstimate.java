package ai.anomalousvectors.tools.burp.sinks;

import java.util.concurrent.CancellationException;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import ai.anomalousvectors.tools.burp.utils.concurrent.HistoryEstimateTiming;
import ai.anomalousvectors.tools.burp.utils.concurrent.HistoryEstimateTiming.Phase;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotExportEngine;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.scanner.audit.issues.AuditIssue;

/** Source-size admission estimates without copying or encoding message payloads. */
final class SnapshotMemoryEstimate {
    private static final long BASE_BYTES = 64L * 1024L;
    private static final long REPRESENTATION_FACTOR = 8L;

    private SnapshotMemoryEstimate() {}

    static long conservative(LongSupplier estimator) {
        return conservative(estimator, false);
    }

    /** A canceled poll must not request exclusive capacity and flush pending rows. */
    static long periodic(LongSupplier estimator) {
        return conservative(estimator, true);
    }

    private static long conservative(LongSupplier estimator, boolean polling) {
        try {
            return estimator.getAsLong();
        } catch (RuntimeException unavailable) {
            if (polling && (unavailable instanceof CancellationException || Thread.currentThread().isInterrupted())) {
                throw unavailable;
            }
            return SnapshotExportEngine.maxBuildAheadBytes();
        }
    }

    static long proxy(ProxyHttpRequestResponse item, HistoryEstimateTiming timing) {
        if (item == null) return BASE_BYTES;
        timing.begin(Phase.REPEAT_REQUEST);
        HttpRequest request = item.finalRequest();
        timing.begin(Phase.RESPONSE);
        return http(request, item.response(), timing);
    }

    static long exchange(HttpRequestResponse item) {
        return item == null ? BASE_BYTES : http(item.request(), item.response(), null);
    }

    static long webSocket(ProxyWebSocketMessage item) {
        if (item == null) return BASE_BYTES;
        var payload = item.editedPayload();
        if (payload == null) payload = item.payload();
        return add(http(item.upgradeRequest(), null, null), scaled(payload == null ? 0L : payload.length()));
    }

    /** Covers detail encoding for the key without inspecting evidence or Collaborator data. */
    static long findingKey(AuditIssue issue) {
        return add(BASE_BYTES, scaled(length(issue.detail())));
    }

    static long finding(AuditIssue issue) {
        return issue == null ? BASE_BYTES : finding(issue, issue::detail);
    }

    static long finding(AuditIssue issue, Supplier<String> detail) {
        // Collaborator data can contain additional raw messages outside requestResponses().
        // Keep that less predictable source exclusive rather than copying it for an estimate.
        var interactions = issue.collaboratorInteractions();
        if (interactions != null && !interactions.isEmpty()) return SnapshotExportEngine.maxBuildAheadBytes();
        long bytes = add(BASE_BYTES, scaled(length(detail.get()) + length(issue.remediation())));
        var exchanges = issue.requestResponses();
        if (exchanges != null) {
            for (HttpRequestResponse exchange : exchanges) bytes = add(bytes, exchange(exchange));
        }
        return bytes;
    }

    private static long http(HttpRequest request, HttpResponse response, HistoryEstimateTiming timing) {
        if (timing != null) timing.begin(Phase.REQUEST_BODY);
        var requestBody = request == null ? null : request.body();
        if (timing != null) timing.begin(Phase.RESPONSE_BODY);
        var responseBody = response == null ? null : response.body();
        if (timing != null) timing.begin(Phase.REQUEST_LENGTH);
        long requestBytes = requestBody == null ? 0L : Math.max(0, requestBody.length());
        if (timing != null) timing.begin(Phase.RESPONSE_LENGTH);
        long responseBytes = responseBody == null ? 0L : Math.max(0, responseBody.length());
        return ownedBodies(requestBytes, responseBytes);
    }

    static long ownedBodies(long requestBytes, long responseBytes) {
        return add(BASE_BYTES, scaled(add(Math.max(0L, requestBytes), Math.max(0L, responseBytes))));
    }

    private static long length(String value) {
        return value == null ? 0L : value.length();
    }

    private static long scaled(long bytes) {
        long positive = Math.max(0L, bytes);
        return positive > Long.MAX_VALUE / REPRESENTATION_FACTOR
                ? Long.MAX_VALUE : positive * REPRESENTATION_FACTOR;
    }

    private static long add(long left, long right) {
        return right > Long.MAX_VALUE - left ? Long.MAX_VALUE : left + right;
    }
}
