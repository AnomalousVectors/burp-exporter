package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import ai.anomalousvectors.tools.burp.utils.search.SearchAuth;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnector;
import ai.anomalousvectors.tools.burp.utils.Logger;

class SearchSinkSettingsPermissionTest {

    private static final String INDEX_NAME = "tool-burp-test";
    private static final String EXPECTED_INDEX_JSON = """
            {
              "settings": {},
              "mappings": {
                "properties": {
                  "message": { "type": "keyword" }
                }
              }
            }
            """;

    @Test
    void settingsPermissionDenied_compatibleMappingReturnsExists() throws Exception {
        ValidationOutcome outcome = validateWithMapping("""
                {
                  "tool-burp-test": {
                    "mappings": {
                      "properties": {
                        "message": { "type": "keyword" }
                      }
                    }
                  }
                }
                """);

        assertThat(outcome.result().status()).isEqualTo(SearchSink.IndexResult.Status.EXISTS);
        assertThat(outcome.mappingRequests()).isEqualTo(1);
    }

    @Test
    void settingsPermissionDenied_incompatibleMappingReturnsFailed() throws Exception {
        ValidationOutcome outcome = validateWithMapping("""
                {
                  "tool-burp-test": {
                    "mappings": {
                      "properties": {
                        "message": { "type": "text" }
                      }
                    }
                  }
                }
                """);

        assertThat(outcome.result().status()).isEqualTo(SearchSink.IndexResult.Status.FAILED);
        assertThat(outcome.result().error()).contains("mappings.properties.message.type");
        assertThat(outcome.mappingRequests()).isEqualTo(1);
    }

    private static ValidationOutcome validateWithMapping(String mappingJson) throws Exception {
        return validate(403, 200, mappingJson);
    }

    @ParameterizedTest
    @CsvSource({"401,200", "403,200", "200,401", "200,403", "401,403", "200,200"})
    void rejectedMetadataIsReportedAccuratelyWithoutClaimingFullValidation(
            int settingsStatus, int mappingStatus) throws Exception {
        ValidationOutcome outcome = validate(settingsStatus, mappingStatus,
                "{\"tool-burp-test\":{\"mappings\":{\"properties\":{\"message\":{\"type\":\"keyword\"}}}}}");

        assertThat(outcome.result().status()).isEqualTo(SearchSink.IndexResult.Status.EXISTS);
        assertThat(outcome.mappingRequests()).isEqualTo(1);
        String logs = String.join("\n", outcome.logs());
        if (settingsStatus == 401 || mappingStatus == 401) {
            assertThat(logs).contains("rejected authentication for this request (HTTP 401)");
        }
        if (settingsStatus == 403 || mappingStatus == 403) {
            assertThat(logs).contains("denied access to this metadata (HTTP 403)");
        }
        if (settingsStatus == 200 && mappingStatus == 200) {
            assertThat(logs).contains("compatible settings and mapping");
        } else {
            assertThat(logs).doesNotContain("compatible settings and mapping", "principal lacks");
            if (mappingStatus == 200) assertThat(logs).contains("settings remain unverified");
        }
    }

    @ParameterizedTest
    @CsvSource({"500,200", "200,500"})
    void serverFailuresRemainValidationFailures(int settingsStatus, int mappingStatus) throws Exception {
        ValidationOutcome outcome = validate(settingsStatus, mappingStatus, "{}");
        assertThat(outcome.result().status()).isEqualTo(SearchSink.IndexResult.Status.FAILED);
        assertThat(outcome.result().error()).contains("HTTP 500");
    }

    private static ValidationOutcome validate(int settingsStatus, int mappingStatus, String mappingJson)
            throws Exception {
        AtomicInteger mappingRequests = new AtomicInteger();
        List<String> logs = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> logs.add(level + ": " + message);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/" + INDEX_NAME + "/_settings",
                exchange -> respond(exchange, settingsStatus, "{\"tool-burp-test\":{\"settings\":{}}}"));
        server.createContext(
                "/" + INDEX_NAME + "/_mapping",
                exchange -> {
                    mappingRequests.incrementAndGet();
                    respond(exchange, mappingStatus, mappingJson);
                });
        SearchConnector.closeAll();
        server.start();
        Logger.registerListener(listener);
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            SearchSink.IndexResult result = SearchSink.validateExistingIndexSettings(
                    baseUrl,
                    "test",
                    INDEX_NAME,
                    EXPECTED_INDEX_JSON,
                    SearchAuth.none(),
                    "OpenSearch");
            return new ValidationOutcome(result, mappingRequests.get(), List.copyOf(logs));
        } finally {
            Logger.unregisterListener(listener);
            SearchConnector.closeAll();
            server.stop(0);
        }
    }

    private static void respond(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length);
        try (var responseBody = exchange.getResponseBody()) {
            responseBody.write(bytes);
        } finally {
            exchange.close();
        }
    }

    private record ValidationOutcome(SearchSink.IndexResult result, int mappingRequests, List<String> logs) {
    }
}
