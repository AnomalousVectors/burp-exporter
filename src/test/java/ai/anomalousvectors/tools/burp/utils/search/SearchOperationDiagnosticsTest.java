package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import ai.anomalousvectors.tools.burp.sinks.SearchSink;
import ai.anomalousvectors.tools.burp.sinks.TrafficQueueEntry;
import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;

class SearchOperationDiagnosticsTest {
    private static final String OLD = "previous-credential-8273";
    private static final String NEXT = "replacement-credential-9156";

    static Stream<Arguments> connectionCases() {
        return Stream.of(ConfigState.SearchDestination.values()).flatMap(destination -> {
            var modes = destination == ConfigState.SearchDestination.OPEN_SEARCH_AMAZON
                    ? List.of("Basic") : List.of("Basic", "API key", "Bearer token");
            return modes.stream().flatMap(mode -> Stream.of(200, 401, 403).flatMap(status ->
                    Stream.of(false, true).map(rotate -> Arguments.of(destination, mode, status, rotate))));
        });
    }

    static Stream<SearchAuth> explicitCredentials() {
        return Stream.of(SearchAuth.basic(OLD, OLD), SearchAuth.apiKey(OLD),
                SearchAuth.bearerToken(OLD), SearchAuth.certificate("cert.pem", "key.pem", OLD));
    }

    @ParameterizedTest
    @MethodSource("explicitCredentials")
    void explicitCredentialsProtectDiagnosticsWithoutSessionStorage(SearchAuth auth) {
        SecureCredentialStore.clearAll();
        var settings = SearchConnectionSettings.explicit("http://127.0.0.1:1", auth);
        settings.withDiagnostics(() -> {
            assertThat(DiagnosticText.responseBodyPreview("rejected '" + OLD + "'"))
                    .doesNotContain(OLD).contains("***");
            return null;
        });
        assertThat(DiagnosticText.value(OLD)).isEqualTo(OLD);
    }

    @ParameterizedTest
    @MethodSource("connectionCases")
    void connectionDiagnosticsKeepCapturedCredentialsRedacted(
            ConfigState.SearchDestination destination, String mode, int status, boolean rotate) throws Exception {
        try (var fixture = new Fixture(destination, mode, status, rotate)) {
            var result = SearchConnectionTester.safeTestConnection(destination, fixture.url());
            assertThat(result.success()).isEqualTo(status == 200);
            assertThat(fixture.received.get()).isTrue();
            assertThat(fixture.logs).anyMatch(line -> line.contains("Response:") && line.contains("Body preview:"));
            assertThat(String.join("\n", fixture.logs)).doesNotContain(OLD, NEXT).contains("***");
            assertThat(DiagnosticText.value(rotate ? OLD : NEXT)).isEqualTo(rotate ? OLD : NEXT);
        }
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(ConfigState.SearchDestination.class)
    void metadataFailureIsSanitizedBeforeItsOperationEnds(ConfigState.SearchDestination destination) throws Exception {
        try (var fixture = new Fixture(destination, "Basic", 403, true)) {
            var result = SearchSink.createIndexFromResource(fixture.url(), "traffic", null, SearchAuth.basic(OLD, OLD));
            assertThat(result.status()).isEqualTo(SearchSink.IndexResult.Status.FAILED);
            assertThat(result.error()).doesNotContain(OLD, NEXT);
            assertThat(String.join("\n", fixture.logs)).doesNotContain(OLD, NEXT);
        }
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(ConfigState.SearchDestination.class)
    void preparedFailureAndReturnedReasonAreRedacted(ConfigState.SearchDestination destination) throws Exception {
        try (var fixture = new Fixture(destination, "Basic", 403, true)) {
            var document = ExportDocumentIdentity.prepare("test-traffic", "traffic", java.util.Map.of("value", "fixture"));
            var result = PreparedBulkSender.push(fixture.url(), "test-traffic", List.of(document));
            assertThat(fixture.received.get()).isTrue();
            assertThat(result.successCount()).isZero();
            assertThat(String.join("\n", fixture.logs)).doesNotContain(OLD, NEXT).contains("***");
            assertThat(result.failedItems).allSatisfy(item -> assertThat(item.reason()).doesNotContain(OLD, NEXT));
        }
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(ConfigState.SearchDestination.class)
    void itemFailureRetainsOnlyRedactedDiagnosticsAndOriginalPolicy(ConfigState.SearchDestination destination)
            throws Exception {
        try (var fixture = new Fixture(destination, "Basic", 200, true, true)) {
            var document = ExportDocumentIdentity.prepare("test-traffic", "traffic", java.util.Map.of("value", "fixture"));
            var result = PreparedBulkSender.push(fixture.url(), "test-traffic", List.of(document));
            assertThat(fixture.received.get()).isTrue();
            assertThat(result.failedItems).singleElement().satisfies(item -> {
                assertThat(item.reason()).doesNotContain(OLD).contains("***");
                assertThat(item.policy().classification()).isEqualTo(BulkErrorClassification.PERMANENT);
            });
            assertThat(String.join("\n", fixture.logs)).doesNotContain(OLD, NEXT);
        }
    }

    @ParameterizedTest
    @org.junit.jupiter.params.provider.EnumSource(ConfigState.SearchDestination.class)
    void chunkedFailureRedactsBeforeRetryAdmission(ConfigState.SearchDestination destination) throws Exception {
        try (var fixture = new Fixture(destination, "Basic", 403, true)) {
            RuntimeConfig.setExportRunning(true);
            try {
                var queue = new java.util.concurrent.LinkedBlockingQueue<TrafficQueueEntry>();
                queue.add(TrafficQueueEntry.from(java.util.Map.of("burp", java.util.Map.of("reporting_tool", "Proxy"))));
                var result = ChunkedBulkSender.push(fixture.url(), "test-traffic", "traffic", queue,
                        1, 1024 * 1024, 1);
                assertThat(fixture.received.get()).isTrue();
                assertThat(result.attemptedCount).isEqualTo(1);
                assertThat(result.successCount).isZero();
                assertThat(String.join("\n", fixture.logs)).doesNotContain(OLD, NEXT).contains("***");
            } finally {
                IndexingRetryCoordinator.getInstance().clearPendingWork();
                RuntimeConfig.setExportRunning(false);
            }
        }
    }

    @org.junit.jupiter.api.Test
    void diagnosticRedactionCannotChangeRetryPressureOrSizeDecisions() {
        DiagnosticText.withCredentials(List.of("mapper_parsing_exception", "throttled", "search_max_budget_exceeded"), () -> {
            var permanent = new SearchClientWrapper.FailedItem(0, "mapper_parsing_exception", "fixture");
            var capacity = new SearchClientWrapper.FailedItem(1, "unavailable_shards_exception", "throttled");
            var size = new SearchClientWrapper.FailedItem(2, "search_max_budget_exceeded", "fixture");
            assertThat(permanent.type()).isEqualTo("***");
            assertThat(permanent.atIndex(9).policy().classification()).isEqualTo(BulkErrorClassification.PERMANENT);
            assertThat(capacity.reason()).isEqualTo("***");
            assertThat(capacity.policy().capacityPressure()).isTrue();
            assertThat(size.policy().sizeFailure()).isTrue();
            assertThat(size.policy().maximumFit()).isTrue();
            return null;
        });
    }

    private static final class Fixture implements AutoCloseable {
        private final ConfigState.State previous = RuntimeConfig.getState();
        private final ConfigState.SearchDestination destination;
        private final String mode;
        private final HttpServer server;
        private final List<String> logs = new CopyOnWriteArrayList<>();
        private final AtomicBoolean received = new AtomicBoolean();
        private final Logger.LogListener listener = (level, message) -> logs.add(message);

        private Fixture(ConfigState.SearchDestination destination, String mode, int status, boolean rotate)
                throws Exception {
            this(destination, mode, status, rotate, false);
        }

        private Fixture(ConfigState.SearchDestination destination, String mode, int status, boolean rotate,
                boolean itemError) throws Exception {
            this.destination = destination;
            this.mode = mode;
            SecureCredentialStore.clearAll();
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            publish(OLD);
            server.createContext("/", exchange -> {
                try (exchange) {
                    var auth = switch (mode) {
                        case "Basic" -> SearchAuth.basic(OLD, OLD);
                        case "API key" -> SearchAuth.apiKey(OLD);
                        default -> SearchAuth.bearerToken(OLD);
                    };
                    received.set(auth.authorizationHeaderValue().equals(
                            exchange.getRequestHeaders().getFirst("Authorization")));
                    exchange.getRequestBody().readAllBytes();
                    if (rotate) publish(NEXT);
                    String content = itemError
                            ? "{\"errors\":true,\"items\":[{\"index\":{\"status\":400,\"error\":{"
                                    + "\"type\":\"mapper_parsing_exception\",\"reason\":\"rejected '" + OLD + "'\"}}}]}"
                            : "{\"name\":\"fixture\",\"version\":{\"number\":\"3.0.0\"},"
                                    + "\"detail\":\"rejected value '" + OLD + "'\"}";
                    byte[] body = content.getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.getResponseHeaders().set("X-Elastic-Product", "Elasticsearch");
                    exchange.sendResponseHeaders(status, exchange.getRequestMethod().equals("HEAD") ? -1 : body.length);
                    if (!exchange.getRequestMethod().equals("HEAD")) exchange.getResponseBody().write(body);
                }
            });
            Logger.registerListener(listener);
            server.start();
        }

        private String url() { return "http://127.0.0.1:" + server.getAddress().getPort(); }

        private void publish(String identity) {
            RuntimeConfig.updateState(SearchConnectionSettingsTest.state(destination, url(), mode, identity,
                    ConfigState.OPEN_SEARCH_TLS_VERIFY), () -> {
                SecureCredentialStore.saveBasicCredentials(destination.configKey(), identity, identity);
                SecureCredentialStore.saveApiKeyCredentials(destination.configKey(), identity);
                SecureCredentialStore.saveJwtCredentials(destination.configKey(), identity);
            });
        }

        @Override public void close() {
            Logger.unregisterListener(listener);
            SearchConnector.closeAll();
            server.stop(0);
            SecureCredentialStore.clearAll();
            RuntimeConfig.updateState(previous);
        }
    }
}
