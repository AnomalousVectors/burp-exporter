package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mockStatic;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeoutException;
import java.util.stream.Stream;

import javax.swing.SwingUtilities;

import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.async.methods.SimpleRequestBuilder;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.BulkHttpTiming;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotFlushExecutor;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator.Lane;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;

/** Exercises live edits at operation boundaries without contacting an external database. */
class SearchConnectionSettingsTest {
    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void captureCannotObserveHalfPublishedCredentials(ConfigState.SearchDestination destination) throws Exception {
        try (Fixture fixture = new Fixture(); var workers = Executors.newFixedThreadPool(2)) {
            fixture.publish(destination, fixture.firstUrl(), "Basic", "first", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            CountDownLatch credentialsPublished = new CountDownLatch(1);
            CountDownLatch publishState = new CountDownLatch(1);
            CountDownLatch readerStarted = new CountDownLatch(1);
            var writer = workers.submit(() -> RuntimeConfig.updateState(
                    state(destination, fixture.secondUrl(), "Basic", "second", ConfigState.OPEN_SEARCH_TLS_VERIFY),
                    () -> {
                        SecureCredentialStore.saveBasicCredentials(destination.configKey(), "second", "second");
                        credentialsPublished.countDown();
                        await(publishState);
                    }));
            try {
                assertThat(credentialsPublished.await(2, TimeUnit.SECONDS)).isTrue();
                var reader = workers.submit(() -> {
                    readerStarted.countDown();
                    return SearchConnectionSettings.current();
                });
                assertThat(readerStarted.await(2, TimeUnit.SECONDS)).isTrue();
                publishState.countDown();
                writer.get(2, TimeUnit.SECONDS);
                var captured = reader.get(2, TimeUnit.SECONDS);
                assertThat(captured.baseUrl()).isEqualTo(fixture.secondUrl());
                assertThat(captured.auth().authorizationHeaderValue()).isEqualTo(basic("second"));
            } finally {
                publishState.countDown();
            }
        }
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(2, TimeUnit.SECONDS)) throw new AssertionError("Publication was not released");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }

    @ParameterizedTest
    @EnumSource(value = ConfigState.SearchDestination.class, names = {"OPEN_SEARCH", "ELASTICSEARCH"})
    void certificateSelectionRetainsItsOwnPathsAndPassphrase(ConfigState.SearchDestination destination)
            throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.publish(destination, fixture.firstUrl(), "Certificate", "first", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            var first = SearchConnectionSettings.current();
            fixture.publish(destination, fixture.secondUrl(), "Certificate", "second", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            assertThat(first.auth().cacheKey())
                    .isEqualTo(SearchAuth.certificate("first-cert.pem", "first-key.pem", "first").cacheKey());
            assertThat(SearchConnectionSettings.current().auth().cacheKey()).isNotEqualTo(first.auth().cacheKey());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"None", "Certificate"})
    void startupTimingCountsHttpAttemptsSeparatelyFromBudgetRefits(String mode) throws Exception {
        List<String> summaries = new CopyOnWriteArrayList<>();
        List<String> protocols = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if (message.startsWith("[StartupExport] Fixture: slice")) summaries.add(level + ":" + message);
            if (message.contains("Bulk POST response protocol:")) protocols.add(level + ":" + message);
        };
        try (Fixture fixture = new Fixture()) {
            fixture.publish(ConfigState.SearchDestination.OPEN_SEARCH, fixture.firstUrl(), mode, "first",
                    ConfigState.OPEN_SEARCH_TLS_VERIFY);
            BulkHttpTiming.resetForRun();
            RuntimeConfig.setExportRunning(true);
            var token = RuntimeConfig.currentExportRunToken();
            Logger.registerListener(listener);
            try {
                assertThat(SnapshotFlushExecutor.beginRun(token)).isTrue();
                StartupSnapshotCoordinator.submit(Lane.PROXY_HISTORY, token, "Fixture", () -> {
                    SnapshotFlushExecutor.supplyFlushAsync(token, () -> postAfterRefit(fixture.firstUrl())).join();
                    StartupSnapshotCoordinator.recordSliceOutcome(
                            Lane.PROXY_HISTORY, "Fixture", 0, 1, 3L, 1L, true);
                });
                StartupSnapshotCoordinator.submit(Lane.PROXY_HISTORY, token, "Fixture", () ->
                        StartupSnapshotCoordinator.recordSliceOutcome(
                                Lane.PROXY_HISTORY, "Fixture", 1, 1, 0L, 1L, false));
                assertThat(StartupSnapshotCoordinator.awaitIdle(token, 10_000L)).isTrue();
                SwingUtilities.invokeAndWait(() -> {});
                assertThat(fixture.firstRequests).hasSize(2);
                // The certificate transport can also receive HTTP/1.1 from this fixture.
                assertThat(protocols).containsExactly("INFO:[OpenSearch] Bulk POST response protocol: HTTP/1.1");
                var totals = BulkHttpTiming.snapshot();
                assertThat(totals.permits()).isEqualTo(3);
                assertThat(totals.requests()).isEqualTo(2);
                assertThat(totals.requestBytes()).isEqualTo(6);
                assertThat(totals.protocols()).isEqualTo("HTTP/1.1");
                assertThat(summaries).hasSize(2);
                assertThat(summaries.get(0)).startsWith("DEBUG:")
                        .containsPattern("permits=3 permitWaitMs=\\d+ httpRequests=2 httpBytes=6 httpMs=\\d+")
                        .contains("bulkProtocol=HTTP/1.1", "endOfferedBytesPerSec=", "endMaxInFlight=")
                        .doesNotContain(fixture.firstUrl(), "first-cert.pem");
                assertThat(summaries.get(1)).doesNotContain("permits=", "httpRequests=");
            } finally {
                Logger.unregisterListener(listener);
                RuntimeConfig.setExportRunning(false);
                StartupSnapshotCoordinator.resetForTests();
                SnapshotFlushExecutor.shutdownRun(token, 2_000L);
                BulkHttpTiming.resetForRun();
                RuntimeConfig.resetExportRunForTests();
                Logger.resetState();
            }
        }
    }

    private static int postAfterRefit(String url) {
        try (var budget = mockStatic(BulkByteBudget.class)) {
            budget.when(BulkByteBudget::currentMaxBytes).thenReturn(2L, 10L);
            assertThatThrownBy(() -> SearchBulkHttpExecutor.executeBulkPost(
                    url, "traffic", new byte[3], 1024, (response, id) -> id))
                    .isInstanceOf(SearchBulkHttpExecutor.LiveBudgetChangedException.class);
            assertThatThrownBy(() -> SearchBulkHttpExecutor.executeBulkPost(
                    url, "traffic", new byte[4], 1024, (response, id) -> {
                        throw new IOException("fixture response failure");
                    })).isInstanceOf(IOException.class).hasRootCauseMessage("fixture response failure");
            return SearchBulkHttpExecutor.executeBulkPost(url, "traffic",
                    new byte[2], 1024, (response, id) -> response.getCode());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Test
    void realBulkAdmissionUsesTheTargetIndexAndRechecksClusterPressure() throws Exception {
        try (Fixture fixture = new Fixture(); var workers = Executors.newFixedThreadPool(2)) {
            String url = fixture.firstUrl();
            fixture.publish(ConfigState.SearchDestination.OPEN_SEARCH, url, "None", "", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            RuntimeConfig.setExportStopping(false);
            BulkRateLimitBackoff.resetForStart();
            try {
                BulkRateLimitBackoff.noteItemCapacityPressure("tool-burp-traffic", "bulk", "throttled");
                var traffic = workers.submit(() -> SearchBulkHttpExecutor.<Integer>executeBulkPost(
                        url, "tool-burp-traffic", new byte[1], 1024, (response, id) -> response.getCode()));
                var sitemap = workers.submit(() -> SearchBulkHttpExecutor.<Integer>executeBulkPost(
                        url, "tool-burp-sitemap", new byte[1], 1024, (response, id) -> response.getCode()));
                assertThat(sitemap.get(3, TimeUnit.SECONDS)).isEqualTo(200);
                assertThat(BulkRateLimitBackoff.isCoolingDown("tool-burp-traffic")).isTrue();
                assertThat(traffic.isDone()).isFalse();
                BulkRateLimitBackoff.noteRateLimited(429, null, "tool-burp-traffic", "bulk");
                var blocked = workers.submit(() -> SearchBulkHttpExecutor.<Integer>executeBulkPost(
                        url, "tool-burp-sitemap", new byte[1], 1024, (response, id) -> response.getCode()));
                assertThatThrownBy(() -> blocked.get(250, TimeUnit.MILLISECONDS)).isInstanceOf(TimeoutException.class);
                assertThat(fixture.firstRequests).hasSize(1);
                BulkRateLimitBackoff.clearCooldownDeadline();
                assertThat(blocked.get(3, TimeUnit.SECONDS)).isEqualTo(200);
                assertThat(traffic.get(3, TimeUnit.SECONDS)).isEqualTo(200);
                assertThat(fixture.firstRequests).hasSize(3);
                BulkRateLimitBackoff.noteItemCapacityPressure("tool-burp-traffic", "bulk", "throttled");
                BulkRateLimitBackoff.resetForStart();
                assertThat(BulkRateLimitBackoff.remainingCooldownMs()).isZero();
                assertThat(OfferedLoadGovernor.isPressureActive()).isFalse();
                assertThat(SearchBulkHttpExecutor.<Integer>executeBulkPost(
                        url, "tool-burp-traffic", new byte[1], 1024, (response, id) -> response.getCode()))
                        .isEqualTo(200);
                assertThat(fixture.firstRequests).hasSize(4);
            } finally {
                BulkRateLimitBackoff.clear();
            }
        }
    }

    @ParameterizedTest
    @MethodSource("headerModes")
    void bulkKeepsEndpointAndCredentialsPairedAcrossPacingEdit(ConfigState.SearchDestination destination,
            String mode) throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.publish(destination, fixture.firstUrl(), mode, "first", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            var permit = OfferedLoadGovernor.acquire(0);
            try (var pacing = mockStatic(OfferedLoadGovernor.class)) {
                pacing.when(() -> OfferedLoadGovernor.acquire("traffic", 3)).thenAnswer(invocation -> {
                    fixture.publish(destination, fixture.secondUrl(), mode, "second",
                            ConfigState.OPEN_SEARCH_TLS_VERIFY);
                    return permit;
                });
                assertThat(SearchBulkHttpExecutor.<Integer>executeBulkPost(fixture.firstUrl(), "traffic", new byte[3],
                        65_536, (response, id) -> response.getCode())).isEqualTo(200);
            }
            assertThat(fixture.firstRequests).containsExactly(header(mode, "first"));
            assertThat(fixture.secondRequests).isEmpty();
            assertThat(SearchBulkHttpExecutor.<Integer>executeBulkPost(fixture.secondUrl(), "traffic", new byte[3],
                    65_536, (response, id) -> response.getCode())).isEqualTo(200);
            assertThat(fixture.secondRequests).containsExactly(header(mode, "second"));
        }
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void bulkOmitsAuthorizationWhenBasicCredentialsAreMissing(ConfigState.SearchDestination destination)
            throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.publish(destination, fixture.firstUrl(), "Basic", "", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            assertThat(SearchBulkHttpExecutor.<Integer>executeBulkPost(fixture.firstUrl(), "traffic", new byte[3],
                    65_536, (response, id) -> response.getCode())).isEqualTo(200);
            assertThat(fixture.firstRequests).containsExactly("none");
            assertThat(fixture.secondRequests).isEmpty();
        }
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void staleEndpointFailsBeforeAnyCredentialCanBeSent(ConfigState.SearchDestination destination) throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.publish(destination, fixture.firstUrl(), "Basic", "first", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            fixture.publish(destination, fixture.secondUrl(), "Basic", "second", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            assertThatThrownBy(() -> SearchBulkHttpExecutor.executeBulkPost(fixture.firstUrl(), "traffic",
                    new byte[0], 65_536, (response, id) -> response.getCode()))
                    .isInstanceOf(IOException.class).hasMessageContaining("settings changed");
            assertThat(fixture.firstRequests).isEmpty();
            assertThat(fixture.secondRequests).isEmpty();
        }
    }

    @ParameterizedTest
    @MethodSource("headerModes")
    void metadataAndConnectionTestsKeepCapturedHeaderAcrossEdits(ConfigState.SearchDestination destination,
            String mode) throws Exception {
        try (Fixture fixture = new Fixture()) {
            fixture.publish(destination, fixture.firstUrl(), mode, "first", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            var first = SearchConnectionSettings.current();
            fixture.publish(destination, fixture.secondUrl(), mode, "second", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            assertThat(SearchHttpExecutor.<Integer>execute(first, new HttpGet("/metadata"), response -> response.getCode()))
                    .isEqualTo(200);
            assertThat(SearchConnectionTester.safeTestConnection(first).success()).isTrue();
            String expected = header(mode, "first");
            assertThat(fixture.firstRequests).containsExactly(expected, expected);
            assertThat(fixture.secondRequests).isEmpty();
            assertThat(SearchHttpExecutor.<Integer>execute(SearchConnectionSettings.current(), new HttpGet("/metadata"),
                    response -> response.getCode())).isEqualTo(200);
            assertThat(fixture.secondRequests).hasSize(1);
            assertThat(first.toString()).doesNotContain(fixture.firstUrl(), "first", expected);
        }
    }

    private static Stream<Arguments> headerModes() {
        return Stream.of(ConfigState.SearchDestination.values()).flatMap(destination ->
                (destination == ConfigState.SearchDestination.OPEN_SEARCH_AMAZON
                        ? Stream.of("None", "Basic") : Stream.of("None", "Basic", "API key", "Bearer token"))
                        .map(mode -> Arguments.of(destination, mode)));
    }

    @ParameterizedTest
    @MethodSource("tlsTransports")
    void clientIdentityAndConstructionUseCapturedPin(ConfigState.SearchDestination destination, String transport)
            throws Exception {
        try (Fixture fixture = new Fixture(); TlsTestServer server = TlsTestServer.start(false)) {
            String url = "https://localhost:" + server.port();
            fixture.publish(destination, url, "None", "first", ConfigState.OPEN_SEARCH_TLS_PINNED);
            SecureCredentialStore.savePinnedTlsCertificate(destination.configKey(),
                    SecureCredentialStore.PinnedTlsCertificate.fromCertificate("fixture", server.certificateBytes()));
            var pinned = SearchConnectionSettings.current();
            byte[] detached = pinned.pin().encodedBytes();
            java.util.Arrays.fill(detached, (byte) 0);
            fixture.publish(destination, url, "None", "second", ConfigState.OPEN_SEARCH_TLS_VERIFY);
            SecureCredentialStore.clearPinnedTlsCertificate(destination.configKey());
            Object oldClient = client(transport, pinned);
            assertThat(client(transport, pinned)).isSameAs(oldClient);
            assertThat(execute(transport, pinned)).isTrue();
            var verified = SearchConnectionSettings.current();
            assertThat(client(transport, verified)).isNotSameAs(oldClient);
            assertThatThrownBy(() -> execute(transport, verified)).isInstanceOf(Exception.class);
            assertThat(execute(transport, pinned)).isTrue();
        }
    }

    private static Stream<Arguments> tlsTransports() {
        return Stream.of(ConfigState.SearchDestination.values()).flatMap(destination ->
                Stream.of("classic", "async", "sdk").map(transport -> Arguments.of(destination, transport)));
    }

    @ParameterizedTest
    @MethodSource("certificateTransports")
    void certificatePathBoundariesPartitionCachedClients(ConfigState.SearchDestination destination, String transport)
            throws Exception {
        try (Fixture fixture = new Fixture()) {
            // HTTP isolates cache identity from file loading, including paths invalid on Windows.
            var first = SearchConnectionSettings.capture(destination, fixture.firstUrl(),
                    SearchAuth.certificate("client.pem|branch", "key.pem", ""));
            var second = SearchConnectionSettings.capture(destination, fixture.firstUrl(),
                    SearchAuth.certificate("client.pem", "branch|key.pem", ""));
            Object firstClient = client(transport, first);
            Object secondClient = client(transport, second);

            assertThat(secondClient).isNotSameAs(firstClient);
            assertThat(client(transport, first)).isSameAs(firstClient);
            assertThat(client(transport, second)).isSameAs(secondClient);
            SearchConnector.closeAll();
            assertThat(client(transport, first)).isNotSameAs(firstClient);
            assertThat(client(transport, second)).isNotSameAs(secondClient);
            assertThat(fixture.firstRequests).isEmpty();
        }
    }

    private static Stream<Arguments> certificateTransports() {
        return Stream.of(ConfigState.SearchDestination.OPEN_SEARCH, ConfigState.SearchDestination.ELASTICSEARCH)
                .flatMap(destination -> Stream.of("classic", "async", "sdk")
                        .map(transport -> Arguments.of(destination, transport)));
    }

    private static Object client(String transport, SearchConnectionSettings settings) {
        return switch (transport) {
            case "classic" -> SearchConnector.getClassicHttpClient(settings);
            case "async" -> SearchConnector.getAsyncHttpClient(settings);
            case "sdk" -> SearchConnector.getClientFor(settings);
            default -> throw new IllegalArgumentException(transport);
        };
    }

    private static boolean execute(String transport, SearchConnectionSettings settings) throws Exception {
        return switch (transport) {
            case "classic" -> SearchConnector.getClassicHttpClient(settings).execute(
                    SearchClassicHttpSupport.hostForBaseUrl(settings.baseUrl()), new HttpGet("/"),
                    response -> { SearchResponseBodies.read(response); return response.getCode() == 200; });
            case "async" -> SearchConnector.getAsyncHttpClient(settings)
                    .execute(SimpleRequestBuilder.get(settings.baseUrl()).build(), null)
                    .get(10, TimeUnit.SECONDS).getCode() == 200;
            case "sdk" -> SearchConnector.getClientFor(settings).info().name().equals("fixture");
            default -> throw new IllegalArgumentException(transport);
        };
    }

    static ConfigState.State state(ConfigState.SearchDestination destination, String url, String mode,
            String identity, String tlsMode) {
        var amazon = new ConfigState.OpenSearchAmazonOptions(mode, identity, "us-east-1", "", "", "",
                ConfigState.DEPLOYMENT_HOSTED, tlsMode, "", "", "");
        var elastic = new ConfigState.ElasticsearchOptions(mode, identity, "", "",
                ConfigState.DEPLOYMENT_AUTO, tlsMode, "", "", "");
        var open = new ConfigState.OpenSearchOptions(mode, "", "", "", "", "", "");
        var sinks = new ConfigState.Sinks(false, "", false, false, true, ConfigState.DEFAULT_FILE_TOTAL_CAP_GB,
                true, ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT, true, url, identity, identity, tlsMode,
                open, destination.configKey(), url, amazon, url, elastic);
        return new ConfigState.State(List.of(ConfigKeys.SRC_TRAFFIC), ConfigKeys.SCOPE_ALL, List.of(), sinks,
                ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null);
    }

    private static String basic(String identity) {
        return "Basic " + Base64.getEncoder().encodeToString((identity + ":" + identity)
                .getBytes(StandardCharsets.UTF_8));
    }

    private static String header(String mode, String identity) {
        return switch (mode) {
            case "Basic" -> basic(identity);
            case "API key" -> "ApiKey " + identity;
            case "Bearer token" -> "Bearer " + identity;
            case "None" -> "none";
            default -> throw new IllegalArgumentException(mode);
        };
    }

    private static final class Fixture implements AutoCloseable {
        private final ConfigState.State previous = RuntimeConfig.getState();
        private final String insecure = System.getProperty("OPENSEARCH_INSECURE");
        private final List<String> firstRequests = new CopyOnWriteArrayList<>();
        private final List<String> secondRequests = new CopyOnWriteArrayList<>();
        private final HttpServer first;
        private final HttpServer second;

        private Fixture() throws IOException {
            System.clearProperty("OPENSEARCH_INSECURE");
            first = server(firstRequests);
            second = server(secondRequests);
        }

        private void publish(ConfigState.SearchDestination destination, String url, String mode,
                String identity, String tlsMode) {
            RuntimeConfig.updateState(state(destination, url, mode, identity, tlsMode), () -> {
                SecureCredentialStore.saveBasicCredentials(destination.configKey(), identity, identity);
                SecureCredentialStore.saveApiKeyCredentials(destination.configKey(), identity);
                SecureCredentialStore.saveJwtCredentials(destination.configKey(), identity);
                SecureCredentialStore.saveCertificateCredentials(destination.configKey(),
                        identity + "-cert.pem", identity + "-key.pem", identity);
            });
        }

        private String firstUrl() { return "http://127.0.0.1:" + first.getAddress().getPort(); }
        private String secondUrl() { return "http://127.0.0.1:" + second.getAddress().getPort(); }

        private static HttpServer server(List<String> requests) throws IOException {
            HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/", exchange -> {
                try (exchange) {
                    String authorization = exchange.getRequestHeaders().getFirst("Authorization");
                    requests.add(authorization == null ? "none" : authorization);
                    exchange.getRequestBody().readAllBytes();
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    byte[] body = "{\"name\":\"fixture\",\"version\":{\"number\":\"3.0.0\"}}"
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                }
            });
            server.start();
            return server;
        }

        /** Releases clients and fixture servers, then restores runtime selections. */
        @Override public void close() {
            SearchConnector.closeAll();
            first.stop(0);
            second.stop(0);
            SecureCredentialStore.clearAll();
            RuntimeConfig.updateState(previous);
            if (insecure == null) System.clearProperty("OPENSEARCH_INSECURE");
            else System.setProperty("OPENSEARCH_INSECURE", insecure);
        }
    }
}
