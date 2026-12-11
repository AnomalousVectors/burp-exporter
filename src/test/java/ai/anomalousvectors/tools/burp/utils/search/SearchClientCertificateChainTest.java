package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.stream.Stream;

import org.apache.hc.client5.http.async.methods.SimpleRequestBuilder;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.core5.ssl.SSLContextBuilder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.TrafficQueueEntry;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;

/** Exercises fixed public client chains whose leaf reuses TlsTestServer's existing RSA fixture key. */
class SearchClientCertificateChainTest {
    @TempDir
    private Path directory;
    private ConfigState.State previousState;
    private String previousInsecureOverride;

    @BeforeEach
    void prepare() {
        previousState = RuntimeConfig.getState();
        previousInsecureOverride = System.getProperty("OPENSEARCH_INSECURE");
        System.clearProperty("OPENSEARCH_INSECURE");
        stopRun();
        SecureCredentialStore.clearAll();
        SearchConnector.closeAll();
    }

    @AfterEach
    void restore() {
        stopRun();
        SearchConnector.closeAll();
        SecureCredentialStore.clearAll();
        RuntimeConfig.updateState(previousState);
        if (previousInsecureOverride == null) System.clearProperty("OPENSEARCH_INSECURE");
        else System.setProperty("OPENSEARCH_INSECURE", previousInsecureOverride);
    }

    private static void stopRun() {
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStarting(false);
        RuntimeConfig.setExportStopping(false);
        IndexingRetryCoordinator.getInstance().stopDrainThread();
        IndexingRetryCoordinator.getInstance().clearPendingWork();
    }

    static Stream<Arguments> destinationsAndPaths() {
        return Stream.of(ConfigState.SearchDestination.OPEN_SEARCH, ConfigState.SearchDestination.ELASTICSEARCH)
                .flatMap(destination -> Stream.of("probe", "metadata", "async", "sdk", "prepared", "chunked")
                        .map(path -> Arguments.of(destination, path)));
    }

    @ParameterizedTest
    @MethodSource("destinationsAndPaths")
    void fullChain_authenticatesAgainstRootOnlyServerTrust(
            ConfigState.SearchDestination destination, String path) throws Exception {
        try (TlsTestServer server = TlsTestServer.startWithClientRoot(resource("client-root.pem"))) {
            var client = server.writeClientPem(directory);
            Files.write(client.certificatePath(), resource("client-chain.pem"));
            configure(destination, server, client);

            assertThat(execute(path, SearchConnectionSettings.current())).isTrue();
            assertThat(server.clientChainLength()).isEqualTo(2);
        }
    }

    @ParameterizedTest
    @EnumSource(value = ConfigState.SearchDestination.class, names = { "OPEN_SEARCH", "ELASTICSEARCH" })
    void missingIntermediate_isRejectedByTheServer(ConfigState.SearchDestination destination) throws Exception {
        try (TlsTestServer server = TlsTestServer.startWithClientRoot(resource("client-root.pem"))) {
            var client = server.writeClientPem(directory);
            Files.writeString(client.certificatePath(), chainMembers().getFirst(), StandardCharsets.US_ASCII);
            configure(destination, server, client);

            assertThat(SearchConnectionTester.safeTestConnection(SearchConnectionSettings.current()).success()).isFalse();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "empty", "trailing-garbage", "truncated-intermediate", "reversed", "unrelated" })
    void invalidChain_isNotSilentlyReducedToItsFirstCertificate(String scenario) throws Exception {
        try (TlsTestServer server = TlsTestServer.start(false)) {
            var client = server.writeClientPem(directory);
            List<String> members = chainMembers();
            String chain = switch (scenario) {
                case "empty" -> " \t\r\n";
                case "trailing-garbage" -> members.getFirst() + "invalid trailing certificate";
                case "truncated-intermediate" -> members.getFirst() + "-----BEGIN CERTIFICATE-----\nMIIB";
                case "reversed" -> members.get(1) + members.getFirst();
                case "unrelated" -> members.getFirst() + new String(resource("different-server.pem"), StandardCharsets.US_ASCII);
                default -> throw new IllegalArgumentException(scenario);
            };
            Files.writeString(client.certificatePath(), chain, StandardCharsets.US_ASCII);
            SearchAuth auth = SearchAuth.certificate(client.certificatePath().toString(), client.privateKeyPath().toString(), "");

            assertThatThrownBy(() -> auth.loadClientKeyMaterial(SSLContextBuilder.create()))
                    .isInstanceOf(GeneralSecurityException.class);
        }
    }

    @Test
    void singleDerCertificate_remainsSupported() throws Exception {
        try (TlsTestServer server = TlsTestServer.start(false)) {
            var client = server.writeClientPem(directory);
            Files.write(client.certificatePath(), server.certificateBytes());
            SearchAuth auth = SearchAuth.certificate(client.certificatePath().toString(), client.privateKeyPath().toString(), "");
            SSLContextBuilder builder = SSLContextBuilder.create();

            auth.loadClientKeyMaterial(builder);

            assertThat(builder.build()).isNotNull();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = { false, true })
    void fullChain_acceptsOptionalRootAndSurroundingWhitespace(boolean includeRoot) throws Exception {
        try (TlsTestServer server = TlsTestServer.start(false)) {
            var client = server.writeClientPem(directory);
            String chain = new String(resource("client-chain.pem"), StandardCharsets.US_ASCII);
            if (includeRoot) chain += new String(resource("client-root.pem"), StandardCharsets.US_ASCII);
            Files.writeString(client.certificatePath(), " \r\n" + chain + "\t\n", StandardCharsets.US_ASCII);
            SearchAuth auth = SearchAuth.certificate(client.certificatePath().toString(), client.privateKeyPath().toString(), "");
            SSLContextBuilder builder = SSLContextBuilder.create();

            auth.loadClientKeyMaterial(builder);

            assertThat(builder.build()).isNotNull();
        }
    }

    private static boolean execute(String path, SearchConnectionSettings settings) throws Exception {
        return switch (path) {
            case "probe" -> SearchConnectionTester.safeTestConnection(settings).success();
            case "metadata" -> SearchHttpExecutor.execute(settings, new HttpGet("/"), response -> {
                SearchResponseBodies.read(response);
                return response.getCode() == 200;
            });
            case "async" -> SearchResponseBodies.execute(SearchConnector.getAsyncHttpClient(settings),
                    SimpleRequestBuilder.get(settings.baseUrl() + "/").build(),
                    SearchResponseBodies.METADATA_LIMIT_BYTES).getCode() == 200;
            case "sdk" -> SearchConnector.getClientFor(settings).info().version().number().equals("3.7.0");
            case "prepared" -> {
                var document = ExportDocumentIdentity.prepare("fixture-traffic", "traffic",
                        Map.of("burp", Map.of("reporting_tool", "Proxy")));
                yield PreparedBulkSender.push(settings.baseUrl(), "fixture-traffic", List.of(document)).successCount() == 1;
            }
            case "chunked" -> {
                RuntimeConfig.setExportRunning(true);
                var queue = new LinkedBlockingQueue<TrafficQueueEntry>();
                queue.add(TrafficQueueEntry.from(Map.of("burp", Map.of("reporting_tool", "Proxy"))));
                yield ChunkedBulkSender.push(settings.baseUrl(), "fixture-traffic", "traffic", queue,
                        1, 1024 * 1024, 10).successCount == 1;
            }
            default -> throw new IllegalArgumentException(path);
        };
    }

    private static void configure(ConfigState.SearchDestination destination, TlsTestServer server,
            TlsTestServer.ClientPem client) throws Exception {
        String key = destination.configKey();
        String url = "https://localhost:" + server.port();
        RuntimeConfig.updateState(ConfigJsonMapper.parseState(
                "{\"dataSources\":[\"traffic\"],\"sinks\":{\"database\":{\"enabled\":true,\"type\":\"" + key
                        + "\",\"" + key + "\":{\"url\":\"" + url
                        + "\",\"tlsMode\":\"pinned\",\"auth\":{\"type\":\"Certificate\"}}}}}"));
        SecureCredentialStore.savePinnedTlsCertificate(key,
                SecureCredentialStore.PinnedTlsCertificate.fromCertificate("fixture", server.certificateBytes()));
        SecureCredentialStore.saveCertificateCredentials(key, client.certificatePath().toString(), client.privateKeyPath().toString(), "");
    }

    private static List<String> chainMembers() throws Exception {
        String chain = new String(resource("client-chain.pem"), StandardCharsets.US_ASCII);
        int boundary = chain.indexOf("-----END CERTIFICATE-----") + "-----END CERTIFICATE-----".length();
        return List.of(chain.substring(0, boundary) + "\n", chain.substring(boundary).stripLeading());
    }

    private static byte[] resource(String name) throws Exception {
        try (var input = SearchClientCertificateChainTest.class.getResourceAsStream("/tls/" + name)) {
            if (input == null) throw new IllegalStateException("Missing public client-chain fixture: " + name);
            return input.readAllBytes();
        }
    }
}
