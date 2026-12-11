package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

import javax.swing.SwingUtilities;

import org.apache.hc.client5.http.async.methods.SimpleRequestBuilder;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import ai.anomalousvectors.tools.burp.ui.ConfigPanel;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore.PinnedTlsCertificate;

/** Exercises the real config import and shared cached transports through live pin replacements. */
class SearchPinImportCacheTest {
    @ParameterizedTest
    @MethodSource("transports")
    void importRejectsInconsistentPinAndValidReplacementChangesEveryCache(
            ConfigState.SearchDestination destination, String transport) throws Exception {
        var previous = RuntimeConfig.getState();
        String insecure = System.getProperty("OPENSEARCH_INSECURE");
        ConfigPanel[] panel = new ConfigPanel[1];
        List<String> messages = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> messages.add(message);
        Logger.registerListener(listener);
        try (TlsTestServer server = TlsTestServer.start(false)) {
            System.clearProperty("OPENSEARCH_INSECURE");
            SecureCredentialStore.clearAll();
            SearchConnector.closeAll();
            RuntimeConfig.updateState(null);
            SwingUtilities.invokeAndWait(() -> panel[0] = new ConfigPanel());
            String url = "https://localhost:" + server.port();
            var original = PinnedTlsCertificate.fromCertificate("original.pem", server.certificateBytes());
            apply(panel[0], configuration(destination, url, original.fingerprintSha256(), original.encodedBytes()));
            SwingUtilities.invokeAndWait(() -> { });
            assertThat(messages).noneMatch(message -> message.contains("requires an imported pinned certificate"));
            var captured = SearchConnectionSettings.current();
            Object first = client(transport, captured);
            assertThat(execute(transport, captured)).isTrue();
            assertThat(SearchConnectionTester.safeTestConnection(captured).success()).isTrue();

            assertThatThrownBy(() -> ConfigJsonMapper.parseState(configuration(destination, url,
                    original.fingerprintSha256(), TlsPinTestSupport.encoded())))
                    .isInstanceOf(IOException.class).hasMessageContaining(destination.configKey())
                    .hasMessageContaining("does not match");
            assertThat(client(transport, SearchConnectionSettings.current())).isSameAs(first);
            assertThat(execute(transport, captured)).isTrue();

            apply(panel[0], configuration(destination, url,
                    original.fingerprintSha256().replace(":", "").toLowerCase(java.util.Locale.ROOT),
                    original.encodedBytes()));
            assertThat(client(transport, SearchConnectionSettings.current())).isSameAs(first);

            apply(panel[0], configuration(destination, url,
                    TlsPinTestSupport.fingerprint(), TlsPinTestSupport.encoded()));
            var replacement = SearchConnectionSettings.current();
            assertThat(client(transport, replacement)).isNotSameAs(first);
            assertThatThrownBy(() -> execute(transport, replacement)).isInstanceOf(Exception.class);
            assertThat(SearchConnectionTester.safeTestConnection(replacement).success()).isFalse();
            assertThat(execute(transport, captured)).as("already captured operation keeps its trust").isTrue();
            SearchConnector.closeAll();
            assertThatThrownBy(() -> execute(transport, SearchConnectionSettings.current()))
                    .isInstanceOf(Exception.class);
        } finally {
            if (panel[0] != null) SwingUtilities.invokeAndWait(panel[0]::closeForUnload);
            SearchConnector.closeAll();
            SecureCredentialStore.clearAll();
            Logger.unregisterListener(listener);
            RuntimeConfig.updateState(previous);
            if (insecure == null) System.clearProperty("OPENSEARCH_INSECURE");
            else System.setProperty("OPENSEARCH_INSECURE", insecure);
        }
    }

    private static Stream<Arguments> transports() {
        return Stream.of(ConfigState.SearchDestination.values()).flatMap(destination ->
                Stream.of("classic", "async", "sdk").map(transport -> Arguments.of(destination, transport)));
    }

    private static void apply(ConfigPanel panel, String json) throws Exception {
        var imported = ConfigJsonMapper.parseState(json);
        SwingUtilities.invokeAndWait(() -> panel.onImportResult(imported));
    }

    private static String configuration(ConfigState.SearchDestination destination, String url,
            String fingerprint, byte[] bytes) {
        return """
                {"dataSources":[],"sinks":{"database":{"enabled":true,"type":"%s","%s":{
                "url":"%s","tlsMode":"pinned","auth":{"type":"None"},"pinnedTlsCertificate":{
                "sourcePath":"fixture.pem","fingerprintSha256":"%s","encodedBase64":"%s"}}}}}
                """.formatted(destination.configKey(), destination.configKey(), url,
                        fingerprint, Base64.getEncoder().encodeToString(bytes));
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
            case "async" -> SearchResponseBodies.execute(SearchConnector.getAsyncHttpClient(settings),
                    SimpleRequestBuilder.get(settings.baseUrl()).build(), SearchResponseBodies.METADATA_LIMIT_BYTES)
                    .getCode() == 200;
            case "sdk" -> SearchConnector.getClientFor(settings).info().name().equals("fixture");
            default -> throw new IllegalArgumentException(transport);
        };
    }
}
