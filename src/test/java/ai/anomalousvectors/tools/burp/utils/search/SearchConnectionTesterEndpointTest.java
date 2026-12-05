package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.CsvSource;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import com.sun.net.httpserver.HttpServer;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;

import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.Logger;

class SearchConnectionTesterEndpointTest {

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void incompleteCredentialsReturnStatusWithoutHighLevelProbeLogs(ConfigState.SearchDestination destination) {
        ConfigState.State previous = RuntimeConfig.getState();
        java.util.List<String> levels = new java.util.ArrayList<>();
        Logger.LogListener listener = (level, message) -> levels.add(level);
        SearchAuth incomplete = SearchAuth.basic("", "");
        try (var auth = org.mockito.Mockito.mockStatic(SearchAuth.class, org.mockito.Mockito.CALLS_REAL_METHODS)) {
            RuntimeConfig.updateState(noAuthenticationState(destination));
            auth.when(SearchAuth::fromRuntime).thenReturn(incomplete);
            auth.when(() -> SearchAuth.fromRuntime(destination)).thenReturn(incomplete);
            Logger.registerListener(listener);
            SearchConnectionStatus status = SearchConnectionTester.safeTestConnection(
                    destination, "https://opensearch.url:9200");
            assertThat(status.success()).isFalse();
            assertThat(status.message()).contains("requires");
            assertThat(levels).isNotEmpty().containsOnly("DEBUG");
        } finally {
            Logger.unregisterListener(listener);
            RuntimeConfig.updateState(previous);
        }
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void missingPinSetupFailureHasTheSameDebugOwnershipAcrossDestinations(
            ConfigState.SearchDestination destination) {
        ConfigState.State previous = RuntimeConfig.getState();
        String insecure = System.getProperty("OPENSEARCH_INSECURE");
        var pin = SecureCredentialStore.loadPinnedTlsCertificate(destination.configKey());
        java.util.List<String> levels = new java.util.ArrayList<>();
        Logger.LogListener listener = (level, message) -> levels.add(level);
        try {
            System.clearProperty("OPENSEARCH_INSECURE");
            SecureCredentialStore.clearPinnedTlsCertificate(destination.configKey());
            RuntimeConfig.updateState(noAuthenticationState(destination, ConfigState.OPEN_SEARCH_TLS_PINNED));
            Logger.registerListener(listener);
            SearchConnectionStatus status = SearchConnectionTester.safeTestConnection(
                    destination, "https://opensearch.url:9200");
            assertThat(status.success()).isFalse();
            assertThat(status.trustStatus()).containsIgnoringCase("pinned");
            assertThat(levels).isNotEmpty().containsOnly("DEBUG");
        } finally {
            Logger.unregisterListener(listener);
            if (insecure == null) System.clearProperty("OPENSEARCH_INSECURE");
            else System.setProperty("OPENSEARCH_INSECURE", insecure);
            SecureCredentialStore.savePinnedTlsCertificate(destination.configKey(), pin.sourcePath(),
                    pin.fingerprintSha256(), pin.encodedBytes());
            SearchConnector.closeAll();
            RuntimeConfig.updateState(previous);
        }
    }

    @ParameterizedTest
    @CsvSource({"OPEN_SEARCH,200", "OPEN_SEARCH,401", "OPEN_SEARCH,500",
            "ELASTICSEARCH,200", "ELASTICSEARCH,401", "ELASTICSEARCH,500",
            "OPEN_SEARCH_AMAZON,200", "OPEN_SEARCH_AMAZON,401", "OPEN_SEARCH_AMAZON,500"})
    void transportOutcomesRemainDebugWhileReturningCompleteStatus(
            ConfigState.SearchDestination destination, int code) throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        java.util.List<String> levels = new java.util.ArrayList<>();
        Logger.LogListener listener = (level, message) -> levels.add(level);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            byte[] body = "{\"name\":\"fixture\",\"cluster_uuid\":\"fixture-id\",\"version\":{\"number\":\"3.7.0\"}}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(code, body.length);
            try (var output = exchange.getResponseBody()) { output.write(body); }
        });
        try {
            RuntimeConfig.updateState(noAuthenticationState(destination));
            server.start();
            Logger.registerListener(listener);
            SearchConnectionStatus status = SearchConnectionTester.safeTestConnection(
                    destination, "http://127.0.0.1:" + server.getAddress().getPort());
            assertThat(status.success()).isEqualTo(code == 200);
            assertThat(status.productName()).isEqualTo(destination.displayName());
            if (code == 200) {
                assertThat(status.version()).isEqualTo("3.7.0");
            } else {
                assertThat(status.message()).contains("HTTP " + code);
            }
            assertThat(levels).isNotEmpty().containsOnly("DEBUG");
        } finally {
            Logger.unregisterListener(listener);
            server.stop(0);
            SearchConnector.closeAll();
            RuntimeConfig.updateState(previous);
        }
    }

    private static ConfigState.State noAuthenticationState(ConfigState.SearchDestination destination) {
        return noAuthenticationState(destination, ConfigState.OPEN_SEARCH_TLS_VERIFY);
    }

    private static ConfigState.State noAuthenticationState(
            ConfigState.SearchDestination destination, String tls) {
        var amazon = new ConfigState.OpenSearchAmazonOptions("None", "", "", "", "", "",
                ConfigState.DEPLOYMENT_HOSTED, tls, "", "", "");
        var elastic = new ConfigState.ElasticsearchOptions("None", "", "", "",
                ConfigState.DEPLOYMENT_AUTO, tls, "", "", "");
        var open = new ConfigState.OpenSearchOptions("None", "", "", "", "", "", "");
        var sinks = new ConfigState.Sinks(false, "", false, false,
                true, ConfigState.DEFAULT_FILE_TOTAL_CAP_GB, true, ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT,
                true, "", "", "", tls, open,
                destination.configKey(), "", amazon, "", elastic);
        return new ConfigState.State(List.of(), ConfigKeys.SCOPE_ALL, List.of(), sinks,
                ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_FINDINGS_SEVERITIES, null);
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void unsuccessfulProbeLeavesHighLevelResultToItsCaller(ConfigState.SearchDestination destination) {
        java.util.List<String> levels = new java.util.ArrayList<>();
        Logger.LogListener listener = (level, message) -> levels.add(level);
        Logger.registerListener(listener);
        try {
            SearchConnectionStatus status = SearchConnectionTester.safeTestConnection(
                    destination, "https://example.com/reverse-proxy");
            assertThat(status.success()).isFalse();
            assertThat(levels).isNotEmpty().containsOnly("DEBUG");
        } finally {
            Logger.unregisterListener(listener);
        }
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void safeTestConnection_rejectsNonRootEndpointsBeforeDestinationSpecificWork(
            ConfigState.SearchDestination destination) {
        SearchConnectionStatus status = SearchConnectionTester.safeTestConnection(
                destination, "https://example.com/reverse-proxy");

        assertThat(status.success()).isFalse();
        assertThat(status.productName()).isEqualTo(destination.displayName());
        assertThat(status.message()).isEqualTo("Base URL must identify the database root without a path.");
        assertThat(status.authenticationStatus()).isEqualTo("Not tested");
        assertThat(status.trustStatus()).isEqualTo("Not tested");
    }
}
