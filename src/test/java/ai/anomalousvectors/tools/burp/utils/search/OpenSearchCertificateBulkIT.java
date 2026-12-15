package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.opensearch.client.opensearch.indices.DeleteIndexRequest;
import org.opensearch.client.json.JsonData;
import org.opensearch.client.json.jackson3.JacksonJsonpMapper;

import ai.anomalousvectors.tools.burp.sinks.SearchSink;
import ai.anomalousvectors.tools.burp.sinks.TrafficQueueEntry;
import ai.anomalousvectors.tools.burp.testutils.OpenSearchClientCertificateSupport;
import ai.anomalousvectors.tools.burp.testutils.OpenSearchTestConfig;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;

/**
 * Verifies certificate-authenticated bulk export paths that bypass the classic HTTP client for mTLS.
 *
 * <p>Existing client PEM/key paths are supplied through {@code OPENSEARCH_CERT_PATH} and
 * {@code OPENSEARCH_CERT_KEY_PATH}. {@link OpenSearchClientCertificateSupport} validates them
 * without modifying credentials or the server. Unavailable external prerequisites skip these
 * tests with a reason; export and stored-document assertions remain failures.</p>
 */
@Tag("integration")
@ResourceLock("traffic-opensearch-index")
@ResourceLock("opensearch-client-cert")
class OpenSearchCertificateBulkIT {

    @Test
    void preparedBulkSender_indexesDocumentWithClientCertificate() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        String baseUrl = null;
        String indexName = null;
        SearchAuth auth = null;
        try {
            OpenSearchClientCertificateSupport.Paths certPaths = prepareCertificateAuth();
            baseUrl = OpenSearchTestConfig.get().baseUrl();
            indexName = RuntimeConfig.indexNameForKey("traffic");
            auth = SearchAuth.fromRuntime();

            List<SearchSink.IndexResult> indexResults =
                    SearchSink.createSelectedIndexes(baseUrl, List.of(ConfigKeys.SRC_TRAFFIC), auth, () -> true);
            assertIndexReady(indexResults, indexName);

            Map<String, Object> document = new LinkedHashMap<>();
            document.put("meta", Map.of("schema_version", "1"));
            document.put("burp", Map.of("reporting_tool", "CertificateBulkIT"));
            PreparedExportDocument prepared =
                    ExportDocumentIdentity.prepare(indexName, "traffic", document);

            SearchClientWrapper.BulkResult result =
                    PreparedBulkSender.push(baseUrl, indexName, List.of(prepared));

            assertThat(result.successCount())
                    .as("prepared bulk with client cert %s", certPaths.certificatePath())
                    .isEqualTo(1);
            assertThat(result.failedItems).isEmpty();
            assertStoredDocument(baseUrl, auth, prepared);
        } finally {
            try {
                deleteCertificateIndex(baseUrl, indexName, auth);
            } finally {
                RuntimeConfig.updateState(previousState);
                SecureCredentialStore.clearAll();
                SearchConnector.closeAll();
            }
        }
    }

    @Test
    void chunkedBulkSender_indexesDocumentWithClientCertificate() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        String baseUrl = null;
        String indexName = null;
        SearchAuth auth = null;
        try {
            OpenSearchClientCertificateSupport.Paths certPaths = prepareCertificateAuth();
            baseUrl = OpenSearchTestConfig.get().baseUrl();
            indexName = RuntimeConfig.indexNameForKey("traffic");
            auth = SearchAuth.fromRuntime();

            List<SearchSink.IndexResult> indexResults =
                    SearchSink.createSelectedIndexes(baseUrl, List.of(ConfigKeys.SRC_TRAFFIC), auth, () -> true);
            assertIndexReady(indexResults, indexName);
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.setExportStarting(false);
            RuntimeConfig.setExportRunning(true);

            LinkedBlockingQueue<TrafficQueueEntry> queue = new LinkedBlockingQueue<>();
            TrafficQueueEntry entry = TrafficQueueEntry.from(certificateTrafficDocument());
            assertThat(queue.offer(entry)).isTrue();

            ChunkedBulkSender.Result result =
                    ChunkedBulkSender.push(baseUrl, indexName, "traffic", queue, 10, 5L * 1024 * 1024, 10);

            assertThat(result.successCount)
                    .as("chunked bulk with client cert %s", certPaths.certificatePath())
                    .isEqualTo(1);
            assertThat(result.failedItems).isEmpty();
            assertStoredDocument(baseUrl, auth, entry.prepared());
        } finally {
            try {
                deleteCertificateIndex(baseUrl, indexName, auth);
            } finally {
                RuntimeConfig.setExportRunning(false);
                RuntimeConfig.setExportStarting(false);
                RuntimeConfig.setExportStopping(false);
                IndexingRetryCoordinator.getInstance().stopDrainThread();
                IndexingRetryCoordinator.getInstance().clearPendingWork();
                RuntimeConfig.updateState(previousState);
                SecureCredentialStore.clearAll();
                SearchConnector.closeAll();
            }
        }
    }

    private static void assertIndexReady(List<SearchSink.IndexResult> results, String indexName) {
        assertThat(results).hasSize(1).allSatisfy(result -> {
            assertThat(result.fullName()).isEqualTo(indexName);
            assertThat(result.status()).isIn(
                    SearchSink.IndexResult.Status.CREATED, SearchSink.IndexResult.Status.EXISTS);
            assertThat(result.error()).isNull();
        });
    }

    private static void assertStoredDocument(
            String baseUrl, SearchAuth auth, PreparedExportDocument expected) throws IOException {
        // A realtime ID lookup needs no refresh delay and cannot select another test's document.
        var stored = SearchConnector.getClient(baseUrl, auth).get(
                request -> request.index(expected.indexName()).id(expected.operationId()), JsonData.class);
        assertThat(stored.found()).isTrue();
        assertThat(stored.id()).isEqualTo(expected.operationId());
        var source = stored.source();
        if (source == null) {
            throw new AssertionError("Stored certificate-authenticated document has no source");
        }
        assertThat(source.toJson())
                .isEqualTo(JsonData.of(expected.document(), new JacksonJsonpMapper()).toJson());
    }

    private static void deleteCertificateIndex(
            String baseUrl, String indexName, SearchAuth auth) throws IOException {
        if (baseUrl == null || indexName == null || auth == null) {
            return;
        }
        SearchConnector.getClient(baseUrl, auth).indices().delete(
                new DeleteIndexRequest.Builder()
                        .index(indexName)
                        .allowNoIndices(true)
                        .ignoreUnavailable(true)
                        .build());
    }

    private static OpenSearchClientCertificateSupport.Paths prepareCertificateAuth() {
        Assumptions.assumeTrue(
                OpenSearchClientCertificateSupport.hasExplicitTestEnvironment(),
                "OpenSearch certificate test environment is not configured");
        SearchConnector.closeAll();
        OpenSearchClientCertificateSupport.Paths paths = OpenSearchClientCertificateSupport.ensureReady();
        SecureCredentialStore.clearAll();
        SecureCredentialStore.saveCertificateCredentials(
                paths.certificatePath().toString(),
                paths.privateKeyPath().toString(),
                "");
        RuntimeConfig.updateState(certificateState(
                OpenSearchTestConfig.get().baseUrl(),
                paths.certificatePath().toString(),
                paths.privateKeyPath().toString()));
        SearchConnector.closeAll();
        return paths;
    }

    private static Map<String, Object> certificateTrafficDocument() {
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("meta", Map.of("schema_version", "1"));
        document.put("burp", Map.of("reporting_tool", "Proxy"));
        return document;
    }

    private static ConfigState.State certificateState(String baseUrl, String certPath, String keyPath) {
        return new ConfigState.State(
                List.of(ConfigKeys.SRC_TRAFFIC),
                ConfigKeys.SCOPE_ALL,
                List.of(),
                new ConfigState.Sinks(
                        false,
                        "",
                        false,
                        false,
                        true,
                        ConfigState.DEFAULT_FILE_TOTAL_CAP_GB,
                        true,
                        ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT,
                        true,
                        baseUrl,
                        "",
                        "",
                        ConfigState.OPEN_SEARCH_TLS_INSECURE,
                        new ConfigState.OpenSearchOptions("Certificate", "", certPath, keyPath, "", "", "")),
                ConfigState.DEFAULT_SETTINGS_SUB,
                ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                null);
    }
}
