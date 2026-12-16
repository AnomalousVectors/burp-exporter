package ai.anomalousvectors.tools.burp.sinks;

import static ai.anomalousvectors.tools.burp.testutils.PartialFieldOpenSearchTestSupport.createIndex;
import static ai.anomalousvectors.tools.burp.testutils.PartialFieldOpenSearchTestSupport.deleteIndex;
import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.opensearch.client.opensearch.OpenSearchClient;
import org.opensearch.client.opensearch._types.FieldValue;
import org.opensearch.client.opensearch.core.CountRequest;
import org.opensearch.client.opensearch.core.CountResponse;
import org.opensearch.client.opensearch.core.SearchRequest;
import org.opensearch.client.opensearch.core.SearchResponse;
import org.opensearch.client.opensearch.indices.RefreshRequest;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

import ai.anomalousvectors.tools.burp.testutils.OpenSearchReachable;
import ai.anomalousvectors.tools.burp.testutils.OpenSearchTestConfig;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;
import ai.anomalousvectors.tools.burp.utils.IndexNaming;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnector;

/**
 * Integration test: final exporter stats snapshot indexes with {@code running:false} after Stop.
 */
@Tag("integration")
@ResourceLock("exporter-opensearch-index")
class ExporterIndexStatsReporterFinalPushIT {

    private final ConfigState.State previous = RuntimeConfig.getState();

    @AfterEach
    public void cleanup() {
        ExporterIndexStatsReporter.stop();
        FileExportService.resetForTests();
        RuntimeConfig.updateState(previous);
        RuntimeConfig.setExportRunning(false);
        ExportStats.resetForTests();
        deleteIndex("exporter");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void pushFinalSnapshotNow_writesCaptureTimeCountsAndAcknowledgesDelivery(boolean withFiles) throws Exception {
        Assumptions.assumeTrue(OpenSearchReachable.isReachable(), "OpenSearch dev cluster not reachable");
        deleteIndex("exporter");
        createIndex("exporter");
        ExportStats.resetForTests();
        FileExportService.resetForTests();
        Path output = TestPathSupport.createDirectory("final-snapshot-counts");
        OpenSearchTestConfig config = OpenSearchTestConfig.get();

        RuntimeConfig.updateState(new ConfigState.State(
                List.of(ConfigKeys.SRC_EXPORTER),
                ConfigKeys.SCOPE_ALL,
                List.of(),
                new ConfigState.Sinks(withFiles, output.toString(), true, false,
                        true, config.baseUrl(), config.username(), config.password(), false),
                ConfigState.DEFAULT_SETTINGS_SUB,
                ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                null));
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStarting(false);

        long misgate = 3;
        long wireReplaced = 2;
        long supplementalRejected = 1;
        for (int i = 0; i < misgate; i++) {
            ExportStats.recordBodyEnumerationMisgateSuspect();
        }
        for (int i = 0; i < wireReplaced; i++) {
            ExportStats.recordWireBodyParamsReplaced();
        }
        for (int i = 0; i < supplementalRejected; i++) {
            ExportStats.recordSupplementalRejectedNonForm();
        }
        ExportStats.recordBodyParamsSkipReason("wire_replaced");
        ExportStats.recordBodyParamsSkipReason("wire_replaced");
        ExportStats.recordBodyParamsSkipReason("misgate_binary");
        ExportStats.recordBodyParamsSkipReason("misgate_binary");
        ExportStats.recordBodyParamsSkipReason("misgate_binary");

        ExporterStatsPushOutcome outcome = ExporterIndexStatsReporter.pushFinalSnapshotNow();

        assertThat(outcome.succeeded()).isTrue();

        OpenSearchClient client = SearchConnector.getClient(
                config.baseUrl(), config.username(), config.password());
        String indexName = IndexNaming.indexNameForShortName("exporter");
        client.indices().refresh(RefreshRequest.of(r -> r.index(indexName)));

        CountRequest countRequest = CountRequest.of(c -> c
                .index(indexName)
                .query(q -> q.bool(b -> b
                        .must(m -> m.term(t -> t.field("event.type").value(FieldValue.of("stats_snapshot"))))
                        .must(m -> m.term(t -> t
                                .field(ExporterIndexStatsReporter.EXPORTER_FINAL_RUNNING_FIELD)
                                .value(FieldValue.of(false)))))));
        CountResponse count = client.count(countRequest);
        assertThat(count.count()).isEqualTo(1);
        assertThat(ExportStats.getExportedCount("exporter")).isEqualTo(count.count());
        assertThat(ExportStats.getTotalSuccessCount()).isEqualTo(count.count());

        SearchRequest searchRequest = SearchRequest.of(s -> s
                .index(indexName)
                .size(1)
                .query(q -> q.bool(b -> b
                        .must(m -> m.term(t -> t.field("event.type").value(FieldValue.of("stats_snapshot"))))
                        .must(m -> m.term(t -> t
                                .field(ExporterIndexStatsReporter.EXPORTER_FINAL_RUNNING_FIELD)
                                .value(FieldValue.of(false)))))));
        SearchResponse<JsonNode> search = client.search(searchRequest, JsonNode.class);
        assertThat(search.hits().hits()).isNotEmpty();

        JsonNode source = java.util.Objects.requireNonNull(
                search.hits().hits().getFirst().source(),
                "indexed exporter stats document");
        assertThat(source.path("event").path("data").path("export").path("running").asBoolean()).isFalse();
        assertThat(source.path("event").path("data").path("indexes")
                .path("exporter").path("exported").asLong()).isZero();
        assertThat(source.path("event").path("data").path("indexes")
                .path("exporter").path("count").asLong()).isZero();
        assertThat(source.path("event").path("data").path("export").path("count_basis").asString())
                .isEqualTo("before_snapshot_delivery");
        assertThat(source.path("event").path("data").path("indexes")
                .path("exporter").has("file_written")).isFalse();
        assertThat(FileExportStats.getWrittenCount("exporter")).isEqualTo(withFiles ? 1L : 0L);
        if (withFiles) {
            List<String> lines = Files.readAllLines(output.resolve(indexName + ".jsonl"));
            assertThat(lines).hasSize(1);
            JsonNode fileSource = JsonMapper.builderWithJackson2Defaults().build().readTree(lines.getFirst());
            assertThat(fileSource.path("event").path("data")).isEqualTo(source.path("event").path("data"));
        }
        JsonNode stats = source.path("event").path("data").path("stats");
        assertThat(source.path("event").path("data").path("traffic")
                .has("proxy_correlation")).isFalse();
        assertThat(stats.path("docs_body_enumeration_misgate_suspect_total").asLong()).isEqualTo(misgate);
        assertThat(stats.path("docs_wire_body_params_replaced_total").asLong()).isEqualTo(wireReplaced);
        assertThat(stats.path("docs_supplemental_rejected_non_form_total").asLong())
                .isEqualTo(supplementalRejected);
        assertThat(stats.path("body_params_skip_reason_counts").path("wire_replaced").asLong()).isEqualTo(2);
        assertThat(stats.path("body_params_skip_reason_counts").path("misgate_binary").asLong()).isEqualTo(3);
    }
}
