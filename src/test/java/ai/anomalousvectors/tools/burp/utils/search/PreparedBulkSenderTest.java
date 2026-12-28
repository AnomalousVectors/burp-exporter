package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.export.BulkOutcomeBreakdown;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;

class PreparedBulkSenderTest {

    @Test
    void push_emptyDocuments_returnsZero() {
        SearchClientWrapper.BulkResult result =
                PreparedBulkSender.push("https://opensearch.url:9200", "idx", List.of());

        assertThat(result.successCount()).isZero();
        assertThat(result.failedItems).isEmpty();
    }

    @Test
    void parseBulkResponse_delegatesToSharedParser() {
        String body = "{\"items\":[{\"index\":{\"status\":201}},{\"index\":{\"status\":201}}]}";

        SearchClientWrapper.BulkResult result =
                PreparedBulkSender.parseBulkResponse(body, 2, "traffic-idx");

        assertThat(result.successCount()).isEqualTo(2);
        assertThat(result.failedItems).isEmpty();
    }

    @Test
    void parseBulkResponse_blankBody_countsAllAttemptedAsFailed() {
        SearchClientWrapper.BulkResult result =
                PreparedBulkSender.parseBulkResponse("  ", 3, "traffic-idx");

        assertThat(result.successCount()).isZero();
        assertThat(result.breakdown().failed()).isEqualTo(3);
        assertThat(result.failedItems).extracting(item -> Objects.requireNonNull(item).index())
                .containsExactly(0, 1, 2);
    }

    @Test
    void parseBulkResponse_malformedBody_countsAllAttemptedAsFailed() {
        SearchClientWrapper.BulkResult result =
                PreparedBulkSender.parseBulkResponse("not-json", 2, "traffic-idx");

        assertThat(result.successCount()).isZero();
        assertThat(result.breakdown().failed()).isEqualTo(2);
        assertThat(result.failedItems).extracting(item -> Objects.requireNonNull(item).index())
                .containsExactly(0, 1);
    }

    @Test
    void parseBulkResponse_incompleteItems_marksOmittedAttemptsFailed() {
        String body = "{\"items\":[{\"index\":{\"status\":201}}]}";

        SearchClientWrapper.BulkResult result =
                PreparedBulkSender.parseBulkResponse(body, 2, "traffic-idx");

        assertThat(result.successCount()).isEqualTo(1);
        assertThat(result.breakdown().failed()).isEqualTo(1);
        assertThat(result.failedItems).singleElement().satisfies(item -> {
            assertThat(item.index()).isEqualTo(1);
            assertThat(item.type()).isEqualTo("bulk_response_incomplete");
        });
    }

    @ParameterizedTest
    @CsvSource({"201, 201", "201, 400", "400, 201"})
    void parseBulkResponse_excessItems_retriesExactBatchWithoutTrustingItemPositions(
            int firstStatus, int extraStatus) {
        String body = """
                {"items":[
                  {"index":{"status":%d,"error":{"type":"mapper_parsing_exception"}}},
                  {"index":{"status":201}},
                  {"index":{"status":%d,"error":{"type":"mapper_parsing_exception"}}}
                ]}
                """.formatted(firstStatus, extraStatus);
        List<PreparedExportDocument> documents = List.of(
                ExportDocumentIdentity.prepare("traffic-idx", "traffic", Map.of("message", "first")),
                ExportDocumentIdentity.prepare("traffic-idx", "traffic", Map.of("message", "second")));
        ExportStats.resetForTests();
        try {
            SearchClientWrapper.BulkResult result =
                    PreparedBulkSender.parseBulkResponse(body, documents.size(), "traffic-idx");

            assertThat(result.successCount()).isZero();
            assertThat(result.breakdown().failed()).isEqualTo(2);
            assertThat(result.maxSuccessfulRequestBytes()).isZero();
            assertThat(result.failedItems).extracting(item -> Objects.requireNonNull(item).index())
                    .containsExactly(0, 1);
            assertThat(result.failedItems).allSatisfy(item -> {
                assertThat(item.type()).isEqualTo("bulk_response_item_count_mismatch");
                assertThat(item.reason()).contains("expected=2", "received=3");
            });
            List<PreparedExportDocument> retry = IndexingRetryCoordinator.filterTransientFailures(
                    documents, result.failedItems, result.successCount(), "traffic-idx", "traffic");
            assertThat(retry).hasSize(2);
            assertThat(retry.get(0)).isSameAs(documents.get(0));
            assertThat(retry.get(1)).isSameAs(documents.get(1));
            assertThat(ExportStats.getTotalPermanentDrops()).isZero();
        } finally {
            ExportStats.resetForTests();
        }
    }

    @Test
    void ambiguousPartialBulkResult_normalizesToWholeBatchTransientFailure() {
        SearchClientWrapper.BulkResult result = new SearchClientWrapper.BulkResult(
                BulkOutcomeBreakdown.classified(1, 3),
                List.of(new SearchClientWrapper.FailedItem(
                        1, "es_rejected_execution_exception", "queue full")),
                800_000L);

        assertThat(result.successCount()).isZero();
        assertThat(result.breakdown().failed()).isEqualTo(3);
        assertThat(result.maxSuccessfulRequestBytes()).isZero();
        assertThat(result.failedItems)
                .extracting(item -> Objects.requireNonNull(item).index())
                .containsExactly(0, 1, 2);
        assertThat(result.failedItems)
                .allSatisfy(item -> assertThat(item.type())
                        .isEqualTo("ambiguous_partial_bulk_result"));
    }

    @Test
    void bulkResult_success_retainsActualMaximumRequestBytes() {
        SearchClientWrapper.BulkResult result = new SearchClientWrapper.BulkResult(
                BulkOutcomeBreakdown.classified(2, 0), List.of(), 700_000L);

        assertThat(result.successCount()).isEqualTo(2);
        assertThat(result.maxSuccessfulRequestBytes()).isEqualTo(700_000L);
    }

    @Test
    void preparedDocument_hasBulkBytesForFastPath() throws Exception {
        Map<String, Object> doc = new LinkedHashMap<>();
        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("schema_version", "1");
        doc.put("meta", meta);

        PreparedExportDocument prepared = ExportDocumentIdentity.prepare("burp-exporter-test", "traffic", doc);

        assertThat(prepared.bulkNdjsonBytes()).isNotEmpty();
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void push_splitPartsRemapsFailuresToOriginalDocumentIndexes(boolean hardPressure) throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        AtomicInteger requestCount = new AtomicInteger();
        List<String> rejectedParts = new CopyOnWriteArrayList<>();
        List<Integer> requestItemCounts = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/tool-burp-settings/_bulk", exchange -> {
            int request = requestCount.incrementAndGet();
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            int itemCount = Math.toIntExact(body.lines().count() / 2L);
            requestItemCounts.add(itemCount);
            if (request == 2 && hardPressure) {
                rejectedParts.add(body);
                exchange.sendResponseHeaders(429, -1);
                exchange.close();
                return;
            }
            respondWithBulkItems(exchange, itemCount, request == 2 ? 0 : -1, request == 2 ? 1 : -1);
        });
        try {
            server.start();
            SearchConnector.closeAll();
            RuntimeConfig.updateState(new ConfigState.State(
                    List.of(ConfigKeys.SRC_SETTINGS),
                    ConfigKeys.SCOPE_ALL,
                    List.of(),
                    new ConfigState.Sinks(
                            false,
                            "",
                            false,
                            true,
                            true,
                            ConfigState.DEFAULT_FILE_TOTAL_CAP_GB,
                            true,
                            ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT,
                            true,
                            "http://127.0.0.1:" + server.getAddress().getPort(),
                            "",
                            "",
                            ConfigState.OPEN_SEARCH_TLS_VERIFY,
                            ConfigState.defaultOpenSearchOptions(),
                            ConfigState.SearchDestination.OPEN_SEARCH.configKey(),
                            "",
                            ConfigState.defaultOpenSearchAmazonOptions(),
                            "",
                            ConfigState.defaultElasticsearchOptions()),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS,
                    null));
            RuntimeConfig.setExportRunning(true);
            BulkRateLimitBackoff.resetForStart();
            List<PreparedExportDocument> documents = java.util.stream.IntStream.range(0, 4)
                    .mapToObj(index -> ExportDocumentIdentity.prepareStreaming(
                            "tool-burp-settings",
                            "settings",
                            Map.of("project", Map.of(
                                    "ordinal", index,
                                    "payload", "x".repeat(400_000))), null,
                            new ai.anomalousvectors.tools.burp.utils.export.SearchDocumentRevision(
                                    index == 3 ? "split-stream" : "stream-" + index, 1)))
                    .toList();
            long liveBudget = BulkByteBudget.currentMaxBytes();
            long firstTwoBytes =
                    documents.get(0).resolvedBulkBytes() + documents.get(1).resolvedBulkBytes();
            long firstThreeBytes = firstTwoBytes + documents.get(2).resolvedBulkBytes();
            assertThat(firstTwoBytes).isLessThanOrEqualTo(liveBudget);
            assertThat(firstThreeBytes).isGreaterThan(liveBudget);

            SearchClientWrapper.BulkResult result = PreparedBulkSender.push(
                    "http://127.0.0.1:" + server.getAddress().getPort(),
                    "tool-burp-settings",
                    documents);

            assertThat(requestCount.get()).isEqualTo(2);
            assertThat(requestItemCounts).containsExactly(2, 2);
            if (hardPressure) {
                assertThat(rejectedParts.getFirst()).contains("stream-2", "split-stream").doesNotContain("stream-0");
                assertThat(result.successCount()).isEqualTo(2);
                assertThat(result.failedItems).extracting(item -> item.index()).containsExactly(2, 3);
                assertThat(result.failedItems).allSatisfy(item -> assertThat(item.policy().hardPressure()).isTrue());
                assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.ADAPTIVE_MIN_BYTES);
                assertThat(BulkRateLimitBackoff.pressureStreak()).isEqualTo(1);
                return;
            }
            assertThat(result.successCount()).isEqualTo(3);
            assertThat(result.noopIndexes).containsExactly(3);
            assertThat(result.breakdown().exportedCount()).isEqualTo(2);
            assertThat(result.failedItems).singleElement().satisfies(item -> {
                assertThat(item.index()).isEqualTo(2);
                assertThat(item.type()).isEqualTo("mapper_parsing_exception");
            });
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previous);
            BulkRateLimitBackoff.resetForStart();
            SearchConnector.closeAll();
            server.stop(0);
        }
    }

    private static void respondWithBulkItems(
            HttpExchange exchange,
            int itemCount,
            int failedItemIndex, int noopIndex) throws IOException {
        StringBuilder body = new StringBuilder("{\"errors\":")
                .append(failedItemIndex >= 0)
                .append(",\"items\":[");
        for (int index = 0; index < itemCount; index++) {
            if (index > 0) {
                body.append(',');
            }
            if (index == failedItemIndex) {
                body.append("{\"index\":{\"status\":400,\"error\":{")
                        .append("\"type\":\"mapper_parsing_exception\",")
                        .append("\"reason\":\"test failure\"}}}");
            } else if (index == noopIndex) {
                body.append("{\"index\":{\"_id\":\"split-stream\",\"status\":409,\"error\":{")
                        .append("\"type\":\"version_conflict_engine_exception\",\"reason\":\"already present\"}}}");
            } else {
                body.append("{\"index\":{\"status\":201,\"result\":\"created\"}}");
            }
        }
        body.append("]}");
        byte[] response = body.toString().getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json");
        exchange.sendResponseHeaders(200, response.length);
        try (var responseBody = exchange.getResponseBody()) {
            responseBody.write(response);
        } finally {
            exchange.close();
        }
    }
}
