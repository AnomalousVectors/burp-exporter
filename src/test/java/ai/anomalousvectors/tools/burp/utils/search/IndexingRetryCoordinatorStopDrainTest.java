package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.LockSupport;

import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.TrafficRouteBucket;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.SearchDocumentRevision;

/**
 * Unit coverage for Stop-time retry drain helpers that do not require a live search cluster.
 */
class IndexingRetryCoordinatorStopDrainTest {

    private final List<LoggedEvent> events = new CopyOnWriteArrayList<>();
    private final Logger.LogListener listener = (level, message) -> events.add(new LoggedEvent(level, message));

    @BeforeEach
    void setUp() {
        Logger.resetState();
        Logger.registerListener(listener);
        IndexingRetryCoordinator.getInstance().clearPendingWork();
        IndexingRetryCoordinator.getInstance().stopDrainThread();
        ExportStats.resetForTests();
        BulkRateLimitBackoff.clear();
        RuntimeConfig.setExportStopping(false);
        RuntimeConfig.setExportRunning(false);
    }

    @AfterEach
    void tearDown() {
        Logger.unregisterListener(listener);
        Logger.resetState();
        IndexingRetryCoordinator.getInstance().clearPendingWork();
        IndexingRetryCoordinator.getInstance().stopDrainThread();
        ExportStats.resetForTests();
        BulkRateLimitBackoff.clear();
        RuntimeConfig.setExportStopping(false);
        RuntimeConfig.setExportRunning(false);
        events.clear();
    }

    @Test
    void drainPendingRetriesDuringShutdown_emptyQueue_isNoOp() {
        IndexingRetryCoordinator.StopDrainResult result =
                IndexingRetryCoordinator.getInstance().drainPendingRetriesDuringShutdown(5_000);
        assertThat(result.attempted()).isZero();
        assertThat(result.recovered()).isZero();
        assertThat(result.remaining()).isZero();
    }

    @Test
    void recordTrafficRouteRecoveries_attributesOnlySuccessfulRetryItems() {
        PreparedExportDocument proxyHistory = trafficDocument("Proxy History");
        PreparedExportDocument repeater = trafficDocument("Repeater");

        IndexingRetryCoordinator.RouteRecoveryAttribution attributed =
                IndexingRetryCoordinator.recordTrafficRouteRecoveries(
                        List.of(proxyHistory, repeater),
                        List.of(new SearchClientWrapper.FailedItem(1, "es_rejected_execution_exception", "busy")),
                        1);

        assertThat(attributed.attributed()).isEqualTo(1);
        assertThat(attributed.routeSummary()).contains("Proxy existing (HTTP)=1");
        assertThat(ExportStats.getTrafficSourceRecoveryCount("proxy_history_snapshot")).isEqualTo(1);
        assertThat(ExportStats.getTrafficSourceSuccessCount("proxy_history_snapshot")).isEqualTo(1);
        assertThat(ExportStats.getTrafficToolTypeRecoveryCount("REPEATER")).isZero();
        assertThat(ExportStats.getTrafficToolTypeSuccessCount("REPEATER")).isZero();
        assertThat(TrafficRouteBucket.resolveOpenSearchSourceSuccess("PROXY_HISTORY")).isEqualTo(1);
    }

    @Test
    void supersededRetryResolvesRecoveryWithoutAddingExportedRouteWrite() {
        var result = new SearchClientWrapper.BulkResult(
                new ai.anomalousvectors.tools.burp.utils.export.BulkOutcomeBreakdown(1, 0, 1, 0),
                List.of(), 0L, List.of(0));
        ai.anomalousvectors.tools.burp.testutils.Reflect.callStatic(IndexingRetryCoordinator.class,
                "recordRetryRecovery", "traffic",
                List.of(trafficDocument("Proxy History"), trafficDocument("Repeater")), result);
        assertThat(ExportStats.getTrafficSourceRecoveryCount("proxy_history_snapshot")).isEqualTo(1);
        assertThat(ExportStats.getTrafficSourceSuccessCount("proxy_history_snapshot")).isZero();
        assertThat(ExportStats.getTrafficToolTypeRecoveryCount("REPEATER")).isEqualTo(1);
        assertThat(ExportStats.getTrafficToolTypeSuccessCount("REPEATER")).isEqualTo(1);
    }

    @Test
    void filterTransientFailures_circuitBreaking_setsSharedCapacityCooldown() {
        PreparedExportDocument doc = trafficDocument("Proxy History");
        List<PreparedExportDocument> retry = IndexingRetryCoordinator.filterTransientFailures(
                List.of(doc),
                List.of(new SearchClientWrapper.FailedItem(
                        0,
                        "circuit_breaking_exception",
                        "rejected execution of primary operation [throttled]")),
                0,
                "tool-burp-traffic",
                "traffic");

        assertThat(retry).hasSize(1);
        assertThat(BulkRateLimitBackoff.isCoolingDown()).isFalse();
        assertThat(BulkRateLimitBackoff.isCoolingDown("tool-burp-traffic")).isTrue();
        assertThat(ExportStats.getCapacityPressureEvents()).isEqualTo(1L);
        assertThat(ExportStats.getPermanentDrops("traffic")).isZero();
    }

    @Test
    void warnIfOutstandingFailuresRemain_logsPerIndexBreakdown() throws Exception {
        ExportStats.recordFailure("traffic", 4);
        ExportStats.recordRetryRecovery("traffic", 1);
        ExportStats.recordFailure("sitemap", 2);

        IndexingRetryCoordinator.warnIfOutstandingFailuresRemain();
        javax.swing.SwingUtilities.invokeAndWait(() -> { });

        boolean found = false;
        for (LoggedEvent event : events) {
            String message = event.message();
            if (message != null
                    && message.contains("Stop finished with 5 outstanding exported failure(s)")
                    && message.contains("traffic=3")
                    && message.contains("sitemap=2")) {
                found = true;
                break;
            }
        }
        assertThat(found).isTrue();
    }

    @Test
    void clearPendingWork_countsDiscardedAsPermanentDrops() throws Exception {
        RuntimeConfig.updateState(new ConfigState.State(
                List.of("sitemap"),
                "all",
                List.of(),
                new ConfigState.Sinks(false, null, true, "https://opensearch.url:9200", null, null, false),
                ConfigState.DEFAULT_SETTINGS_SUB,
                ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_SNAPSHOT_OPTIONS,
                null));
        RuntimeConfig.setExportRunning(true);
        RuntimeConfig.setExportStopping(true);
        RuntimeConfig.setExportRunning(false);

        PreparedExportDocument doc = new PreparedExportDocument(
                "sitemap-operation",
                "tool-burp-sitemap",
                "sitemap",
                Map.of("k", "v"),
                32L,
                new byte[] { '{' });
        int queued = IndexingRetryCoordinator.getInstance().enqueueFailedPreparedDocuments(
                "tool-burp-sitemap",
                "sitemap",
                List.of(doc, doc, doc),
                List.of(),
                0);
        assertThat(queued).isEqualTo(3);

        ExportStats.recordFailure("sitemap", 3);
        IndexingRetryCoordinator.getInstance().clearPendingWork();
        javax.swing.SwingUtilities.invokeAndWait(() -> { });

        assertThat(ExportStats.getPermanentDrops("sitemap")).isEqualTo(3);
        assertThat(ExportStats.getOutstandingFailureCount("sitemap")).isEqualTo(0);
        assertThat(events.stream().anyMatch(e ->
                e.message() != null
                        && e.message().contains("Discarded 3 queued retry document(s) on Stop")
                        && e.message().contains("Permanent Drops")
                        && e.message().contains("sitemap=3"))).isTrue();
    }

    @Test
    void clearPendingWork_attributesTrafficPermanentDropsByRoute() throws Exception {
        RuntimeConfig.updateState(new ConfigState.State(
                List.of("traffic"),
                "all",
                List.of(),
                new ConfigState.Sinks(false, null, true, "https://opensearch.url:9200", null, null, false),
                ConfigState.DEFAULT_SETTINGS_SUB,
                ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_SNAPSHOT_OPTIONS,
                null));
        RuntimeConfig.setExportRunning(true);
        RuntimeConfig.setExportStopping(true);
        RuntimeConfig.setExportRunning(false);

        int queued = IndexingRetryCoordinator.getInstance().enqueueFailedPreparedDocuments(
                "tool-burp-traffic",
                "traffic",
                List.of(
                        trafficDocument("Proxy History"),
                        trafficDocument("Proxy History"),
                        trafficDocument("Repeater")),
                List.of(),
                0);
        assertThat(queued).isEqualTo(3);
        assertThat(ExportStats.getTrafficDisplaySourceQueueSize("PROXY_HISTORY")).isEqualTo(2);
        assertThat(ExportStats.getTrafficDisplaySourceQueueSize("REPEATER")).isEqualTo(1);

        IndexingRetryCoordinator.getInstance().clearPendingWork();
        javax.swing.SwingUtilities.invokeAndWait(() -> { });

        assertThat(ExportStats.getPermanentDrops("traffic")).isEqualTo(3);
        assertThat(ExportStats.getTrafficSourcePermanentDrops("proxy_history_snapshot")).isEqualTo(2);
        assertThat(ExportStats.getTrafficToolTypePermanentDrops("REPEATER")).isEqualTo(1);
        assertThat(ExportStats.getTrafficDisplaySourceQueueSize("PROXY_HISTORY")).isZero();
        assertThat(ExportStats.getTrafficDisplaySourceQueueSize("REPEATER")).isZero();
    }

    @Test
    void stopRecoversRetryWaitingForRequestSlotAndStillDrainsAnotherIndex() throws Exception {
        var previous = RuntimeConfig.getState();
        var coordinator = new IndexingRetryCoordinator();
        var waiting = new CountDownLatch(1);
        var governor = OfferedLoadGovernor.createForTests(System::nanoTime, new OfferedLoadGovernor.WaitStrategy() {
            @Override public void park(long nanos) { LockSupport.parkNanos(nanos); }

            @Override public void awaitSlot(Object monitor, long nanos) throws InterruptedException {
                waiting.countDown();
                // The join interrupts this wait only after Stop has invalidated the token.
                OfferedLoadGovernor.WaitStrategy.super.awaitSlot(monitor, TimeUnit.SECONDS.toNanos(15));
            }
        }, RuntimeConfig::isExportStopping, () -> 0L);
        var requests = new CopyOnWriteArrayList<String>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try (exchange) {
                requests.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                byte[] body = "{\"errors\":false,\"items\":[{\"index\":{\"status\":201,\"result\":\"created\"}}]}"
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        });
        try {
            server.start();
            RuntimeConfig.updateState(new ConfigState.State(List.of("traffic", "sitemap"), "all", List.of(),
                    new ConfigState.Sinks(false, "", true,
                            "http://127.0.0.1:" + server.getAddress().getPort(), "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy"),
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null));
            RuntimeConfig.setExportRunning(true);
            OfferedLoadGovernor.setSharedForTests(governor);
            var traffic = ExportDocumentIdentity.prepareWithTrafficRoute(
                    "tool-burp-traffic", "traffic", Map.of(), "PROXY");
            var sitemap = ExportDocumentIdentity.prepare("tool-burp-sitemap", "sitemap", Map.of());
            ExportStats.recordFailure("traffic", 1);
            ExportStats.recordFailure("sitemap", 1);
            var occupied = governor.acquirePermit(1);
            try (occupied) {
                assertThat(coordinator.enqueueFailedPreparedDocuments(
                        traffic.indexName(), "traffic", List.of(traffic), List.of(), 0)).isOne();
                assertThat(waiting.await(10, TimeUnit.SECONDS)).isTrue();
                assertThat(coordinator.enqueueFailedPreparedDocuments(
                        sitemap.indexName(), "sitemap", List.of(sitemap), List.of(), 0)).isOne();
                RuntimeConfig.setExportStopping(true);
                RuntimeConfig.setExportRunning(false);
                assertThat(coordinator.stopDrainThread(2_000)).isTrue();
                assertThat(requests).isEmpty();
                assertThat(coordinator.getTotalQueueSize()).isEqualTo(2);
            }
            assertThat(coordinator.drainPendingRetriesDuringShutdown(3_000))
                    .isEqualTo(new IndexingRetryCoordinator.StopDrainResult(2, 2, 0));
            assertThat(requests).containsExactlyInAnyOrder(
                    new String(traffic.bulkNdjsonBytes(), StandardCharsets.UTF_8),
                    new String(sitemap.bulkNdjsonBytes(), StandardCharsets.UTF_8));
            coordinator.clearPendingWork();
            for (String key : List.of("traffic", "sitemap")) {
                assertThat(ExportStats.getRecoveredFailureCount(key)).isOne();
                assertThat(ExportStats.getPermanentDrops(key)).isZero();
                assertThat(ExportStats.getRetryQueueDrops(key)).isZero();
            }
        } finally {
            coordinator.stopDrainThread(2_000);
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            coordinator.clearPendingWork();
            OfferedLoadGovernor.restoreProductionForTests();
            SearchConnector.closeAll();
            server.stop(0);
            RuntimeConfig.setExportStopping(false);
            RuntimeConfig.updateState(previous);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void realRetryResponseLogsActualWritesNoopsAndAttemptedDenominator(boolean stop) throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        var coordinator = new IndexingRetryCoordinator();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/tool-burp-traffic/_bulk", exchange -> {
            try (exchange) {
                exchange.getRequestBody().readAllBytes();
                byte[] body = ("{\"errors\":true,\"items\":["
                        + "{\"index\":{\"_id\":\"log-stream\",\"status\":409,\"error\":{"
                        + "\"type\":\"version_conflict_engine_exception\"}}},"
                        + "{\"index\":{\"status\":201,\"result\":\"created\"}},"
                        + "{\"index\":{\"status\":400,\"error\":{\"type\":\"mapper_parsing_exception\"}}},"
                        + "{\"index\":{\"status\":503,\"error\":{\"type\":\"unavailable_shards_exception\"}}}]}")
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        });
        try {
            server.start();
            RuntimeConfig.updateState(new ConfigState.State(List.of("traffic"), "all", List.of(),
                    new ConfigState.Sinks(false, "", true,
                            "http://127.0.0.1:" + server.getAddress().getPort(), "", "", false),
                    ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy"),
                    ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null));
            RuntimeConfig.setExportRunning(true);
            if (stop) {
                RuntimeConfig.setExportStopping(true);
                RuntimeConfig.setExportRunning(false);
            }
            var stream = ExportDocumentIdentity.prepareStreaming("tool-burp-traffic", "traffic",
                    Map.of(), "PROXY", new SearchDocumentRevision("log-stream", 1));
            var ordinary = ExportDocumentIdentity.prepareWithTrafficRoute(
                    "tool-burp-traffic", "traffic", Map.of(), "PROXY");
            ExportStats.recordFailure("traffic", 4);
            assertThat(coordinator.enqueueFailedPreparedDocuments("tool-burp-traffic", "traffic",
                    List.of(stream, ordinary, ordinary, ordinary), List.of(), 0)).isEqualTo(4);
            if (stop) {
                assertThat(coordinator.stopDrainThread(1_000)).isTrue();
                var result = coordinator.drainPendingRetriesDuringShutdown(300);
                assertThat(result).isEqualTo(new IndexingRetryCoordinator.StopDrainResult(4, 2, 1));
            } else {
                long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                while (ExportStats.getRecoveredFailureCount("traffic") < 2 && System.nanoTime() < until) {
                    Thread.sleep(10);
                }
                assertThat(ExportStats.getRecoveredFailureCount("traffic")).isEqualTo(2);
                assertThat(coordinator.stopDrainThread(1_000)).isTrue();
            }
            javax.swing.SwingUtilities.invokeAndWait(() -> { });
            assertThat(events).anySatisfy(event -> assertThat(event.message())
                    .contains("Recovered previously failed documents:", "successCount=2/4",
                            "exported=1", "noop=1", "stillQueued=1")
                    .doesNotContain("countedInExported=true"));
            assertThat(ExportStats.getExportedCount("traffic")).isEqualTo(1);
            assertThat(ExportStats.getNoopCount("traffic")).isEqualTo(1);
            assertThat(ExportStats.getPermanentDrops("traffic")).isEqualTo(1);
            assertThat(coordinator.getQueueSize("tool-burp-traffic")).isEqualTo(1);
        } finally {
            coordinator.stopDrainThread(1_000);
            RuntimeConfig.setExportStopping(true);
            RuntimeConfig.setExportRunning(false);
            coordinator.clearPendingWork();
            SearchConnector.closeAll();
            server.stop(0);
            RuntimeConfig.setExportStopping(false);
            RuntimeConfig.updateState(previous);
        }
    }

    private static PreparedExportDocument trafficDocument(String reportingTool) {
        return new PreparedExportDocument(
                "traffic-operation-" + reportingTool,
                "tool-burp-traffic",
                "traffic",
                Map.of("burp", Map.of("reporting_tool", reportingTool)),
                32L,
                new byte[] { '{' });
    }

    private record LoggedEvent(String level, String message) {
    }
}
