package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.LinkedBlockingQueue;

import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.IndexNaming;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;
import ai.anomalousvectors.tools.burp.utils.search.ChunkedBulkSender;

/** Verifies Files can progress without consuming database-pending memory or spill ownership. */
class TrafficQueueFilesProgressTest {
    @TempDir
    Path root;
    private final ConfigState.State previous = RuntimeConfig.getState();

    @AfterEach
    void clean() {
        RuntimeConfig.setExportRunning(false);
        TrafficExportQueue.stopWorker();
        TrafficExportQueue.clearPendingWork();
        IndexingRetryCoordinator.getInstance().clearPendingWork();
        FileExportService.resetForTests();
        RuntimeConfig.updateState(previous);
    }

    @Test
    void memoryFilesProgressLeavesDatabaseBacklogAndDoesNotAppendTwice() throws Exception {
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            configure();
            assertThat(TrafficExportQueue.offerForRun(document("memory"), RuntimeConfig.currentExportRunToken())).isTrue();
            long bytes = TrafficExportQueue.getCurrentBytesEstimate();
            TrafficExportQueue.emitPendingFiles(1, Long.MAX_VALUE);
            TrafficExportQueue.emitPendingFiles(1, Long.MAX_VALUE);
            assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
            assertThat(TrafficExportQueue.getCurrentBytesEstimate()).isEqualTo(bytes);
            assertLines(1);
        });
    }

    @Test
    void spillFilesReceiptSurvivesRefillAndRespillWithoutReleasingDatabaseBytes() throws Exception {
        configure();
        TrafficSpillFileQueue spill = new TrafficSpillFileQueue(root.resolve("spill"), 10, 1_048_576L);
        try {
            TrafficQueueEntry entry = TrafficQueueEntry.from(document("spill"));
            assertThat(spill.offerDetailed(entry)).isEqualTo(TrafficSpillFileQueue.OfferResult.QUEUED);
            long bytes = spill.bytes();
            assertThat(spill.emitPendingFiles(1, Long.MAX_VALUE, () -> true)).isEqualTo(1);
            assertThat(spill.size()).isEqualTo(1);
            assertThat(spill.bytes()).isEqualTo(bytes);
            TrafficQueueEntry refilled = spill.pollEntry();
            assertThat(refilled).isNotNull();
            assertThat(refilled.prepared().operationId()).isEqualTo(entry.prepared().operationId());
            TrafficQueueEntry.emitFiles(List.of(refilled));
            assertThat(spill.offerDetailed(refilled)).isEqualTo(TrafficSpillFileQueue.OfferResult.QUEUED);
            assertThat(spill.emitPendingFiles(1, Long.MAX_VALUE, () -> true)).isZero();
            TrafficQueueEntry.emitFiles(List.of(spill.pollEntry()));
            assertLines(1);
        } finally {
            assertThat(spill.clear().complete()).isTrue();
        }
    }

    @Test
    void actualAuthorizationPausedWorkerWritesFilesAndKeepsDatabaseEntry() throws Exception {
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            configure();
            AtomicBoolean paused = Reflect.get(IndexingRetryCoordinator.getInstance(),
                    "authorizationRecoveryPaused", AtomicBoolean.class);
            paused.set(true);
            try {
                TrafficExportQueue.setDrainDisabledForTests(false);
                assertThat(TrafficExportQueue.offerForRun(document("paused-worker"), RuntimeConfig.currentExportRunToken())).isTrue();
                Path jsonl = root.resolve(IndexNaming.indexNameForShortName("traffic") + ".jsonl");
                long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while ((!Files.exists(jsonl) || Files.size(jsonl) == 0) && System.nanoTime() < deadline) {
                    TimeUnit.MILLISECONDS.sleep(10);
                }
                TrafficExportQueue.stopWorker();
                assertLines(1);
                assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
                assertThat(IndexingRetryCoordinator.getInstance().getTotalQueueSize()).isZero();
            } finally {
                TrafficExportQueue.stopWorker();
                paused.set(false);
            }
        });
    }

    @Test
    void staleRunCannotEmitPendingFiles() throws Exception {
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            configure();
            var token = RuntimeConfig.currentExportRunToken();
            assertThat(TrafficExportQueue.offerForRun(document("stale"), RuntimeConfig.currentExportRunToken())).isTrue();
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.setExportRunning(true);
            ExportRunContext.run(token, () -> TrafficExportQueue.emitPendingFiles(1, Long.MAX_VALUE));
            assertThat(Files.exists(root.resolve(IndexNaming.indexNameForShortName("traffic") + ".jsonl"))).isFalse();
        });
    }

    @Test
    void resumedBulkDeliveryPreservesIdentityWithoutAppendingFilesAgain() throws Exception {
        AtomicReference<String> received = new AtomicReference<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try (exchange) {
                received.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                byte[] response = "{\"errors\":false,\"items\":[{\"index\":{\"status\":201}}]}"
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, response.length);
                exchange.getResponseBody().write(response);
            }
        });
        server.start();
        try {
            configure("http://127.0.0.1:" + server.getAddress().getPort());
            TrafficQueueEntry entry = TrafficQueueEntry.from(document("resume"));
            TrafficQueueEntry.emitFiles(List.of(entry));
            LinkedBlockingQueue<TrafficQueueEntry> pending = new LinkedBlockingQueue<>();
            pending.add(entry);
            var result = ChunkedBulkSender.push("http://127.0.0.1:" + server.getAddress().getPort(),
                    IndexNaming.indexNameForShortName("traffic"), "traffic", pending, 1, 1_048_576L, 100L);
            assertThat(result.isFullSuccess()).isTrue();
            assertThat(result.attemptedCount).isEqualTo(1);
            assertThat(pending).isEmpty();
            assertThat(received.get()).contains(entry.prepared().operationId(), "https://example.test/resume");
            assertLines(1);
        } finally {
            server.stop(0);
        }
    }

    private void configure() {
        configure("https://opensearch.url:9200");
    }

    private void configure(String baseUrl) {
        RuntimeConfig.updateState(new ConfigState.State(
                List.of("traffic"), "all", List.of(),
                new ConfigState.Sinks(true, root.toString(), true, true,
                        true, baseUrl, "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy"),
                ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
        RuntimeConfig.setExportRunning(true);
    }

    private void assertLines(int count) throws Exception {
        String index = IndexNaming.indexNameForShortName("traffic");
        assertThat(Files.readAllLines(root.resolve(index + ".jsonl"))).hasSize(count);
        assertThat(Files.readAllLines(root.resolve(index + ".ndjson"))).hasSize(count * 2);
    }

    private static Map<String, Object> document(String path) {
        return Map.of("burp", Map.of("reporting_tool", "Proxy"),
                "request", Map.of("url", "https://example.test/" + path));
    }
}
