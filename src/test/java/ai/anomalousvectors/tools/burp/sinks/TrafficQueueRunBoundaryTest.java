package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.InetSocketAddress;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.util.AbstractMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.provider.CsvSource;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.DiskSpaceGuard;
import ai.anomalousvectors.tools.burp.utils.ExportAdmissionController;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.BulkRateLimitBackoff;
import ai.anomalousvectors.tools.burp.utils.search.ChunkedBulkSender;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnector;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;

/** Exercises run ownership at real traffic-worker and producer admission boundaries. */
class TrafficQueueRunBoundaryTest {
    @TempDir
    Path directory;

    @BeforeEach
    @AfterEach
    void reset() {
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStarting(false);
        RuntimeConfig.setExportStopping(false);
        TrafficExportQueue.setDrainDisabledForTests(false);
        TrafficExportQueue.stopWorker();
        TrafficExportQueue.clearPendingWork();
        FileExportService.resetForTests();
        ExportAdmissionController.resetForTests();
        DiskSpaceGuard.resetForTests();
        ExportStats.resetForTests();
        BulkRateLimitBackoff.resetForStart();
        SearchConnector.closeAll();
    }

    @ParameterizedTest
    @CsvSource({"200, 201", "200, 400", "429, 429", "401, 401"})
    void delayedDatabaseOutcome_cannotAccountIntoRestartedRun(int httpStatus, int itemStatus) throws Exception {
        CountDownLatch sending = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/tool-burp-traffic/_bulk", exchange -> {
            try (exchange) {
                exchange.getRequestBody().readAllBytes();
                sending.countDown();
                await(release);
                byte[] reply = ("{\"items\":[{\"index\":{\"status\":" + itemStatus + "}}]}")
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(httpStatus, reply.length);
                exchange.getResponseBody().write(reply);
            }
        });
        try {
            server.start();
            configure("http://127.0.0.1:" + server.getAddress().getPort());
            assertThat(TrafficExportQueue.offerAccepted(document())).isTrue();
            Thread worker = worker();
            assertThat(sending.await(5, TimeUnit.SECONDS)).isTrue();
            restart();
            release.countDown();
            worker.join(5_000L);
            assertThat(worker.isAlive()).isFalse();
            assertThat(ExportStats.getSuccessCount("traffic")).isZero();
            assertThat(ExportStats.getFailureCount("traffic")).isZero();
            assertThat(ExportStats.getDatabaseLastSuccessAtMs()).isEqualTo(-1L);
            assertThat(ExportStats.getDatabaseConsecutiveFailures()).isZero();
            assertThat(ExportStats.getLastLiveBulkDurationMs("traffic")).isEqualTo(-1L);
            assertThat(BulkRateLimitBackoff.remainingCooldownMs()).isZero();
            assertThat(TrafficExportQueue.getActiveDrainBatches()).isZero();
        } finally {
            release.countDown();
            TrafficExportQueue.stopWorker(5_000L);
            server.stop(0);
        }
    }

    @Test
    void delayedFilesCompletion_cannotAccountIntoRestartedRun() throws Exception {
        configure("");
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        DiskSpaceGuard.setUsableSpaceOverride(path -> {
            if (Thread.currentThread().getName().equals("burp-exporter-traffic-export")) {
                writing.countDown();
                await(release);
            }
            return Long.MAX_VALUE;
        });
        try {
            assertThat(TrafficExportQueue.offerAccepted(document())).isTrue();
            Thread worker = worker();
            assertThat(writing.await(5, TimeUnit.SECONDS)).isTrue();
            restart();
            release.countDown();
            worker.join(5_000L);
            assertThat(worker.isAlive()).isFalse();
            assertThat(FileExportStats.getWrittenCount("traffic")).isZero();
            assertThat(FileExportStats.getExportedBytes("traffic")).isZero();
            assertThat(TrafficExportQueue.getActiveDrainBatches()).isZero();
        } finally {
            release.countDown();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void delayedMapPreparation_cannotRefillDiscardedRun(boolean spill) throws Exception {
        configure("");
        TrafficExportQueue.setDrainDisabledForTests(true);
        if (spill) ExportAdmissionController.setMemBudgetOverrideForTests(1L);
        CountDownLatch preparing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Map<String, Object> delayed = new AbstractMap<>() {
            @Override
            public Set<Entry<String, Object>> entrySet() {
                preparing.countDown();
                await(release);
                return document().entrySet();
            }
        };
        CompletableFuture<Boolean> admission = CompletableFuture.supplyAsync(() ->
                TrafficExportQueue.offerAccepted(delayed, TrafficRouteBucket.fromToolType("PROXY")));
        try {
            assertThat(preparing.await(5, TimeUnit.SECONDS)).isTrue();
            RuntimeConfig.setExportRunning(false);
            assertThat(TrafficExportQueue.clearPendingWork()).isTrue();
            RuntimeConfig.setExportRunning(true);
            release.countDown();
            assertThat(admission.get(5, TimeUnit.SECONDS)).isFalse();
            assertThat(TrafficExportQueue.getCurrentSize()).isZero();
            assertThat(TrafficExportQueue.getCurrentSpillSize()).isZero();
        } finally {
            release.countDown();
            admission.get(5, TimeUnit.SECONDS);
        }
    }

    @Test
    void chunkedEntryPoint_preservesInstalledStaleContextWithoutPolling() {
        configure("");
        var previous = RuntimeConfig.currentExportRunToken();
        restart();
        LinkedBlockingQueue<TrafficQueueEntry> queue = new LinkedBlockingQueue<>();
        queue.add(TrafficQueueEntry.from(document()));
        ChunkedBulkSender.Result result = ExportRunContext.call(previous, () -> ChunkedBulkSender.push(
                "http://127.0.0.1:1", "tool-burp-traffic", "traffic", queue, 1, 1_048_576L, 0L));
        assertThat(result.attemptedCount).isZero();
        assertThat(queue).hasSize(1);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void staleQueuePoll_cannotRemoveNextRunsEntry(boolean timed) {
        configure("");
        TrafficExportQueue.setDrainDisabledForTests(true);
        var previous = RuntimeConfig.currentExportRunToken();
        restart();
        assertThat(TrafficExportQueue.offerAccepted(document())).isTrue();
        LinkedBlockingQueue<?> queue = Reflect.getStatic(TrafficExportQueue.class, "queue", LinkedBlockingQueue.class);
        Object taken = ExportRunContext.call(previous, () -> timed
                ? Reflect.call(queue, "poll", 0L, TimeUnit.MILLISECONDS) : queue.poll());
        assertThat(taken).isNull();
        assertThat(queue).hasSize(1);
    }

    @Test
    void interruptedTimedPoll_preservesEntryAndSignalsInterruption() {
        configure("");
        TrafficExportQueue.setDrainDisabledForTests(true);
        assertThat(TrafficExportQueue.offerAccepted(document())).isTrue();
        LinkedBlockingQueue<?> queue = Reflect.getStatic(TrafficExportQueue.class, "queue", LinkedBlockingQueue.class);
        try {
            Thread.currentThread().interrupt();
            assertThatThrownBy(() -> queue.poll(0L, TimeUnit.MILLISECONDS))
                    .isInstanceOf(InterruptedException.class);
            assertThat(queue).hasSize(1);
        } finally {
            Thread.interrupted();
        }
    }

    @Test
    void staleSpillPoll_leavesNextRunsFileQueued() {
        var spill = new TrafficSpillFileQueue(directory, 10, 1_000_000L);
        try {
            assertThat(spill.offerDetailed(TrafficQueueEntry.from(document())))
                    .isEqualTo(TrafficSpillFileQueue.OfferResult.QUEUED);
            long bytes = spill.bytes();
            assertThat(spill.pollEntry(() -> false)).isNull();
            assertThat(spill.size()).isEqualTo(1);
            assertThat(spill.bytes()).isEqualTo(bytes);
            assertThat(spill.pollEntry(() -> true)).isNotNull();
        } finally {
            spill.clear();
        }
    }

    @Test
    void retiredWorker_handsQueuedNewRunWorkToFreshOwner() throws Exception {
        configure("");
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        DiskSpaceGuard.setUsableSpaceOverride(path -> {
            if (Thread.currentThread().getName().equals("burp-exporter-traffic-export")) {
                writing.countDown();
                await(release);
            }
            return Long.MAX_VALUE;
        });
        try {
            assertThat(TrafficExportQueue.offerAccepted(document())).isTrue();
            Thread previous = worker();
            assertThat(writing.await(5, TimeUnit.SECONDS)).isTrue();
            restart();
            assertThat(TrafficExportQueue.offerAccepted(document())).isTrue();
            release.countDown();
            previous.join(5_000L);
            assertThat(previous.isAlive()).isFalse();
            assertThat(TrafficExportQueue.awaitIdle(5_000L)).isTrue();
            assertThat(FileExportStats.getWrittenCount("traffic")).isEqualTo(1L);
            assertThat(TrafficExportQueue.getCurrentSize()).isZero();
        } finally {
            release.countDown();
        }
    }

    @Test
    void latePartialFileFailure_rollsBackWithoutRetryingOrChangingNewRunError() throws Exception {
        configure("");
        var token = RuntimeConfig.currentExportRunToken();
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        var sink = new BulkNdjsonFileSink(directory, "tool-burp-traffic", "traffic", (path, bytes) -> {
            Files.write(path, new byte[] {bytes[0]}, StandardOpenOption.APPEND);
            writing.countDown();
            await(release);
            throw new IOException("Retired write failure");
        });
        var prepared = ExportDocumentIdentity.prepare("tool-burp-traffic", "traffic", document());
        var completion = CompletableFuture.supplyAsync(() -> ExportRunContext.call(token,
                () -> sink.appendDocument(prepared)));
        try {
            assertThat(writing.await(5, TimeUnit.SECONDS)).isTrue();
            restart();
            FileExportStats.recordLastError("traffic", "current-run-error");
            release.countDown();
            assertThat(completion.get(5, TimeUnit.SECONDS)).isZero();
            assertThat(Files.size(directory.resolve("tool-burp-traffic.ndjson"))).isZero();
            assertThat(FileExportStats.getRetryAttemptCount("traffic")).isZero();
            assertThat(FileExportStats.getLastError("traffic")).isEqualTo("current-run-error");
        } finally {
            release.countDown();
            completion.get(5, TimeUnit.SECONDS);
        }
    }

    private void configure(String databaseUrl) {
        boolean database = !databaseUrl.isBlank();
        RuntimeConfig.updateState(new ConfigState.State(
                List.of("traffic"), "all", List.of(),
                new ConfigState.Sinks(!database, directory.toString(), false, !database,
                        database, databaseUrl, "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy"),
                ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
        RuntimeConfig.setExportRunning(true);
    }

    private static void restart() {
        RuntimeConfig.setExportRunning(false);
        ExportStats.resetForRun();
        RuntimeConfig.setExportRunning(true);
    }

    private static Thread worker() {
        return Reflect.getStatic(TrafficExportQueue.class, "drainWorker", Thread.class);
    }

    private static Map<String, Object> document() {
        return Map.of("burp", Map.of("reporting_tool", "Proxy"),
                "request", Map.of("url", "https://example.test/run-boundary"));
    }

    private static void await(CountDownLatch latch) {
        try {
            if (!latch.await(10, TimeUnit.SECONDS)) throw new IllegalStateException("Fixture release timed out");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Fixture interrupted", e);
        }
    }
}
