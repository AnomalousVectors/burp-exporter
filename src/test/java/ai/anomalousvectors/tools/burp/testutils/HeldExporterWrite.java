package ai.anomalousvectors.tools.burp.testutils;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.AtomicInteger;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;

/** Holds a selected loopback document acknowledgement while collecting subsequent statistics. */
public final class HeldExporterWrite implements AutoCloseable {
    private final HttpServer server;
    private final ExecutorService workers = Executors.newFixedThreadPool(2);
    private final CountDownLatch logReceived = new CountDownLatch(1);
    private final CountDownLatch release = new CountDownLatch(1);
    private final List<JsonNode> snapshots = new CopyOnWriteArrayList<>();
    private final List<List<String>> logBatches = new CopyOnWriteArrayList<>();
    private final AtomicReference<Exception> failure = new AtomicReference<>();
    private final boolean logSucceeds;
    private final boolean recoverLogOnRetry;
    private final String rejectionType;
    private final String heldEventType;
    private final AtomicInteger logRequests = new AtomicInteger();

    /**
     * Starts the bounded loopback fixture.
     * @param logSucceeds whether the held log receives an acknowledgement or item rejection
     * @throws IOException if the listener cannot be created
     */
    public HeldExporterWrite(boolean logSucceeds) throws IOException {
        this(logSucceeds, false);
    }

    /**
     * Starts a fixture that can acknowledge a retried log after its first rejection.
     * @param logSucceeds whether the initial log succeeds
     * @param recoverLogOnRetry whether subsequent log attempts succeed
     * @throws IOException if the listener cannot be created
     */
    public HeldExporterWrite(boolean logSucceeds, boolean recoverLogOnRetry) throws IOException {
        this(logSucceeds, recoverLogOnRetry, "exporter", "log", "fixture_rejection");
    }

    /**
     * Rejects a log with a permanent mapping error, optionally accepting later diagnostics.
     *
     * @param recover whether to accept requests after the first rejection
     * @return a loopback fixture owned by the caller
     * @throws IOException if the listener cannot be created
     */
    public static HeldExporterWrite mappingFailure(boolean recover) throws IOException {
        return new HeldExporterWrite(false, recover, "exporter", "log", "mapper_parsing_exception");
    }

    /**
     * Holds a selected document on a fixture index until its acknowledgement is released.
     * @param indexKey logical fixture index key
     * @param eventType event type to hold; empty matches documents without an event
     * @throws IOException if the listener cannot be created
     */
    public HeldExporterWrite(String indexKey, String eventType) throws IOException {
        this(true, false, indexKey, eventType, "fixture_rejection");
    }

    private HeldExporterWrite(boolean logSucceeds, boolean recoverLogOnRetry,
            String indexKey, String eventType, String rejectionType) throws IOException {
        this.logSucceeds = logSucceeds;
        this.recoverLogOnRetry = recoverLogOnRetry;
        this.rejectionType = rejectionType;
        this.heldEventType = eventType;
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(workers);
        server.createContext("/tool-burp-" + indexKey + "/_bulk", this::respond);
        server.start();
    }

    /** Returns the fixture's loopback database URL. */
    public String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    /**
     * Waits at most five seconds for the held log request.
     * @return whether the request arrived
     * @throws InterruptedException if the calling test is interrupted
     */
    public boolean awaitLog() throws InterruptedException {
        return logReceived.await(5L, TimeUnit.SECONDS);
    }

    /** Releases the held acknowledgement; repeated calls are harmless. */
    public void releaseLog() {
        release.countDown();
    }

    /** Returns an immutable snapshot of received statistics documents. */
    public List<JsonNode> snapshots() {
        return List.copyOf(snapshots);
    }

    /** Returns the log summaries grouped in observed request order. */
    public List<List<String>> logBatches() {
        return List.copyOf(logBatches);
    }

    /** Returns an asynchronous fixture failure, or null when no failure was observed. */
    public Exception failure() {
        return failure.get();
    }

    private void respond(HttpExchange exchange) {
        try {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            JsonMapper mapper = JsonMapper.builderWithJackson2Defaults().build();
            List<String> lines = body.lines().toList();
            JsonNode document = mapper.readTree(lines.get(1));
            boolean log = heldEventType.equals(document.path("event").path("type").asString());
            if (log) {
                List<String> summaries = new java.util.ArrayList<>();
                for (int i = 1; i < lines.size(); i += 2) {
                    summaries.add(mapper.readTree(lines.get(i)).path("event").path("summary").asString(""));
                }
                logBatches.add(List.copyOf(summaries));
                logReceived.countDown();
                if (!release.await(10L, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("Held log was not released");
                }
            } else {
                snapshots.add(document);
            }
            int logAttempt = log ? logRequests.incrementAndGet() : 0;
            int status = log && !logSucceeds && !(recoverLogOnRetry && logAttempt > 1) ? 400 : 201;
            String item = "{\"index\":{\"status\":" + status
                    + (status == 201 ? ",\"result\":\"created\""
                            : ",\"error\":{\"type\":\"" + rejectionType + "\"}")
                    + "}}";
            byte[] response = ("{\"items\":[" + String.join(",",
                    java.util.Collections.nCopies(lines.size() / 2, item)) + "]}").getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, response.length);
            try (var output = exchange.getResponseBody()) {
                output.write(response);
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            failure.compareAndSet(null, interrupted);
        } catch (IOException | RuntimeException exception) {
            failure.compareAndSet(null, exception);
        } finally {
            exchange.close();
        }
    }

    /** Releases held work and retires the listener and its test-owned workers. */
    @Override
    public void close() {
        releaseLog();
        server.stop(0);
        workers.shutdownNow();
    }
}
