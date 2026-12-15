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
    private final AtomicReference<Exception> failure = new AtomicReference<>();
    private final boolean logSucceeds;
    private final boolean recoverLogOnRetry;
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
        this(logSucceeds, recoverLogOnRetry, "exporter", "log");
    }

    /**
     * Holds a selected document on a fixture index until its acknowledgement is released.
     * @param indexKey logical fixture index key
     * @param eventType event type to hold; empty matches documents without an event
     * @throws IOException if the listener cannot be created
     */
    public HeldExporterWrite(String indexKey, String eventType) throws IOException {
        this(true, false, indexKey, eventType);
    }

    private HeldExporterWrite(boolean logSucceeds, boolean recoverLogOnRetry,
            String indexKey, String eventType) throws IOException {
        this.logSucceeds = logSucceeds;
        this.recoverLogOnRetry = recoverLogOnRetry;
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

    /** Returns an asynchronous fixture failure, or null when no failure was observed. */
    public Exception failure() {
        return failure.get();
    }

    private void respond(HttpExchange exchange) {
        try {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            JsonNode document = JsonMapper.builderWithJackson2Defaults().build()
                    .readTree(body.lines().skip(1L).findFirst().orElseThrow());
            boolean log = heldEventType.equals(document.path("event").path("type").asString());
            if (log) {
                logReceived.countDown();
                if (!release.await(10L, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("Held log was not released");
                }
            } else {
                snapshots.add(document);
            }
            int logAttempt = log ? logRequests.incrementAndGet() : 0;
            int status = log && !logSucceeds && !(recoverLogOnRetry && logAttempt > 1) ? 400 : 201;
            byte[] response = ("{\"items\":[{\"index\":{\"status\":" + status
                    + (status == 201 ? ",\"result\":\"created\""
                            : ",\"error\":{\"type\":\"fixture_rejection\"}")
                    + "}}]}").getBytes(StandardCharsets.UTF_8);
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
