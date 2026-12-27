package ai.anomalousvectors.tools.burp.sinks;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import ai.anomalousvectors.tools.burp.utils.ExportAdmissionController;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.Workers;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.search.LogDelivery;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;

/**
 * Forwards selected exporter log events to the Exporter index.
 *
 * <p>Registers as a {@link Logger.LogListener}; each log event is queued and pushed asynchronously
 * by a single worker thread. Events are forwarded only when export is ready, the
 * {@code exporter} source is enabled, the corresponding exporter log level is selected, and at
 * least one sink is active. While Soft Outage or hard cooldown is active, enqueue and drain
 * pause so log writes do not compete with payload recovery. The worker groups already
 * queued events from the same run without waiting to fill a batch. Each event retains its
 * own document, timestamp, producer thread and operation ID.</p>
 *
 * <p>Queued entries retain their originating run token. Late entries are discarded rather than
 * being rebound to a later run's destinations or accounting. Each sink can receive the first
 * diagnostic about its log write. Further recursive reports go only to eligible other sinks.
 * If the queue is full while healthy, the newest event is rejected (no
 * drop-oldest churn during capacity pressure).</p>
 */
public final class ExporterIndexLogForwarder implements Logger.BufferedLogListener {

    private static final String SCHEMA_VERSION = "1";
    private static final String EVENT_TYPE = "log";
    private static final int QUEUE_CAPACITY = 1000;
    private static final int BATCH_LIMIT = 32;
    private static final int BATCH_TEXT_LIMIT = 32 * 1024;

    private record PendingLog(ExportRunToken token, Map<String, Object> document,
            int characters, LogDelivery delivery, CountDownLatch barrier) { }

    private final BlockingQueue<PendingLog> queue = new ArrayBlockingQueue<>(QUEUE_CAPACITY);
    private final ExecutorService worker = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "burp-exporter-log-forwarder");
        t.setDaemon(true);
        return t;
    });

    /**
     * Starts the background worker that drains queued exporter log documents.
     *
     * <p>Safe to construct during extension startup. The worker is daemon-backed and remains idle
     * until runtime export state allows queued events to be emitted.</p>
     */
    public ExporterIndexLogForwarder() {
        worker.submit(this::drainLoop);
    }

    /**
     * Stops the background drain worker and clears any queued log documents.
     *
     * <p>Safe to call multiple times. Used during extension unload so hot reload does
     * not leave a stale forwarder thread behind. Delegates termination to {@link Workers}
     * so shutdown semantics match every other extension-owned worker.</p>
     */
    public void stop() {
        queue.clear();
        Workers.awaitExecutorShutdown(worker, Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS);
    }

    /**
     * Queues one exporter log event when the current runtime configuration allows export.
     *
     * <p>Safe to call from any thread. Returns immediately when export is not ready, the
     * {@code exporter} source is disabled, the current level is not selected, or no sink is
     * enabled.</p>
     */
    @Override
    public void onLog(String level, String message) {
        ExportRunToken token = ExportRunContext.captureToken();
        if (!RuntimeConfig.isExportRunActive(token)) return;
        if (!RuntimeConfig.isExportReady()) {
            return;
        }
        if (!RuntimeConfig.isDataSourceEnabled(ai.anomalousvectors.tools.burp.utils.config.ConfigKeys.SRC_EXPORTER)) {
            return;
        }
        if (!RuntimeConfig.isExporterLogLevelEnabled(normalizeLevel(level))) {
            return;
        }
        LogDelivery delivery = LogDelivery.capture();
        if (!delivery.hasDestination()) {
            return;
        }
        // High-volume Amazon bulk lifecycle TRACE/INFO must never become exporter documents; that
        // creates a feedback loop (log → exporter bulk → more lifecycle TRACE → more exporter docs).
        // Periodic exporter-stats operator lines are also excluded: they describe the stats push
        // itself and would otherwise create extra exporter documents beside each snapshot.
        if (isBulkLifecycleNoise(message) || isExporterStatsOperatorNoise(message)) {
            return;
        }
        if (ExportAdmissionController.shouldPauseExporterNonFinal()) {
            return;
        }
        Map<String, Object> doc = new LinkedHashMap<>();
        Map<String, Object> event = new LinkedHashMap<>();
        event.put("level", level != null ? level : "INFO");
        event.put("source", "burp-exporter");
        event.put("thread", Thread.currentThread().getName());
        event.put("type", EVENT_TYPE);
        event.put("summary", message != null ? message : "");
        doc.put("event", event);
        doc.put("meta", ExportMetaFields.meta(SCHEMA_VERSION));

        // Reject newest when full — avoid drop-oldest churn under pressure.
        queue.offer(new PendingLog(token, doc, message == null ? 0 : message.length(), delivery, null));
    }

    /**
     * Waits on the Stop worker for the current FIFO prefix, including an in-flight write.
     *
     * <p>The marker shares the queue limit. Later events cannot extend the wait. Pressure,
     * retirement or an exhausted deadline leave forwarding best-effort.</p>
     *
     * @param timeoutNanos total allowance for inserting and reaching the marker
     * @throws InterruptedException if the Stop worker is interrupted
     */
    @Override
    public void awaitPending(long timeoutNanos) throws InterruptedException {
        if (timeoutNanos <= 0L || worker.isShutdown() || !RuntimeConfig.isExportReady()
                || ExportAdmissionController.shouldPauseExporterNonFinal()) return;
        long deadline = System.nanoTime() + timeoutNanos;
        CountDownLatch barrier = new CountDownLatch(1);
        var marker = new PendingLog(RuntimeConfig.currentExportRunToken(), Map.of(), 0, LogDelivery.capture(), barrier);
        if (queue.offer(marker, timeoutNanos, TimeUnit.NANOSECONDS)) {
            barrier.await(deadline - System.nanoTime(), TimeUnit.NANOSECONDS);
        }
    }

    private static boolean isBulkLifecycleNoise(String message) {
        if (message == null || message.isBlank()) {
            return false;
        }
        return message.contains("Bulk HTTP request started:")
                || message.contains("Bulk HTTP response received:")
                || message.contains("Bulk HTTP slow response:");
    }

    /**
     * Returns whether a log line describes an exporter-stats push and must not be re-indexed.
     *
     * @param message panel/log text
     * @return {@code true} when forwarding would create a feedback document beside the snapshot
     */
    private static boolean isExporterStatsOperatorNoise(String message) {
        if (message == null || message.isBlank()) {
            return false;
        }
        return message.contains("[PeriodicExport] Exporter stats:")
                || message.contains("[SnapshotExport] Exporter stats:")
                || message.contains("[Stats] Final exporter stats push:");
    }

    private void drainLoop() {
        while (true) {
            try {
                PendingLog pending = queue.poll(1, TimeUnit.SECONDS);
                if (pending == null) continue;
                if (pending.barrier() != null) {
                    pending.barrier().countDown();
                    continue;
                }
                while (RuntimeConfig.isExportRunActive(pending.token())
                        && ExportAdmissionController.shouldPauseExporterNonFinal()) {
                    TimeUnit.SECONDS.sleep(1);
                }
                ExportRunContext.run(pending.token(), () -> dispatch(pending));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                break;
            } catch (Exception ignored) {
                // Fire-and-forget; avoid feedback loop
            }
        }
    }

    private void dispatch(PendingLog first) {
        // Configuration may change while poll waits; the installed context still owns the entry.
        if (!RuntimeConfig.isExportReady() || !first.delivery().hasDestination()
                || !RuntimeConfig.isDataSourceEnabled(
                        ai.anomalousvectors.tools.burp.utils.config.ConfigKeys.SRC_EXPORTER)) return;
        var documents = new ArrayList<Map<String, Object>>(BATCH_LIMIT);
        PendingLog pending = first;
        int characters = 0;
        for (int count = 0; count < BATCH_LIMIT; count++) {
            if (RuntimeConfig.isExporterLogLevelEnabled(normalizeLevel(eventLevel(pending.document())))) {
                documents.add(pending.document());
                characters += pending.characters();
            }
            if (count + 1 == BATCH_LIMIT || characters >= BATCH_TEXT_LIMIT) break;
            // Only this worker removes events during export. Leave the next run, a Stop
            // marker or an unusually large message at the head for its own dispatch.
            PendingLog next = queue.peek();
            if (next == null || next.barrier() != null || !first.token().equals(next.token())
                    || !first.delivery().equals(next.delivery())
                    || next.characters() > BATCH_TEXT_LIMIT - characters) break;
            pending = queue.poll();
            if (pending == null) break;
        }
        if (!documents.isEmpty()) SearchClientWrapper.pushExporterLogs(documents, first.delivery());
    }

    private static String eventLevel(Map<String, Object> doc) {
        Object eventObj = doc.get("event");
        if (eventObj instanceof Map<?, ?> event) {
            Object level = event.get("level");
            return level == null ? null : String.valueOf(level);
        }
        return null;
    }

    private static String normalizeLevel(String level) {
        return level == null ? "" : level.trim().toLowerCase(java.util.Locale.ROOT);
    }
}
