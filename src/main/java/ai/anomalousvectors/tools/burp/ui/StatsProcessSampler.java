package ai.anomalousvectors.tools.burp.ui;

import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Supplier;

import javax.swing.SwingUtilities;

import ai.anomalousvectors.tools.burp.utils.SystemMetrics;
import ai.anomalousvectors.tools.burp.utils.concurrent.Workers;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/**
 * Collects process metrics away from Swing with one request and one coalesced refresh intent.
 *
 * <p>Caller must create, attach, detach and request samples on the EDT. Results are delivered on
 * the EDT only for the attachment that requested them. Detachment interrupts collection without
 * starting a replacement worker; reattachment waits for that work to finish before resampling.
 * A collector that ignores interruption therefore cannot accumulate workers or queued samples.</p>
 */
final class StatsProcessSampler {
    private final Supplier<SystemMetrics.Snapshot> collector;
    private final Consumer<Result> completion;
    private final AtomicLong generation = new AtomicLong();
    private volatile boolean attached;
    private volatile boolean closed;
    private volatile Thread runningThread;
    private ExecutorService executor;
    private Request pending;
    private boolean resample;

    StatsProcessSampler(Supplier<SystemMetrics.Snapshot> collector, Consumer<Result> completion) {
        this.collector = collector;
        this.completion = completion;
    }

    void attach() {
        if (closed) return;
        attached = true;
        request();
    }

    void detach() {
        attached = false;
        generation.incrementAndGet();
        resample = false;
        Thread current = runningThread;
        if (current != null) current.interrupt();
    }

    /** Collapses repeated EDT refreshes into at most one follow-up to the in-flight sample. */
    void request() {
        if (closed || !attached) return;
        if (pending != null) {
            resample = true;
            return;
        }
        Request request = new Request(generation.get(), RuntimeConfig.currentExportRunToken());
        pending = request;
        try {
            executor().execute(() -> collect(request));
        } catch (RuntimeException failure) {
            finish(request, new Result(null, 0, failure, request.runToken()));
        }
    }

    boolean isClosed() {
        return closed;
    }

    /** Fences results immediately from any thread and never waits for native process queries. */
    void close() {
        ExecutorService retired;
        synchronized (this) {
            closed = true;
            retired = executor;
        }
        Workers.awaitExecutorShutdown(retired, 0);
        Runnable clear = () -> {
            pending = null;
            resample = false;
        };
        if (SwingUtilities.isEventDispatchThread()) clear.run();
        else SwingUtilities.invokeLater(clear);
    }

    private synchronized ExecutorService executor() {
        if (closed) throw new IllegalStateException("Process sampler is closed");
        if (executor == null) {
            // Retain the idle worker across both the 3-second active and 15-second idle cadence.
            executor = new ThreadPoolExecutor(0, 1, 30, TimeUnit.SECONDS,
                    new LinkedBlockingQueue<>(1), task -> {
                        Thread thread = new Thread(task, "burp-exporter-process-metrics");
                        thread.setDaemon(true);
                        return thread;
                    });
        }
        return executor;
    }

    private void collect(Request request) {
        Result result = null;
        runningThread = Thread.currentThread();
        try {
            if (!current(request)) return;
            SystemMetrics.Snapshot snapshot = java.util.Objects.requireNonNull(collector.get());
            result = new Result(snapshot, System.currentTimeMillis(), null, request.runToken());
        } catch (RuntimeException failure) {
            result = new Result(null, 0, failure, request.runToken());
        } finally {
            runningThread = null;
            Result completed = result != null ? result : new Result(null, 0,
                    new IllegalStateException("Process sample did not complete"), request.runToken());
            SwingUtilities.invokeLater(() -> finish(request, completed));
        }
    }

    private boolean current(Request request) {
        return !closed && attached && generation.get() == request.generation();
    }

    private void finish(Request request, Result result) {
        if (pending != request) return;
        pending = null;
        try {
            if (current(request)) completion.accept(result);
        } finally {
            if (!closed && attached && resample) {
                resample = false;
                request();
            }
        }
    }

    /** Completion time identifies the reading; the individual JVM metrics are not atomic. */
    record Result(SystemMetrics.Snapshot snapshot, long completedAtMs, RuntimeException failure,
                  RuntimeConfig.ExportRunToken runToken) {}

    private record Request(long generation, RuntimeConfig.ExportRunToken runToken) {}
}
