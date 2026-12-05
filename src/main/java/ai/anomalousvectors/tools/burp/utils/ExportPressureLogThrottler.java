package ai.anomalousvectors.tools.burp.utils;

import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.LongAdder;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Supplier;
import java.util.function.BooleanSupplier;

import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;

/**
 * Aggregates high-volume export pressure events into throttled operator log summaries.
 *
 * <p>Overflow and drop paths can be hit once per document during outages or disk pressure. This
 * helper emits the first event immediately and then only emits a cumulative summary after the
 * configured interval has elapsed. Callers keep their per-event counters in {@link ExportStats};
 * this class is only for bounded human-readable logging. Thread-safe.</p>
 */
public final class ExportPressureLogThrottler {

    /** Default interval between repeated pressure summaries. */
    public static final long DEFAULT_INTERVAL_MS = 30_000L;

    private final String component;
    private final String summaryLabel;
    private final long intervalMs;
    private final LongSupplier clockMs;
    private final Consumer<String> logSink;
    private final ConcurrentHashMap<String, LongAdder> totals = new ConcurrentHashMap<>();
    private final AtomicBoolean firstEmissionDone = new AtomicBoolean();
    private final AtomicLong lastEmissionMs = new AtomicLong(Long.MIN_VALUE);
    private final Object emissionLock = new Object();
    private Map<String, Long> lastReportedTotals = Map.of();
    private long emissionVersion;
    private long lastReportedVersion;

    /**
     * Creates a throttler that writes warning-level panel logs using the system clock.
     *
     * @param component stable component label used in the log prefix
     */
    public ExportPressureLogThrottler(String component) {
        this(component, DEFAULT_INTERVAL_MS, System::currentTimeMillis, Logger::logWarnPanelOnly);
    }

    /**
     * Creates a throttler with explicit timing and sink dependencies.
     *
     * <p>This constructor is intended for tests and for call sites that need a different log sink.
     * The {@code logSink} must be non-blocking; it may be called from hot export paths.</p>
     *
     * @param component stable component label used in the log prefix
     * @param intervalMs minimum time between repeated summaries after the first emission
     * @param clockMs clock returning wall time in milliseconds
     * @param logSink destination for formatted summary lines
     */
    public ExportPressureLogThrottler(
            String component,
            long intervalMs,
            LongSupplier clockMs,
            Consumer<String> logSink) {
        this(component, intervalMs, clockMs, logSink, "Overflow summary");
    }

    /**
     * Creates a throttler with a heading appropriate to the aggregated event type.
     *
     * <p>Uses the same first-event and cumulative-count behavior as the overflow constructors.
     * The sink must be non-blocking. Safe to record from concurrent callers.</p>
     *
     * @param component stable component label used in the log prefix
     * @param intervalMs minimum interval between repeated summaries
     * @param clockMs clock returning epoch milliseconds; {@code null} uses the system clock
     * @param logSink summary destination; {@code null} uses the warning panel log
     * @param summaryLabel fixed diagnostic heading; blank uses {@code Overflow summary}
     */
    public ExportPressureLogThrottler(String component, long intervalMs, LongSupplier clockMs,
            Consumer<String> logSink, String summaryLabel) {
        this.component = component == null || component.isBlank() ? "Export" : component.trim();
        this.summaryLabel = summaryLabel == null || summaryLabel.isBlank()
                ? "Overflow summary" : summaryLabel.trim();
        this.intervalMs = Math.max(1L, intervalMs);
        this.clockMs = clockMs == null ? System::currentTimeMillis : clockMs;
        this.logSink = logSink == null ? Logger::logWarnPanelOnly : logSink;
    }

    /**
     * Records one or more pressure events and emits a summary when the throttle allows it.
     *
     * @param reason stable reason key such as {@code spill_queued} or {@code retry_queue_full}
     * @param count number of events to add; ignored when not positive
     * @param contextSupplier optional context appended to emitted summaries
     */
    public void record(String reason, long count, Supplier<String> contextSupplier) {
        if (count <= 0) return;
        add(reason, count);
        maybeEmit(contextSupplier);
    }

    private void add(String reason, long count) {
        totals.computeIfAbsent(normalizeReason(reason), ignored -> new LongAdder()).add(count);
    }

    /**
     * Emits changed cumulative totals without waiting for the next event or throttle interval.
     *
     * <p>Call after the producer's bounded pass or graceful drain. Repeated flushes without new
     * events are silent. Concurrent records remain counted; a record after the snapshot belongs
     * to a later emission. No listener runs while the emission-state lock is held.</p>
     *
     * @param contextSupplier optional completion context appended to the summary
     */
    public void flush(Supplier<String> contextSupplier) {
        emit(contextSupplier, () -> true);
    }

    private void maybeEmit(Supplier<String> contextSupplier) {
        maybeEmit(contextSupplier, () -> true);
    }

    private void maybeEmit(Supplier<String> contextSupplier, BooleanSupplier allowed) {
        long now = clockMs.getAsLong();
        if (firstEmissionDone.compareAndSet(false, true)) {
            lastEmissionMs.set(now);
            emit(contextSupplier, allowed);
            return;
        }
        long previous = lastEmissionMs.get();
        if (now - previous < intervalMs) {
            return;
        }
        if (lastEmissionMs.compareAndSet(previous, now)) {
            emit(contextSupplier, allowed);
        }
    }

    private void emit(Supplier<String> contextSupplier, BooleanSupplier allowed) {
        Map<String, Long> snapshot;
        long version;
        synchronized (emissionLock) {
            snapshot = snapshotTotals();
            if (snapshot.isEmpty() || snapshot.equals(lastReportedTotals)) return;
            version = ++emissionVersion;
        }
        StringBuilder message = new StringBuilder(160);
        message.append('[').append(component).append("] ").append(summaryLabel).append(": ");
        boolean first = true;
        for (Map.Entry<String, Long> entry : snapshot.entrySet()) {
            if (!first) {
                message.append(", ");
            }
            message.append(entry.getKey()).append('=').append(entry.getValue());
            first = false;
        }
        String context = contextSupplier == null ? "" : contextSupplier.get();
        if (context != null && !context.isBlank()) {
            message.append("; ").append(context.trim());
        }
        if (!allowed.getAsBoolean()) return;
        synchronized (emissionLock) {
            // Context acquisition can overlap completion; never publish an older snapshot afterward.
            if (version <= lastReportedVersion || snapshot.equals(lastReportedTotals)) return;
            lastReportedVersion = version;
            lastReportedTotals = snapshot;
        }
        logSink.accept(message.toString());
    }

    private Map<String, Long> snapshotTotals() {
        Map<String, Long> snapshot = new TreeMap<>();
        totals.forEach((key, value) -> snapshot.put(key, value.sum()));
        return snapshot;
    }

    /**
     * Owns replaceable pressure summaries for the originating export run.
     *
     * <p>Admission and completion serialize only counter ownership, never context suppliers or
     * log listeners. Accepted events are counted before a final flush detaches their holder.
     * Delayed scoped producers cannot attach to a later run or recreate a retired holder.
     * Unscoped storage diagnostics while stopped retain ordinary throttling until completion.</p>
     */
    public static final class RunScoped {
        private final Supplier<ExportPressureLogThrottler> factory;
        private Owner owner;
        private ExportRunToken retired;

        private record Owner(ExportRunToken token, ExportPressureLogThrottler log) { }

        /**
         * Creates a run owner with the existing default warning-level pressure format.
         *
         * @param component stable component prefix
         */
        public RunScoped(String component) {
            this(() -> new ExportPressureLogThrottler(component));
        }

        /**
         * Creates a run owner using a fresh throttler for each run.
         *
         * @param factory creates independent counters; must be non-blocking and non-null
         */
        public RunScoped(Supplier<ExportPressureLogThrottler> factory) {
            this.factory = java.util.Objects.requireNonNull(factory);
        }

        /**
         * Records events for the caller's captured run, preserving its throttle and exact totals.
         *
         * <p>Stale scoped calls and non-positive counts are ignored. Unscoped Stop work belongs
         * to the last invalidated run. Suppliers and the non-blocking log sink run outside the
         * ownership lock; no destination I/O is performed by this owner.</p>
         *
         * @param reason stable event reason
         * @param count positive event count
         * @param contextSupplier optional context evaluated only for an emitted summary
         */
        public void record(String reason, long count, Supplier<String> contextSupplier) {
            recordDeferred(reason, count, contextSupplier).run();
        }

        /**
         * Counts events now and returns their run-fenced publication for use outside caller locks.
         *
         * <p>Counting uses the same admission rules as {@link #record}. Neither the context
         * supplier nor the log sink runs until the returned action is invoked. Invoke it promptly
         * after releasing producer locks; completion can flush accepted totals first, in which
         * case the delayed action is silent. No task is scheduled or retained by this owner.</p>
         *
         * @param reason stable event reason
         * @param count positive event count
         * @param contextSupplier optional context evaluated only for an emitted summary
         * @return publication action; a no-op when the events are not admissible
         */
        public Runnable recordDeferred(String reason, long count, Supplier<String> contextSupplier) {
            if (count <= 0) return () -> { };
            ExportRunToken token = ExportRunContext.captureToken();
            if (!token.isValid() && ExportRunContext.currentToken() == null
                    && RuntimeConfig.isExportStopping()) {
                token = RuntimeConfig.lastInvalidatedExportRunToken();
            }
            Owner selected;
            synchronized (this) {
                if (!mayRecord(token) || (token.isValid() && token.equals(retired))) return () -> { };
                if (owner == null || !owner.token().equals(token)) {
                    owner = new Owner(token, factory.get());
                }
                selected = owner;
                selected.log().add(reason, count);
            }
            ExportRunToken origin = token;
            return () -> ExportRunContext.call(origin.isValid() ? origin : null, () -> {
                if (isCurrent(selected)) {
                    selected.log().maybeEmit(contextSupplier, () -> isCurrent(selected));
                }
                return null;
            });
        }

        private synchronized boolean isCurrent(Owner selected) {
            return owner == selected && mayRecord(selected.token());
        }

        private static boolean mayRecord(ExportRunToken token) {
            if (RuntimeConfig.isExportRunActive(token)) return true;
            if (RuntimeConfig.currentExportRunToken().isValid()) return false;
            if (!token.isValid()) return ExportRunContext.currentToken() == null;
            return RuntimeConfig.isExportStopping()
                    && token.equals(RuntimeConfig.lastInvalidatedExportRunToken());
        }

        /**
         * Retires one run and publishes changed totals once, without retaining its counters.
         *
         * <p>Call after bounded drain/discard, outside producer locks. Repeated or stale cleanup
         * cannot flush another run. Completion uses fixed run context rather than reading queues
         * that might already belong to a new Start.</p>
         *
         * @param token run whose accepted pressure events have finished
         */
        public void finish(ExportRunToken token) {
            if (token == null) return;
            Owner completed;
            synchronized (this) {
                if (owner != null && !owner.token().equals(token)) return;
                if (retired != null && retired.generation() > token.generation()) return;
                if (token.isValid()) retired = token;
                completed = owner;
                owner = null;
            }
            if (completed != null) {
                ExportRunContext.call(token, () -> {
                    completed.log().flush(() -> "run=" + token.generation() + "; pressure summary complete");
                    return null;
                });
            }
        }

        /** Clears diagnostic ownership when tests explicitly reset the runtime generation counter. */
        public synchronized void resetForTests() {
            owner = null;
            retired = null;
        }
    }

    private static String normalizeReason(String reason) {
        if (reason == null || reason.isBlank()) {
            return "unknown";
        }
        String trimmed = reason.trim();
        StringBuilder normalized = new StringBuilder(trimmed.length());
        for (int i = 0; i < trimmed.length(); i++) {
            char ch = trimmed.charAt(i);
            if ((ch >= 'A' && ch <= 'Z')
                    || (ch >= 'a' && ch <= 'z')
                    || (ch >= '0' && ch <= '9')
                    || ch == '_'
                    || ch == '.'
                    || ch == '-') {
                normalized.append(ch);
            } else {
                normalized.append('_');
            }
        }
        return normalized.toString();
    }
}
