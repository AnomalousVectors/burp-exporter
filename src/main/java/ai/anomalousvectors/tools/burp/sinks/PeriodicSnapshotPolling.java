package ai.anomalousvectors.tools.burp.sinks;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.ToLongFunction;

import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.concurrent.LazyScheduler;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotMemoryBudget;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator.Lane;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import burp.api.montoya.sitemap.SiteMap;

/** Coordinates initial capture and polling for one site map source. Only the coordinator reads Burp here. */
final class PeriodicSnapshotPolling<T> {
    private final Lane lane;
    private final String label;
    private final LazyScheduler scheduler;
    private final Runnable poll;
    private final Function<SiteMap, List<T>> read;
    private final Predicate<T> eligible;
    private final ToLongFunction<T> estimate;
    private final Function<T, String> fingerprint;
    private final PeriodicExportSeenKeys keys;
    private ExportRunToken requested;
    private ExportRunToken started;
    private ExportRunToken ready;

    PeriodicSnapshotPolling(Lane lane, String label, LazyScheduler scheduler, Runnable poll,
            Function<SiteMap, List<T>> read, Predicate<T> eligible, ToLongFunction<T> estimate,
            Function<T, String> fingerprint, PeriodicExportSeenKeys keys) {
        this.lane = lane;
        this.label = label;
        this.scheduler = scheduler;
        this.poll = poll;
        this.read = read;
        this.eligible = eligible;
        this.estimate = estimate;
        this.fingerprint = fingerprint;
        this.keys = keys;
    }

    private List<String> selection() {
        var state = RuntimeConfig.getState();
        boolean sitemap = lane == Lane.SITEMAP;
        if (!state.dataSources().contains(sitemap ? ConfigKeys.SRC_SITEMAP : ConfigKeys.SRC_FINDINGS)) {
            return List.of();
        }
        return sitemap ? state.snapshotOptions().sitemap() : state.snapshotOptions().issues();
    }

    /** Returns true when the reporter should deliver the initial list through its usual pipeline. */
    synchronized boolean begin(ExportRunToken token) {
        if (!RuntimeConfig.isExportRunActive(token) || token.equals(started)) return false;
        List<String> options = selection();
        if (options.isEmpty()) return false;
        started = token;
        if (options.contains("existing")) return true;
        queueBaseline(token);
        return false;
    }

    synchronized void start(ExportRunToken token) {
        if (!RuntimeConfig.isExportRunActive(token)) return;
        requested = token;
        scheduleIfReady(token);
    }

    synchronized void complete(ExportRunToken token) {
        if (!RuntimeConfig.isExportRunActive(token)) return;
        ready = token;
        scheduleIfReady(token);
    }

    private void scheduleIfReady(ExportRunToken token) {
        if (token.equals(requested) && token.equals(ready) && selection().contains("new")) {
            scheduler.startRecurringForRun(token, poll, 30, 30, TimeUnit.SECONDS);
        }
    }

    synchronized void refresh() {
        if (!RuntimeConfig.isExportRunActive(requested) || RuntimeConfig.isExportStopping()) return;
        if (!selection().contains("new")) {
            scheduler.cancelRecurring();
        } else if (requested.equals(ready)) {
            scheduleIfReady(requested);
        } else if (!requested.equals(started)
                || StartupSnapshotCoordinator.startupStatus().get(lane) == StartupSnapshotCoordinator.Status.CANCELED) {
            // A source first enabled during a run must never replay the retained list.
            started = requested;
            queueBaseline(requested);
        }
    }

    synchronized boolean canPoll() {
        var token = ExportRunContext.captureToken();
        List<String> options = selection();
        return options.contains("new") && (token.equals(ready)
                || (!token.equals(started) && options.contains("existing")));
    }

    synchronized void clear() {
        requested = null;
        started = null;
        ready = null;
    }

    private void queueBaseline(ExportRunToken token) {
        StartupSnapshotCoordinator.submit(lane, token, label,
                () -> ExportRunContext.run(token, () -> readBaseline(token)));
    }

    private void readBaseline(ExportRunToken token) {
        List<T> items = StartupSnapshotCoordinator.readInitialList(lane, token, label, () -> {
            var api = MontoyaApiProvider.get();
            var siteMap = api == null ? null : api.siteMap();
            List<T> source = siteMap == null ? null : read.apply(siteMap);
            // Include iteration in the retryable read. No keys from a partial list are committed.
            return source == null ? null : new ArrayList<>(source);
        }, () -> ExportRunContext.run(token, () -> readBaseline(token)));
        if (items != null) captureSlice(token, items, 0);
    }

    private void captureSlice(ExportRunToken token, List<T> items, int offset) {
        int end = Math.min(items.size(), offset + StartupSnapshotCoordinator.nextSliceItemCount(lane));
        long start = System.nanoTime();
        try {
            for (int i = offset; i < end; i++) {
                if (!RuntimeConfig.isExportRunActive(token)) return;
                T item = items.get(i);
                // Baseline all eligible entries, including ones outside the current scope.
                if (item == null || !eligible.test(item)) continue;
                long bytes = SnapshotMemoryEstimate.periodic(() -> estimate.applyAsLong(item));
                try (var reservation = SnapshotMemoryBudget.shared().acquire(bytes,
                        () -> RuntimeConfig.isExportRunActive(token))) {
                    if (reservation == null) return;
                    keys.recordSeen(fingerprint.apply(item));
                }
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Baseline interrupted; polling did not start.", interrupted);
        }
        if (!RuntimeConfig.isExportRunActive(token)) return;
        boolean more = end < items.size();
        StartupSnapshotCoordinator.recordBaselineSliceOutcome(lane, label, offset, end - offset,
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start), more);
        if (more) {
            StartupSnapshotCoordinator.submit(lane, token, label,
                    () -> ExportRunContext.run(token, () -> captureSlice(token, items, end)));
        } else {
            Logger.logInfoPanelOnly("[StartupExport] " + label + ": baseline complete; checked="
                    + items.size() + ". No startup documents exported.");
            complete(token);
        }
    }
}
