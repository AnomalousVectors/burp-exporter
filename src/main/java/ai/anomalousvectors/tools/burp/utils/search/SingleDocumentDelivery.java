package ai.anomalousvectors.tools.burp.utils.search;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;

/** Tracks in-flight singles and groups of log events without retaining document payloads. */
final class SingleDocumentDelivery {

    private static final Map<ExportRunToken, Integer> IN_FLIGHT = new HashMap<>();

    private SingleDocumentDelivery() {}

    // Admission and the idle check share a monitor: Stop cannot miss an admitted operation
    // between its ownership check and registration. No file or network I/O holds this monitor.
    static synchronized boolean begin(ExportRunToken token, boolean duringShutdown) {
        if (!RuntimeConfig.isExportRunActive(token)
                && !(duringShutdown && !ExportRunContext.isStale())) return false;
        Integer count = IN_FLIGHT.get(token);
        IN_FLIGHT.put(token, count == null ? 1 : count + 1);
        return true;
    }

    static synchronized void finish(ExportRunToken token) {
        IN_FLIGHT.computeIfPresent(token, (ignored, count) -> count == 1 ? null : count - 1);
        SingleDocumentDelivery.class.notifyAll();
    }

    static synchronized boolean awaitIdle(ExportRunToken token, long timeoutMs) {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(Math.max(0L, timeoutMs));
        while (IN_FLIGHT.containsKey(token)) {
            if (!ownsRun(token) || RuntimeConfig.isExportStopForceAbortRequested()
                    || Thread.currentThread().isInterrupted()) return false;
            long remaining = deadline - System.nanoTime();
            if (RuntimeConfig.isExportStopping()) {
                remaining = Math.min(remaining,
                        TimeUnit.MILLISECONDS.toNanos(RuntimeConfig.remainingExportStopBudgetMs()));
            }
            if (remaining <= 0L) return false;
            try {
                TimeUnit.NANOSECONDS.timedWait(SingleDocumentDelivery.class, remaining);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return true;
    }

    private static boolean ownsRun(ExportRunToken token) {
        return RuntimeConfig.isExportRunActive(token)
                || (RuntimeConfig.isExportStopping()
                        && !RuntimeConfig.currentExportRunToken().isValid()
                        && token.equals(RuntimeConfig.lastInvalidatedExportRunToken()));
    }
}
