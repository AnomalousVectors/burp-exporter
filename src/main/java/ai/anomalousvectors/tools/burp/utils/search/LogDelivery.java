package ai.anomalousvectors.tools.burp.utils.search;

import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/**
 * Tracks which destinations generated diagnostics while forwarding a log event.
 *
 * <p>Each destination may receive the original event and a report about its delivery.
 * A report about that report can still reach the other destination. Search can also
 * receive retry-start and recovery notices for the original log or its report. Retrying
 * a notice cannot send further notices back to search. This metadata stays off the wire.
 * Direct log listeners capture it synchronously; retry workers restore the same depths
 * because another attempt at the same operation is not a new diagnostic.</p>
 *
 * @param files number of file writes in the chain that generated this event
 * @param search database diagnostic depth; a retry notice consumes the remaining levels
 * @param retryNotice whether this event has one final database write for retry progress
 */
public record LogDelivery(int files, int search, boolean retryNotice) {
    private static final int REPORT_DEPTH = 2;
    private static final int NOTICE_DEPTH = REPORT_DEPTH + 1;
    static final LogDelivery ORIGINAL = new LogDelivery(0, 0);
    private static final ThreadLocal<LogDelivery> CURRENT = new ThreadLocal<>();

    /**
     * Creates a delivery context without a retry notice.
     *
     * @param files file diagnostic depth
     * @param search database diagnostic depth
     */
    public LogDelivery(int files, int search) {
        this(files, search, false);
    }

    /** Returns the current thread's diagnostic origin, or the ordinary event route. */
    public static LogDelivery capture() {
        LogDelivery delivery = CURRENT.get();
        return delivery == null ? ORIGINAL : delivery;
    }

    /** Returns whether an enabled sink can still receive this event. */
    public boolean hasDestination() {
        return (files < REPORT_DEPTH && RuntimeConfig.isAnyFileExportEnabled())
                || canWriteSearch();
    }

    /** Marks only the synchronous INFO notification, leaving failure diagnostics unchanged. */
    static void logRetryInfo(String message) {
        LogDelivery origin = capture();
        if (origin.search > 0 && origin.search <= REPORT_DEPTH) {
            new LogDelivery(origin.files, origin.search, true).run(() -> Logger.logInfoPanelOnly(message));
        } else {
            Logger.logInfoPanelOnly(message);
        }
    }

    private boolean canWriteSearch() {
        return (search < REPORT_DEPTH || (search == REPORT_DEPTH && retryNotice))
                && RuntimeConfig.isSearchExportEnabled();
    }

    void writeFiles(Runnable write) {
        if (files < REPORT_DEPTH && RuntimeConfig.isAnyFileExportEnabled()) {
            new LogDelivery(files + 1, search).run(write);
        }
    }

    void writeSearch(Runnable write) {
        if (canWriteSearch()) {
            // Retrying a notice preserves its operation, but cannot create notices about notices.
            new LogDelivery(files, retryNotice ? NOTICE_DEPTH : search + 1).run(write);
        }
    }

    void run(Runnable work) {
        var scope = install();
        try (scope) {
            work.run();
        }
    }

    Scope install() {
        LogDelivery previous = CURRENT.get();
        CURRENT.set(this);
        return () -> {
            if (previous == null) CURRENT.remove();
            else CURRENT.set(previous);
        };
    }

    interface Scope extends AutoCloseable {
        @Override
        void close();
    }
}
