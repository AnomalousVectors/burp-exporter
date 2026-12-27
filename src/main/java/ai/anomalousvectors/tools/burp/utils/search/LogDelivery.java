package ai.anomalousvectors.tools.burp.utils.search;

import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/**
 * Tracks which destinations generated diagnostics while forwarding a log event.
 *
 * <p>Each destination may receive the original event and a report about its delivery.
 * A report about that report can still reach the other destination. Retaining both depths
 * bounds feedback even when both destinations fail. This metadata stays off the wire.
 * Direct log listeners capture it synchronously; retry workers restore the same depths
 * because another attempt at the same operation is not a new diagnostic.</p>
 *
 * @param files number of file writes in the chain that generated this event
 * @param search number of database writes in the chain that generated this event
 */
public record LogDelivery(int files, int search) {
    static final LogDelivery ORIGINAL = new LogDelivery(0, 0);
    private static final ThreadLocal<LogDelivery> CURRENT = new ThreadLocal<>();

    /** Returns the current thread's diagnostic origin, or the ordinary event route. */
    public static LogDelivery capture() {
        LogDelivery delivery = CURRENT.get();
        return delivery == null ? ORIGINAL : delivery;
    }

    /** Returns whether an enabled sink can still receive this event. */
    public boolean hasDestination() {
        return (files < 2 && RuntimeConfig.isAnyFileExportEnabled())
                || (search < 2 && RuntimeConfig.isSearchExportEnabled());
    }

    void writeFiles(Runnable write) {
        if (files < 2 && RuntimeConfig.isAnyFileExportEnabled()) {
            new LogDelivery(files + 1, search).run(write);
        }
    }

    void writeSearch(Runnable write) {
        if (search < 2 && RuntimeConfig.isSearchExportEnabled()) {
            new LogDelivery(files, search + 1).run(write);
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
