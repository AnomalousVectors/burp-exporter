package ai.anomalousvectors.tools.burp.sinks;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

import ai.anomalousvectors.tools.burp.utils.ControlStatusBridge;
import ai.anomalousvectors.tools.burp.utils.DiskSpaceGuard;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;

/**
 * Stages one synchronous file operation's diagnostics until its storage locks are released.
 *
 * <p>The caller owns this collector and passes it through nested storage operations. Retention
 * ends at that call's return, including exceptional returns; there is no shared queue or worker.
 * A batch retains only its own diagnostics, bounded by its input count and write-attempt limit.
 * Callbacks retain their original order, level, thread and export-run ownership.</p>
 */
final class FileOperationDiagnostics {
    private List<Runnable> pending;

    private FileOperationDiagnostics() { }

    /**
     * Runs one outer storage operation, then publishes after all of its monitors have unwound.
     *
     * <p>Caller must hold no storage lock. Nested owners must reuse the supplied collector rather
     * than enter another publication boundary. Exceptions propagate after diagnostic delivery.</p>
     *
     * @param operation synchronous storage work
     * @param <T> operation result type
     * @return storage result
     */
    static <T> T call(Function<FileOperationDiagnostics, T> operation) {
        var origin = ExportRunContext.captureToken();
        var diagnostics = new FileOperationDiagnostics();
        try {
            return operation.apply(diagnostics);
        } finally {
            if (origin.isValid()) {
                ExportRunContext.call(origin, () -> {
                    diagnostics.publish();
                    return null;
                });
            } else if (!ExportRunContext.captureToken().isValid()) {
                diagnostics.publish();
            }
        }
    }

    void info(String message) { add(() -> Logger.logInfoPanelOnly(message)); }
    void warn(String message) { add(() -> Logger.logWarnPanelOnly(message)); }
    void error(String message) { add(() -> Logger.logError(message)); }
    void status(String message) { add(() -> ControlStatusBridge.post(message)); }

    void lowDisk(Path target, DiskSpaceGuard.LowDiskSpaceException refusal) {
        add(() -> DiskSpaceGuard.reportWriteRefused(target, refusal));
    }

    private void add(Runnable publication) {
        if (pending == null) pending = new ArrayList<>();
        pending.add(publication);
    }

    private void publish() {
        if (pending == null) return;
        try {
            for (Runnable publication : pending) {
                if (ExportRunContext.isStale()) break;
                publication.run();
            }
        } finally {
            pending.clear();
        }
    }
}
