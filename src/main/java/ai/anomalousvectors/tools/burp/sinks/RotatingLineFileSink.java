package ai.anomalousvectors.tools.burp.sinks;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.concurrent.TimeUnit;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.DiskSpaceGuard;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;

/**
 * Base class for per-index line-oriented file sinks that append to one file per format.
 *
 * <p>Each append performs synchronous disk I/O under the sink's monitor. Transient I/O failures
 * receive bounded retries only after the sink restores the file to its pre-attempt size,
 * preventing a partial append from becoming a duplicate NDJSON record. Diagnostics are published
 * on the caller's thread after the complete append or batch releases its storage monitors.
 * These sinks do not keep a long-lived writer open, so they do not require separate flush/close
 * lifecycle hooks between
 * export runs. Callers must keep append work off the EDT.</p>
 */
abstract class RotatingLineFileSink implements FileSink {

    private static final int MAX_WRITE_ATTEMPTS = 3;
    private static final long RETRY_BACKOFF_MS = 25L;

    private final Path rootDirectory;
    private final String indexName;
    private final String indexKey;
    private final String extension;
    private final FileAppendOperation appendOperation;
    private Path currentPath;

    RotatingLineFileSink(Path rootDirectory, String indexName, String indexKey, String extension) {
        this(rootDirectory, indexName, indexKey, extension, RotatingLineFileSink::writePayload);
    }

    RotatingLineFileSink(
            Path rootDirectory,
            String indexName,
            String indexKey,
            String extension,
            FileAppendOperation appendOperation) {
        this.rootDirectory = rootDirectory;
        this.indexName = indexName;
        this.indexKey = indexKey;
        this.extension = extension;
        this.appendOperation = appendOperation;
    }

    @Override
    public final long estimateBytes(PreparedExportDocument document) {
        return FileOperationDiagnostics.call(diagnostics -> {
            synchronized (this) {
                return estimateBytesLocked(document, diagnostics);
            }
        });
    }

    /**
     * Estimates one document while holding this sink's monitor; stages any diagnostics.
     *
     * @param document prepared document to encode
     * @param diagnostics outer operation's collector
     * @return estimated encoded byte count
     */
    protected long estimateBytesLocked(PreparedExportDocument document, FileOperationDiagnostics diagnostics) {
        List<String> lines = linesFor(document, diagnostics);
        if (lines == null || lines.isEmpty()) {
            return 0L;
        }
        return String.join("", lines).getBytes(StandardCharsets.UTF_8).length;
    }

    @Override
    public final long appendDocument(PreparedExportDocument document) {
        return FileOperationDiagnostics.call(diagnostics -> {
            synchronized (this) {
                return appendDocumentLocked(document, diagnostics);
            }
        });
    }

    /**
     * Appends one document while holding this sink's monitor; stages any diagnostics.
     *
     * @param document prepared document; null skips the write
     * @param diagnostics outer operation's collector
     * @return appended byte count
     */
    protected long appendDocumentLocked(PreparedExportDocument document, FileOperationDiagnostics diagnostics) {
        if (document == null) {
            return 0L;
        }
        return appendLines(linesFor(document, diagnostics), diagnostics);
    }

    /**
     * Appends ordered batch entries while holding this sink's monitor; stages diagnostics.
     *
     * @param documents ordered prepared documents; null or empty skips the write
     * @param diagnostics outer operation's collector, retained until the batch releases ownership
     * @return total appended byte count
     */
    protected long appendBatchLocked(List<PreparedExportDocument> documents, FileOperationDiagnostics diagnostics) {
        if (documents == null || documents.isEmpty()) return 0L;
        long written = 0L;
        for (PreparedExportDocument document : documents) {
            written += appendDocumentLocked(document, diagnostics);
        }
        return written;
    }

    /**
     * Encodes one prepared document as complete lines for this sink format.
     *
     * @param document prepared document to encode
     * @param diagnostics operation-local diagnostics; never publish under the caller's monitor
     * @return ordered complete lines; {@code null} or empty skips the append
     */
    protected abstract List<String> linesFor(PreparedExportDocument document, FileOperationDiagnostics diagnostics);

    /**
     * Appends pre-encoded bytes with integrity validation and bounded retry.
     *
     * <p>Caller must hold this sink's monitor; the public append methods satisfy that precondition.
     * Before retrying a failed write, the target is restored to its original size so a partial
     * append cannot become a duplicate record. Failures are logged and recorded instead of
     * thrown.</p>
     *
     * @param bytes encoded bytes to append; {@code null} or empty is ignored
     * @param diagnostics outer operation's collector, shared with directory-level checks
     * @return appended byte count, or {@code 0} when no complete append occurred
     */
    protected long appendBytes(byte[] bytes, FileOperationDiagnostics diagnostics) {
        if (bytes == null || bytes.length == 0 || ExportRunContext.isStale()) {
            return 0L;
        }
        try {
            initializeIfNeeded();
            Path target = currentPath;
            if (!FileExportService.verifyArtifactBeforeAppend(
                    rootDirectory, indexName, indexKey, extension, diagnostics)) {
                return 0L;
            }
            try {
                DiskSpaceGuard.checkWritable(target, bytes.length, "file export");
            } catch (DiskSpaceGuard.LowDiskSpaceException refusal) {
                diagnostics.lowDisk(target, refusal);
                throw refusal;
            }
            if (ExportRunContext.isStale()) return 0L;
            long written = appendBytesWithRetries(target, bytes, diagnostics);
            if (ExportRunContext.isStale()) return written;
            FileExportService.recordArtifactAppend(
                    rootDirectory, indexName, indexKey, extension, written, diagnostics);
            return written;
        } catch (IOException e) {
            if (ExportRunContext.isStale()) return 0L;
            diagnostics.error("[Files] Write failed for " + indexName + extension + ": " + DiagnosticText.exceptionMessage(e));
            FileExportStats.recordLastError(indexKey, summarize(e));
            return 0L;
        }
    }

    private long appendLines(List<String> lines, FileOperationDiagnostics diagnostics) {
        if (lines == null || lines.isEmpty()) {
            return 0L;
        }
        String payload = String.join("", lines);
        return appendBytes(payload.getBytes(StandardCharsets.UTF_8), diagnostics);
    }

    private long appendBytesWithRetries(Path target, byte[] bytes, FileOperationDiagnostics diagnostics) {
        IOException lastFailure = null;
        int attemptsMade = 0;
        for (int attempt = 1; attempt <= MAX_WRITE_ATTEMPTS; attempt++) {
            if (ExportRunContext.isStale()) return 0L;
            attemptsMade = attempt;
            long originalSize = -1L;
            try {
                originalSize = Files.exists(target) ? Files.size(target) : 0L;
                appendOperation.append(target, bytes);
                return bytes.length;
            } catch (IOException e) {
                lastFailure = e;
                // Restore a partial append even after retirement, but do not retry it or
                // publish its failure into the successor run.
                boolean restored = restoreOriginalSize(target, originalSize, diagnostics);
                if (ExportRunContext.isStale()) return 0L;
                if (!restored || attempt >= MAX_WRITE_ATTEMPTS) {
                    break;
                }
                diagnostics.warn("[Files] Write retry "
                        + (attempt + 1) + "/" + MAX_WRITE_ATTEMPTS
                        + " for " + indexName + extension
                        + " after " + summarize(e) + ".");
                try {
                    TimeUnit.MILLISECONDS.sleep(RETRY_BACKOFF_MS * attempt);
                } catch (InterruptedException interruptedException) {
                    Thread.currentThread().interrupt();
                    break;
                }
                if (ExportRunContext.isStale()) return 0L;
                FileExportStats.recordRetryAttempt(indexKey, 1);
            }
        }
        diagnostics.error("[Files] Write failed for "
                + indexName + extension + " after "
                + attemptsMade + " attempt(s): " + summarize(lastFailure));
        FileExportStats.recordLastError(indexKey, summarize(lastFailure));
        return 0L;
    }

    private static void writePayload(Path target, byte[] bytes) throws IOException {
        try (FileChannel channel = FileChannel.open(
                target, StandardOpenOption.CREATE, StandardOpenOption.WRITE)) {
            channel.position(channel.size());
            ByteBuffer buffer = ByteBuffer.wrap(bytes);
            while (buffer.hasRemaining()) {
                channel.write(buffer);
            }
        }
    }

    private static boolean restoreOriginalSize(Path target, long originalSize, FileOperationDiagnostics diagnostics) {
        if (originalSize < 0L) {
            return true;
        }
        try {
            if (!Files.exists(target)) {
                return originalSize == 0L;
            }
            if (Files.size(target) == originalSize) {
                return true;
            }
            try (FileChannel channel = FileChannel.open(target, StandardOpenOption.WRITE)) {
                channel.truncate(originalSize);
            }
            return Files.size(target) == originalSize;
        } catch (IOException rollbackFailure) {
            diagnostics.error("[Files] Cannot safely retry partial append for "
                    + target.getFileName() + ": " + summarize(rollbackFailure));
            return false;
        }
    }

    private static String summarize(Exception exception) {
        if (exception == null) {
            return "unknown I/O failure";
        }
        return DiagnosticText.exceptionMessage(exception);
    }

    private void initializeIfNeeded() throws IOException {
        Files.createDirectories(rootDirectory);
        if (currentPath != null) {
            return;
        }
        currentPath = defaultPath();
    }

    private Path defaultPath() {
        return rootDirectory.resolve(indexName + extension);
    }

    /** Injectable synchronous append operation used by the bounded retry path. */
    @FunctionalInterface
    interface FileAppendOperation {
        /**
         * Appends the supplied bytes or reports an I/O failure to the retry owner.
         *
         * @param target existing or new output file
         * @param bytes encoded payload to append
         * @throws IOException when the append cannot complete
         */
        void append(Path target, byte[] bytes) throws IOException;
    }
}
