package ai.anomalousvectors.tools.burp.sinks;

import java.nio.file.Path;
import java.util.List;

import tools.jackson.core.JacksonException;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.export.ExportLineCodec;
import ai.anomalousvectors.tools.burp.utils.export.PreparedBulkBodies;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;

/** Writes compatible {@code _bulk} NDJSON with explicit index metadata and stable IDs. */
final class BulkNdjsonFileSink extends RotatingLineFileSink {

    BulkNdjsonFileSink(Path rootDirectory, String indexName, String indexKey) {
        super(rootDirectory, indexName, indexKey, ".ndjson");
    }

    BulkNdjsonFileSink(
            Path rootDirectory,
            String indexName,
            String indexKey,
            FileAppendOperation appendOperation) {
        super(rootDirectory, indexName, indexKey, ".ndjson", appendOperation);
    }

    @Override
    protected long estimateBytesLocked(PreparedExportDocument document, FileOperationDiagnostics diagnostics) {
        if (document == null) {
            return 0L;
        }
        byte[] bytes = document.bulkNdjsonBytes();
        if (bytes != null && bytes.length > 0) {
            return bytes.length;
        }
        return super.estimateBytesLocked(document, diagnostics);
    }

    @Override
    protected long appendDocumentLocked(PreparedExportDocument document, FileOperationDiagnostics diagnostics) {
        if (document == null) {
            return 0L;
        }
        byte[] bytes = document.bulkNdjsonBytes();
        if (bytes != null && bytes.length > 0) {
            return appendBytes(bytes, diagnostics);
        }
        return super.appendDocumentLocked(document, diagnostics);
    }

    @Override
    public long appendBatch(List<PreparedExportDocument> documents) {
        return FileOperationDiagnostics.call(diagnostics -> {
            synchronized (this) {
                return appendBatchLocked(documents, diagnostics);
            }
        });
    }

    @Override
    protected long appendBatchLocked(List<PreparedExportDocument> documents, FileOperationDiagnostics diagnostics) {
        if (documents == null || documents.isEmpty()) {
            return 0L;
        }
        byte[] body = PreparedBulkBodies.concatenate(documents);
        if (body.length > 0) {
            return appendBytes(body, diagnostics);
        }
        return super.appendBatchLocked(documents, diagnostics);
    }

    @Override
    protected List<String> linesFor(PreparedExportDocument document, FileOperationDiagnostics diagnostics) {
        try {
            return ExportLineCodec.bulkNdjsonLines(document);
        } catch (JacksonException e) {
            diagnostics.error("[Files] Bulk NDJSON serialize failed for " + document.indexName() + ": " + DiagnosticText.exceptionMessage(e));
            return List.of();
        }
    }
}
