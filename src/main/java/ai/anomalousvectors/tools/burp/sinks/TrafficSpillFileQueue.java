package ai.anomalousvectors.tools.burp.sinks;

import java.io.IOException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.List;
import java.util.ArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Predicate;
import java.util.function.BooleanSupplier;

import tools.jackson.databind.JsonNode;
import tools.jackson.core.json.JsonFactory;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JacksonException;
import tools.jackson.core.ObjectReadContext;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.json.JsonMapper;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.Version;
import ai.anomalousvectors.tools.burp.utils.ExportAdmissionController;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.ExportPressureLogThrottler;
import ai.anomalousvectors.tools.burp.utils.DiskSpaceGuard;
import ai.anomalousvectors.tools.burp.utils.ManagedDiskPaths;
import ai.anomalousvectors.tools.burp.utils.ManagedStorageQuota;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.export.SearchDocumentRevision;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;

/**
 * File-backed FIFO queue used when in-memory traffic queue is full.
 *
 * <p>Each document is written as one JSON file in a dedicated spill directory under the managed
 * exporter temp root. This queue is process-local and best-effort: files are cleaned as they are
 * drained; malformed spill files are skipped with an error log. Diagnostics are published after
 * each completed mutation, outside the queue lock. Thread-safe.</p>
 */
final class TrafficSpillFileQueue {

    private static final JsonMapper JSON = JsonMapper.builderWithJackson2Defaults().build();
    private static final String SCHEMA_VERSION = "1";
    private final ExportPressureLogThrottler.RunScoped failures = new ExportPressureLogThrottler.RunScoped(
            () -> new ExportPressureLogThrottler(
            "TrafficSpill", ExportPressureLogThrottler.DEFAULT_INTERVAL_MS,
            System::currentTimeMillis, Logger::logErrorPanelOnly));
    /**
     * Outcome of attempting to spill one traffic document.
     *
     * <p>{@link #REJECTED_LIMIT} means queue-specific file-count or byte limits prevented the
     * spill. {@link #REJECTED_LOW_DISK} means the shared disk guard refused the write before the
     * destination volume would fall below the safety reserve.</p>
     */
    enum OfferResult {
        QUEUED,
        REJECTED_LIMIT,
        REJECTED_LOW_DISK,
        REJECTED_STALE,
        FAILED
    }

    record DiscardResult(long filesDeleted, long bytesDeleted, long failures) {
        boolean complete() {
            return failures == 0L;
        }
    }

    private static final String SPILL_SOURCE = "traffic_overflow";
    private static final long DEFAULT_MAX_AGE_MS = TimeUnit.DAYS.toMillis(3);
    private static final TypeReference<Map<String, Object>> DOC_TYPE = new TypeReference<>() { };

    // Release the committed reservation, never a length changed by another filesystem actor.
    private record SpillFile(Path path, long allocatedBytes, TrafficQueueEntry.FileReceipt fileReceipt) {
        private SpillFile(Path path, long allocatedBytes) {
            this(path, allocatedBytes, new TrafficQueueEntry.FileReceipt());
        }
    }

    private final Path directory;
    private final String projectId;
    private final long maxFiles;
    private final long maxBytes;
    private final long maxAgeMs;
    private final ReentrantLock lock = new ReentrantLock();
    // Ordered lookup preserves FIFO and lets cleanup revalidate snapshots after log callbacks.
    private final LinkedHashMap<Path, SpillFile> files = new LinkedHashMap<>();
    private long totalBytes = 0;
    private long nextSequence = 1;
    private long startupDiscardedCount = 0;
    private long startupDiscardedBytes = 0;

    /** Holds at most one file mutation's diagnostics, never a pass-sized error backlog. */
    private static final class SpillDiagnostics {
        private final ExportRunToken origin = ExportRunContext.captureToken();
        private Runnable pressure;
        private String quotaError;
        private String purgeError;
        private Runnable lowDisk;

        private void publish() {
            if (lowDisk != null) ExportRunContext.call(origin, () -> {
                lowDisk.run();
                return null;
            });
            if (purgeError != null) Logger.logError("[TrafficSpill] Purge read failed: " + purgeError);
            if (quotaError != null) {
                Logger.logWarnPanelOnly("[TrafficSpill] Unable to update project quota after deletion: error="
                        + quotaError + ".");
            }
            if (pressure != null) pressure.run();
        }
    }

    @FunctionalInterface
    private interface SpillDecoder<T> {
        T decode(byte[] payload, SpillFile file) throws IOException;
    }

    /**
     * Creates a queue with default limits under the managed exporter temp root.
     *
     * <p>The default byte cap uses the traffic-spill share of the common exporter-managed disk
     * ceiling. Construction is thread-safe but performs disk initialization immediately.</p>
     */
    TrafficSpillFileQueue() {
        this(
                ManagedDiskPaths.spillDirectory(),
                100_000L,
                DiskSpaceGuard.TRAFFIC_SPILL_MAX_BYTES,
                resolveProjectId(),
                DEFAULT_MAX_AGE_MS);
    }

    /**
     * Creates a queue with explicit location and limits.
     *
     * <p>Visible for tests.</p>
     *
     * @param directory spill directory path
     * @param maxFiles maximum number of queued spill files
     * @param maxBytes maximum total queued spill bytes
     */
    TrafficSpillFileQueue(Path directory, long maxFiles, long maxBytes) {
        this(directory, maxFiles, maxBytes, "test-project", DEFAULT_MAX_AGE_MS);
    }

    /**
     * Creates a queue with explicit location, limits, and project identity.
     *
     * <p>Visible for tests. Construction initializes on-disk state immediately and discards any
     * compatible spill files abandoned by an earlier process.</p>
     */
    TrafficSpillFileQueue(Path directory, long maxFiles, long maxBytes, String projectId, long maxAgeMs) {
        this.directory = directory;
        this.projectId = sanitizeProjectId(projectId);
        this.maxFiles = Math.max(1, maxFiles);
        this.maxBytes = Math.max(1, maxBytes);
        this.maxAgeMs = Math.max(1, maxAgeMs);
        initializeFromDisk();
    }

    /**
     * Writes one document to the spill directory.
     *
     * @param document traffic document to persist
     * @return {@code true} when queued, {@code false} when limits prevent spill
     */
    boolean offer(Map<String, Object> document) {
        return offerDetailed(document) == OfferResult.QUEUED;
    }

    /**
     * Writes one document to the spill directory and returns the precise outcome.
     *
     * <p>Caller may invoke from any thread. This method acquires the queue lock, prunes expired
     * spill files, checks queue-specific limits, and then enforces the shared low-disk rule before
     * writing the new spill file.</p>
     *
     * @param document traffic document to persist
     * @return detailed enqueue result
     */
    OfferResult offerDetailed(Map<String, Object> document) {
        if (document == null) {
            return OfferResult.FAILED;
        }
        return offerPayload(buildPayload(buildSpillEnvelope(document)));
    }

    OfferResult offerDetailed(TrafficQueueEntry entry) {
        return offerDetailed(entry, () -> true);
    }

    OfferResult offerDetailed(TrafficQueueEntry entry, java.util.function.BooleanSupplier ownerActive) {
        if (entry == null || entry.prepared() == null) {
            return OfferResult.FAILED;
        }
        return offerPayload(buildPayload(buildSpillEnvelope(entry.prepared())), ownerActive, entry.fileReceipt());
    }

    private OfferResult offerPayload(byte[] payload) {
        return offerPayload(payload, () -> true);
    }

    private OfferResult offerPayload(byte[] payload, java.util.function.BooleanSupplier ownerActive) {
        return offerPayload(payload, ownerActive, new TrafficQueueEntry.FileReceipt());
    }

    private OfferResult offerPayload(byte[] payload, java.util.function.BooleanSupplier ownerActive,
            TrafficQueueEntry.FileReceipt fileReceipt) {
        if (payload == null || payload.length == 0) {
            return OfferResult.FAILED;
        }
        pruneExpired(System.currentTimeMillis(), ownerActive);
        SpillDiagnostics diagnostics = new SpillDiagnostics();
        lock.lock();
        try {
            if (!ownerActive.getAsBoolean()) return OfferResult.REJECTED_STALE;
            long effectiveMax = effectiveMaxBytesLocked();
            if (files.size() >= maxFiles || (totalBytes + payload.length) > effectiveMax) {
                return OfferResult.REJECTED_LIMIT;
            }
            ensureDirectoryExists();
            DiskSpaceGuard.checkWritable(directory, payload.length, "traffic spill");
            if (!ownerActive.getAsBoolean()) return OfferResult.REJECTED_STALE;
            String name = String.format(Locale.ROOT, "%s-%020d.json", projectId, nextSequence++);
            Path target = directory.resolve(name);
            Path temp = directory.resolve(name + ".tmp");
            try (ManagedStorageQuota.Reservation quota = ManagedStorageQuota.reserve(
                    directory,
                    ManagedStorageQuota.Category.TRAFFIC_SPILL,
                    projectId,
                    payload.length,
                    maxBytes)) {
                if (!quota.accepted()) {
                    return OfferResult.REJECTED_LIMIT;
                }
                if (!ownerActive.getAsBoolean()) return OfferResult.REJECTED_STALE;
                try {
                    Files.write(
                            temp,
                            payload,
                            StandardOpenOption.CREATE,
                            StandardOpenOption.TRUNCATE_EXISTING);
                    if (ManagedDiskPaths.isActiveInstancePath(temp)) {
                        ManagedDiskPaths.secureManagedFile(temp);
                    }
                    Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
                    if (!ownerActive.getAsBoolean()) {
                        Files.deleteIfExists(target);
                        return OfferResult.REJECTED_STALE;
                    }
                    quota.commit();
                } catch (IOException e) {
                    try {
                        // A failed stale-owner cleanup may leave the committed-name artifact.
                        // Keep its quota charged even though it is never eligible for replay.
                        if (Files.exists(target)) quota.commit();
                        if (Files.exists(temp) && !Files.deleteIfExists(temp)) {
                            quota.commit();
                        }
                    } catch (IOException cleanupFailure) {
                        quota.commit();
                        e.addSuppressed(cleanupFailure);
                    }
                    throw e;
                }
            }
            files.put(target, new SpillFile(target, payload.length, fileReceipt));
            totalBytes += payload.length;
            return OfferResult.QUEUED;
        } catch (DiskSpaceGuard.LowDiskSpaceException e) {
            diagnostics.lowDisk = () -> DiskSpaceGuard.reportWriteRefused(directory, e);
            return OfferResult.REJECTED_LOW_DISK;
        } catch (IOException e) {
            diagnostics.pressure = deferFailure("write_failed", e);
            return OfferResult.FAILED;
        } finally {
            lock.unlock();
            diagnostics.publish();
        }
    }

    /**
     * Returns whether spill can still accept approximately {@code payloadBytes} more data.
     *
     * <p>Does not write. Used for Overview Full status and live admission without preparing a
     * document that would be rejected.</p>
     */
    boolean canAcceptBytes(long payloadBytes) {
        pruneExpired(System.currentTimeMillis(), () -> true);
        lock.lock();
        try {
            long need = Math.max(1L, payloadBytes);
            if (files.size() >= maxFiles || (totalBytes + need) > effectiveMaxBytesLocked()) {
                return false;
            }
            long usable = DiskSpaceGuard.usableSpacePublic(directory);
            if (usable < 0L) {
                return true;
            }
            return usable - need >= DiskSpaceGuard.MIN_FREE_BYTES;
        } finally {
            lock.unlock();
        }
    }

    /** Returns the effective spill byte budget (headroom-relative, capped by ctor max). */
    long effectiveBudgetBytes() {
        lock.lock();
        try {
            return effectiveMaxBytesLocked();
        } finally {
            lock.unlock();
        }
    }

    private long effectiveMaxBytesLocked() {
        long headroomBudget = ExportAdmissionController.spillBudgetBytes(directory);
        return Math.max(1L, Math.min(maxBytes, headroomBudget));
    }

    private byte[] buildPayload(Map<String, Object> envelope) {
        try {
            return JSON.writeValueAsBytes(envelope);
        } catch (JacksonException e) {
            logFailure("serialize_failed", e);
            return null;
        }
    }

    // Keep repeated storage failures visible without emitting captured JSON or one log per item.
    private void logFailure(String reason, Exception failure) {
        deferFailure(reason, failure).run();
    }

    private Runnable deferFailure(String reason, Exception failure) {
        if (ExportRunContext.isStale()) return () -> { };
        String error = failure.getClass().getSimpleName();
        return failures.recordDeferred(reason, 1, () -> "error=" + error
                + "; affected traffic could not be retained in spill storage.");
    }

    /** Publishes this run's final storage-error totals outside the spill queue lock. */
    void finishPressureLogs(ExportRunToken token) {
        failures.finish(token);
    }

    /** Clears diagnostic ownership when deterministic tests reset runtime generations. */
    void resetPressureLogsForTests() {
        failures.resetForTests();
    }

    /**
     * Reads and removes the oldest spilled document.
     *
     * @return oldest spilled document, or {@code null} when empty
     */
    Map<String, Object> poll() {
        return pollDecoded((payload, file) -> extractDocument(payload), () -> true);
    }

    TrafficQueueEntry pollEntry() {
        return pollEntry(() -> true);
    }

    /** Checks the caller's run under the spill lock before removing any queued file. */
    TrafficQueueEntry pollEntry(java.util.function.BooleanSupplier ownerActive) {
        return pollDecoded((payload, file) -> {
            TrafficQueueEntry entry = extractEntry(payload);
            return TrafficQueueEntry.fromPrepared(entry.prepared(), file.fileReceipt());
        }, ownerActive);
    }

    /** Completes one FIFO mutation before publishing its errors and trying the next file. */
    private <T> T pollDecoded(SpillDecoder<T> decoder, BooleanSupplier ownerActive) {
        while (true) {
            SpillDiagnostics diagnostics = new SpillDiagnostics();
            lock.lock();
            try {
                if (!ownerActive.getAsBoolean() || files.isEmpty()) return null;
                SpillFile file = files.pollFirstEntry().getValue();
                byte[] payload = readAndRemoveSpill(file, diagnostics);
                if (payload == null) continue;
                try {
                    return decoder.decode(payload, file);
                } catch (IOException | JacksonException e) {
                    recordReadDrop("spill_parse_failed", "parse_failed", e, diagnostics);
                }
            } finally {
                lock.unlock();
                diagnostics.publish();
            }
        }
    }

    /** Emits a bounded Files slice without dequeuing or releasing database-pending spill. */
    int emitPendingFiles(int maxItems, long maxBytes, java.util.function.BooleanSupplier ownerActive) {
        List<SpillFile> selected = new ArrayList<>();
        long selectedBytes = 0L;
        lock.lock();
        try {
            for (SpillFile file : files.values()) {
                if (!ownerActive.getAsBoolean()) break;
                if (!file.fileReceipt().pending()) continue;
                if (selected.size() >= maxItems || (!selected.isEmpty()
                        && selectedBytes + file.allocatedBytes() > maxBytes)) break;
                selected.add(file);
                selectedBytes += file.allocatedBytes();
            }
        } finally {
            lock.unlock();
        }
        int emitted = 0;
        for (SpillFile file : selected) {
            if (!ownerActive.getAsBoolean()) break;
            try {
                TrafficQueueEntry entry = extractEntry(Files.readAllBytes(file.path()));
                if (!ownerActive.getAsBoolean()) break;
                entry = TrafficQueueEntry.fromPrepared(entry.prepared(), file.fileReceipt());
                if (TrafficExportQueue.isDocumentCurrentlyEnabled(entry.document())) {
                    TrafficQueueEntry.emitFiles(List.of(entry));
                    emitted++;
                }
            } catch (IOException | JacksonException failure) {
                if (ownerActive.getAsBoolean()) logFailure("files_read_failed", failure);
            }
        }
        return emitted;
    }

    private byte[] readAndRemoveSpill(SpillFile file, SpillDiagnostics diagnostics) {
        try {
            byte[] payload = Files.readAllBytes(file.path());
            Files.deleteIfExists(file.path());
            releaseAllocation(file, diagnostics);
            return payload;
        } catch (IOException e) {
            // A failed read is not proof of deletion, including a dangling symbolic link.
            if (Files.notExists(file.path(), LinkOption.NOFOLLOW_LINKS)) {
                releaseAllocation(file, diagnostics);
            }
            recordReadDrop("spill_read_failed", "read_delete_failed", e, diagnostics);
            return null;
        }
    }

    /** Returns the current number of spilled documents. */
    int size() {
        lock.lock();
        try {
            return files.size();
        } finally {
            lock.unlock();
        }
    }

    /** Returns accounted spill bytes, not a fresh measurement of filesystem lengths. */
    long bytes() {
        lock.lock();
        try {
            return totalBytes;
        } finally {
            lock.unlock();
        }
    }

    /** Returns age in ms of the oldest spilled document, or 0 when empty/unavailable. */
    long oldestAgeMs() {
        lock.lock();
        try {
            Map.Entry<Path, SpillFile> first = files.firstEntry();
            if (first == null) {
                return 0;
            }
            long lastModified = Files.getLastModifiedTime(first.getValue().path()).toMillis();
            return Math.max(0, System.currentTimeMillis() - lastModified);
        } catch (IOException ignored) {
            return 0;
        } finally {
            lock.unlock();
        }
    }

    /** Returns abandoned spill file count discarded during initialization. */
    long startupDiscardedCount() {
        lock.lock();
        try {
            return startupDiscardedCount;
        } finally {
            lock.unlock();
        }
    }

    /** Returns abandoned spill byte count discarded during initialization. */
    long startupDiscardedBytes() {
        lock.lock();
        try {
            return startupDiscardedBytes;
        } finally {
            lock.unlock();
        }
    }

    /** Returns absolute spill directory path for diagnostics. */
    String directoryPath() {
        return directory.toAbsolutePath().toString();
    }

    /**
     * Clears all currently queued spill files owned by this queue instance.
     */
    DiscardResult clear() {
        SpillDiagnostics diagnostics = new SpillDiagnostics();
        lock.lock();
        try {
            long filesDeleted = 0L;
            long bytesDeleted = 0L;
            long allocationReleased = 0L;
            long failures = 0L;
            for (SpillFile file : files.values()) {
                Path path = file.path();
                try {
                    long bytes = Files.exists(path) ? Files.size(path) : 0L;
                    if (Files.deleteIfExists(path)) {
                        filesDeleted++;
                        bytesDeleted += bytes;
                    }
                    allocationReleased += file.allocatedBytes();
                } catch (IOException e) {
                    failures++;
                }
            }
            files.clear();
            totalBytes = 0;
            // Actual deleted lengths describe cleanup; original allocations own the quota.
            releaseQuota(allocationReleased, diagnostics);
            return new DiscardResult(filesDeleted, bytesDeleted, failures);
        } finally {
            lock.unlock();
            diagnostics.publish();
        }
    }

    /**
     * Removes spilled entries that match {@code predicate}.
     *
     * <p>This is used only for live config deselection, not the hot export path. Malformed or
     * unreadable spill files are removed because they cannot be routed safely.</p>
     */
    int removeIf(Predicate<TrafficQueueEntry> predicate) {
        return removeIf(predicate, () -> true);
    }

    /** Rechecks cleanup ownership after a potentially slow read, before even malformed-file removal. */
    int removeIf(Predicate<TrafficQueueEntry> predicate, BooleanSupplier ownerActive) {
        if (predicate == null) {
            return 0;
        }
        int removed = 0;
        for (SpillFile file : snapshotFiles()) {
            SpillDiagnostics diagnostics = new SpillDiagnostics();
            lock.lock();
            try {
                if (!ownerActive.getAsBoolean()) break;
                if (files.get(file.path()) != file) continue;
                TrafficQueueEntry entry = readEntryForPurge(file.path(), diagnostics);
                if (!ownerActive.getAsBoolean()) break;
                boolean remove = entry == null || predicate.test(entry);
                if (!ownerActive.getAsBoolean()) break;
                if (remove) {
                    deleteSpillFile(file, diagnostics);
                    files.remove(file.path());
                    removed++;
                }
            } finally {
                lock.unlock();
                diagnostics.publish();
            }
        }
        return removed;
    }

    /** Captures metadata only; each later mutation revalidates the same queued file identity. */
    private List<SpillFile> snapshotFiles() {
        lock.lock();
        try {
            return List.copyOf(files.values());
        } finally {
            lock.unlock();
        }
    }

    /** Initializes this unpublished instance; no queue lock is needed during construction. */
    private void initializeFromDisk() {
        try {
            files.clear();
            totalBytes = 0;
            nextSequence = 1;
            startupDiscardedCount = 0;
            startupDiscardedBytes = 0;
            if (!Files.isDirectory(directory)) {
                return;
            }
            cleanupTempFiles();
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory, "*.json")) {
                for (Path path : stream) {
                    if (isOwnedSpillFile(path)) {
                        long fileBytes = sizeOf(path);
                        long seq = parseSequence(path);
                        if (seq >= nextSequence) {
                            nextSequence = seq + 1;
                        }
                        try {
                            if (Files.deleteIfExists(path)) {
                                startupDiscardedCount++;
                                startupDiscardedBytes += fileBytes;
                            }
                        } catch (IOException e) {
                            Logger.logWarnPanelOnly(
                                    "[TrafficSpill] Unable to discard abandoned spill file: error="
                                            + e.getClass().getSimpleName() + ".");
                        }
                    }
                }
            }
            if (startupDiscardedCount > 0L) {
                releaseQuotaAndPublish(startupDiscardedBytes);
                Logger.logInfoPanelOnly("[TrafficSpill] Discarded " + startupDiscardedCount
                        + " abandoned spill documents (" + startupDiscardedBytes + " bytes) from "
                        + directoryPath() + ".");
            }
        } catch (IOException e) {
            Logger.logError("[TrafficSpill] Init failed: " + DiagnosticText.exceptionMessage(e));
        }
    }

    private void ensureDirectoryExists() throws IOException {
        if (ManagedDiskPaths.isManagedPath(directory)) {
            ManagedDiskPaths.ensureManagedDirectory(directory);
        } else {
            Files.createDirectories(directory);
        }
    }

    private TrafficQueueEntry readEntryForPurge(Path file, SpillDiagnostics diagnostics) {
        try {
            return extractEntry(Files.readAllBytes(file));
        } catch (IOException | JacksonException e) {
            diagnostics.purgeError = DiagnosticText.exceptionMessage(e);
            return null;
        }
    }

    private static long sizeOf(Path file) {
        try {
            return Files.size(file);
        } catch (IOException ignored) {
            return 0L;
        }
    }

    private static long parseSequence(Path path) {
        Path fileName = path.getFileName();
        if (fileName == null) {
            return -1L;
        }
        String file = fileName.toString();
        int lastDash = file.lastIndexOf('-');
        if (lastDash > 0) {
            int dot = file.indexOf('.', lastDash + 1);
            if (dot > lastDash + 1) {
                try {
                    return Long.parseLong(file.substring(lastDash + 1, dot));
                } catch (NumberFormatException ignored) {
                    return -1;
                }
            }
        }
        int dot = file.indexOf('.');
        if (dot <= 0) {
            return -1;
        }
        try {
            return Long.parseLong(file.substring(0, dot));
        } catch (NumberFormatException ignored) {
            return -1;
        }
    }

    private static String resolveProjectId() {
        return ManagedDiskPaths.currentProjectId();
    }

    private static String sanitizeProjectId(String raw) {
        return ManagedDiskPaths.sanitizeProjectId(raw);
    }

    private Map<String, Object> buildSpillEnvelope(Map<String, Object> document) {
        Map<String, Object> envelope = new HashMap<>();
        Map<String, Object> meta = new HashMap<>();
        long now = System.currentTimeMillis();
        meta.put("schema_version", SCHEMA_VERSION);
        meta.put("source", SPILL_SOURCE);
        meta.put("project_id", projectId);
        meta.put("enqueued_at_ms", now);
        try {
            meta.put("extension_version", Version.get());
        } catch (IllegalStateException ignored) {
            // Tests may not load from packaged JAR; keep spill metadata optional.
        }
        envelope.put("meta", meta);
        envelope.put("document", document);
        return envelope;
    }

    private Map<String, Object> buildSpillEnvelope(PreparedExportDocument prepared) {
        Map<String, Object> envelope = buildSpillEnvelope(prepared.document());
        Map<String, Object> preparedFields = new HashMap<>();
        preparedFields.put("operation_id", prepared.operationId());
        if (prepared.searchRevision() != null) {
            preparedFields.put("search_document_id", prepared.searchRevision().documentId());
            preparedFields.put("search_version", prepared.searchRevision().version());
        }
        preparedFields.put("index_name", prepared.indexName());
        preparedFields.put("index_key", prepared.indexKey());
        preparedFields.put("estimated_bulk_bytes", prepared.estimatedBulkBytes());
        preparedFields.put("bulk_ndjson_bytes", prepared.bulkNdjsonBytes());
        if (prepared.trafficRouteKey() != null && !prepared.trafficRouteKey().isBlank()) {
            preparedFields.put("traffic_route_key", prepared.trafficRouteKey());
        }
        envelope.put("prepared", preparedFields);
        return envelope;
    }

    private TrafficQueueEntry extractEntry(byte[] payload) throws IOException {
        JsonNode root = readSpillObject(payload);
        JsonNode preparedNode = root.get("prepared");
        JsonNode docNode = root.get("document");
        if (preparedNode != null && preparedNode.isObject() && docNode != null && docNode.isObject()) {
            String indexName = textValue(preparedNode.get("index_name"));
            String indexKey = textValue(preparedNode.get("index_key"));
            String operationId = textValue(preparedNode.get("operation_id"));
            String trafficRouteKey = textValue(preparedNode.get("traffic_route_key"));
            JsonNode bytesNode = preparedNode.get("bulk_ndjson_bytes");
            if (indexName != null && indexKey != null && bytesNode != null) {
                byte[] bulkBytes = bytesNode.binaryValue();
                if (bulkBytes != null && bulkBytes.length > 0) {
                    Map<String, Object> document = JSON.convertValue(docNode, DOC_TYPE);
                    if (operationId == null) {
                        // Legacy prepared spills had action metadata without an id. Re-prepare once
                        // so all future retry/re-spill cycles carry one stable operation identity.
                        return TrafficQueueEntry.fromPrepared(
                                ExportDocumentIdentity.prepareWithTrafficRoute(
                                        indexName, indexKey, document, trafficRouteKey));
                    }
                    long estimatedBytes = preparedNode.path("estimated_bulk_bytes").asLong(bulkBytes.length);
                    var searchRevision = readSearchRevision(preparedNode);
                    return TrafficQueueEntry.fromPrepared(new PreparedExportDocument(
                            operationId,
                            indexName,
                            indexKey,
                            document,
                            estimatedBytes,
                            bulkBytes,
                            trafficRouteKey, searchRevision));
                }
            }
        }
        return TrafficQueueEntry.from(extractDocument(root));
    }

    private static String textValue(JsonNode node) {
        if (node == null || node.isNull()) {
            return null;
        }
        String value = node.asString();
        return value == null || value.isBlank() ? null : value;
    }

    private static SearchDocumentRevision readSearchRevision(
            JsonNode prepared) throws IOException {
        if (!prepared.has("search_document_id") && !prepared.has("search_version")) return null;
        String id = textValue(prepared.get("search_document_id"));
        JsonNode version = prepared.get("search_version");
        if (id == null || version == null || !version.isIntegralNumber() || !version.canConvertToLong()
                || version.asLong() <= 0L) {
            throw new IOException("Invalid streaming replacement metadata in spill");
        }
        return new SearchDocumentRevision(id, version.asLong());
    }

    private Map<String, Object> extractDocument(byte[] payload) throws IOException {
        return extractDocument(readSpillObject(payload));
    }

    private static JsonNode readSpillObject(byte[] payload) throws IOException {
        JsonFactory factory = JSON.tokenStreamFactory();
        if (payload.length > factory.streamReadConstraints().getMaxStringLength()) {
            // Admitted bodies and prepared NDJSON are Base64 strings that may exceed Jackson's
            // default. Bound this private reader by the already allocated spill payload instead;
            // no decoded JSON string can contain more characters than its enclosing UTF-8 bytes.
            factory = factory.rebuild().streamReadConstraints(factory.streamReadConstraints()
                    .rebuild().maxStringLength(payload.length).build()).build();
        }
        JsonNode root;
        try (JsonParser parser = factory.createParser(ObjectReadContext.empty(), payload)) {
            root = JSON.readTree(parser);
        }
        // Valid non-object JSON must use the same skip-and-continue path as broken JSON syntax.
        if (root == null || !root.isObject()) {
            throw new IOException("Traffic spill must contain a JSON object.");
        }
        return root;
    }

    private void recordReadDrop(String reason, String logReason, Exception failure,
            SpillDiagnostics diagnostics) {
        if (ExportRunContext.isStale()) return;
        ExportStats.recordTrafficSpillDrop(1);
        ExportStats.recordTrafficDropReason(reason, 1);
        diagnostics.pressure = deferFailure(logReason, failure);
    }

    private Map<String, Object> extractDocument(JsonNode root) {
        JsonNode docNode = root.get("document");
        if (docNode != null && docNode.isObject()) {
            return JSON.convertValue(docNode, DOC_TYPE);
        }
        return JSON.convertValue(root, DOC_TYPE);
    }

    /** Publishes each retention warning after its file mutation, without buffering a pass. */
    private void pruneExpired(long nowMs, BooleanSupplier ownerActive) {
        long cutoffMs = nowMs - maxAgeMs;
        if (cutoffMs <= 0) {
            return;
        }
        for (SpillFile file : snapshotFiles()) {
            SpillDiagnostics diagnostics = new SpillDiagnostics();
            lock.lock();
            try {
                if (!ownerActive.getAsBoolean()) break;
                if (files.get(file.path()) != file || !isExpired(file.path(), cutoffMs)) continue;
                deleteSpillFile(file, diagnostics);
                files.remove(file.path());
                ExportStats.recordTrafficSpillExpiredPruned(1L);
                ExportStats.recordTrafficDropReason("spill_retention_prune", 1L);
            } finally {
                lock.unlock();
                diagnostics.publish();
            }
        }
    }

    private static boolean isExpired(Path path, long cutoffMs) {
        try {
            return Files.getLastModifiedTime(path).toMillis() < cutoffMs;
        } catch (IOException ignored) {
            return false;
        }
    }

    private void deleteSpillFile(SpillFile file, SpillDiagnostics diagnostics) {
        try {
            Files.deleteIfExists(file.path());
            releaseAllocation(file, diagnostics);
        } catch (IOException ignored) {
            // Keep best-effort retention cleanup non-fatal.
        }
    }

    /** Caller holds the queue lock and has deleted the file or confirmed its absence. */
    private void releaseAllocation(SpillFile file, SpillDiagnostics diagnostics) {
        totalBytes = Math.max(0, totalBytes - file.allocatedBytes());
        releaseQuota(file.allocatedBytes(), diagnostics);
    }

    private void cleanupTempFiles() {
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(directory, "*.tmp")) {
            for (Path tmp : stream) {
                Path fileName = tmp.getFileName();
                if (fileName == null) {
                    continue;
                }
                String name = fileName.toString();
                String targetName = name.substring(0, name.length() - ".tmp".length());
                if (isOwnedSpillFile(tmp.resolveSibling(targetName))) {
                    long bytes = sizeOf(tmp);
                    if (Files.deleteIfExists(tmp)) {
                        releaseQuotaAndPublish(bytes);
                    }
                }
            }
        } catch (IOException ignored) {
            // Ignore stale temporary files from interrupted writes.
        }
    }

    private boolean isOwnedSpillFile(Path path) {
        Path name = path.getFileName();
        if (name == null) {
            return false;
        }
        String fileName = name.toString();
        if (fileName.startsWith(projectId + "-")) {
            return true;
        }
        // Compatibility: load pre-project-id spill files named only by sequence.
        int dot = fileName.indexOf('.');
        if (dot <= 0) {
            return false;
        }
        for (int i = 0; i < dot; i++) {
            if (!Character.isDigit(fileName.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    /** Used only while constructing an unpublished queue, where no queue lock is held. */
    private void releaseQuotaAndPublish(long bytes) {
        SpillDiagnostics diagnostics = new SpillDiagnostics();
        releaseQuota(bytes, diagnostics);
        diagnostics.publish();
    }

    private void releaseQuota(long bytes, SpillDiagnostics diagnostics) {
        try {
            ManagedStorageQuota.release(
                    directory,
                    ManagedStorageQuota.Category.TRAFFIC_SPILL,
                    projectId,
                    bytes);
        } catch (IOException e) {
            diagnostics.quotaError = e.getClass().getSimpleName();
        }
    }
}
