package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.DiskSpaceGuard;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.export.ExportLineCodec;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;

class TrafficSpillFileQueueTest {

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void cleanupRetainsFilesWhenOwnershipExpiresDuringRead(boolean malformed) throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-stale-cleanup");
        try {
            var queue = new TrafficSpillFileQueue(dir, 10, 1_000_000);
            assertThat(queue.offer(Map.of("id", "retained"))).isTrue();
            if (malformed) {
                try (var files = Files.list(dir)) {
                    Files.writeString(files.findFirst().orElseThrow(), "{broken");
                }
            }
            var checks = new AtomicInteger();
            assertThat(queue.removeIf(entry -> true, () -> checks.incrementAndGet() == 1)).isZero();
            assertThat(queue.size()).isEqualTo(1);
            try (var files = Files.list(dir)) {
                assertThat(files.count()).isEqualTo(1);
            }
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    void cleanupRechecksOwnershipAfterPredicateBeforeDeleting() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-cancel-purge");
        try {
            var queue = new TrafficSpillFileQueue(dir, 10, 1_000_000);
            assertThat(queue.offer(Map.of("id", "retained"))).isTrue();
            var ownerActive = new AtomicBoolean(true);
            assertThat(queue.removeIf(entry -> {
                ownerActive.set(false);
                return true;
            }, ownerActive::get)).isZero();
            assertThat(queue.poll()).isEqualTo(Map.of("id", "retained"));
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    void missingQueuedFileCountsOneLossAndContinuesWithTheNextRecord() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-missing-file");
        try {
            var queue = new TrafficSpillFileQueue(dir, 10, 1_000_000);
            assertThat(queue.offer(Map.of("id", "missing"))).isTrue();
            assertThat(queue.offer(Map.of("id", "retained"))).isTrue();
            try (var files = Files.list(dir)) {
                Path missing = files.sorted().findFirst().orElseThrow();
                Files.delete(missing);
            }
            long losses = ExportStats.getTrafficSpillDrops();
            long readFailures = ExportStats.getTrafficDropReasonCount("spill_read_failed");
            assertThat(queue.poll()).isEqualTo(Map.of("id", "retained"));
            assertThat(queue.poll()).isNull();
            assertThat(ExportStats.getTrafficSpillDrops()).isEqualTo(losses + 1);
            assertThat(ExportStats.getTrafficDropReasonCount("spill_read_failed")).isEqualTo(readFailures + 1);
            assertThat(queue.size()).isZero();
            assertThat(queue.bytes()).isZero();
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    void repeatedWriteFailuresEmitOneSafeErrorWithoutRetainingFiles() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-write-failure");
        var messages = new CopyOnWriteArrayList<String>();
        Logger.LogListener listener = (level, message) -> {
            if ("ERROR".equals(level) && message.startsWith("[TrafficSpill]")) messages.add(message);
        };
        Logger.registerListener(listener);
        try {
            var queue = new TrafficSpillFileQueue(dir, 1_000, 1_000_000);
            Files.delete(dir);
            Files.writeString(dir, "not a directory");
            for (int i = 0; i < 100; i++) {
                assertThat(queue.offerDetailed(Map.of("private", "payload must not appear")))
                        .isEqualTo(TrafficSpillFileQueue.OfferResult.FAILED);
            }
            assertThat(queue.size()).isZero();
            assertThat(queue.bytes()).isZero();
            assertThat(messages).hasSize(1);
            assertThat(messages.getFirst()).contains("write_failed=1", "error=")
                    .doesNotContain("payload must not appear");
        } finally {
            Logger.unregisterListener(listener);
            deleteRecursively(dir);
        }
    }

    @Test
    void preparedSpillRetainsTrustedStreamRevisionAndOperationId() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-stream-revision");
        try {
            var revision = new ai.anomalousvectors.tools.burp.utils.export.SearchDocumentRevision("stream", 3);
            var prepared = ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity.prepareStreaming(
                    "tool-burp-traffic", "traffic", Map.of("meta", Map.of("schema_version", "1")),
                    "proxy", revision);
            var queue = new TrafficSpillFileQueue(dir, 10, 1024 * 1024);
            assertThat(queue.offerDetailed(TrafficQueueEntry.fromPrepared(prepared)))
                    .isEqualTo(TrafficSpillFileQueue.OfferResult.QUEUED);
            TrafficQueueEntry recovered = queue.pollEntry();
            assertThat(recovered).isNotNull();
            assertThat(recovered.prepared().searchRevision()).isEqualTo(revision);
            assertThat(recovered.prepared().operationId()).isEqualTo(prepared.operationId());
            assertThat(recovered.prepared().bulkNdjsonBytes()).isEqualTo(prepared.bulkNdjsonBytes());
            assertThat(queue.size()).isZero();
        } finally {
            deleteRecursively(dir);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void poll_preservesLargeBase64BodiesBeyondDefaultParserLimit(boolean preparedPoll)
            throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-large-body");
        try {
            byte[] body = new byte[16 * 1024 * 1024];
            for (int i = 0; i < body.length; i++) {
                body[i] = (byte) i;
            }
            Map<String, Object> document = Map.of(
                    "request", Map.of("url", Map.of("raw", "https://spill.example/large")),
                    "response", Map.of("body", Map.of(
                            "length", body.length, "b64", Base64.getEncoder().encodeToString(body))));
            byte[] bulkBytes = ExportLineCodec.bulkNdjsonBytes("large-spill-operation", document);
            TrafficQueueEntry entry = TrafficQueueEntry.fromPrepared(new PreparedExportDocument(
                    "large-spill-operation", "tool-burp-traffic", "traffic",
                    document, bulkBytes.length, bulkBytes, TrafficRouteBucket.SOURCE_PROXY_HISTORY_SNAPSHOT));
            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(dir, 10, 128L * 1024 * 1024);
            long dropsBefore = ExportStats.getTrafficSpillDrops();
            assertThat(queue.offerDetailed(entry)).isEqualTo(TrafficSpillFileQueue.OfferResult.QUEUED);

            if (preparedPoll) {
                TrafficQueueEntry recovered = queue.pollEntry();
                assertThat(recovered).isNotNull();
                assertThat(recovered.document()).isEqualTo(document);
                assertThat(recovered.prepared().operationId()).isEqualTo("large-spill-operation");
                assertThat(recovered.prepared().indexName()).isEqualTo("tool-burp-traffic");
                assertThat(recovered.prepared().indexKey()).isEqualTo("traffic");
                assertThat(recovered.prepared().trafficRouteKey())
                        .isEqualTo(TrafficRouteBucket.SOURCE_PROXY_HISTORY_SNAPSHOT);
                assertThat(recovered.prepared().estimatedBulkBytes()).isEqualTo(bulkBytes.length);
                assertThat(recovered.prepared().bulkNdjsonBytes()).isEqualTo(bulkBytes);
            } else {
                assertThat(queue.poll()).isEqualTo(document);
            }
            assertThat(queue.pollEntry()).isNull();
            assertThat(queue.size()).isZero();
            assertThat(queue.bytes()).isZero();
            assertThat(ExportStats.getTrafficSpillDrops()).isEqualTo(dropsBefore);
        } finally {
            deleteRecursively(dir);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"null", "[]", "\"damaged\"", "true", "7", "", "{broken"})
    void poll_skipsMalformedSpillAndDrainsNextDocument(String damagedContent) throws IOException {
        assertMalformedSpillDoesNotBlockNext(damagedContent, false);
    }

    @ParameterizedTest
    @ValueSource(strings = {"null", "[]", "\"damaged\"", "true", "7", "", "{broken"})
    void pollEntry_skipsMalformedSpillAndDrainsNextPreparedEntry(String damagedContent)
            throws IOException {
        assertMalformedSpillDoesNotBlockNext(damagedContent, true);
    }

    @Test
    void offerAndPoll_preservesFifoOrder() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-test");
        try {
            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(dir, 10, 1024 * 1024);
            assertThat(queue.offer(Map.of("id", 1, "url", "https://a"))).isTrue();
            assertThat(queue.offer(Map.of("id", 2, "url", "https://b"))).isTrue();

            Map<String, Object> first = queue.poll();
            Map<String, Object> second = queue.poll();
            Map<String, Object> empty = queue.poll();

            assertThat(first).isNotNull();
            assertThat(first.get("id")).isEqualTo(1);
            assertThat(second).isNotNull();
            assertThat(second.get("id")).isEqualTo(2);
            assertThat(empty).isNull();
            assertThat(queue.size()).isEqualTo(0);
            assertThat(queue.bytes()).isEqualTo(0);
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    void pollEntry_skipsInvalidPreparedBase64AndPreservesNextIdentity() throws IOException {
        assertMalformedSpillDoesNotBlockNext("""
                {"prepared":{"operation_id":"damaged","index_name":"tool-burp-traffic",
                "index_key":"traffic","bulk_ndjson_bytes":"!invalid-base64!"},"document":{}}
                """, true);
    }

    @Test
    void offer_rejectsWhenFileLimitReached() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-limit");
        try {
            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(dir, 1, 1024 * 1024);
            assertThat(queue.offer(Map.of("id", 1, "url", "https://a"))).isTrue();
            assertThat(queue.offer(Map.of("id", 2, "url", "https://b"))).isFalse();
            assertThat(queue.size()).isEqualTo(1);
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    void offer_rejectsWhenByteLimitReached() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-bytes");
        try {
            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(dir, 100, 400);
            assertThat(queue.offer(Map.of("id", 1, "url", "https://a"))).isTrue();
            assertThat(queue.offer(Map.of("id", 2, "payload", "x".repeat(512)))).isFalse();
            assertThat(queue.size()).isEqualTo(1);
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    void offer_usesProjectIdPrefixForSpillFileNames() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-project-prefix");
        try {
            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(
                    dir, 10, 1024 * 1024, "Burp Project:Alpha", 86_400_000L);
            assertThat(queue.offer(Map.of("id", 7, "url", "https://prefix.example"))).isTrue();

            try (Stream<Path> files = Files.list(dir)) {
                assertThat(files.map(path -> path.getFileName().toString()))
                        .anySatisfy(name -> assertThat(name).startsWith("burp-project-alpha-"));
            }
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    @ResourceLock("default-locale")
    void offer_usesAsciiSequenceDigitsUnderNonLatinLocale() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-locale");
        Locale original = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("ar-EG"));
            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(
                    dir, 10, 1024 * 1024, "locale-project", 86_400_000L);

            assertThat(queue.offer(Map.of("id", 8, "url", "https://locale.example"))).isTrue();
            try (Stream<Path> files = Files.list(dir)) {
                assertThat(files.map(path -> path.getFileName().toString()))
                        .anySatisfy(name -> assertThat(name)
                                .isEqualTo("locale-project-00000000000000000001.json"));
            }
        } finally {
            Locale.setDefault(original);
            deleteRecursively(dir);
        }
    }

    @Test
    void initializeFromDisk_discardsExistingSpillEnvelope() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-discard");
        try {
            String payload = "{\"meta\":{\"schema_version\":\"1\"},\"document\":{\"id\":99,\"url\":\"https://r\"}}";
            Files.writeString(
                    dir.resolve("test-project-00000000000000000001.json"),
                    payload,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING);

            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(dir, 10, 1024 * 1024);
            assertThat(queue.startupDiscardedCount()).isEqualTo(1);
            assertThat(queue.startupDiscardedBytes()).isGreaterThan(0);
            assertThat(queue.size()).isZero();
            assertThat(queue.poll()).isNull();
            assertThat(dir.resolve("test-project-00000000000000000001.json"))
                    .doesNotExist();
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    void initializeFromDisk_discardsLegacyPreparedEnvelopeWithoutReplay()
            throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-legacy-prepared");
        try {
            String payload = """
                    {
                      "meta":{"schema_version":"1"},
                      "document":{"id":99,"url":"https://legacy.example"},
                      "prepared":{
                        "index_name":"tool-burp-traffic",
                        "index_key":"traffic",
                        "estimated_bulk_bytes":3,
                        "bulk_ndjson_bytes":"e30K"
                      }
                    }
                    """;
            Files.writeString(
                    dir.resolve("test-project-00000000000000000001.json"),
                    payload,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.TRUNCATE_EXISTING);

            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(
                    dir, 10, 1024 * 1024);
            assertThat(queue.startupDiscardedCount()).isEqualTo(1L);
            assertThat(queue.pollEntry()).isNull();
            assertThat(dir.resolve("test-project-00000000000000000001.json"))
                    .doesNotExist();
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    void initializeFromDisk_preservesOtherProjectArtifacts() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-project-isolation");
        try {
            Path owned = dir.resolve("project-a-00000000000000000001.json");
            Path ownedTemp = dir.resolve("project-a-00000000000000000002.json.tmp");
            Path foreign = dir.resolve("project-b-00000000000000000001.json");
            Files.writeString(owned, "{}");
            Files.writeString(ownedTemp, "partial");
            Files.writeString(foreign, "{}");

            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(
                    dir, 10, 1024 * 1024, "Project A", 86_400_000L);

            assertThat(queue.startupDiscardedCount()).isEqualTo(1L);
            assertThat(owned).doesNotExist();
            assertThat(ownedTemp).doesNotExist();
            assertThat(foreign).exists();
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    void offerDetailed_preservesPreparedEntryForRefill() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-prepared");
        try {
            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(dir, 10, 1024 * 1024);
            TrafficQueueEntry entry = TrafficQueueEntry.from(
                    Map.of("id", 77, "url", "https://prepared.example"),
                    TrafficRouteBucket.proxyWebSocketHistory());

            assertThat(queue.offerDetailed(entry)).isEqualTo(TrafficSpillFileQueue.OfferResult.QUEUED);

            TrafficQueueEntry recovered = queue.pollEntry();
            assertThat(recovered).isNotNull();
            assertThat(recovered.prepared().operationId()).isEqualTo(entry.prepared().operationId());
            assertThat(recovered.prepared().bulkNdjsonBytes()).isEqualTo(entry.prepared().bulkNdjsonBytes());
            assertThat(recovered.prepared().estimatedBulkBytes()).isEqualTo(entry.prepared().estimatedBulkBytes());
            assertThat(recovered.prepared().trafficRouteKey())
                    .isEqualTo(TrafficRouteBucket.SOURCE_PROXY_WEBSOCKET_HISTORY);
            assertThat(recovered.document()).isEqualTo(entry.document());
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    void constructor_doesNotCreateSpillDirectory_untilFirstWrite() throws IOException {
        Path parent = TestPathSupport.createDirectory("traffic-spill-lazy-parent");
        Path dir = parent.resolve("spill-not-created-yet");
        try {
            assertThat(Files.exists(dir)).isFalse();

            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(dir, 10, 1024 * 1024);

            assertThat(Files.exists(dir)).isFalse();
            assertThat(queue.offer(Map.of("id", 1, "url", "https://lazy.example"))).isTrue();
            assertThat(Files.isDirectory(dir)).isTrue();
        } finally {
            deleteRecursively(parent);
        }
    }

    @Test
    void offerDetailed_rejectsWhenLowDiskThresholdWouldBeBreached() throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-low-disk");
        try {
            DiskSpaceGuard.resetForTests();
            DiskSpaceGuard.setUsableSpaceOverride(path -> DiskSpaceGuard.MIN_FREE_BYTES - 1);

            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(dir, 10, 1024 * 1024);
            assertThat(queue.offerDetailed(Map.of("id", 1, "url", "https://a")))
                    .isEqualTo(TrafficSpillFileQueue.OfferResult.REJECTED_LOW_DISK);
            assertThat(queue.size()).isEqualTo(0);
        } finally {
            DiskSpaceGuard.resetForTests();
            deleteRecursively(dir);
        }
    }

    private static void assertMalformedSpillDoesNotBlockNext(
            String damagedContent, boolean preparedPoll) throws IOException {
        Path dir = TestPathSupport.createDirectory("traffic-spill-malformed");
        List<String> errors = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if ("ERROR".equals(level) && message.startsWith("[TrafficSpill]") && message.contains("parse_failed=")) {
                errors.add(message);
            }
        };
        Logger.registerListener(listener);
        try {
            TrafficSpillFileQueue queue = new TrafficSpillFileQueue(dir, 10, 1024 * 1024);
            TrafficQueueEntry damaged = TrafficQueueEntry.from(Map.of("id", 1));
            Map<String, Object> validDocument = Map.of(
                    "request", Map.of("url", Map.of("raw", "https://spill.example/retained")));
            byte[] validBytes = ExportLineCodec.bulkNdjsonBytes("valid-spill-operation", validDocument);
            TrafficQueueEntry valid = TrafficQueueEntry.fromPrepared(new PreparedExportDocument(
                    "valid-spill-operation", "tool-burp-traffic", "traffic",
                    validDocument, validBytes.length, validBytes,
                    TrafficRouteBucket.SOURCE_PROXY_WEBSOCKET_HISTORY));
            assertThat(queue.offerDetailed(damaged)).isEqualTo(TrafficSpillFileQueue.OfferResult.QUEUED);
            assertThat(queue.offerDetailed(valid)).isEqualTo(TrafficSpillFileQueue.OfferResult.QUEUED);
            Path firstFile = dir.resolve("test-project-00000000000000000001.json");
            // Keep allocation unchanged to isolate malformed-content handling from file resizing.
            byte[] replacement = new byte[Math.toIntExact(Files.size(firstFile))];
            Arrays.fill(replacement, (byte) ' ');
            byte[] damagedBytes = damagedContent.getBytes(StandardCharsets.UTF_8);
            System.arraycopy(damagedBytes, 0, replacement, 0, damagedBytes.length);
            Files.write(firstFile, replacement);
            long dropsBefore = ExportStats.getTrafficSpillDrops();
            long parseDropsBefore = ExportStats.getTrafficDropReasonCount("spill_parse_failed");

            if (preparedPoll) {
                TrafficQueueEntry recovered = queue.pollEntry();
                assertThat(recovered).isNotNull();
                assertThat(recovered.document()).isEqualTo(valid.document());
                assertThat(recovered.prepared().operationId()).isEqualTo(valid.prepared().operationId());
                assertThat(recovered.prepared().bulkNdjsonBytes()).isEqualTo(valid.prepared().bulkNdjsonBytes());
                assertThat(recovered.prepared().trafficRouteKey())
                        .isEqualTo(TrafficRouteBucket.SOURCE_PROXY_WEBSOCKET_HISTORY);
                assertThat(queue.pollEntry()).isNull();
            } else {
                assertThat(queue.poll()).isEqualTo(valid.document());
                assertThat(queue.poll()).isNull();
            }
            assertThat(errors).hasSize(1);
            assertThat(ExportStats.getTrafficSpillDrops()).isEqualTo(dropsBefore + 1);
            assertThat(ExportStats.getTrafficDropReasonCount("spill_parse_failed"))
                    .isEqualTo(parseDropsBefore + 1);
            assertThat(queue.size()).isZero();
            assertThat(queue.bytes()).isZero();
            try (Stream<Path> files = Files.list(dir)) {
                assertThat(files).isEmpty();
            }
        } finally {
            Logger.unregisterListener(listener);
            deleteRecursively(dir);
        }
    }

    private static void deleteRecursively(Path root) throws IOException {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (Stream<Path> paths = Files.walk(root)) {
            paths.sorted(Comparator.reverseOrder())
                    .forEach(path -> {
                        try {
                            Files.deleteIfExists(path);
                        } catch (IOException ignored) {
                            // Best-effort cleanup for temp test files.
                        }
                    });
        }
    }
}
