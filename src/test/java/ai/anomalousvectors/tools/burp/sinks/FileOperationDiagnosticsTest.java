package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Predicate;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.ControlStatusBridge;
import ai.anomalousvectors.tools.burp.utils.DiskSpaceGuard;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.ExportLineCodec;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;

/** Verifies file diagnostics release both ownership layers without changing write semantics. */
class FileOperationDiagnosticsTest {
    private final ConfigState.State previous = RuntimeConfig.getState();
    private Path root;
    private Object rootOwner;
    private final List<String> messages = Collections.synchronizedList(new ArrayList<>());
    private final Logger.LogListener capture = (level, message) -> messages.add(level + " " + message);

    enum Route { JSONL, BULK_SINGLE, BULK_BATCH, BULK_FALLBACK }

    @BeforeEach
    void initialize() throws Exception {
        ExportReporterLifecycle.resetForTests();
        root = TestPathSupport.createDirectory("file-operation-diagnostics");
        configure(false);
        FileExportService.createSelectedExportFiles(List.of("traffic"));
        rootOwner = Reflect.getStaticConcurrentHashMap(FileExportService.class, "ROOT_STATES")
                .get(root.toAbsolutePath().normalize().toString());
        assertThat(rootOwner).isNotNull();
        Logger.registerListener(capture);
    }

    @AfterEach
    void cleanup() throws Exception {
        Logger.unregisterListener(capture);
        ControlStatusBridge.clear();
        DiskSpaceGuard.resetForTests();
        ExportReporterLifecycle.resetForTests();
        RuntimeConfig.updateState(previous);
        TestPathSupport.cleanupExportArtifacts(root);
        Files.deleteIfExists(root);
    }

    @ParameterizedTest
    @EnumSource(Route.class)
    void retryPublishesAfterRollbackAndOutsideBothMonitors(Route route) throws Exception {
        AtomicInteger attempts = new AtomicInteger();
        PreparedExportDocument document = document(route, false);
        RotatingLineFileSink sink = sink(route, (target, bytes) -> {
            if (attempts.incrementAndGet() == 1) {
                Files.write(target, java.util.Arrays.copyOf(bytes, bytes.length / 2), StandardOpenOption.APPEND);
                throw new IOException("bounded partial append");
            }
            Files.write(target, bytes, StandardOpenOption.APPEND);
        });
        long written = observeUnlocked(() -> append(sink, route, document),
                message -> message.contains("Write retry"), sink, rootOwner);
        byte[] expected = encoded(route, document);
        assertThat(written).isEqualTo(expected.length);
        assertThat(Files.readAllBytes(output(route))).isEqualTo(expected);
        assertThat(attempts).hasValue(2);
        assertThat(FileExportStats.getRetryAttemptCount("traffic")).isEqualTo(1L);
        assertThat(messages).filteredOn(message -> message.startsWith("WARN ")).hasSize(1);
    }

    @ParameterizedTest
    @EnumSource(Route.class)
    void exhaustedRetriesPreserveEachDetailAndOriginalBytes(Route route) throws Exception {
        AtomicInteger attempts = new AtomicInteger();
        RotatingLineFileSink sink = sink(route, (target, bytes) -> {
            int attempt = attempts.incrementAndGet();
            Files.write(target, java.util.Arrays.copyOf(bytes, bytes.length / 2), StandardOpenOption.APPEND);
            throw new IOException("bounded failure " + attempt);
        });
        long written = observeUnlocked(() -> append(sink, route, document(route, false)),
                message -> message.contains("Write failed"), sink, rootOwner);
        assertThat(written).isZero();
        assertThat(Files.size(output(route))).isZero();
        assertThat(attempts).hasValue(3);
        assertThat(FileExportStats.getRetryAttemptCount("traffic")).isEqualTo(2L);
        assertThat(messages).hasSize(3);
        assertThat(messages.get(0)).contains("WARN", "retry 2/3", "bounded failure 1");
        assertThat(messages.get(1)).contains("WARN", "retry 3/3", "bounded failure 2");
        assertThat(messages.get(2)).contains("ERROR", "after 3 attempt(s)", "bounded failure 3");
    }

    @ParameterizedTest
    @EnumSource(Route.class)
    void serializationFailureReleasesEstimateAndAppendMonitors(Route route) throws Exception {
        if (route == Route.BULK_BATCH) route = Route.BULK_FALLBACK;
        Route selected = route;
        RotatingLineFileSink sink = sink(selected, (target, bytes) -> {
            throw new AssertionError("Invalid serialization must not reach append");
        });
        PreparedExportDocument malformed = document(Route.BULK_FALLBACK, true);
        assertThat(observeUnlocked(() -> sink.estimateBytes(malformed),
                message -> message.contains("serialize failed"), sink, rootOwner)).isZero();
        assertThat(observeUnlocked(() -> append(sink, selected, malformed),
                message -> message.contains("serialize failed"), sink, rootOwner)).isZero();
        assertThat(messages).hasSize(2).allMatch(message -> message.startsWith("ERROR "));
    }

    @Test
    void nestedIntegrityFailureReleasesSinkAndDirectoryBeforeLogAndStatus() throws Exception {
        var sink = new BulkNdjsonFileSink(root, "tool-burp-traffic", "traffic");
        Files.delete(root.resolve("tool-burp-traffic.ndjson"));
        AtomicBoolean statusHeldLock = new AtomicBoolean();
        ControlStatusBridge.register(message -> statusHeldLock.set(
                Thread.holdsLock(rootOwner) || Thread.holdsLock(sink)));
        assertThat(observeUnlocked(() -> sink.appendDocument(document(Route.BULK_SINGLE, false)),
                message -> message.contains("integrity lost"), sink, rootOwner)).isZero();
        assertThat(statusHeldLock).isFalse();
        assertThat(FileExportStats.getArtifactIntegrity("traffic"))
                .isEqualTo(FileExportStats.ArtifactIntegrity.FAILED);
    }

    @Test
    void capRefusalPublishesAfterDirectoryDisableTransition() throws Exception {
        configure(true);
        AtomicInteger statusCount = new AtomicInteger();
        ControlStatusBridge.register(message -> {
            assertThat(Thread.holdsLock(rootOwner)).isFalse();
            statusCount.incrementAndGet();
        });
        observeUnlocked(() -> { FileExportService.emit(document(Route.BULK_SINGLE, false)); return 0L; },
                message -> message.contains("total cap"), rootOwner);
        assertThat(statusCount).hasValue(1);
        assertThat(FileExportStats.getFailureCount("traffic")).isEqualTo(1L);
        assertThat(Files.size(output(Route.BULK_SINGLE))).isZero();
    }

    @Test
    void lowDiskRefusalReleasesOwnershipBeforeForcedStop() throws Exception {
        RuntimeConfig.setExportRunning(true);
        DiskSpaceGuard.setUsableSpaceOverride(ignored -> DiskSpaceGuard.MIN_FREE_BYTES - 1L);
        var sink = new BulkNdjsonFileSink(root, "tool-burp-traffic", "traffic");
        ControlStatusBridge.register(message -> {
            assertThat(Thread.holdsLock(rootOwner)).isFalse();
            assertThat(Thread.holdsLock(sink)).isFalse();
        });
        assertThat(observeUnlocked(() -> sink.appendDocument(document(Route.BULK_SINGLE, false)),
                message -> message.startsWith("Low disk space:"), sink, rootOwner)).isZero();
        assertThat(RuntimeConfig.isExportRunning()).isFalse();
        assertThat(Files.size(output(Route.BULK_SINGLE))).isZero();
        assertThat(messages).anyMatch(message -> message.contains("Forced stop due to low disk space"));
    }

    @Test
    void closeWarningsReleaseDirectoryAndRetainBothFailures() throws Exception {
        Reflect.get(rootOwner, "directoryLock", FileLock.class).release();
        Reflect.get(rootOwner, "lockChannel", FileChannel.class).close();
        FileLock lock = mock(FileLock.class);
        FileChannel channel = mock(FileChannel.class);
        when(lock.isValid()).thenReturn(true);
        doThrow(new IOException("bounded lock release")).when(lock).release();
        doThrow(new IOException("bounded channel close")).when(channel).close();
        Reflect.set(rootOwner, "directoryLock", lock);
        Reflect.set(rootOwner, "lockChannel", channel);
        observeUnlocked(() -> { FileExportService.resetForRuntime(); return 0L; },
                message -> message.contains("Directory lock release failed"), rootOwner);
        assertThat(messages).hasSize(2);
        assertThat(messages.get(0)).contains("WARN", "bounded lock release");
        assertThat(messages.get(1)).contains("WARN", "bounded channel close");
    }

    @Test
    void retiredOperationCannotPublishRemainingStatusIntoSuccessorRun() {
        RuntimeConfig.setExportRunning(true);
        AtomicInteger statuses = new AtomicInteger();
        ControlStatusBridge.register(ignored -> statuses.incrementAndGet());
        Logger.LogListener restart = (level, message) -> {
            if (!message.equals("[Files] bounded retirement")) return;
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.setExportRunning(true);
        };
        Logger.registerListener(restart);
        try {
            FileOperationDiagnostics.call(diagnostics -> {
                diagnostics.error("[Files] bounded retirement");
                diagnostics.status("Must remain in the retired run");
                diagnostics.warn("Must not reach the successor");
                return null;
            });
            assertThat(statuses).hasValue(0);
            assertThat(messages).containsExactly("ERROR [Files] bounded retirement");
        } finally {
            Logger.unregisterListener(restart);
        }
    }

    @Test
    void exceptionalOperationStillPublishesAndReleasesItsCollector() {
        assertThatThrownBy(() -> FileOperationDiagnostics.call(diagnostics -> {
            diagnostics.warn("[Files] bounded exceptional outcome");
            throw new IllegalStateException("bounded operation failure");
        })).isInstanceOf(IllegalStateException.class).hasMessage("bounded operation failure");
        FileOperationDiagnostics.call(diagnostics -> null);
        assertThat(messages).containsExactly("WARN [Files] bounded exceptional outcome");
    }

    @Test
    void failedRollbackRetainsItsOwnDetailAndDoesNotRetry() throws Exception {
        Files.writeString(output(Route.BULK_SINGLE), "seed");
        FileExportService.resetForRuntime();
        FileExportService.createSelectedExportFiles(List.of("traffic"));
        rootOwner = Reflect.getStaticConcurrentHashMap(FileExportService.class, "ROOT_STATES")
                .get(root.toAbsolutePath().normalize().toString());
        messages.clear();
        AtomicInteger attempts = new AtomicInteger();
        var sink = new BulkNdjsonFileSink(root, "tool-burp-traffic", "traffic", (target, bytes) -> {
            attempts.incrementAndGet();
            Files.delete(target);
            Files.createDirectory(target);
            throw new IOException("bounded append failure before rollback");
        });
        try {
            assertThat(observeUnlocked(() -> sink.appendDocument(document(Route.BULK_SINGLE, false)),
                    message -> message.contains("Cannot safely retry"), sink, rootOwner)).isZero();
            assertThat(attempts).hasValue(1);
            assertThat(messages).hasSize(2);
            assertThat(messages.get(0)).contains("ERROR", "Cannot safely retry partial append");
            assertThat(messages.get(1)).contains("ERROR", "after 1 attempt(s)", "bounded append failure");
        } finally {
            Files.deleteIfExists(output(Route.BULK_SINGLE));
        }
    }

    @Test
    void fallbackBatchRetainsAllPerDocumentFailures() throws Exception {
        AtomicInteger attempts = new AtomicInteger();
        var sink = new BulkNdjsonFileSink(root, "tool-burp-traffic", "traffic", (target, bytes) -> {
            attempts.incrementAndGet();
            throw new IOException("bounded batch failure");
        });
        PreparedExportDocument first = document(Route.BULK_FALLBACK, false);
        assertThat(observeUnlocked(() -> sink.appendBatch(List.of(first, first)),
                message -> message.contains("Write retry"), sink, rootOwner)).isZero();
        assertThat(attempts).hasValue(6);
        assertThat(messages).hasSize(6);
        assertThat(messages).filteredOn(message -> message.startsWith("WARN ")).hasSize(4);
        assertThat(messages).filteredOn(message -> message.startsWith("ERROR ")).hasSize(2);
        assertThat(FileExportStats.getRetryAttemptCount("traffic")).isEqualTo(4L);
        assertThat(Files.size(output(Route.BULK_SINGLE))).isZero();
    }

    @Test
    void fallbackBatchKeepsItsWritesContiguousWithAConcurrentAppend() throws Exception {
        CountDownLatch firstWrite = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch competitorReady = new CountDownLatch(1);
        AtomicInteger writes = new AtomicInteger();
        List<String> order = Collections.synchronizedList(new ArrayList<>());
        var sink = new BulkNdjsonFileSink(root, "tool-burp-traffic", "traffic", (target, bytes) -> {
            if (writes.incrementAndGet() == 1) {
                firstWrite.countDown();
                await(release);
            }
            order.add(Thread.currentThread().getName());
            Files.write(target, bytes, StandardOpenOption.APPEND);
        });
        PreparedExportDocument document = document(Route.BULK_FALLBACK, false);
        try (var workers = Executors.newFixedThreadPool(2)) {
            var batch = workers.submit(() -> sink.appendBatch(List.of(document, document)));
            try {
                assertThat(firstWrite.await(3L, TimeUnit.SECONDS)).isTrue();
                var competitor = workers.submit(() -> {
                    competitorReady.countDown();
                    return sink.appendDocument(document);
                });
                assertThat(competitorReady.await(3L, TimeUnit.SECONDS)).isTrue();
                release.countDown();
                assertThat(batch.get(3L, TimeUnit.SECONDS)).isEqualTo(2L * encoded(Route.BULK_FALLBACK, document).length);
                assertThat(competitor.get(3L, TimeUnit.SECONDS)).isPositive();
            } finally {
                release.countDown();
            }
        }
        assertThat(order).hasSize(3);
        assertThat(order.get(0)).isEqualTo(order.get(1)).isNotEqualTo(order.get(2));
        assertThat(Files.readString(output(Route.BULK_SINGLE)))
                .isEqualTo(new String(encoded(Route.BULK_FALLBACK, document), StandardCharsets.UTF_8).repeat(3));
    }

    @Test
    void retiredOperationDiscardsDiagnosticsAfterBlockedStorageWork() {
        RuntimeConfig.setExportRunning(true);
        FileOperationDiagnostics.call(diagnostics -> {
            diagnostics.warn("Must not leave the retired operation");
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.setExportRunning(true);
            return null;
        });
        assertThat(messages).isEmpty();
    }

    @Test
    void acceptedStopDrainRetainsItsDiagnosticOwnership() {
        RuntimeConfig.setExportRunning(true);
        var token = RuntimeConfig.currentExportRunToken();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStopping(true);
        ExportRunContext.callForDrain(token, () -> FileOperationDiagnostics.call(diagnostics -> {
            diagnostics.warn("[Files] accepted Stop drain");
            return null;
        }));
        assertThat(messages).containsExactly("WARN [Files] accepted Stop drain");
    }

    private static void await(CountDownLatch release) throws IOException {
        try {
            if (!release.await(5L, TimeUnit.SECONDS)) throw new IOException("Write fixture timed out");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException(interrupted);
        }
    }

    private void configure(boolean cap) throws IOException {
        RuntimeConfig.updateState(ConfigJsonMapper.parseState("""
                {"dataSources":["traffic"],"scope":["all"],"sinks":{"files":{"enabled":true,
                "path":"%s","formats":["jsonl","bulkNdjson"],
                "limits":{"totalEnabled":%s,"totalGb":0.000000001}},"database":{"enabled":false}}}
                """.formatted(root.toString().replace("\\", "\\\\"), cap)));
    }

    private RotatingLineFileSink sink(Route route, RotatingLineFileSink.FileAppendOperation append) {
        return route == Route.JSONL
                ? new JsonlFileSink(root, "tool-burp-traffic", "traffic", append)
                : new BulkNdjsonFileSink(root, "tool-burp-traffic", "traffic", append);
    }

    private static PreparedExportDocument document(Route route, boolean malformed) throws IOException {
        Map<String, Object> source = malformed ? Map.of("unsupported", new Object()) : Map.of("fixture", "bounded");
        if (route == Route.BULK_FALLBACK || malformed) {
            return new PreparedExportDocument("fixture-id", "tool-burp-traffic", "traffic", source, 0L, null);
        }
        return ExportDocumentIdentity.prepare("tool-burp-traffic", "traffic", source);
    }

    private Path output(Route route) {
        return root.resolve("tool-burp-traffic" + (route == Route.JSONL ? ".jsonl" : ".ndjson"));
    }

    private static long append(RotatingLineFileSink sink, Route route, PreparedExportDocument document) {
        return route == Route.BULK_BATCH || route == Route.BULK_FALLBACK
                ? sink.appendBatch(List.of(document)) : sink.appendDocument(document);
    }

    private static byte[] encoded(Route route, PreparedExportDocument document) throws IOException {
        return (route == Route.JSONL ? ExportLineCodec.jsonDocumentLine(document.document())
                : String.join("", ExportLineCodec.bulkNdjsonLines(document))).getBytes(StandardCharsets.UTF_8);
    }

    /** Holds a direct listener while an independent observer acquires every storage owner. */
    private long observeUnlocked(Callable<Long> action, Predicate<String> relevant, Object... owners) throws Exception {
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicBoolean heldLock = new AtomicBoolean();
        AtomicBoolean observed = new AtomicBoolean();
        Logger.LogListener held = (level, message) -> {
            if (!relevant.test(message) || !observed.compareAndSet(false, true)) return;
            for (Object owner : owners) heldLock.compareAndSet(false, Thread.holdsLock(owner));
            entered.countDown();
            try {
                if (!release.await(10L, TimeUnit.SECONDS)) throw new AssertionError("Listener fixture timed out");
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new AssertionError(interrupted);
            }
        };
        Logger.registerListener(held);
        try (var workers = Executors.newFixedThreadPool(2)) {
            var operation = workers.submit(action);
            try {
                assertThat(entered.await(5L, TimeUnit.SECONDS)).isTrue();
                assertThat(heldLock).isFalse();
                workers.submit(() -> {
                    for (Object owner : owners) {
                        synchronized (owner) { assertThat(Thread.holdsLock(owner)).isTrue(); }
                    }
                }).get(3L, TimeUnit.SECONDS);
            } finally {
                release.countDown();
            }
            return operation.get(10L, TimeUnit.SECONDS);
        } finally {
            release.countDown();
            Logger.unregisterListener(held);
        }
    }
}
