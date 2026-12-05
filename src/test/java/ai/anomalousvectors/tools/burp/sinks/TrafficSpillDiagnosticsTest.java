package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantLock;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.DiskSpaceGuard;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.ManagedStorageQuota;

/** Verifies per-file diagnostics retain detail without holding queue mutation ownership. */
class TrafficSpillDiagnosticsTest {
    private enum Failure {
        WRITE, READ, PARSE, ENTRY_READ, ENTRY_PARSE, PURGE, LOW_DISK,
        QUOTA_POLL, QUOTA_ENTRY, QUOTA_CLEAR, QUOTA_PURGE, QUOTA_EXPIRE
    }

    private Path root;
    private TrafficSpillFileQueue queue;
    private final List<String> logs = new CopyOnWriteArrayList<>();
    private final Logger.LogListener capture = (level, message) -> {
        if (message.startsWith("[TrafficSpill]")) logs.add(level + " " + message);
    };

    @BeforeEach
    void initialize() throws IOException {
        ExportReporterLifecycle.resetForTests();
        root = TestPathSupport.createDirectory("spill-diagnostics");
        queue = new TrafficSpillFileQueue(root, 20L, 1_000_000L);
        Logger.registerListener(capture);
    }

    @AfterEach
    void cleanup() throws IOException {
        Logger.unregisterListener(capture);
        DiskSpaceGuard.resetForTests();
        ExportReporterLifecycle.resetForTests();
        if (root != null && Files.exists(root)) {
            try (var paths = Files.walk(root)) {
                for (Path path : paths.sorted(Comparator.reverseOrder()).toList()) Files.delete(path);
            }
        }
    }

    @ParameterizedTest
    @EnumSource(Failure.class)
    void heldDiagnosticDoesNotBlockIndependentQueueObservation(Failure failure) throws Exception {
        prepare(failure);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicBoolean first = new AtomicBoolean(true);
        AtomicBoolean expired = new AtomicBoolean();
        Logger.LogListener held = (level, message) -> {
            if (!(message.startsWith("[TrafficSpill]") || message.startsWith("Low disk space:"))
                    || !first.compareAndSet(true, false)) return;
            entered.countDown();
            try {
                if (!release.await(10L, TimeUnit.SECONDS)) expired.set(true);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                expired.set(true);
            }
        };
        Logger.registerListener(held);
        try (var workers = Executors.newFixedThreadPool(2)) {
            var mutation = workers.submit(() -> execute(failure));
            try {
                assertThat(entered.await(5L, TimeUnit.SECONDS)).isTrue();
                var observation = workers.submit(() -> List.of((long) queue.size(), queue.bytes()));
                assertThat(observation.get(5L, TimeUnit.SECONDS)).hasSize(2);
            } finally {
                release.countDown();
                mutation.get(5L, TimeUnit.SECONDS);
            }
            assertThat(expired).isFalse();
        } finally {
            Logger.unregisterListener(held);
        }
    }

    @Test
    void purgePublishesEveryDistinctErrorBeforeContinuingAndRetainsFifo() throws Exception {
        for (int i = 1; i <= 3; i++) queue.offer(Map.of("id", i));
        Files.writeString(file(1), "{x");
        Files.writeString(file(2), "{y");
        Files.writeString(file(3), "null");
        assertThat(queue.removeIf(entry -> false)).isEqualTo(3);
        assertThat(logs).hasSize(3).allMatch(line -> line.startsWith("ERROR "));
        assertThat(logs.get(0)).contains("Purge read failed:", "'x'");
        assertThat(logs.get(1)).contains("Purge read failed:", "'y'");
        assertThat(logs.get(2)).contains("Traffic spill must contain a JSON object");
        assertThat(queue.bytes()).isZero();
        queue.offer(Map.of("id", "first"));
        queue.offer(Map.of("id", "second"));
        assertThat(queue.poll()).isEqualTo(Map.of("id", "first"));
        assertThat(queue.poll()).isEqualTo(Map.of("id", "second"));
    }

    @Test
    void reentrantPurgeListenerCannotInvalidateIterationOrRemoveNewEntries() throws Exception {
        queue.offer(Map.of("id", "damaged"));
        queue.offer(Map.of("id", "old"));
        Files.writeString(file(1), "null");
        AtomicBoolean first = new AtomicBoolean(true);
        Logger.LogListener mutate = (level, message) -> {
            if (message.contains("Purge read failed:") && first.compareAndSet(true, false)) {
                assertThat(queue.size()).isEqualTo(1);
                queue.clear();
                assertThat(queue.offer(Map.of("id", "new"))).isTrue();
            }
        };
        Logger.registerListener(mutate);
        try {
            assertThat(queue.removeIf(entry -> true)).isEqualTo(1);
            assertThat(queue.poll()).isEqualTo(Map.of("id", "new"));
            assertThat(queue.poll()).isNull();
        } finally {
            Logger.unregisterListener(mutate);
        }
    }

    @Test
    void quotaFailureRemainsOneWarningPerAffectedFile() throws Exception {
        queue.offer(Map.of("id", "first"));
        queue.offer(Map.of("id", "second"));
        withQuotaFailure(() -> queue.removeIf(entry -> true));
        assertThat(logs).hasSize(2).allMatch(line -> line.startsWith("WARN ")
                && line.contains("Unable to update project quota after deletion: error=IOException."));
    }

    @Test
    void startupDiagnosticsRunWithoutTheQueueLock() throws Exception {
        Path blocked = Files.createDirectory(file(1));
        Files.writeString(blocked.resolve("held"), "fixture");
        Files.writeString(file(2), "{}");
        ReentrantLock lock = Reflect.get(queue, "lock", ReentrantLock.class);
        Logger.LogListener verify = (level, message) -> {
            if (message.startsWith("[TrafficSpill]")) assertThat(lock.isHeldByCurrentThread()).isFalse();
        };
        Logger.registerListener(verify);
        try {
            withQuotaFailure(() -> {
                Reflect.call(queue, "initializeFromDisk");
                return null;
            });
            assertThat(logs).anyMatch(line -> line.contains("Unable to discard abandoned spill file"))
                    .anyMatch(line -> line.contains("Unable to update project quota"))
                    .anyMatch(line -> line.contains("Discarded 1 abandoned spill documents"));
        } finally {
            Logger.unregisterListener(verify);
        }
    }

    private void prepare(Failure failure) throws IOException {
        if (failure == Failure.WRITE) {
            Files.delete(root);
            Files.writeString(root, "not a directory");
            return;
        }
        if (failure == Failure.LOW_DISK) {
            DiskSpaceGuard.setUsableSpaceOverride(path -> DiskSpaceGuard.MIN_FREE_BYTES - 1L);
            return;
        }
        queue.offer(Map.of("id", "first"));
        switch (failure) {
            case READ, ENTRY_READ -> Files.delete(file(1));
            case PARSE, ENTRY_PARSE, PURGE -> Files.writeString(file(1), "{broken");
            case QUOTA_EXPIRE -> Files.setLastModifiedTime(file(1), FileTime.fromMillis(1L));
            default -> { }
        }
    }

    private Object execute(Failure failure) throws Exception {
        return switch (failure) {
            case WRITE, LOW_DISK -> queue.offerDetailed(Map.of("id", "refused"));
            case READ, PARSE -> queue.poll();
            case ENTRY_READ, ENTRY_PARSE -> queue.pollEntry();
            case PURGE -> queue.removeIf(entry -> true);
            case QUOTA_POLL -> withQuotaFailure(queue::poll);
            case QUOTA_ENTRY -> withQuotaFailure(queue::pollEntry);
            case QUOTA_CLEAR -> withQuotaFailure(queue::clear);
            case QUOTA_PURGE -> withQuotaFailure(() -> queue.removeIf(entry -> true));
            case QUOTA_EXPIRE -> withQuotaFailure(() -> queue.canAcceptBytes(1L));
        };
    }

    private <T> T withQuotaFailure(java.util.concurrent.Callable<T> action) throws Exception {
        IOException failure = new IOException("fixture quota failure");
        try (var quota = mockStatic(ManagedStorageQuota.class, CALLS_REAL_METHODS)) {
            quota.when(() -> ManagedStorageQuota.release(
                    org.mockito.ArgumentMatchers.any(Path.class),
                    org.mockito.ArgumentMatchers.eq(ManagedStorageQuota.Category.TRAFFIC_SPILL),
                    org.mockito.ArgumentMatchers.eq("test-project"),
                    org.mockito.ArgumentMatchers.anyLong())).thenThrow(failure);
            return action.call();
        }
    }

    private Path file(int sequence) {
        return root.resolve(String.format(java.util.Locale.ROOT, "test-project-%020d.json", sequence));
    }
}
