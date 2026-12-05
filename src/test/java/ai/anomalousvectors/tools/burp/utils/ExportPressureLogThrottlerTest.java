package ai.anomalousvectors.tools.burp.utils;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;

/** Tests throttled aggregation for high-volume export pressure logs. */
class ExportPressureLogThrottlerTest {

    @Test
    void deferredPublicationCountsBeforeCompletionAndCannotReappearInTheNextRun() {
        List<String> logs = new ArrayList<>();
        var scoped = new ExportPressureLogThrottler.RunScoped(() ->
                new ExportPressureLogThrottler("Deferred", 30_000L, () -> 1_000L, logs::add));
        RuntimeConfig.setExportRunning(true);
        var old = RuntimeConfig.currentExportRunToken();
        Runnable pending = scoped.recordDeferred("read_failed", 3L,
                () -> { throw new AssertionError("Retired context must not be evaluated"); });
        assertThat(logs).isEmpty();
        RuntimeConfig.setExportRunning(false);
        scoped.finish(old);
        assertThat(logs).singleElement().asString().contains("read_failed=3", "run=" + old.generation());
        RuntimeConfig.setExportRunning(true);
        scoped.record("read_failed", 1L, null);
        pending.run();
        pending.run();
        assertThat(logs).hasSize(2);
        assertThat(logs.getLast()).contains("read_failed=1");
    }

    @Test
    void deferredPublicationRetainsImmediateFirstNoticeAndThrottle() {
        List<String> logs = new ArrayList<>();
        var scoped = new ExportPressureLogThrottler.RunScoped(() ->
                new ExportPressureLogThrottler("Deferred", 30_000L, () -> 1_000L, logs::add));
        RuntimeConfig.setExportRunning(true);
        Runnable first = scoped.recordDeferred("write_failed", 1L, () -> "first context");
        assertThat(logs).isEmpty();
        first.run();
        scoped.recordDeferred("write_failed", 4L, null).run();
        first.run();
        assertThat(logs).singleElement().asString().contains("write_failed=1", "first context");
        scoped.finish(RuntimeConfig.currentExportRunToken());
        assertThat(logs).hasSize(2);
        assertThat(logs.getLast()).contains("write_failed=5");
    }

    @AfterEach
    void stopRun() {
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStopping(false);
    }

    @Test
    void runOwnedTotalsRestartImmediatelyAndFinalFlushIncludesTheThrottleRemainder() {
        AtomicLong now = new AtomicLong(1_000L);
        List<String> logs = new ArrayList<>();
        var scoped = new ExportPressureLogThrottler.RunScoped(() ->
                new ExportPressureLogThrottler("TestPressure", 30_000L, now::get, logs::add));
        RuntimeConfig.setExportRunning(true);
        var old = RuntimeConfig.currentExportRunToken();
        scoped.record("spill_queued", 1, null);
        scoped.record("spill_queued", 4, null);
        RuntimeConfig.setExportRunning(false);
        scoped.finish(old);
        scoped.finish(old);
        assertThat(logs).hasSize(2);
        assertThat(logs.getLast()).contains("spill_queued=5", "run=" + old.generation());

        RuntimeConfig.setExportRunning(true);
        var current = RuntimeConfig.currentExportRunToken();
        scoped.record("spill_queued", 1, null);
        assertThat(logs).hasSize(3);
        assertThat(logs.getLast()).contains("spill_queued=1").doesNotContain("spill_queued=6");
        ExportRunContext.call(old, () -> {
            scoped.record("stale", 99, null);
            scoped.finish(old);
            return null;
        });
        scoped.record("spill_queued", 2, null);
        RuntimeConfig.setExportRunning(false);
        scoped.finish(current);
        scoped.finish(old);
        assertThat(logs).hasSize(4);
        assertThat(logs.getLast()).contains("spill_queued=3").doesNotContain("stale");
    }

    @Test
    void acceptedStopDrainEventsCountUntilRetirementWithoutRecreatingCompletedState() {
        List<String> logs = new ArrayList<>();
        var scoped = new ExportPressureLogThrottler.RunScoped(() ->
                new ExportPressureLogThrottler("TestPressure", 30_000L, () -> 1_000L, logs::add));
        RuntimeConfig.setExportRunning(true);
        var token = RuntimeConfig.currentExportRunToken();
        scoped.record("retry_queue_full", 1, null);
        RuntimeConfig.invalidateExportRun();
        RuntimeConfig.setExportStopping(true);
        scoped.record("retry_queue_full", 4, null);
        scoped.finish(token);
        scoped.record("retry_queue_full", 90, null);
        scoped.finish(token);
        assertThat(logs).hasSize(2);
        assertThat(logs.getLast()).contains("retry_queue_full=5");
    }

    @Test
    void concurrentProducersKeepExactTotals() {
        List<String> logs = new CopyOnWriteArrayList<>();
        var scoped = new ExportPressureLogThrottler.RunScoped(() ->
                new ExportPressureLogThrottler("TestPressure", 30_000L, () -> 1_000L, logs::add));
        RuntimeConfig.setExportRunning(true);
        var token = RuntimeConfig.currentExportRunToken();
        List<CompletableFuture<Void>> producers = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            producers.add(CompletableFuture.runAsync(() -> ExportRunContext.call(token, () -> {
                for (int n = 0; n < 100; n++) scoped.record("full", 1, null);
                return null;
            })));
        }
        CompletableFuture.allOf(producers.toArray(CompletableFuture<?>[]::new)).join();
        RuntimeConfig.setExportRunning(false);
        scoped.finish(token);
        assertThat(logs).hasSizeBetween(1, 2);
        assertThat(logs.getLast()).contains("full=800");
    }

    @Test
    void heldContextDoesNotBlockFinalFlushOrAReplacementRun() throws Exception {
        List<String> logs = new CopyOnWriteArrayList<>();
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        var scoped = new ExportPressureLogThrottler.RunScoped(() ->
                new ExportPressureLogThrottler("TestPressure", 30_000L, () -> 1_000L, logs::add));
        RuntimeConfig.setExportRunning(true);
        var old = RuntimeConfig.currentExportRunToken();
        var producer = CompletableFuture.runAsync(() -> ExportRunContext.call(old, () -> {
            scoped.record("full", 1, () -> {
                reading.countDown();
                try {
                    if (!release.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Fixture timed out");
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException(e);
                }
                return "old context";
            });
            return null;
        }));
        try {
            assertThat(reading.await(5, TimeUnit.SECONDS)).isTrue();
            scoped.record("full", 4, null);
            RuntimeConfig.setExportRunning(false);
            scoped.finish(old);
            RuntimeConfig.setExportRunning(true);
            scoped.record("full", 1, null);
            assertThat(logs).hasSize(2);
            assertThat(logs.getFirst()).contains("full=5");
            assertThat(logs.getLast()).contains("full=1");
        } finally {
            release.countDown();
            producer.get(5, TimeUnit.SECONDS);
        }
        assertThat(logs).hasSize(2).noneMatch(line -> line.contains("old context"));
    }

    @Test
    void unscopedStorageDiagnosticsRemainVisibleWhileStopped() {
        RuntimeConfig.setExportRunning(false);
        List<String> logs = new ArrayList<>();
        var scoped = new ExportPressureLogThrottler.RunScoped(() ->
                new ExportPressureLogThrottler("Storage", 30_000L, () -> 1_000L, logs::add));
        scoped.record("write_failed", 1, null);
        scoped.record("write_failed", 2, null);
        assertThat(logs).hasSize(1);
        scoped.finish(RuntimeConfig.currentExportRunToken());
        assertThat(logs).hasSize(2);
        assertThat(logs.getLast()).contains("write_failed=3");
    }

    @Test
    void completionFlushPublishesChangedTotalsOnceWithoutWaitingOrAnotherEvent() {
        AtomicLong now = new AtomicLong(1_000L);
        List<String> logs = new ArrayList<>();
        ExportPressureLogThrottler throttler = new ExportPressureLogThrottler(
                "TestPressure", 30_000L, now::get, logs::add);
        throttler.flush(null);
        assertThat(logs).isEmpty();
        throttler.record("preparation_failed", 1, null);
        throttler.flush(null);
        assertThat(logs).hasSize(1);
        throttler.record("preparation_exhausted", 1, null);
        throttler.flush(() -> "pass complete");
        throttler.flush(null);
        assertThat(logs).hasSize(2);
        assertThat(logs.getLast()).contains("preparation_failed=1", "preparation_exhausted=1", "pass complete");
    }

    @Test
    void customHeadingPreservesAggregationWithoutCallingAccessorFailuresOverflow() {
        AtomicLong now = new AtomicLong(1_000L);
        List<String> logs = new ArrayList<>();
        ExportPressureLogThrottler throttler = new ExportPressureLogThrottler(
                "RepeaterTabs", 30_000L, now::get, logs::add, "Capture availability summary");
        throttler.record("live_metadata", 1, null);
        throttler.record("live_metadata", 4, null);
        now.addAndGet(30_000L);
        throttler.record("historic_capture", 1, null);
        assertThat(logs).hasSize(2);
        assertThat(logs.get(1)).contains("Capture availability summary", "live_metadata=5", "historic_capture=1")
                .doesNotContain("Overflow");
    }

    @Test
    void record_emitsFirstEventImmediatelyAndThenThrottlesCumulativeSummaries() {
        AtomicLong now = new AtomicLong(1_000L);
        List<String> logs = new ArrayList<>();
        ExportPressureLogThrottler throttler = new ExportPressureLogThrottler(
                "TestPressure", 30_000L, now::get, logs::add);

        throttler.record("spill queued", 1, () -> "queue_depth=50000");
        throttler.record("spill queued", 999, () -> "queue_depth=50000");
        throttler.record("drop-oldest", 2, () -> "queue_depth=50000");

        assertThat(logs).hasSize(1);
        assertThat(logs.getFirst())
                .contains("[TestPressure] Overflow summary")
                .contains("spill_queued=1")
                .contains("queue_depth=50000");

        now.addAndGet(30_000L);
        throttler.record("spill queued", 1, () -> "queue_depth=49999");

        assertThat(logs).hasSize(2);
        assertThat(logs.get(1))
                .contains("drop-oldest=2")
                .contains("spill_queued=1001")
                .contains("queue_depth=49999");
    }
}
