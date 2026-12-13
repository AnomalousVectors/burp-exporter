package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.SystemMetrics;

class StatsProcessSamplerTest {
    private final List<StatsProcessSampler> owners = new ArrayList<>();

    @AfterEach
    void closeOwners() {
        for (StatsProcessSampler owner : owners) owner.close();
        onEdt(() -> {});
    }

    @Test
    void collectionIsLazyOffEdtAndCompletionReturnsToEdtWithItsTimestamp() throws Exception {
        BlockingQueue<StatsProcessSampler.Result> results = new LinkedBlockingQueue<>();
        AtomicReference<Thread> worker = new AtomicReference<>();
        StatsProcessSampler sampler = owner(() -> {
            assertThat(SwingUtilities.isEventDispatchThread()).isFalse();
            worker.set(Thread.currentThread());
            return sample(123);
        }, results);
        onEdt(sampler::request);
        assertThat(Reflect.get(sampler, "executor")).isNull();
        long before = System.currentTimeMillis();
        onEdt(sampler::attach);
        StatsProcessSampler.Result result = take(results);
        assertThat(result.snapshot().heapUsedBytes()).isEqualTo(123);
        assertThat(result.failure()).isNull();
        assertThat(result.completedAtMs()).isBetween(before, System.currentTimeMillis());
        assertThat(worker.get().getName()).isEqualTo("burp-exporter-process-metrics");
        assertThat(worker.get().isDaemon()).isTrue();
        ThreadPoolExecutor executor = Reflect.get(sampler, "executor", ThreadPoolExecutor.class);
        assertThat(executor.getCorePoolSize()).isZero();
        assertThat(executor.getMaximumPoolSize()).isEqualTo(1);
        assertThat(executor.getKeepAliveTime(TimeUnit.SECONDS)).isEqualTo(30);
    }

    @Test
    void repeatedRefreshesCoalesceWithoutBlockingEdtOrOverlappingCollectors() throws Exception {
        BlockingQueue<StatsProcessSampler.Result> results = new LinkedBlockingQueue<>();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger calls = new AtomicInteger();
        AtomicInteger active = new AtomicInteger();
        AtomicInteger peak = new AtomicInteger();
        StatsProcessSampler sampler = owner(() -> {
            peak.accumulateAndGet(active.incrementAndGet(), Math::max);
            try {
                int call = calls.incrementAndGet();
                if (call == 1) {
                    entered.countDown();
                    hold(release);
                }
                return sample(call);
            } finally {
                active.decrementAndGet();
            }
        }, results);
        try {
            onEdt(sampler::attach);
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            onEdt(() -> {
                for (int i = 0; i < 100; i++) sampler.request();
            });
            assertThat(calls).hasValue(1);
            release.countDown();
            assertThat(take(results).snapshot().heapUsedBytes()).isEqualTo(1);
            assertThat(take(results).snapshot().heapUsedBytes()).isEqualTo(2);
            onEdt(() -> assertThat(Reflect.get(sampler, "pending")).isNull());
            assertThat(calls).hasValue(2);
            assertThat(peak).hasValue(1);
        } finally {
            release.countDown();
        }
    }

    @Test
    void detachReattachDiscardsOldCompletionAndWaitsForItsCollectorBeforeResampling() throws Exception {
        BlockingQueue<StatsProcessSampler.Result> results = new LinkedBlockingQueue<>();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger calls = new AtomicInteger();
        StatsProcessSampler sampler = owner(() -> {
            int call = calls.incrementAndGet();
            if (call == 1) {
                entered.countDown();
                hold(release);
            }
            return sample(call);
        }, results);
        try {
            onEdt(sampler::attach);
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            onEdt(() -> {
                sampler.detach();
                sampler.attach();
                sampler.request();
            });
            assertThat(calls).hasValue(1);
            release.countDown();
            assertThat(take(results).snapshot().heapUsedBytes()).isEqualTo(2);
            onEdt(() -> assertThat(results).isEmpty());
            assertThat(calls).hasValue(2);
        } finally {
            release.countDown();
        }
    }

    @Test
    void detachCancelsFollowupAndCloseReturnsWhileNoncooperativeCollectorIsHeld() throws Exception {
        BlockingQueue<StatsProcessSampler.Result> results = new LinkedBlockingQueue<>();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch finished = new CountDownLatch(1);
        AtomicInteger calls = new AtomicInteger();
        StatsProcessSampler sampler = owner(() -> {
            calls.incrementAndGet();
            entered.countDown();
            hold(release);
            finished.countDown();
            return sample(1);
        }, results);
        try {
            onEdt(sampler::attach);
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            onEdt(() -> {
                sampler.request();
                sampler.detach();
            });
            ExecutorService executor = Reflect.get(sampler, "executor", ExecutorService.class);
            sampler.close();
            assertThat(finished.getCount()).isEqualTo(1);
            assertThat(executor.isShutdown()).isTrue();
            onEdt(() -> {
                sampler.attach();
                sampler.request();
            });
            release.countDown();
            assertThat(executor.awaitTermination(5, TimeUnit.SECONDS)).isTrue();
            onEdt(() -> assertThat(results).isEmpty());
            assertThat(calls).hasValue(1);
        } finally {
            release.countDown();
        }
    }

    @Test
    void failedCollectionReleasesAdmissionAndLaterRefreshCanRecover() throws Exception {
        BlockingQueue<StatsProcessSampler.Result> results = new LinkedBlockingQueue<>();
        AtomicInteger calls = new AtomicInteger();
        StatsProcessSampler sampler = owner(() -> {
            if (calls.incrementAndGet() == 1) throw new IllegalStateException("fixture unavailable");
            return sample(456);
        }, results);
        onEdt(sampler::attach);
        StatsProcessSampler.Result failure = take(results);
        assertThat(failure.snapshot()).isNull();
        assertThat(failure.completedAtMs()).isZero();
        assertThat(failure.failure()).hasMessage("fixture unavailable");
        onEdt(sampler::request);
        assertThat(take(results).snapshot().heapUsedBytes()).isEqualTo(456);
    }

    private StatsProcessSampler owner(Supplier<SystemMetrics.Snapshot> collector,
            BlockingQueue<StatsProcessSampler.Result> results) {
        StatsProcessSampler sampler = onEdt(() -> new StatsProcessSampler(collector, result -> {
            assertThat(SwingUtilities.isEventDispatchThread()).isTrue();
            results.add(result);
        }));
        owners.add(sampler);
        return sampler;
    }

    private static StatsProcessSampler.Result take(BlockingQueue<StatsProcessSampler.Result> results)
            throws InterruptedException {
        StatsProcessSampler.Result result = results.poll(5, TimeUnit.SECONDS);
        assertThat(result).isNotNull();
        return result;
    }

    /** Models a bounded native query that does not cooperate with interruption. */
    private static void hold(CountDownLatch release) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (release.getCount() > 0) {
            long remaining = deadline - System.nanoTime();
            if (remaining <= 0) throw new AssertionError("Fixture was not released");
            try {
                if (release.await(remaining, TimeUnit.NANOSECONDS)) return;
            } catch (InterruptedException ignored) {
                // Intentionally non-cooperative; the test must still release the collector.
            }
        }
    }

    static SystemMetrics.Snapshot sample(long used) {
        return new SystemMetrics.Snapshot(used, 512, 1024, 64, 128, 6, 8, 2, 10, 0.25, 32, 16);
    }
}
