package ai.anomalousvectors.tools.burp.utils.concurrent;

import static ai.anomalousvectors.tools.burp.testutils.SnapshotExportEngineTestSupport.awaitSnapshotMemoryReleased;
import static ai.anomalousvectors.tools.burp.testutils.SnapshotExportEngineTestSupport.fileOnlyTrafficState;
import static ai.anomalousvectors.tools.burp.testutils.SnapshotExportEngineTestSupport.preparedTrafficDoc;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.utils.DiskSpaceGuard;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.IndexNaming;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.BulkByteBudget;

/** Verifies cooperative admission with small offline fixtures and a monotonic simulated clock. */
@Timeout(20)
class StartupSliceAdmissionTest {
    @TempDir
    Path directory;

    @AfterEach
    void reset() {
        ExportReporterLifecycle.resetForTests();
        DiskSpaceGuard.resetForTests();
    }

    @Test
    void elapsedBudgetGuaranteesOneItemAndDoesNotExtendAfterExpiration() {
        AtomicLong clock = new AtomicLong();
        var budget = new StartupSnapshotCoordinator.SliceBudget(clock::get);
        assertThat(budget.allowsNext(1)).isTrue();
        clock.set(TimeUnit.MILLISECONDS.toNanos(StartupSnapshotCoordinator.TARGET_SLICE_MS));
        assertThat(budget.allowsNext(0)).isTrue();
        assertThat(budget.allowsNext(1)).isFalse();
        clock.incrementAndGet();
        assertThat(budget.allowsNext(1)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 4})
    void yieldedTurnsConsumeExactPrefixesIncludingFilteredAndFailedItems(int workers) {
        configure();
        String index = IndexNaming.indexNameForShortName("traffic");
        List<Integer> items = List.of(1, 2, 3, 4, 5, 6, 7);
        List<Integer> prepared = new CopyOnWriteArrayList<>();
        List<Integer> consumed = new ArrayList<>();
        AtomicLong clock = new AtomicLong();
        int attempted = 0;
        int failures = 0;
        try (var coordinator = mockStatic(StartupSnapshotCoordinator.class, CALLS_REAL_METHODS)) {
            coordinator.when(StartupSnapshotCoordinator::startSlice)
                    .thenAnswer(invocation -> new StartupSnapshotCoordinator.SliceBudget(clock::get));
            int offset = 0;
            while (offset < items.size()) {
                clock.set(0L);
                var slice = SnapshotExportEngine.runStartupSlice(RuntimeConfig.currentExportRunToken(),
                        items.subList(offset, items.size()), workers, 1_048_576L, 10,
                        null, null, "", index, "traffic", item -> {
                            prepared.add(item);
                            clock.set(TimeUnit.MILLISECONDS.toNanos(StartupSnapshotCoordinator.TARGET_SLICE_MS));
                            if (item == 2) return null;
                            if (item == 3) throw new IllegalStateException("Fixture preparation failure");
                            return preparedTrafficDoc(index, item, 512L);
                        }, null);
                assertThat(slice.consumed()).isBetween(1, workers);
                consumed.addAll(items.subList(offset, offset + slice.consumed()));
                offset += slice.consumed();
                assertThat(prepared).containsExactlyInAnyOrderElementsOf(consumed);
                attempted += slice.result().attempted();
                failures += slice.result().preparationFailures();
                assertThat(slice.result().success()).isEqualTo(slice.result().attempted());
                assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
            }
        }
        assertThat(prepared).containsExactlyInAnyOrderElementsOf(items);
        assertThat(attempted).isEqualTo(5);
        assertThat(failures).isEqualTo(1);
    }

    @ParameterizedTest
    @ValueSource(longs = {2_097_152L, Long.MAX_VALUE})
    void boundedBuildAheadOverlapsDeliveryAndSettlesBeforeYield(long estimate) throws Exception {
        configure();
        String index = IndexNaming.indexNameForShortName("traffic");
        AtomicLong clock = new AtomicLong();
        AtomicInteger builds = new AtomicInteger();
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        DiskSpaceGuard.setUsableSpaceOverride(path -> {
            if (Thread.currentThread().getName().startsWith("burp-exporter-snapshot-flush-")) {
                clock.set(TimeUnit.MILLISECONDS.toNanos(StartupSnapshotCoordinator.TARGET_SLICE_MS));
                writing.countDown();
                awaitFixture(release);
            }
            return Long.MAX_VALUE;
        });
        try (var worker = Executors.newSingleThreadExecutor()) {
            var result = worker.submit(() -> {
                try (var coordinator = mockStatic(StartupSnapshotCoordinator.class, CALLS_REAL_METHODS)) {
                    coordinator.when(StartupSnapshotCoordinator::startSlice)
                            .thenAnswer(invocation -> new StartupSnapshotCoordinator.SliceBudget(clock::get));
                    return SnapshotExportEngine.runStartupSlice(RuntimeConfig.currentExportRunToken(),
                            List.of(1, 2, 3, 4, 5, 6), 4, 1_048_576L, 1, null, null,
                            "", index, "traffic", SnapshotExportEngine.ItemPreparer.estimated(
                                    item -> estimate, item -> {
                                        builds.incrementAndGet();
                                        return preparedTrafficDoc(index, item, 512L);
                                    }), null);
                }
            });
            try {
                assertThat(writing.await(5, TimeUnit.SECONDS)).isTrue();
                assertThat(result.isDone()).isFalse();
                assertThat(builds.get()).isBetween(1, estimate == Long.MAX_VALUE ? 1 : 2);
                assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isPositive();
                release.countDown();
                var completed = result.get(5, TimeUnit.SECONDS);
                assertThat(completed.consumed()).isEqualTo(builds.get()).isBetween(1, 2);
                assertThat(completed.result().success()).isEqualTo(completed.consumed());
                assertThat(awaitSnapshotMemoryReleased(5_000L)).isTrue();
            } finally {
                release.countDown();
                result.cancel(true);
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void stoppedOrReplacedTurnDoesNotBuildMoreItemsOrPublishLateOutcomes(boolean replace) throws Exception {
        configure();
        var token = RuntimeConfig.currentExportRunToken();
        String index = IndexNaming.indexNameForShortName("traffic");
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger builds = new AtomicInteger();
        AtomicInteger observations = new AtomicInteger();
        DiskSpaceGuard.setUsableSpaceOverride(path -> {
            if (Thread.currentThread().getName().startsWith("burp-exporter-snapshot-flush-")) {
                writing.countDown();
                awaitFixture(release);
            }
            return Long.MAX_VALUE;
        });
        try (var worker = Executors.newSingleThreadExecutor()) {
            var result = worker.submit(() -> SnapshotExportEngine.runStartupSlice(token,
                    List.of(1, 2, 3), 4, 1_048_576L, 1, null, null, "", index, "traffic",
                    SnapshotExportEngine.ItemPreparer.estimated(item -> Long.MAX_VALUE, item -> {
                        builds.incrementAndGet();
                        return preparedTrafficDoc(index, item, 512L);
                    }), (chunk, outcome, next) -> observations.incrementAndGet()));
            try {
                assertThat(writing.await(5, TimeUnit.SECONDS)).isTrue();
                RuntimeConfig.setExportRunning(false);
                SnapshotExportEngine.cancelRun(token);
                if (replace) RuntimeConfig.setExportRunning(true);
                release.countDown();
                result.get(5, TimeUnit.SECONDS);
                assertThat(builds).hasValue(1);
                assertThat(observations).hasValue(0);
                assertThat(awaitSnapshotMemoryReleased(5_000L)).isTrue();
            } finally {
                release.countDown();
                result.cancel(true);
            }
        }
    }

    private void configure() {
        RuntimeConfig.updateState(fileOnlyTrafficState(directory));
        RuntimeConfig.setExportRunning(true);
        BulkByteBudget.resetForStart();
    }

    private static void awaitFixture(CountDownLatch release) {
        try {
            if (!release.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Fixture write timeout");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Fixture write interrupted", interrupted);
        }
    }
}
