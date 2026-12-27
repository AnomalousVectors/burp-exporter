package ai.anomalousvectors.tools.burp.utils.concurrent;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import javax.swing.SwingUtilities;

import org.apache.hc.core5.http.HttpVersion;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator.Lane;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator.Status;

/** Deterministic fairness and generation-isolation tests for startup snapshot scheduling. */
class StartupSnapshotCoordinatorTest {
    private final ConfigState.State previousState = RuntimeConfig.getState();

    @AfterEach
    void resetCoordinator() {
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStopping(false);
        StartupSnapshotCoordinator.cancelRun(token);
        StartupSnapshotCoordinator.awaitIdle(token, 2_000L);
        StartupSnapshotCoordinator.resetForTests();
        BulkHttpTiming.resetForRun();
        RuntimeConfig.resetExportRunForTests();
        RuntimeConfig.updateState(previousState);
    }

    @Test
    void failedReadYieldsToOtherLanesBeforeItsSingleRetry() {
        configureSources();
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        AtomicInteger reads = new AtomicInteger();
        List<String> order = new CopyOnWriteArrayList<>();
        Runnable retry = () -> {
            order.add("retry");
            List<String> recovered = StartupSnapshotCoordinator.readInitialList(
                    Lane.FINDINGS, token, "Findings", () -> {
                        reads.incrementAndGet();
                        return List.of("original");
                    }, () -> { throw new AssertionError("Unexpected third attempt"); });
            assertThat(recovered).containsExactly("original");
        };
        StartupSnapshotCoordinator.submit(Lane.FINDINGS, token, "Findings", () -> {
            order.add("first");
            assertThat(StartupSnapshotCoordinator.readInitialList(Lane.FINDINGS, token, "Findings", () -> {
                reads.incrementAndGet();
                return null;
            }, retry)).isNull();
        });
        StartupSnapshotCoordinator.submit(Lane.SITEMAP, token, "Sitemap", () -> {
            order.add("other lane");
            assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.FINDINGS)).isEqualTo(Status.WAITING);
        });
        StartupSnapshotCoordinator.activateRun(token);
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 5_000L)).isTrue();
        assertThat(reads).hasValue(2);
        assertThat(order).containsExactly("first", "other lane", "retry");
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.FINDINGS)).isEqualTo(Status.FINISHED);
    }

    @Test
    void stopBetweenAttemptsCancelsRetryAndRetainsTerminalStatus() {
        configureSources();
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        AtomicInteger retries = new AtomicInteger();
        StartupSnapshotCoordinator.submit(Lane.FINDINGS, token, "Findings", () ->
                StartupSnapshotCoordinator.readInitialList(Lane.FINDINGS, token, "Findings",
                        () -> null, retries::incrementAndGet));
        StartupSnapshotCoordinator.submit(Lane.SITEMAP, token, "Stop", () -> {
            RuntimeConfig.setExportRunning(false);
            StartupSnapshotCoordinator.cancelRun(token);
        });
        StartupSnapshotCoordinator.activateRun(token);
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 5_000L)).isTrue();
        assertThat(retries).hasValue(0);
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.FINDINGS)).isEqualTo(Status.CANCELED);
        assertThat(StartupSnapshotCoordinator.shutdownRun(token, 2_000L)).isTrue();
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.FINDINGS)).isEqualTo(Status.CANCELED);
    }

    @Test
    void deselectionBetweenAttemptsAvoidsAnotherSourceRead() {
        configureSources();
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        AtomicInteger reads = new AtomicInteger();
        Runnable retry = () -> StartupSnapshotCoordinator.readInitialList(
                Lane.FINDINGS, token, "Findings", () -> {
                    reads.incrementAndGet();
                    return List.of();
                }, () -> { throw new AssertionError("Unexpected retry"); });
        StartupSnapshotCoordinator.submit(Lane.FINDINGS, token, "Findings", () ->
                StartupSnapshotCoordinator.readInitialList(Lane.FINDINGS, token, "Findings", () -> {
                    reads.incrementAndGet();
                    return null;
                }, retry));
        StartupSnapshotCoordinator.submit(Lane.SITEMAP, token, "Deselect", () -> {
            var state = RuntimeConfig.getState();
            RuntimeConfig.updateState(new ConfigState.State(List.of("sitemap"), state.scopeType(),
                    state.customEntries(), state.sinks(), state.settingsSub(), state.trafficToolTypes(),
                    state.snapshotOptions(), null));
        });
        StartupSnapshotCoordinator.activateRun(token);
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 5_000L)).isTrue();
        assertThat(reads).hasValue(1);
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.FINDINGS)).isEqualTo(Status.CANCELED);
    }

    @Test
    void captureAndPreparationMustBothFinishBeforeRepeaterIsFinished() {
        configureSources();
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.REPEATER_TABS)).isEqualTo(Status.WAITING);
        StartupSnapshotCoordinator.recordRepeaterCapture(token, true, false);
        StartupSnapshotCoordinator.submit(Lane.REPEATER_TABS, token, "Preparation", () -> {});
        StartupSnapshotCoordinator.activateRun(token);
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 5_000L)).isTrue();
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.REPEATER_TABS)).isEqualTo(Status.ACTIVE);
        StartupSnapshotCoordinator.recordRepeaterCapture(token, false, false);
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.REPEATER_TABS)).isEqualTo(Status.FINISHED);
    }

    @Test
    void lateFailureAndCaptureCallbacksCannotChangeANewerRun() {
        configureSources();
        ExportRunToken oldToken = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(oldToken);
        RuntimeConfig.setExportRunning(false);
        StartupSnapshotCoordinator.cancelRun(oldToken);
        RuntimeConfig.setExportRunning(true);
        ExportRunToken newToken = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(newToken);
        var before = StartupSnapshotCoordinator.startupStatus();
        StartupSnapshotCoordinator.recordFailure(Lane.FINDINGS, oldToken);
        StartupSnapshotCoordinator.recordRepeaterCapture(oldToken, false, true);
        AtomicInteger staleReads = new AtomicInteger();
        assertThat(StartupSnapshotCoordinator.readInitialList(Lane.FINDINGS, oldToken, "stale", () -> {
            staleReads.incrementAndGet();
            return List.of();
        }, () -> {})).isNull();
        assertThat(staleReads).hasValue(0);
        assertThat(StartupSnapshotCoordinator.startupStatus()).isEqualTo(before);
    }

    private static void configureSources() {
        RuntimeConfig.updateState(new ConfigState.State(List.of("findings", "sitemap", "traffic"),
                "all", List.of(), new ConfigState.Sinks(true, "path/to/directory", false, "", "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy_history", "repeater_tabs"),
                ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null));
        RuntimeConfig.setExportRunning(true);
    }

    @Test
    void stopDuringSourceReadDiscardsReturnedListWithoutRetryOrCompletion() {
        configureSources();
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        AtomicInteger accepted = new AtomicInteger();
        AtomicInteger retries = new AtomicInteger();
        StartupSnapshotCoordinator.submit(Lane.FINDINGS, token, "Findings", () -> {
            List<String> result = StartupSnapshotCoordinator.readInitialList(Lane.FINDINGS, token, "Findings", () -> {
                RuntimeConfig.setExportRunning(false);
                StartupSnapshotCoordinator.cancelRun(token);
                return List.of("late item");
            }, retries::incrementAndGet);
            if (result != null) accepted.incrementAndGet();
        });
        StartupSnapshotCoordinator.activateRun(token);
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 5_000L)).isTrue();
        assertThat(accepted).hasValue(0);
        assertThat(retries).hasValue(0);
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.FINDINGS)).isEqualTo(Status.CANCELED);
    }

    @Test
    void failedCaptureAndThrownSliceRemainFailedAfterTheirQueuesEmpty() {
        configureSources();
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        StartupSnapshotCoordinator.recordRepeaterCapture(token, true, false);
        StartupSnapshotCoordinator.recordRepeaterCapture(token, false, true);
        StartupSnapshotCoordinator.submit(Lane.FINDINGS, token, "Findings", () -> {
            throw new IllegalStateException("fixture preparation failure");
        });
        StartupSnapshotCoordinator.activateRun(token);
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 5_000L)).isTrue();
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.FINDINGS)).isEqualTo(Status.FAILED);
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.REPEATER_TABS)).isEqualTo(Status.FAILED);
    }

    @Test
    void gracefulStopRejectsLateRetriesWhileTheTokenRemainsActiveForAcceptedDelivery() {
        configureSources();
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        AtomicInteger retries = new AtomicInteger();
        StartupSnapshotCoordinator.submit(Lane.FINDINGS, token, "Findings", () -> {
            assertThat(StartupSnapshotCoordinator.readInitialList(Lane.FINDINGS, token, "Findings", () -> {
                RuntimeConfig.setExportStopping(true);
                StartupSnapshotCoordinator.cancelRun(token);
                assertThat(RuntimeConfig.isExportRunActive(token)).isTrue();
                return null;
            }, retries::incrementAndGet)).isNull();
        });
        StartupSnapshotCoordinator.activateRun(token);
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 5_000L)).isTrue();
        StartupSnapshotCoordinator.submit(Lane.FINDINGS, token, "late", retries::incrementAndGet);
        StartupSnapshotCoordinator.recordRepeaterCapture(token, true, false);
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 5_000L)).isTrue();
        assertThat(retries).hasValue(0);
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.FINDINGS)).isEqualTo(Status.CANCELED);
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.REPEATER_TABS)).isEqualTo(Status.CANCELED);

        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStopping(false);
        RuntimeConfig.setExportRunning(true);
        ExportRunToken next = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(next);
        StartupSnapshotCoordinator.submit(Lane.FINDINGS, next, "new run", retries::incrementAndGet);
        StartupSnapshotCoordinator.activateRun(next);
        assertThat(StartupSnapshotCoordinator.awaitIdle(next, 5_000L)).isTrue();
        assertThat(retries).hasValue(1);
        assertThat(StartupSnapshotCoordinator.startupStatus().get(Lane.FINDINGS)).isEqualTo(Status.FINISHED);
    }

    @Test
    void firstAndSecondRotationsFollowConfigStartLaneOrder() throws Exception {
        RuntimeConfig.setExportRunning(true);
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        List<StartupSnapshotCoordinator.Lane> observed =
                Collections.synchronizedList(new ArrayList<>());
        CountDownLatch completed = new CountDownLatch(2 * StartupSnapshotCoordinator.Lane.values().length);

        for (StartupSnapshotCoordinator.Lane lane : StartupSnapshotCoordinator.Lane.values()) {
            submitTwoTurns(lane, token, observed, completed, new AtomicInteger());
        }
        StartupSnapshotCoordinator.activateRun(token);

        assertThat(completed.await(5, TimeUnit.SECONDS)).isTrue();
        assertThat(observed).containsExactly(
                StartupSnapshotCoordinator.Lane.FINDINGS,
                StartupSnapshotCoordinator.Lane.SITEMAP,
                StartupSnapshotCoordinator.Lane.PROXY_HISTORY,
                StartupSnapshotCoordinator.Lane.PROXY_WEBSOCKET,
                StartupSnapshotCoordinator.Lane.REPEATER_TABS,
                StartupSnapshotCoordinator.Lane.FINDINGS,
                StartupSnapshotCoordinator.Lane.SITEMAP,
                StartupSnapshotCoordinator.Lane.PROXY_HISTORY,
                StartupSnapshotCoordinator.Lane.PROXY_WEBSOCKET,
                StartupSnapshotCoordinator.Lane.REPEATER_TABS);
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 2_000L)).isTrue();
    }

    @Test
    void staleQueuedStepsAreDroppedAndNextStartIsIsolated() throws Exception {
        RuntimeConfig.setExportRunning(true);
        ExportRunToken oldToken = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(oldToken);
        AtomicInteger oldMutations = new AtomicInteger();
        StartupSnapshotCoordinator.submit(
                StartupSnapshotCoordinator.Lane.FINDINGS,
                oldToken,
                "old",
                oldMutations::incrementAndGet);

        RuntimeConfig.setExportRunning(false);
        StartupSnapshotCoordinator.cancelRun(oldToken);
        StartupSnapshotCoordinator.activateRun(oldToken);
        assertThat(StartupSnapshotCoordinator.awaitIdle(oldToken, 2_000L)).isTrue();
        assertThat(StartupSnapshotCoordinator.shutdownRun(oldToken, 2_000L)).isTrue();

        RuntimeConfig.setExportRunning(true);
        ExportRunToken newToken = RuntimeConfig.currentExportRunToken();
        CountDownLatch nextRan = new CountDownLatch(1);
        StartupSnapshotCoordinator.beginRun(newToken);
        StartupSnapshotCoordinator.submit(
                StartupSnapshotCoordinator.Lane.SITEMAP,
                newToken,
                "new",
                nextRan::countDown);
        StartupSnapshotCoordinator.activateRun(newToken);

        assertThat(nextRan.await(2, TimeUnit.SECONDS)).isTrue();
        assertThat(oldMutations).hasValue(0);
        assertThat(newToken.generation()).isGreaterThan(oldToken.generation());
    }

    @Test
    void cancelRunMakesActiveStepObserveStopAndAwaitIdleCompletes() throws Exception {
        RuntimeConfig.setExportRunning(true);
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch exited = new CountDownLatch(1);
        StartupSnapshotCoordinator.submit(
                StartupSnapshotCoordinator.Lane.PROXY_HISTORY,
                token,
                "blocking",
                () -> {
                    started.countDown();
                    while (RuntimeConfig.isExportRunActive(token)) {
                        Thread.onSpinWait();
                    }
                    exited.countDown();
                });
        StartupSnapshotCoordinator.activateRun(token);

        assertThat(started.await(2, TimeUnit.SECONDS)).isTrue();
        RuntimeConfig.setExportRunning(false);
        StartupSnapshotCoordinator.cancelRun(token);

        assertThat(exited.await(2, TimeUnit.SECONDS)).isTrue();
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 2_000L)).isTrue();
    }

    @Test
    void slowIntermediateBaselineTurnStillShrinksTheNextAllowance() {
        var lane = StartupSnapshotCoordinator.Lane.SITEMAP;
        StartupSnapshotCoordinator.recordBaselineSliceOutcome(lane, "Sitemap", 50, 50, 60_000L, true);
        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(lane)).isEqualTo(25);
    }

    @Test
    void adaptiveSliceTargetsStartBalancedAndChangeByBoundedSteps() {
        StartupSnapshotCoordinator.Lane lane = StartupSnapshotCoordinator.Lane.FINDINGS;

        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(lane))
                .isEqualTo(StartupSnapshotCoordinator.INITIAL_SLICE_ITEMS);

        StartupSnapshotCoordinator.recordSliceOutcome(
                lane, "Findings", 0, 50, 1_000_000L, 60_000L, true);
        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(lane)).isEqualTo(13);

        StartupSnapshotCoordinator.recordSliceOutcome(
                lane, "Findings", 50, 25, 500_000L, 1_000L, true);
        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(lane)).isEqualTo(19);

        StartupSnapshotCoordinator.recordSliceOutcome(
                lane, "Findings", 75, 37, 700_000L, 15_000L, true);
        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(lane)).isEqualTo(19);
    }

    @Test
    void startupTimingCombinesWorkerTimesAndExcludesLateWorkFromTheNextStep() {
        configureSources();
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        assertThat(SnapshotFlushExecutor.beginRun(token)).isTrue();
        var release = new CompletableFuture<Void>();
        var late = new CompletableFuture<Void>();
        try {
            BulkHttpTiming.runStep(token, () -> {
                var slice = BulkHttpTiming.sliceTiming(token);
                slice.admission(0, 2_600_000L, 3_600_000L, false);
                slice.admission(1, 1_600_000L, 1_600_000L, true);
                slice.prepared(8_000_000L);
                slice.prepared(6_000_000L);
                slice.beginPartialPoll();
                slice.partialWait(3_000_000L, false);
                slice.beginPartialPoll();
                slice.partialWait(60_000_000L, true);
                slice.partialWait(40_000_000L, false);
                slice.partialTimeout(false);
                slice.beginPartialPoll();
                slice.partialWait(100_000_000L, true);
                slice.partialTimeout(true);
                slice.finalChunk(1);
                slice.completedFlushPoll(true);
                slice.completedFlushPoll(false);
                slice.completedFlushPoll(false);
                SnapshotFlushExecutor.supplyFlushAsync(token, () -> {
                    BulkHttpTiming.recordFit(1_600_000L);
                    var first = new BulkHttpTiming();
                    first.recordPermit(1_600_000L);
                    first.recordResponse(HttpVersion.HTTP_2);
                    first.recordHttp(100, 2_500_000L);
                    return SnapshotFlushExecutor.supplyDualSinkAsync(token, () -> {
                        BulkHttpTiming.recordFit(1_600_000L);
                        var second = new BulkHttpTiming();
                        second.recordPermit(1_600_000L);
                        second.recordResponse(HttpVersion.HTTP_1_1);
                        second.recordHttp(200, 3_500_000L);
                        return true;
                    }).join();
                }).join();
                var result = new SnapshotExportEngine.Result(2, 2, 0, 2, 300L, 110L, 14L, 6L, 1, 2);
                slice.finish(result, 4_000_000L);
                assertThat(BulkHttpTiming.summary())
                        .contains("permits=2 permitWaitMs=3 httpRequests=2 httpBytes=300 httpMs=6",
                                "bulkProtocol=HTTP/1.1,HTTP/2",
                                "estimateMs=4 maxEstimateMs=2 admissionMs=5 prepareMs=14 maxPrepareMs=8 fitMs=3",
                                "buildWallMs=110 chunks=2 partialPolls=2 readyPolls=1 completedDuringPoll=2",
                                "finalChunkDocs=1 drainMs=4",
                                "firstEstimateUs=2600 expiredEstimates=1 expiredEstimateUs=1600 expiredAdmissionMs=1",
                                "partialPendingMs=160 partialNoFlushMs=43 noFlushTimeouts=1 noFlushTimeoutMs=40");
                SnapshotFlushExecutor.supplyFlushAsync(token, () -> {
                    release.join();
                    BulkHttpTiming.recordFit(10_000_000L);
                    new BulkHttpTiming().recordHttp(400, 9_000_000L);
                    return late.complete(null);
                });
            });
            BulkHttpTiming.runStep(token, () -> {
                release.complete(null);
                late.orTimeout(5, TimeUnit.SECONDS).join();
                new BulkHttpTiming().recordPermit(700_000L);
                BulkHttpTiming.sliceTiming(token).finish(
                        new SnapshotExportEngine.Result(0, 0, 0, 0, 0L, 0L, 0L, 0L, 1, 1), 0L);
                assertThat(BulkHttpTiming.summary())
                        .contains("permits=1 permitWaitMs=0 httpRequests=0 httpBytes=0 httpMs=0 bulkProtocol=-",
                                "estimateMs=0 maxEstimateMs=0 admissionMs=0 prepareMs=0 maxPrepareMs=0 fitMs=0",
                                "firstEstimateUs=0 expiredEstimates=0 expiredEstimateUs=0 expiredAdmissionMs=0",
                                "partialPendingMs=0 partialNoFlushMs=0 noFlushTimeouts=0 noFlushTimeoutMs=0");
            });
            assertThat(BulkHttpTiming.summary()).isEmpty();
        } finally {
            release.complete(null);
            SnapshotFlushExecutor.shutdownRun(token, 2_000L);
        }
    }

    @Test
    void recordSliceOutcome_emitsDetailedSchedulingSummaryAtDebugOnly() throws Exception {
        List<String> matchingLevels = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if (message.startsWith("[StartupExport] Findings: slice lane=")) {
                matchingLevels.add(level + ":" + message);
            }
        };
        Logger.registerListener(listener);
        try {
            StartupSnapshotCoordinator.recordSliceOutcome(
                    StartupSnapshotCoordinator.Lane.FINDINGS,
                    "Findings",
                    10,
                    50,
                    1_000_000L,
                    60_000L,
                    true);
            SwingUtilities.invokeAndWait(() -> {});

            assertThat(matchingLevels).singleElement().satisfies(line -> assertThat(line)
                    .startsWith("DEBUG:")
                    .contains(
                            "lane=FINDINGS",
                            "range=10-59",
                            "count=50",
                            "bytes=1000000",
                            "elapsedMs=60000",
                            "nextTarget=13",
                            "reason=shrink_fast"));
        } finally {
            Logger.unregisterListener(listener);
            Logger.resetState();
        }
    }

    @Test
    void adaptiveSliceTargetsResetOnBeginRunAndDoNotChangeAfterFinalSlice() {
        StartupSnapshotCoordinator.Lane lane = StartupSnapshotCoordinator.Lane.SITEMAP;
        StartupSnapshotCoordinator.recordSliceOutcome(
                lane, "Sitemap", 0, 50, 1_000_000L, 60_000L, true);
        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(lane)).isEqualTo(13);

        StartupSnapshotCoordinator.recordSliceOutcome(
                lane, "Sitemap", 50, 10, 100_000L, 60_000L, false);
        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(lane)).isEqualTo(13);

        RuntimeConfig.setExportRunning(true);
        StartupSnapshotCoordinator.beginRun(RuntimeConfig.currentExportRunToken());
        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(lane))
                .isEqualTo(StartupSnapshotCoordinator.INITIAL_SLICE_ITEMS);
    }

    @Test
    void severeMeasuredOverrunShrinksImmediatelyAndKeepsOtherLanesIndependent() {
        StartupSnapshotCoordinator.recordSliceOutcome(
                StartupSnapshotCoordinator.Lane.PROXY_HISTORY,
                "Proxy History",
                0,
                50,
                20_000_000L,
                981_000L,
                true);

        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(
                StartupSnapshotCoordinator.Lane.PROXY_HISTORY)).isEqualTo(1);
        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(
                StartupSnapshotCoordinator.Lane.SITEMAP))
                .isEqualTo(StartupSnapshotCoordinator.INITIAL_SLICE_ITEMS);
    }

    @Test
    void fastSliceWithoutPreparedBytesDoesNotGrowTarget() {
        StartupSnapshotCoordinator.Lane lane = StartupSnapshotCoordinator.Lane.PROXY_WEBSOCKET;

        StartupSnapshotCoordinator.recordSliceOutcome(
                lane, "Proxy WebSocket", 0, 50, 0L, 500L, true);

        assertThat(StartupSnapshotCoordinator.nextSliceItemCount(lane))
                .isEqualTo(StartupSnapshotCoordinator.INITIAL_SLICE_ITEMS);
    }

    private static void submitTwoTurns(
            StartupSnapshotCoordinator.Lane lane,
            ExportRunToken token,
            List<StartupSnapshotCoordinator.Lane> observed,
            CountDownLatch completed,
            AtomicInteger turns) {
        StartupSnapshotCoordinator.submit(
                lane,
                token,
                lane.name(),
                () -> {
                    observed.add(lane);
                    completed.countDown();
                    if (turns.incrementAndGet() == 1) {
                        submitTwoTurns(lane, token, observed, completed, turns);
                    }
                });
    }
}
