package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState.SearchDestination;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.export.BulkOutcomeBreakdown;

/** Deterministic tests for aggregate search bulk offered-load control. */
class OfferedLoadGovernorTest {

    @Test
    void reservationsBoundRequestStartsAndBytesOverMonotonicTime() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();

        OfferedLoadGovernor.Permit initial =
                governor.acquirePermit(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
        try (initial) {
            assertThat(fixture.now.get()).isZero();
        }
        OfferedLoadGovernor.Permit next = governor.acquirePermit(64L * 1024L);
        try (next) {
            assertThat(fixture.now.get()).isEqualTo(TimeUnit.SECONDS.toNanos(1L));
        }
    }

    @Test
    void acknowledgedReleaseWakesSlotWaiterButStillPacesBytes() throws Exception {
        Fixture fixture = new Fixture();
        var governor = fixture.governor();
        try (var workers = Executors.newSingleThreadExecutor()) {
            var first = governor.acquirePermit(64 * 1024L);
            var next = workers.submit(() -> governor.acquirePermit(1));
            fixture.awaitContention();
            first.acknowledge();
            first.close();
            var admitted = next.get(2, TimeUnit.SECONDS);
            try (admitted) {
                assertThat(fixture.now.get()).isEqualTo(62_500_000L);
                assertThat(governor.inFlightValueForTests()).isOne();
            }
            assertThat(governor.inFlightValueForTests()).isZero();
        }
    }

    @Test
    void freeingSecondSlotRechecksCooldownBeforeReusingCapacity() throws Exception {
        Fixture fixture = new Fixture();
        var governor = fixture.governor();
        governor.observeFullPayloadSuccess(true, false);
        fixture.conservativeWindow(governor);
        assertThat(governor.maxInFlightValue()).isEqualTo(2);
        try (var workers = Executors.newSingleThreadExecutor()) {
            var first = governor.acquirePermit(1);
            var second = governor.acquirePermit(1);
            var next = workers.submit(() -> governor.acquirePermit(1));
            fixture.awaitContention();
            long deadline = fixture.now.get() + TimeUnit.MILLISECONDS.toNanos(120);
            fixture.cooldown.set(deadline);
            second.acknowledge();
            second.close();
            var admitted = next.get(2, TimeUnit.SECONDS);
            try (first; admitted) {
                assertThat(fixture.now.get()).isEqualTo(deadline);
                assertThat(governor.inFlightValueForTests()).isEqualTo(2);
            }
            assertThat(governor.inFlightValueForTests()).isZero();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"unacknowledged", "hard", "mild"})
    void unsuccessfulOrPressuredReleaseDoesNotSignalEarlyAdmission(String outcome) throws Exception {
        Fixture fixture = new Fixture();
        var governor = fixture.governor();
        try (var workers = Executors.newSingleThreadExecutor()) {
            var first = governor.acquirePermit(1);
            var next = workers.submit(() -> governor.acquirePermit(1));
            fixture.awaitContention();
            if ("hard".equals(outcome)) governor.observeHardPressure();
            if ("mild".equals(outcome)) governor.observeMildPressure();
            if (!"unacknowledged".equals(outcome)) first.acknowledge();
            first.close();
            assertThatThrownBy(() -> next.get(100, TimeUnit.MILLISECONDS))
                    .isInstanceOf(TimeoutException.class);
            governor.resetState(fixture.now.get());
            assertThatThrownBy(() -> next.get(2, TimeUnit.SECONDS))
                    .hasCauseInstanceOf(CancellationException.class);
            assertThat(governor.inFlightValueForTests()).isZero();
        }
    }

    @Test
    void slotTimeoutLetsAnUnacknowledgedReleaseMakeProgress() throws Exception {
        var waiting = new CountDownLatch(1);
        var now = new AtomicLong();
        var governor = OfferedLoadGovernor.createForTests(now::get, now::addAndGet, () -> {
            if (now.get() > 0) waiting.countDown();
            return false;
        }, () -> 0L);
        try (var workers = Executors.newSingleThreadExecutor()) {
            var first = governor.acquirePermit(1);
            now.incrementAndGet();
            var next = workers.submit(() -> governor.acquirePermit(1));
            assertThat(waiting.await(2, TimeUnit.SECONDS)).isTrue();
            first.close();
            next.get(2, TimeUnit.SECONDS).close();
            assertThat(now.get()).isEqualTo(OfferedLoadGovernor.MIN_REQUEST_SPACING_NANOS);
            assertThat(governor.inFlightValueForTests()).isZero();
        }
    }

    @Test
    void interruptedSlotWaitPreservesInterruptAndDoesNotReleaseAnotherPermit() throws Exception {
        Fixture fixture = new Fixture();
        var governor = fixture.governor();
        try (var workers = Executors.newSingleThreadExecutor()) {
            var first = governor.acquirePermit(1);
            var next = workers.submit(() -> {
                governor.acquirePermit(1).close();
                return Thread.currentThread().isInterrupted();
            });
            fixture.awaitContention();
            workers.shutdownNow();
            assertThat(next.get(2, TimeUnit.SECONDS)).isTrue();
            assertThat(governor.inFlightValueForTests()).isOne();
            first.close();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void pacingWaitAllowsOnlyTheOriginatingStopDrain(boolean draining) {
        RuntimeConfig.resetExportRunForTests();
        try {
            RuntimeConfig.setExportRunning(true);
            var token = RuntimeConfig.currentExportRunToken();
            var now = new AtomicLong();
            var governor = OfferedLoadGovernor.createForTests(now::get, nanos -> {
                now.addAndGet(nanos);
                RuntimeConfig.setExportStopping(draining);
                RuntimeConfig.setExportRunning(false);
                if (!draining) RuntimeConfig.setExportRunning(true);
            }, RuntimeConfig::isExportStopping, () -> 0L);
            governor.acquirePermit(1).close();
            if (draining) {
                ExportRunContext.callForDrain(token, () -> governor.acquirePermit(1)).close();
            } else {
                assertThatThrownBy(() -> ExportRunContext.callForDrain(token, () -> governor.acquirePermit(1)))
                        .isInstanceOf(CancellationException.class);
            }
            assertThat(governor.inFlightValueForTests()).isZero();
        } finally {
            RuntimeConfig.resetExportRunForTests();
        }
    }

    @Test
    void hardPressureMultiplicativelyReducesRateAndSerializes() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();

        governor.observeFullPayloadSuccess(true, false);
        fixture.conservativeWindow(governor);
        assertThat(governor.bytesPerSecondValue())
                .isGreaterThan(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);

        long before = governor.bytesPerSecondValue();
        governor.observeHardPressure();

        assertThat(governor.bytesPerSecondValue())
                .isEqualTo(Math.max(OfferedLoadGovernor.MIN_BYTES_PER_SECOND, before / 2L));
        assertThat(governor.maxInFlightValue()).isEqualTo(1);
        assertThat(governor.recoveryStreakValue()).isZero();
    }

    @Test
    void recoveryRequiresEightSpacedFullPayloadSuccessesThenWindowedGrowth() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        governor.observeHardPressure();
        long pressuredRate = governor.bytesPerSecondValue();

        for (int i = 1; i < OfferedLoadGovernor.RECOVERY_SUCCESS_STREAK; i++) {
            fixture.advance(OfferedLoadGovernor.MIN_SUCCESS_SPACING_NANOS);
            assertThat(governor.observeFullPayloadSuccess(true, true).recoveryQualified())
                    .isFalse();
        }
        fixture.advance(OfferedLoadGovernor.MIN_SUCCESS_SPACING_NANOS);
        assertThat(governor.observeFullPayloadSuccess(true, true).recoveryQualified()).isTrue();
        assertThat(governor.bytesPerSecondValue()).isEqualTo(pressuredRate);

        governor.completeStableRecovery();
        fixture.conservativeWindow(governor);
        assertThat(governor.bytesPerSecondValue()).isGreaterThan(pressuredRate);
        assertThat(governor.growthGenerationForTests()).isEqualTo(1L);
    }

    @Test
    void probeOrExporterSuccessCannotClearRecoveryState() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        governor.observeHardPressure();

        for (int i = 0; i < OfferedLoadGovernor.RECOVERY_SUCCESS_STREAK * 2; i++) {
            fixture.advance(OfferedLoadGovernor.MIN_SUCCESS_SPACING_NANOS);
            assertThat(governor.observeFullPayloadSuccess(false, true).recoveryQualified())
                    .isFalse();
        }

        assertThat(governor.recoveryStreakValue()).isZero();
    }

    @Test
    void rateDoesNotGrowWhileOutageOrCooldownIsActive() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        long initial = governor.bytesPerSecondValue();

        for (int i = 0; i < 4; i++) {
            fixture.advance(OfferedLoadGovernor.STABLE_GROWTH_WINDOW_NANOS);
            governor.observeFullPayloadSuccess(true, true);
        }
        assertThat(governor.bytesPerSecondValue()).isEqualTo(initial);

        fixture.cooldown.set(fixture.now.get() + TimeUnit.MINUTES.toNanos(1L));
        fixture.advance(OfferedLoadGovernor.STABLE_GROWTH_WINDOW_NANOS);
        governor.observeFullPayloadSuccess(true, false);
        assertThat(governor.bytesPerSecondValue()).isEqualTo(initial);
    }

    @Test
    void partialSuccessResetsRecoveryStreak() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        for (int i = 0; i < 4; i++) {
            fixture.advance(OfferedLoadGovernor.MIN_SUCCESS_SPACING_NANOS);
            governor.observeFullPayloadSuccess(true, true);
        }

        governor.observePartialOrFailure();

        assertThat(governor.recoveryStreakValue()).isZero();
    }

    @Test
    void resetForStartRestoresConservativeDefaults() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        governor.observeHardPressure();
        governor.observeHardPressure();

        governor.resetState(fixture.now.get());

        assertThat(governor.bytesPerSecondValue())
                .isEqualTo(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
        assertThat(governor.maxInFlightValue()).isEqualTo(1);
        assertThat(governor.recoveryStreakValue()).isZero();
        assertThat(governor.growthGenerationForTests()).isZero();
    }

    @Test
    void stopBypassesRateAndInFlightWaitsPromptly() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        OfferedLoadGovernor.Permit first =
                governor.acquirePermit(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
        fixture.stop.set(true);
        long before = fixture.now.get();

        OfferedLoadGovernor.Permit stopped =
                governor.acquirePermit(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
        try (stopped) {
            assertThat(fixture.now.get()).isEqualTo(before);
            assertThat(fixture.parkCalls.get()).isZero();
        } finally {
            first.close();
        }
    }

    @Test
    void permitFromPriorStartCannotReleaseNextStartInFlightReservation() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        OfferedLoadGovernor.Permit oldPermit = governor.acquirePermit(1L);
        governor.resetState(fixture.now.get());
        OfferedLoadGovernor.Permit newPermit = governor.acquirePermit(1L);

        oldPermit.close();

        assertThat(governor.inFlightValueForTests()).isEqualTo(1);
        newPermit.close();
        assertThat(governor.inFlightValueForTests()).isZero();
    }

    @Test
    void onlyResolvedServerlessEndpointsCanAccelerateInTheInitialWindow() {
        String amazon = "https://example.us-east-1.aoss.amazonaws.com";
        assertThat(SearchDeployment.isServerless(SearchDestination.OPEN_SEARCH_AMAZON,
                amazon, ConfigState.DEPLOYMENT_AUTO)).isTrue();
        assertThat(SearchDeployment.isServerless(SearchDestination.OPEN_SEARCH_AMAZON,
                amazon, ConfigState.DEPLOYMENT_HOSTED)).isFalse();
        assertThat(SearchDeployment.isServerless(SearchDestination.ELASTICSEARCH,
                "https://project.es.us-east-1.aws.elastic.cloud", ConfigState.DEPLOYMENT_AUTO)).isTrue();
        assertThat(SearchDeployment.isServerless(SearchDestination.ELASTICSEARCH,
                "https://custom.example", ConfigState.DEPLOYMENT_SERVERLESS)).isTrue();
        assertThat(SearchDeployment.isServerless(SearchDestination.OPEN_SEARCH,
                amazon, ConfigState.DEPLOYMENT_SERVERLESS)).isFalse();

        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        governor.observeFullPayloadSuccess(true, false);
        fixture.loadedWindow(governor);
        assertThat(governor.bytesPerSecondValue()).isEqualTo(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
        fixture.transfer(governor, 25);
        governor.observeFullPayloadSuccess(true, false);
        assertThat(governor.growthGenerationForTests()).isOne();
        fixture.loadedWindow(governor);
        assertThat(governor.growthGenerationForTests()).isEqualTo(2);

        governor.resetState(fixture.now.get(), true);
        governor.observeFullPayloadSuccess(true, false);
        fixture.loadedWindow(governor);
        assertThat(governor.growthGenerationForTests()).isOne();
    }

    @Test
    void highThroughputRequiresFreshCompletionsAndSerializesTheFirstRequestAtEachNewRate() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        governor.observeFullPayloadSuccess(true, false);
        for (int i = 0; i < 22; i++) {
            fixture.conservativeWindow(governor);
        }
        assertThat(governor.bytesPerSecondValue()).isEqualTo(BulkGrowthPolicy.CONSERVATIVE_CEILING);
        fixture.advance(OfferedLoadGovernor.STABLE_GROWTH_WINDOW_NANOS);
        governor.observeFullPayloadSuccess(true, false);
        assertThat(governor.bytesPerSecondValue()).isEqualTo(BulkGrowthPolicy.CONSERVATIVE_CEILING);
        fixture.loadedWindow(governor);
        assertThat(governor.bytesPerSecondValue()).isGreaterThan(BulkGrowthPolicy.CONSERVATIVE_CEILING);
        assertThat(governor.maxInFlightValue()).isOne();
        governor.acquirePermit(1024).close();
        assertThat(governor.maxInFlightValue()).isOne();
        fixture.send(governor, 1024, 1);
        assertThat(governor.maxInFlightValue()).isEqualTo(2);
        for (int i = 0; i < 15; i++) {
            fixture.loadedWindow(governor);
        }
        assertThat(governor.bytesPerSecondValue()).isEqualTo(OfferedLoadGovernor.MAX_BYTES_PER_SECOND);
        assertThat(governor.maxInFlightValue()).isEqualTo(2);
    }

    @Test
    void slowSparsePartialAndLateCompletionsDoNotProveSpareCapacity() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        governor.resetState(0L, true);
        governor.observeFullPayloadSuccess(true, false);
        for (int i = 0; i < 5; i++) {
            fixture.send(governor, 1024, 1);
        }
        fixture.advance(TimeUnit.SECONDS.toNanos(5));
        governor.observeFullPayloadSuccess(true, false);
        assertThat(governor.growthGenerationForTests()).isZero();
        governor.observePartialOrFailure();
        governor.observeFullPayloadSuccess(true, false);
        for (int i = 0; i < 5; i++) {
            fixture.send(governor, 1024 * 1024, 1200);
        }
        governor.observeFullPayloadSuccess(true, false);
        assertThat(governor.growthGenerationForTests()).isZero();
        OfferedLoadGovernor.Permit late = governor.acquirePermit(1024 * 1024);
        governor.resetState(fixture.now.get(), true);
        governor.observeFullPayloadSuccess(true, false);
        fixture.advance(TimeUnit.MILLISECONDS.toNanos(1));
        late.acknowledge();
        late.close();
        for (int i = 0; i < 3; i++) {
            fixture.send(governor, 1024 * 1024, 1);
        }
        fixture.advance(TimeUnit.SECONDS.toNanos(3));
        governor.observeFullPayloadSuccess(true, false);
        assertThat(governor.growthGenerationForTests()).isZero();
        governor.observePartialOrFailure();
        governor.observeFullPayloadSuccess(true, false);
        fixture.send(governor, 1024 * 1024, 1);
        fixture.advance(TimeUnit.SECONDS.toNanos(5));
        governor.observeFullPayloadSuccess(true, false);
        assertThat(governor.growthGenerationForTests()).isZero();
    }

    @Test
    void pressureRemembersThePriorRateAndAllowsLaterRecovery() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        governor.resetState(0L, true);
        governor.observeFullPayloadSuccess(true, false);
        fixture.loadedWindow(governor);
        long rejected = governor.bytesPerSecondValue();
        governor.observeHardPressure();
        governor.completeStableRecovery();
        for (int i = 0; i < 7; i++) {
            fixture.conservativeWindow(governor);
        }
        assertThat(governor.bytesPerSecondValue()).isEqualTo(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
        fixture.loadedWindow(governor);
        assertThat(governor.bytesPerSecondValue()).isLessThan(rejected);
        fixture.transfer(governor, 25);
        governor.observeFullPayloadSuccess(true, false);
        assertThat(governor.bytesPerSecondValue()).isEqualTo(rejected);
        governor.observeHardPressure();
        governor.observeHardPressure();
        governor.completeStableRecovery();
        for (int i = 0; i < 15; i++) {
            fixture.conservativeWindow(governor);
        }
        assertThat(governor.bytesPerSecondValue()).isEqualTo(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
        fixture.conservativeWindow(governor);
        assertThat(governor.bytesPerSecondValue()).isEqualTo(rejected);
        governor.observeHardPressure();
        governor.resetState(fixture.now.get(), true);
        governor.observeFullPayloadSuccess(true, false);
        fixture.loadedWindow(governor);
        assertThat(governor.bytesPerSecondValue()).isEqualTo(rejected);
    }

    @Test
    void idleAndSaturatedSendersCannotRaiseTheOfferedRateButResumedDemandCan() {
        Fixture fixture = new Fixture();
        OfferedLoadGovernor governor = fixture.governor();
        governor.observeFullPayloadSuccess(true, false);
        for (int i = 0; i < 20; i++) {
            fixture.advance(TimeUnit.MINUTES.toNanos(1));
            fixture.send(governor, 1024, 1);
            governor.observeFullPayloadSuccess(true, false);
        }
        assertThat(governor.bytesPerSecondValue()).isEqualTo(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
        for (int i = 0; i < 60; i++) {
            fixture.send(governor, 1024 * 1024, 2000);
            governor.observeFullPayloadSuccess(true, false);
        }
        assertThat(governor.bytesPerSecondValue()).isEqualTo(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
        fixture.conservativeWindow(governor);
        assertThat(governor.bytesPerSecondValue()).isGreaterThan(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
    }

    @Test
    void onlyFullParsedPreparedOrLiveResultsCountAsAcknowledged() {
        assertThat(SearchBulkHttpExecutor.fullyAcknowledged(200)).isFalse();
        assertThat(SearchBulkHttpExecutor.fullyAcknowledged(
                new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.empty(), List.of()))).isFalse();
        assertThat(SearchBulkHttpExecutor.fullyAcknowledged(
                new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(1, 2),
                        List.of(new SearchClientWrapper.FailedItem(1, "failure", "partial"))))).isFalse();
        assertThat(SearchBulkHttpExecutor.fullyAcknowledged(
                new SearchClientWrapper.BulkResult(BulkOutcomeBreakdown.classified(2, 2), List.of()))).isTrue();
        assertThat(SearchBulkHttpExecutor.fullyAcknowledged(new ChunkedBulkSender.Result(1, 2, 2L, 1L))).isFalse();
        assertThat(SearchBulkHttpExecutor.fullyAcknowledged(new ChunkedBulkSender.Result(2, 2, 2L, 2L))).isTrue();
    }

    private static final class Fixture implements OfferedLoadGovernor.WaitStrategy {
        private final AtomicLong now = new AtomicLong();
        private final AtomicLong cooldown = new AtomicLong();
        private final AtomicBoolean stop = new AtomicBoolean();
        private final AtomicLong parkCalls = new AtomicLong();
        private final CountDownLatch waiting = new CountDownLatch(1);

        private OfferedLoadGovernor governor() {
            return OfferedLoadGovernor.createForTests(now::get, this, stop::get,
                    () -> Math.max(0L, cooldown.get() - now.get()));
        }

        @Override
        public void park(long nanos) {
            parkCalls.incrementAndGet();
            advance(nanos);
        }

        @Override
        public void awaitSlot(Object monitor, long nanos) throws InterruptedException {
            assertThat(nanos).isEqualTo(TimeUnit.MILLISECONDS.toNanos(50));
            assertThat(waiting.getCount()).as("unexpected repeated slot wait").isOne();
            waiting.countDown();
            // Make the fallback longer than the test deadline so polling cannot pass a wakeup test.
            OfferedLoadGovernor.WaitStrategy.super.awaitSlot(monitor, TimeUnit.SECONDS.toNanos(10));
        }

        private void awaitContention() throws InterruptedException {
            assertThat(waiting.await(2, TimeUnit.SECONDS)).isTrue();
        }

        private void advance(long nanos) {
            now.addAndGet(nanos);
        }

        private void loadedWindow(OfferedLoadGovernor governor) {
            transfer(governor, 5);
            governor.observeFullPayloadSuccess(true, false);
        }

        private void conservativeWindow(OfferedLoadGovernor governor) {
            transfer(governor, 30);
            governor.observeFullPayloadSuccess(true, false);
        }

        private void transfer(OfferedLoadGovernor governor, int seconds) {
            long bytes = governor.bytesPerSecondValue() / 5;
            for (int i = 0; i < 4 * seconds; i++) {
                send(governor, bytes, 20);
                advance(TimeUnit.MILLISECONDS.toNanos(230));
            }
        }

        private void send(OfferedLoadGovernor governor, long bytes, long serviceMs) {
            try (OfferedLoadGovernor.Permit permit = governor.acquirePermit(bytes)) {
                advance(TimeUnit.MILLISECONDS.toNanos(serviceMs));
                permit.acknowledge();
            }
        }
    }
}
