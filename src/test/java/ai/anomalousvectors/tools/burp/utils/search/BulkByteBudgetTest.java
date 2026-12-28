package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/**
 * Unit tests for {@link BulkByteBudget}.
 *
 * <p>Setup and teardown are invoked explicitly from each {@code @Test} method (no
 * {@code @BeforeEach}/{@code @AfterEach} and no test-class constructor hooks) so IDE
 * "never used" hints on JUnit lifecycle entry points do not fire.</p>
 */
class BulkByteBudgetTest {

    private final ConfigState.State previous = RuntimeConfig.getState();
    private final AtomicLong nowNanos = new AtomicLong();

    private void prepare() {
        BulkRateLimitBackoff.clear();
        IndexingRetryCoordinator.getInstance().setSoftCapacityOutageForTests(false);
        BatchSizeController.setInstance(BatchSizeController.isolatedController());
        nowNanos.set(0L);
        OfferedLoadGovernor.setSharedForTests(OfferedLoadGovernor.createForTests(
                nowNanos::get,
                nowNanos::addAndGet,
                () -> false,
                () -> java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(BulkRateLimitBackoff.remainingCooldownMs())));
    }

    private void restore() {
        IndexingRetryCoordinator.getInstance().setSoftCapacityOutageForTests(false);
        BulkRateLimitBackoff.clear();
        BatchSizeController.setInstance(null);
        OfferedLoadGovernor.restoreProductionForTests();
        RuntimeConfig.updateState(previous);
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStarting(false);
    }

    @Test
    void nonAmazon_startsConservative_andAdaptsUnderPressure() {
        prepare();
        try {
            applyOpenSearchRuntime();
            BulkByteBudget.resetForStart();
            assertThat(BulkByteBudget.isAmazonDestination()).isFalse();
            assertThat(BulkByteBudget.isAdaptiveDestination()).isTrue();
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.AMAZON_INITIAL_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);

            BulkByteBudget.applyRateLimitPressure(429, "idx", "Prepared bulk", 5_000L);

            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.ADAPTIVE_MIN_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);
        } finally {
            restore();
        }
    }

    @Test
    void amazon_startsAt1MiB_growsToward5MiB_andShrinksOnFailure() {
        prepare();
        try {
            applyAmazonRuntime();
            BulkByteBudget.resetForStart();
            assertThat(BulkByteBudget.isAmazonDestination()).isTrue();
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.AMAZON_INITIAL_BYTES);

            recordAfterStableWindow(BulkByteBudget.AMAZON_INITIAL_BYTES);
            assertThat(BulkByteBudget.currentMaxBytes())
                    .isGreaterThan(BulkByteBudget.AMAZON_INITIAL_BYTES)
                    .isLessThanOrEqualTo(BulkByteBudget.AMAZON_MAX_BYTES);

            long afterGrow = BulkByteBudget.currentMaxBytes();
            BulkByteBudget.recordFailure();
            assertThat(BulkByteBudget.currentMaxBytes())
                    .isEqualTo(Math.max(BulkByteBudget.AMAZON_MIN_BYTES, afterGrow / 2));
        } finally {
            restore();
        }
    }

    @Test
    void amazon_rateLimit_serializesFlushesAndSkipsDoubleShrink() {
        prepare();
        try {
            applyAmazonRuntime();
            BulkByteBudget.resetForStart();
            BulkByteBudget.applyAmazonRateLimitPressure(429, "tool-burp-traffic", "Prepared bulk", 5_000L);
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.AMAZON_MIN_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);

            long afterRateLimit = BulkByteBudget.currentMaxBytes();
            BulkByteBudget.recordFailure();
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(afterRateLimit);

            recordAfterStableWindow(afterRateLimit);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(2);
        } finally {
            restore();
        }
    }

    @Test
    void healthySuccessStreak_climbsTowardCeilingAndRaisesInFlight() {
        prepare();
        try {
            applyAmazonRuntime();
            BulkByteBudget.resetForStart();
            BulkRateLimitBackoff.clearCooldownDeadline();
            recordAfterStableWindow(BulkByteBudget.AMAZON_INITIAL_BYTES);
            advanceStableWindow();
            BulkByteBudget.recordSuccess(BulkByteBudget.AMAZON_INITIAL_BYTES);
            assertThat(BulkByteBudget.currentMaxBytes())
                    .isGreaterThan(BulkByteBudget.AMAZON_INITIAL_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(3);
        } finally {
            restore();
        }
    }

    @Test
    void elevatedLatency_blocksGrowthAndMayShrink() {
        prepare();
        try {
            applyAmazonRuntime();
            BulkByteBudget.resetForStart();
            BulkRateLimitBackoff.clearCooldownDeadline();
            // Seed a healthy baseline, then inject elevated latency samples.
            for (int i = 0; i < 8; i++) {
                BulkByteBudget.recordBulkLatency(300L);
            }
            assertThat(BulkByteBudget.latencyElevated()).isFalse();
            for (int i = 0; i < 8; i++) {
                BulkByteBudget.recordBulkLatency(3_000L);
            }
            assertThat(BulkByteBudget.latencyElevated()).isTrue();
            long before = BulkByteBudget.currentMaxBytes();
            BulkByteBudget.recordSuccess(before);
            assertThat(BulkByteBudget.currentMaxBytes()).isLessThanOrEqualTo(before);
        } finally {
            restore();
        }
    }

    @Test
    void restoreAfterRecovery_holdsFloorAndKeepsFlushesSerialized() {
        prepare();
        try {
            applyAmazonRuntime();
            BulkByteBudget.resetForStart();
            recordAfterStableWindow(2L * 1024 * 1024);
            assertThat(BulkByteBudget.currentMaxBytes()).isGreaterThan(BulkByteBudget.AMAZON_INITIAL_BYTES);

            BulkByteBudget.applyRateLimitPressure(429, "tool-burp-traffic", "Prepared bulk", 5_000L);
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.AMAZON_MIN_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);

            BulkRateLimitBackoff.clearCooldownDeadline();
            BulkByteBudget.restoreAfterRecovery("soft_outage_cleared");

            // Soft Outage clear must not re-inflate concurrency or bump the floored budget.
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.AMAZON_MIN_BYTES);
        } finally {
            restore();
        }
    }

    @Test
    void eightPayloadSuccesses_clearEveryPressureEpoch_andGrowthResumes() {
        prepare();
        try {
            applyAmazonRuntime();
            BulkRateLimitBackoff.noteRateLimited(
                    429, null, "tool-burp-traffic", "Prepared bulk");
            BulkRateLimitBackoff.noteItemCapacityPressure(
                    "tool-burp-traffic",
                    "Bulk item",
                    "es_rejected_execution_exception: queue full");
            IndexingRetryCoordinator coordinator = IndexingRetryCoordinator.getInstance();
            coordinator.setSoftCapacityOutageForTests(true);

            // The governor's virtual clock does not advance the real cooldown clock.
            BulkRateLimitBackoff.clearCooldownDeadline();
            for (int success = 0; success < OfferedLoadGovernor.RECOVERY_SUCCESS_STREAK; success++) {
                nowNanos.addAndGet(OfferedLoadGovernor.MIN_SUCCESS_SPACING_NANOS);
                coordinator.noteFullPayloadBulkSuccess(
                        "traffic", BulkByteBudget.currentMaxBytes());
            }

            assertThat(coordinator.isSoftCapacityOutage()).isFalse();
            assertThat(BulkRateLimitBackoff.pressureStreak()).isZero();
            assertThat(BulkRateLimitBackoff.remainingCooldownMs("tool-burp-traffic")).isZero();
            assertThat(OfferedLoadGovernor.isPressureActive()).isFalse();
            assertThat(OfferedLoadGovernor.currentRecoveryStreak()).isZero();
            long recoveredBudget = BulkByteBudget.currentMaxBytes();
            assertThat(recoveredBudget).isEqualTo(BulkByteBudget.ADAPTIVE_MIN_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);

            advanceStableWindow();
            coordinator.noteFullPayloadBulkSuccess("traffic", recoveredBudget);

            assertThat(BulkByteBudget.currentMaxBytes()).isGreaterThan(recoveredBudget);
        } finally {
            restore();
        }
    }

    @Test
    void pressureCannotConsumeAnInterleavedFailureOrRepeatAfterRecovery() {
        prepare();
        try {
            applyOpenSearchRuntime();
            warmToCeiling();
            var pressure = new SearchClientWrapper.FailedItem(0, "es_rejected_execution_exception", "busy");
            var ordinary = new SearchClientWrapper.FailedItem(1, "unavailable_shards_exception", "retry");
            BulkRateLimitBackoff.noteItemCapacityPressure("traffic", "Bulk item", "busy");
            long reduced = BulkByteBudget.ADAPTIVE_MAX_BYTES * 3 / 4;
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(reduced);
            BulkByteBudget.recordFailure(List.of(ordinary.atIndex(0)));
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(reduced / 2);
            BulkByteBudget.recordFailure(List.of(pressure, ordinary));
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(reduced / 2);

            BulkRateLimitBackoff.noteRateLimited(429, null, "traffic", "Prepared bulk");
            var hard = new SearchClientWrapper.FailedItem(0, "http_failure", "redacted",
                    BulkErrorClassification.HARD_PRESSURE);
            BulkRateLimitBackoff.clearCooldownDeadline();
            spacedSuccesses(OfferedLoadGovernor.RECOVERY_SUCCESS_STREAK);
            stablePayloadWindows(1);
            long grown = BulkByteBudget.currentMaxBytes();
            assertThat(grown).isGreaterThan(BulkByteBudget.ADAPTIVE_MIN_BYTES);
            BulkByteBudget.recordFailure(List.of(hard.atIndex(1)));
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(grown);
            BulkByteBudget.recordFailure();
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.ADAPTIVE_MIN_BYTES);
        } finally {
            restore();
        }
    }

    @Test
    void unrelatedSuccessesCannotShortenAnIndexCooldownOrPrepayRecovery() {
        prepare();
        try {
            applyOpenSearchRuntime();
            var coordinator = IndexingRetryCoordinator.getInstance();
            BulkRateLimitBackoff.noteItemCapacityPressure("tool-burp-traffic", "Bulk item", "throttled");
            for (int i = 0; i < OfferedLoadGovernor.RECOVERY_SUCCESS_STREAK; i++) {
                nowNanos.addAndGet(OfferedLoadGovernor.MIN_SUCCESS_SPACING_NANOS);
                coordinator.noteFullPayloadBulkSuccess("sitemap", 1024);
            }
            assertThat(OfferedLoadGovernor.currentRecoveryStreak()).isZero();
            assertThat(BulkRateLimitBackoff.isCoolingDown("tool-burp-traffic")).isTrue();
            assertThat(BulkRateLimitBackoff.isCoolingDown("tool-burp-sitemap")).isFalse();
            BulkRateLimitBackoff.clearCooldownDeadline();
            spacedSuccesses(OfferedLoadGovernor.RECOVERY_SUCCESS_STREAK - 1);
            assertThat(OfferedLoadGovernor.isPressureActive()).isTrue();
            spacedSuccesses(1);
            assertThat(OfferedLoadGovernor.isPressureActive()).isFalse();
        } finally {
            restore();
        }
    }

    @Test
    void mildPressureAtRateCeiling_requiresFreshEvidenceAndRestoresOneStepPerWindow() {
        prepare();
        try {
            applyOpenSearchRuntime();
            warmToCeiling();
            BulkRateLimitBackoff.noteItemCapacityPressure("traffic", "Bulk item", "throttled");
            BulkRateLimitBackoff.clearCooldownDeadline();
            spacedSuccesses(OfferedLoadGovernor.RECOVERY_SUCCESS_STREAK - 1);
            BulkRateLimitBackoff.noteItemCapacityPressure("traffic", "Bulk item", "throttled");
            BulkRateLimitBackoff.clearCooldownDeadline();
            spacedSuccesses(OfferedLoadGovernor.RECOVERY_SUCCESS_STREAK - 1);
            assertThat(OfferedLoadGovernor.isPressureActive()).isTrue();
            spacedSuccesses(1);
            assertThat(OfferedLoadGovernor.isPressureActive()).isFalse();
            long reduced = BulkByteBudget.currentMaxBytes();
            assertThat(reduced).isLessThan(BulkByteBudget.ADAPTIVE_MAX_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);

            nowNanos.addAndGet(OfferedLoadGovernor.STABLE_GROWTH_WINDOW_NANOS - 1L);
            payloadSuccess();
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(reduced);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);
            nowNanos.incrementAndGet();
            payloadSuccess();
            long firstStep = BulkByteBudget.currentMaxBytes();
            assertThat(firstStep).isEqualTo(reduced + reduced / 10L);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(2);
            payloadSuccess();
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(firstStep);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(2);
            stablePayloadWindows(1);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(3);
            stablePayloadWindows(10);
            assertAtCeiling();
        } finally {
            restore();
        }
    }

    @Test
    void hardPressure_payloadKeepsRecoveringAfterRateReachesCeiling_andRestartIsCold() {
        prepare();
        try {
            applyAmazonRuntime();
            warmToCeiling();
            BulkRateLimitBackoff.noteRateLimited(429, null, "traffic", "Prepared bulk");
            assertThat(OfferedLoadGovernor.currentBytesPerSecond())
                    .isEqualTo(BulkGrowthPolicy.CONSERVATIVE_CEILING / 2L);
            assertThat(OfferedLoadGovernor.currentMaxInFlight()).isEqualTo(1);
            BulkRateLimitBackoff.clearCooldownDeadline();
            spacedSuccesses(OfferedLoadGovernor.RECOVERY_SUCCESS_STREAK);
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.ADAPTIVE_MIN_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);
            loadedWindows(8);
            assertThat(OfferedLoadGovernor.currentBytesPerSecond())
                    .isEqualTo(BulkGrowthPolicy.CONSERVATIVE_CEILING);
            long atRateCeiling = BulkByteBudget.currentMaxBytes();
            assertThat(atRateCeiling).isLessThan(BulkByteBudget.ADAPTIVE_MAX_BYTES);
            stablePayloadWindows(1);
            assertThat(BulkByteBudget.currentMaxBytes()).isGreaterThan(atRateCeiling);
            stablePayloadWindows(16);
            assertAtCeiling();

            BulkRateLimitBackoff.clear();
            BulkRateLimitBackoff.resetForStart();
            payloadSuccess();
            assertThat(OfferedLoadGovernor.currentBytesPerSecond())
                    .isEqualTo(OfferedLoadGovernor.INITIAL_BYTES_PER_SECOND);
            assertThat(OfferedLoadGovernor.currentMaxInFlight()).isEqualTo(1);
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.AMAZON_INITIAL_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);
            stablePayloadWindows(1);
            assertThat(BulkByteBudget.currentMaxBytes()).isGreaterThan(BulkByteBudget.AMAZON_INITIAL_BYTES);
        } finally {
            restore();
        }
    }

    @Test
    void exporterRetryAtCeiling_leavesEachRecoveryWindowForPayloadAndPreservesHealthyFlushes() {
        prepare();
        try {
            applyOpenSearchRuntime();
            warmToCeiling();
            BulkByteBudget.recordFailure();
            payloadSuccess();
            for (int window = 0; window < 8; window++) {
                long before = BulkByteBudget.currentMaxBytes();
                advanceStableWindow();
                IndexingRetryCoordinator.getInstance().noteFullPayloadBulkSuccess("exporter", 100L);
                assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(before);
                payloadSuccess();
                long expected = Math.min(BulkByteBudget.ADAPTIVE_MAX_BYTES, before + before / 10L);
                assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(expected);
                assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(3);
                payloadSuccess();
                assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(expected);
            }
            assertAtCeiling();
        } finally {
            restore();
        }
    }

    @Test
    void partialFailureAtCeiling_needsHealthyPayloadsAndDoesNotReuseStaleLatencyToShrink() {
        prepare();
        try {
            applySearchDestination(ConfigState.SearchDestination.ELASTICSEARCH);
            warmToCeiling();
            BulkByteBudget.recordFailure();
            long reduced = BulkByteBudget.ADAPTIVE_MAX_BYTES / 2L;
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(reduced);
            payloadSuccess();
            advanceStableWindow();
            IndexingRetryCoordinator.getInstance().noteFullPayloadBulkSuccess("exporter", 100L);
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(reduced);
            BulkByteBudget.recordBulkLatency(300L);
            BulkByteBudget.recordBulkLatency(3_000L);
            assertThat(BulkByteBudget.latencyElevated()).isTrue();
            stablePayloadWindows(4);
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(reduced);
            BulkByteBudget.recordBulkLatency(300L);
            assertThat(BulkByteBudget.latencyElevated()).isFalse();
            stablePayloadWindows(1);
            assertThat(BulkByteBudget.currentMaxBytes()).isGreaterThan(reduced);
            stablePayloadWindows(10);
            assertAtCeiling();
        } finally {
            restore();
        }
    }

    @Test
    void hardPressure_floorsImmediatelyFromGrownBudget() {
        prepare();
        try {
            applyAmazonRuntime();
            BulkByteBudget.resetForStart();
            BulkRateLimitBackoff.clearCooldownDeadline();
            recordAfterStableWindow(BulkByteBudget.AMAZON_INITIAL_BYTES);
            assertThat(BulkByteBudget.currentMaxBytes()).isGreaterThan(BulkByteBudget.AMAZON_INITIAL_BYTES);

            BulkByteBudget.applyRateLimitPressure(429, "tool-burp-findings", "Prepared bulk", 5_000L);

            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.ADAPTIVE_MIN_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);
        } finally {
            restore();
        }
    }

    @Test
    void clear_capturesLastActiveCapacityBeforeResettingControllers() {
        prepare();
        try {
            ExportStats.resetForTests();
            applyAmazonRuntime();
            BulkByteBudget.resetForStart();
            BulkRateLimitBackoff.clearCooldownDeadline();
            recordAfterStableWindow(BulkByteBudget.AMAZON_INITIAL_BYTES);
            advanceStableWindow();
            BulkByteBudget.recordSuccess(BulkByteBudget.currentMaxBytes());
            long liveBudget = BulkByteBudget.currentMaxBytes();
            int liveFlushCap = BulkByteBudget.maxInFlightFlushes();

            BulkRateLimitBackoff.clear();

            assertThat(ExportStats.getLastActiveBulkByteBudget()).isEqualTo(liveBudget);
            assertThat(ExportStats.getLastActiveSnapshotFlushCap()).isEqualTo(liveFlushCap);
            assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.AMAZON_INITIAL_BYTES);
            assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(1);
        } finally {
            restore();
            ExportStats.resetForTests();
        }
    }

    @Test
    void exceedsLiveBudget_matchesCurrentCeiling() {
        prepare();
        try {
            applyAmazonRuntime();
            BulkByteBudget.resetForStart();
            long ceiling = BulkByteBudget.currentMaxBytes();
            assertThat(BulkByteBudget.exceedsLiveBudget(ceiling)).isFalse();
            assertThat(BulkByteBudget.exceedsLiveBudget(ceiling + 1L)).isTrue();
        } finally {
            restore();
        }
    }

    private static void applyOpenSearchRuntime() {
        applySearchDestination(ConfigState.SearchDestination.OPEN_SEARCH);
    }

    private void recordAfterStableWindow(long bulkBytes) {
        BulkByteBudget.recordSuccess(bulkBytes);
        advanceStableWindow();
        BulkByteBudget.recordSuccess(bulkBytes);
    }

    private void advanceStableWindow() {
        nowNanos.addAndGet(OfferedLoadGovernor.STABLE_GROWTH_WINDOW_NANOS);
    }

    private static void payloadSuccess() {
        IndexingRetryCoordinator.getInstance().noteFullPayloadBulkSuccess("traffic", BulkByteBudget.currentMaxBytes());
    }

    private void spacedSuccesses(int count) {
        for (int i = 0; i < count; i++) {
            nowNanos.addAndGet(OfferedLoadGovernor.MIN_SUCCESS_SPACING_NANOS);
            payloadSuccess();
        }
    }

    private void stablePayloadWindows(int count) {
        for (int i = 0; i < count; i++) {
            advanceStableWindow();
            payloadSuccess();
        }
    }

    private void warmToCeiling() {
        BulkRateLimitBackoff.resetForStart();
        payloadSuccess();
        loadedWindows(22);
        assertAtCeiling();
    }

    private void loadedWindows(int count) {
        for (int window = 0; window < count; window++) {
            long end = nowNanos.get() + OfferedLoadGovernor.STABLE_GROWTH_WINDOW_NANOS;
            long bytes = Math.min(BulkByteBudget.currentMaxBytes(), OfferedLoadGovernor.currentBytesPerSecond() / 5);
            while (nowNanos.get() < end) {
                try (OfferedLoadGovernor.Permit permit = OfferedLoadGovernor.acquire(bytes)) {
                    nowNanos.addAndGet(20_000_000L);
                    permit.acknowledge();
                }
            }
            payloadSuccess();
        }
    }

    private static void assertAtCeiling() {
        assertThat(OfferedLoadGovernor.currentBytesPerSecond()).isEqualTo(BulkGrowthPolicy.CONSERVATIVE_CEILING);
        assertThat(OfferedLoadGovernor.currentMaxInFlight()).isEqualTo(2);
        assertThat(BulkByteBudget.currentMaxBytes()).isEqualTo(BulkByteBudget.ADAPTIVE_MAX_BYTES);
        assertThat(BulkByteBudget.maxInFlightFlushes()).isEqualTo(3);
    }

    private static void applyAmazonRuntime() {
        applySearchDestination(ConfigState.SearchDestination.OPEN_SEARCH_AMAZON);
    }

    private static void applySearchDestination(ConfigState.SearchDestination destination) {
        RuntimeConfig.updateState(new ConfigState.State(
                List.of(ConfigKeys.SRC_SETTINGS),
                ConfigKeys.SCOPE_ALL,
                List.of(),
                new ConfigState.Sinks(false, "", false, true,
                        true, ConfigState.DEFAULT_FILE_TOTAL_CAP_GB,
                        true, ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT,
                        true, "https://opensearch.url:9200", "", "",
                        ConfigState.OPEN_SEARCH_TLS_VERIFY,
                        ConfigState.defaultOpenSearchOptions(),
                        destination.configKey(),
                        "https://amazon-opensearch.example",
                        ConfigState.defaultOpenSearchAmazonOptions(),
                        "http://localhost:9201",
                        ConfigState.defaultElasticsearchOptions()),
                ConfigState.DEFAULT_SETTINGS_SUB,
                ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_SNAPSHOT_OPTIONS,
                null));
    }
}
