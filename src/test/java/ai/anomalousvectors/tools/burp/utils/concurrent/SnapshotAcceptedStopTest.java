package ai.anomalousvectors.tools.burp.utils.concurrent;

import static ai.anomalousvectors.tools.burp.testutils.SnapshotExportEngineTestSupport.awaitFlushPoolsIdle;
import static ai.anomalousvectors.tools.burp.testutils.SnapshotExportEngineTestSupport.awaitSnapshotMemoryReleased;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.BulkOutcomeRecorder;
import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.FileExportService;
import ai.anomalousvectors.tools.burp.sinks.TrafficRouteBucket;
import ai.anomalousvectors.tools.burp.testutils.HeldExporterWrite;
import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnector;

/** Verifies that cancelled snapshot assembly retains accepted bulk acknowledgements only. */
@Timeout(30)
class SnapshotAcceptedStopTest {
    private final ConfigState.State previous = RuntimeConfig.getState();

    @BeforeEach
    void reset() {
        ExportReporterLifecycle.resetForTests();
        ExportStats.resetForTests();
        FileExportService.resetForTests();
    }

    @AfterEach
    void cleanup() {
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStopping(false);
        ExportReporterLifecycle.resetForTests();
        SearchConnector.closeAll();
        FileExportService.resetForTests();
        RuntimeConfig.updateState(previous);
    }

    @ParameterizedTest
    @ValueSource(strings = {"findings", "sitemap", "traffic"})
    void cooperativeStopAccountsTheAcceptedChunkExactlyOnce(String index) throws Exception {
        exercise(index, "graceful");
    }

    @ParameterizedTest
    @ValueSource(strings = {"force", "expired", "replacement", "completed"})
    void retiredDeliveryCannotPublishLateOutcomes(String retirement) throws Exception {
        exercise("findings", retirement);
    }

    private static void exercise(String index, String retirement) throws Exception {
        try (HeldExporterWrite destination = new HeldExporterWrite(index, "")) {
            Path output = TestPathSupport.createDirectory("snapshot-accepted-stop");
            configure(output, destination.baseUrl());
            RuntimeConfig.setExportRunning(true);
            var token = RuntimeConfig.currentExportRunToken();
            AtomicInteger observations = new AtomicInteger();
            var pending = CompletableFuture.supplyAsync(() -> SnapshotExportEngine.run(
                            token, List.of(1, 2, 3), 1, 1_000_000L, 1,
                            null, null, destination.baseUrl(), RuntimeConfig.indexNameForKey(index), index,
                            item -> ExportDocumentIdentity.prepare(RuntimeConfig.indexNameForKey(index),
                                    index, Map.of("meta", Map.of("schema_version", "1"))),
                            (chunk, outcome, nextTarget) -> {
                                observations.incrementAndGet();
                                if (index.equals("traffic")) {
                                    TrafficRouteBucket.recordBulkOutcome(TrafficRouteBucket.proxyHistorySnapshot(),
                                            outcome, true, "Proxy history chunk");
                                } else {
                                    BulkOutcomeRecorder.record(index, index, "Bulk push", outcome, true);
                                }
                            }));
            try {
                assertThat(destination.awaitLog()).isTrue();
                assertThat(FileExportStats.getWrittenCount(index)).isEqualTo(1);
                RuntimeConfig.beginExportStop();
                RuntimeConfig.setExportStopping(true);
                RuntimeConfig.invalidateExportRun();
                SnapshotExportEngine.cancelRun(token);
                assertThatThrownBy(() -> pending.get(100L, TimeUnit.MILLISECONDS))
                        .as("accepted delivery keeps the coordinator alive during graceful Stop")
                        .isInstanceOf(TimeoutException.class);
                switch (retirement) {
                    case "force" -> RuntimeConfig.requestExportStopForceAbort();
                    case "expired" -> Reflect.getStatic(RuntimeConfig.class,
                            "exportStopDeadlineNanos", AtomicLong.class).set(System.nanoTime() - 1L);
                    case "replacement" -> {
                        RuntimeConfig.setExportRunning(false);
                        RuntimeConfig.setExportStopping(false);
                        RuntimeConfig.setExportRunning(true);
                    }
                    case "completed" -> {
                        RuntimeConfig.setExportRunning(false);
                        RuntimeConfig.setExportStopping(false);
                    }
                    default -> assertThat(pending.isDone()).isFalse();
                }
                if (!retirement.equals("graceful")) {
                    // Retirement must release the engine owner even while its transport is held.
                    pending.get(5, TimeUnit.SECONDS);
                }
                destination.releaseLog();
                var result = pending.get(5, TimeUnit.SECONDS);
                assertThat(awaitFlushPoolsIdle(5_000L)).isTrue();
                assertThat(awaitSnapshotMemoryReleased(5_000L)).isTrue();
                int expected = retirement.equals("graceful") ? 1 : 0;
                assertThat(observations).hasValue(expected);
                assertThat(result.success()).isEqualTo(expected);
                assertThat(ExportStats.getExportedCount(index)).isEqualTo(expected);
                if (index.equals("traffic")) {
                    assertThat(TrafficRouteBucket.databaseSuccessCount(
                            TrafficRouteBucket.proxyHistorySnapshot())).isEqualTo(expected);
                }
                assertThat(FileExportStats.getWrittenCount(index)).isEqualTo(1);
                assertThat(ExportStats.getFailureCount(index)).isZero();
                assertThat(ExportStats.getPermanentDrops(index)).isZero();
                assertThat(destination.failure()).isNull();
            } finally {
                destination.releaseLog();
                pending.get(5, TimeUnit.SECONDS);
                assertThat(awaitFlushPoolsIdle(5_000L)).isTrue();
            }
        }
    }

    private static void configure(Path output, String url) {
        var options = new ConfigState.OpenSearchOptions("None",
                "", "", "", "", "", "");
        RuntimeConfig.updateState(new ConfigState.State(List.of(ConfigKeys.SRC_FINDINGS,
                ConfigKeys.SRC_SITEMAP, ConfigKeys.SRC_TRAFFIC), ConfigKeys.SCOPE_ALL, List.of(),
                new ConfigState.Sinks(true, output.toString(), true, false, false,
                        10.0, false, 99, true, url, "", "", ConfigState.OPEN_SEARCH_TLS_VERIFY, options),
                ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
    }
}
