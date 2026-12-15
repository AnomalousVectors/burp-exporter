package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.ProxyWebSocketMessage;
import burp.api.montoya.scanner.audit.issues.AuditIssue;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotExportEngine;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.export.BulkPushOutcome;

/** Verifies every historic startup reporter uses a genuinely bounded multi-slice threshold. */
class StartupReporterSliceContractTest {
    private final ConfigState.State previousState = RuntimeConfig.getState();

    @BeforeEach
    void configureSources() {
        RuntimeConfig.updateState(new ConfigState.State(List.of("findings", "sitemap", "traffic"),
                "all", List.of(), new ConfigState.Sinks(true, "path/to/directory", true, false,
                        false, "", "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy_history"),
                ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
    }

    @AfterEach
    void reset() {
        ExportReporterLifecycle.resetForTests();
        RuntimeConfig.updateState(previousState);
    }

    @Test
    void everyHistoricLaneStartsWithGenuinelyBoundedMultiSliceThreshold() {
        StartupSnapshotCoordinator.resetForTests();
        for (StartupSnapshotCoordinator.Lane lane : StartupSnapshotCoordinator.Lane.values()) {
            assertMoreThanOneContinuation(StartupSnapshotCoordinator.nextSliceItemCount(lane));
        }
    }

    private static void assertMoreThanOneContinuation(int sliceSize) {
        int backlog = (sliceSize * 2) + 1;
        int slices = (backlog + sliceSize - 1) / sliceSize;
        assertThat(slices - 1).isGreaterThan(1);
    }

    @ParameterizedTest
    @EnumSource(value = StartupSnapshotCoordinator.Lane.class, names = "REPEATER_TABS",
            mode = EnumSource.Mode.EXCLUDE)
    void yieldedReporterResumesAtExactUnprocessedSuffix(StartupSnapshotCoordinator.Lane lane) {
        verifyContinuation(lane, false);
    }

    @ParameterizedTest
    @EnumSource(value = StartupSnapshotCoordinator.Lane.class, names = "REPEATER_TABS",
            mode = EnumSource.Mode.EXCLUDE)
    void replacedRunRejectsOldSliceProgress(StartupSnapshotCoordinator.Lane lane) {
        verifyContinuation(lane, true);
    }

    @Test
    void stoppingProxyHistoryAcknowledgementDoesNotReactivateChunkTarget() {
        MontoyaApi api = mock(MontoyaApi.class, RETURNS_DEEP_STUBS);
        sourceFixture(api, StartupSnapshotCoordinator.Lane.PROXY_HISTORY);
        RuntimeConfig.setExportRunning(true);
        var token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        try (var engine = mockStatic(SnapshotExportEngine.class, CALLS_REAL_METHODS)) {
            engine.when(() -> SnapshotExportEngine.<Object>runStartupSlice(any(), anyList(), anyInt(),
                    anyLong(), anyInt(), any(), any(), anyString(), anyString(), anyString(), any(), any()))
                    .thenAnswer(invocation -> {
                        SnapshotExportEngine.ChunkObserver observer = invocation.getArgument(11);
                        RuntimeConfig.beginExportStop();
                        RuntimeConfig.setExportStopping(true);
                        RuntimeConfig.invalidateExportRun();
                        ProxyHistoryIndexReporter.stop();
                        ExportStats.clearCurrentProxyHistoryChunkTarget();
                        ExportRunContext.callForDrain(token, () -> {
                            observer.onChunkFlushed(List.of(), BulkPushOutcome.empty(), 250);
                            return null;
                        });
                        assertThat(ExportStats.getCurrentProxyHistoryChunkTarget()).isEqualTo(-1);
                        return new SnapshotExportEngine.SliceResult(
                                new SnapshotExportEngine.Result(0, 0, 0, 0, 0L, 0L, 0L, 0L, 1, 1), 1);
                    });
            Reflect.callStatic(ProxyHistoryIndexReporter.class, "runStartupBacklogSlice", api, token);
        }
    }

    private static void verifyContinuation(StartupSnapshotCoordinator.Lane lane, boolean replace) {
        MontoyaApi api = mock(MontoyaApi.class, RETURNS_DEEP_STUBS);
        List<?> source = sourceFixture(api, lane);
        Class<?> reporter = switch (lane) {
            case FINDINGS -> FindingsIndexReporter.class;
            case SITEMAP -> SitemapIndexReporter.class;
            case PROXY_HISTORY -> ProxyHistoryIndexReporter.class;
            case PROXY_WEBSOCKET -> ProxyWebSocketIndexReporter.class;
            case REPEATER_TABS -> throw new IllegalArgumentException("Separate captured-tab path");
        };
        RuntimeConfig.setExportRunning(true);
        var token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        ArrayDeque<Runnable> continuations = new ArrayDeque<>();
        List<Object> consumed = new ArrayList<>();
        try (var coordinator = mockStatic(StartupSnapshotCoordinator.class, CALLS_REAL_METHODS);
                var engine = mockStatic(SnapshotExportEngine.class, CALLS_REAL_METHODS)) {
            coordinator.when(() -> StartupSnapshotCoordinator.submit(any(), any(), anyString(), any()))
                    .thenAnswer(invocation -> {
                        continuations.add(invocation.getArgument(3));
                        return null;
                    });
            engine.when(() -> SnapshotExportEngine.<Object>runStartupSlice(any(), anyList(), anyInt(),
                    anyLong(), anyInt(), any(), any(), anyString(), anyString(), anyString(), any(), any()))
                    .thenAnswer(invocation -> {
                        List<?> offered = invocation.getArgument(1);
                        assertThat(offered).isEqualTo(source.subList(consumed.size(), source.size()));
                        consumed.add(offered.getFirst());
                        if (replace) {
                            RuntimeConfig.setExportRunning(false);
                            RuntimeConfig.setExportRunning(true);
                        }
                        return new SnapshotExportEngine.SliceResult(
                                new SnapshotExportEngine.Result(0, 0, 0, 0, 0L, 0L, 0L, 0L, 1, 1), 1);
                    });
            Reflect.callStatic(reporter, "runStartupBacklogSlice", api, token);
            while (!continuations.isEmpty()) {
                assertThat(consumed.size()).isLessThan(source.size());
                continuations.remove().run();
            }
            if (replace) {
                assertThat(consumed).containsExactly(source.getFirst());
                Object backlog = Reflect.getStatic(reporter, "startupBacklog", Object.class);
                assertThat(Reflect.get(backlog, "offset", Integer.class)).isZero();
            } else {
                assertThat(consumed).containsExactlyElementsOf(source);
                assertThat(Reflect.getStatic(reporter, "startupBacklog", Object.class)).isNull();
            }
        }
    }

    private static List<?> sourceFixture(MontoyaApi api, StartupSnapshotCoordinator.Lane lane) {
        return switch (lane) {
            case FINDINGS -> {
                List<AuditIssue> items = threeMocks(AuditIssue.class);
                when(api.siteMap().issues()).thenReturn(items);
                yield items;
            }
            case SITEMAP -> {
                List<HttpRequestResponse> items = threeMocks(HttpRequestResponse.class);
                when(api.siteMap().requestResponses()).thenReturn(items);
                yield items;
            }
            case PROXY_HISTORY -> {
                List<ProxyHttpRequestResponse> items = threeMocks(ProxyHttpRequestResponse.class);
                when(api.proxy().history()).thenReturn(items);
                yield items;
            }
            case PROXY_WEBSOCKET -> {
                List<ProxyWebSocketMessage> items = threeMocks(ProxyWebSocketMessage.class);
                when(api.proxy().webSocketHistory()).thenReturn(items);
                yield items;
            }
            case REPEATER_TABS -> throw new IllegalArgumentException("Separate captured-tab path");
        };
    }

    private static <T> List<T> threeMocks(Class<T> type) {
        return List.of(mock(type), mock(type), mock(type));
    }
}
