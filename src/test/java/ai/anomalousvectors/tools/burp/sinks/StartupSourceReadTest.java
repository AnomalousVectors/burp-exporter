package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.testutils.LazySchedulers;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator.Lane;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator.Status;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.proxy.Proxy;
import burp.api.montoya.sitemap.SiteMap;

/** Exercises real reporter acquisition paths without creating destination documents. */
class StartupSourceReadTest {
    private final ConfigState.State previousState = RuntimeConfig.getState();
    private final MontoyaApi previousApi = MontoyaApiProvider.get();

    enum ReadCase { EMPTY, NULL_THEN_EMPTY, THROW_THEN_EMPTY, ALWAYS_NULL, ALWAYS_THROW }

    @BeforeEach
    void configure() {
        StartupSnapshotCoordinator.resetForTests();
        ExportStats.resetForTests();
        RuntimeConfig.setExportStarting(false);
        RuntimeConfig.updateState(new ConfigState.State(
                List.of("findings", "sitemap", "traffic"), "all", List.of(),
                new ConfigState.Sinks(true, "path/to/directory", true, false, false, "", "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy_history"),
                ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
        RuntimeConfig.setExportRunning(true);
    }

    @AfterEach
    void restore() {
        var token = RuntimeConfig.currentExportRunToken();
        RuntimeConfig.setExportRunning(false);
        StartupSnapshotCoordinator.cancelRun(token);
        StartupSnapshotCoordinator.awaitIdle(token, 2_000L);
        FindingsIndexReporter.stop();
        SitemapIndexReporter.stop();
        ProxyHistoryIndexReporter.stop();
        ProxyWebSocketIndexReporter.stop();
        StartupSnapshotCoordinator.resetForTests();
        ExportStats.resetForTests();
        MontoyaApiProvider.set(previousApi);
        RuntimeConfig.updateState(previousState);
    }

    static Stream<Arguments> cases() {
        return Stream.of(Lane.FINDINGS, Lane.SITEMAP, Lane.PROXY_HISTORY, Lane.PROXY_WEBSOCKET)
                .flatMap(lane -> Stream.of(ReadCase.values()).map(readCase -> Arguments.of(lane, readCase)));
    }

    @ParameterizedTest
    @MethodSource("cases")
    void unavailableReadsRetryOnceAndNeverMasqueradeAsEmpty(Lane lane, ReadCase readCase) {
        AtomicInteger reads = new AtomicInteger();
        MontoyaApi api = mock(MontoyaApi.class);
        SiteMap siteMap = mock(SiteMap.class);
        Proxy proxy = mock(Proxy.class);
        when(api.siteMap()).thenReturn(siteMap);
        when(api.proxy()).thenReturn(proxy);
        switch (lane) {
            case FINDINGS -> when(siteMap.issues()).thenAnswer(ignored -> read(readCase, reads));
            case SITEMAP -> when(siteMap.requestResponses()).thenAnswer(ignored -> read(readCase, reads));
            case PROXY_HISTORY -> when(proxy.history()).thenAnswer(ignored -> read(readCase, reads));
            case PROXY_WEBSOCKET -> when(proxy.webSocketHistory()).thenAnswer(ignored -> read(readCase, reads));
            default -> throw new IllegalArgumentException("Not an API-list lane");
        }
        MontoyaApiProvider.set(api);
        var token = RuntimeConfig.currentExportRunToken();
        StartupSnapshotCoordinator.beginRun(token);
        switch (lane) {
            case FINDINGS -> FindingsIndexReporter.pushSnapshotNow();
            case SITEMAP -> SitemapIndexReporter.pushSnapshotNow();
            case PROXY_HISTORY -> ProxyHistoryIndexReporter.pushSnapshotNow();
            case PROXY_WEBSOCKET -> ProxyWebSocketIndexReporter.pushHistoricSnapshotNow();
            default -> throw new IllegalArgumentException("Not an API-list lane");
        }
        if (lane == Lane.FINDINGS) FindingsIndexReporter.start();
        if (lane == Lane.SITEMAP) SitemapIndexReporter.start();
        StartupSnapshotCoordinator.activateRun(token);
        assertThat(StartupSnapshotCoordinator.awaitIdle(token, 5_000L)).isTrue();
        assertThat(reads).hasValue(readCase == ReadCase.EMPTY ? 1 : 2);
        boolean failed = readCase == ReadCase.ALWAYS_NULL || readCase == ReadCase.ALWAYS_THROW;
        assertThat(StartupSnapshotCoordinator.startupStatus().get(lane))
                .isEqualTo(failed ? Status.FAILED : Status.FINISHED);
        String snapshot = switch (lane) {
            case FINDINGS -> ExportStats.SNAPSHOT_FINDINGS;
            case SITEMAP -> ExportStats.SNAPSHOT_SITEMAP;
            case PROXY_HISTORY -> ExportStats.SNAPSHOT_PROXY_HISTORY;
            case PROXY_WEBSOCKET -> ExportStats.SNAPSHOT_PROXY_WEBSOCKET;
            default -> throw new IllegalArgumentException("Not an API-list lane");
        };
        if (failed) assertThat(ExportStats.getSnapshotLastRun(snapshot)).isNull();
        else assertThat(ExportStats.getSnapshotLastRun(snapshot)).isNotNull();
        if (lane == Lane.FINDINGS || lane == Lane.SITEMAP) {
            Class<?> reporter = lane == Lane.FINDINGS ? FindingsIndexReporter.class : SitemapIndexReporter.class;
            if (failed) assertThat(LazySchedulers.peek(reporter, "SCHEDULER")).isNull();
            else assertThat(LazySchedulers.peek(reporter, "SCHEDULER")).isNotNull();
        }
    }

    private static List<?> read(ReadCase readCase, AtomicInteger reads) {
        int attempt = reads.incrementAndGet();
        if (readCase == ReadCase.ALWAYS_THROW || (readCase == ReadCase.THROW_THEN_EMPTY && attempt == 1)) {
            throw new IllegalStateException("fixture source unavailable");
        }
        return readCase == ReadCase.ALWAYS_NULL || (readCase == ReadCase.NULL_THEN_EMPTY && attempt == 1)
                ? null : List.of();
    }
}
