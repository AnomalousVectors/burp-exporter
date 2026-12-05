package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.concurrent.LazyScheduler;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;
import burp.api.montoya.http.message.requests.HttpRequest;

/** Protects exact diagnostic evidence and ownership across asynchronous delivery and Stop. */
@Timeout(20)
class ParameterIntegrityLifecycleTest {
    private final ConfigState.State previous = RuntimeConfig.getState();

    @AfterEach
    void cleanup() {
        ExportReporterLifecycle.resetForTests();
        RuntimeConfig.setExportStopping(false);
        RuntimeConfig.updateState(previous);
    }

    @Test
    void sourceNeverWritesAndCoalescedDetailsKeepEveryFirstSeenUrlThroughStop() throws Exception {
        Path root = start("parameter-details-async");
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        // Static mocks are thread-local: any accidental source-thread I/O is intercepted,
        // while the real worker still writes to the selected Files destination.
        try (var sourceSink = mockStatic(SearchClientWrapper.class)) {
            ParameterIntegrityDetailReporter.report("live", "seed", 1, Map.of(), Map.of(),
                    "seed", ParameterIntegrityDetailReporter.UrlListPolicy.FULL);
            Object owner = field(ParameterIntegrityDetailReporter.class, null, "delivery");
            LazyScheduler scheduler = LazyScheduler.class.cast(field(owner.getClass(), owner, "scheduler"));
            var executor = scheduler.peek();
            var hold = scheduler.peek().submit(() -> {
                held.countDown();
                try {
                    assertThat(release.await(10, TimeUnit.SECONDS)).isTrue();
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                }
            });
            try {
                assertThat(held.await(5, TimeUnit.SECONDS)).isTrue();
                BodyParameterTruncationLog.flushStartupSummary();
                for (int i = 0; i < 205; i++) {
                    HttpRequest request = request("https://example.test/form?probe=" + i);
                    BodyParameterTruncationLog.record(request, null, Map.of(), 2);
                    BodyParameterTruncationLog.record(request, null, Map.of(), 2);
                }
                sourceSink.verifyNoInteractions();
                assertThat(ExportStats.getDocsBodyParamsTruncated()).isEqualTo(410);
                assertThat(ExportStats.getBodyParamsDroppedTotal()).isEqualTo(820);
                RuntimeConfig.setExportStopping(true);
                RuntimeConfig.invalidateExportRun();
            } finally {
                release.countDown();
            }
            hold.get(5, TimeUnit.SECONDS);
            assertThat(ParameterIntegrityDetailReporter.stopAndDrain(5_000)).isTrue();
            assertThat(scheduler.peek()).isNull();
            assertThat(executor.isShutdown()).isTrue();
            assertThat(executor.awaitTermination(2, TimeUnit.SECONDS)).isTrue();
            sourceSink.verifyNoInteractions();
        }
        ObjectMapper mapper = new ObjectMapper();
        List<JsonNode> details = Files.readAllLines(root.resolve("tool-burp-exporter.ndjson")).stream()
                .map(line -> read(mapper, line))
                .filter(doc -> "body_params_truncated".equals(doc.at("/event/data/category").asString()))
                .toList();
        assertThat(details).hasSize(3);
        Set<String> urls = new java.util.HashSet<>();
        for (JsonNode doc : details) {
            JsonNode data = doc.at("/event/data");
            assertThat(data.get("doc_count").asLong()).isEqualTo(205);
            assertThat(data.get("unique_url_count").asInt()).isEqualTo(205);
            assertThat(data.get("report_count").asLong()).isEqualTo(205);
            assertThat(data.get("dropped_body_params").asLong()).isEqualTo(410);
            assertThat(doc.at("/event/thread").asString()).isEqualTo(Thread.currentThread().getName());
            data.get("urls").forEach(url -> urls.add(url.asString()));
        }
        assertThat(urls).hasSize(205).contains("https://example.test/form?probe=204");
        assertThat(field(ParameterIntegrityDetailReporter.class, null, "delivery")).isNull();
        ParameterIntegrityDetailReporter.report("stop", "late", 1,
                Map.of("https://example.test/late", 1), Map.of(), "late",
                ParameterIntegrityDetailReporter.UrlListPolicy.FULL);
        assertThat(field(ParameterIntegrityDetailReporter.class, null, "delivery")).isNull();
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void slowUrlReadCannotPopulateOrCountInReplacementRun(boolean compressed) throws Exception {
        start("parameter-late-url");
        var old = RuntimeConfig.currentExportRunToken();
        Class<?> owner = compressed ? CompressedWireBodyParamsLog.class : BodyParameterTruncationLog.class;
        String name = compressed ? "startupUrls" : "startupUrlDroppedTotals";
        HttpRequest seed = request("https://example.test/seed");
        if (compressed) CompressedWireBodyParamsLog.record(seed, null, Map.of(),
                CompressedWireBodyParamsLog.Category.REPLACED);
        else BodyParameterTruncationLog.record(seed, null, Map.of(), 1);
        Object previousState = field(owner, null, "state");
        assertThat(map(field(previousState.getClass(), previousState, name))).hasSize(1);
        HttpRequest request = request("https://example.test/old");
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        when(request.url()).thenAnswer(invocation -> {
            reading.countDown();
            assertThat(release.await(5, TimeUnit.SECONDS)).isTrue();
            return "https://example.test/old";
        });
        try (var worker = Executors.newSingleThreadExecutor()) {
            var pending = worker.submit(() -> ExportRunContext.call(old, () -> {
                if (compressed) CompressedWireBodyParamsLog.record(request, null, Map.of(),
                        CompressedWireBodyParamsLog.Category.REPLACED);
                else BodyParameterTruncationLog.record(request, null, Map.of(), 3);
                return null;
            }));
            try {
                assertThat(reading.await(5, TimeUnit.SECONDS)).isTrue();
                RuntimeConfig.setExportRunning(false);
                start("parameter-replacement-url");
                release.countDown();
                pending.get(5, TimeUnit.SECONDS);
                assertThat(ExportStats.getDocsBodyParamsTruncated()).isZero();
                Object state = field(owner, null, "state");
                assertThat(map(field(state.getClass(), state, name))).isEmpty();
                assertThat(map(field(previousState.getClass(), previousState, name))).isEmpty();
            } finally {
                release.countDown();
            }
        }
    }

    @Test
    void staleParameterAccountingAndRollupEntriesDoNotTouchFreshRun() throws Exception {
        start("parameter-old-counters");
        var old = RuntimeConfig.currentExportRunToken();
        RuntimeConfig.setExportRunning(false);
        Path root = start("parameter-fresh-counters");
        ExportRunContext.call(old, () -> {
            ExportStats.recordBodyParamsTruncated(7);
            ExportStats.recordUrlParamsTruncated(8);
            ExportStats.recordBodyParamsSource("old");
            ExportStats.recordBodyParamsSkipReason("old");
            ExportStats.recordBodyParamsEncoding("gzip");
            ExportStats.recordSynthesizedBodyParamsDropped(9);
            ExportStats.recordBodyEnumerationMisgateSuspect();
            ExportStats.recordSkippedBodyParameterEnumeration();
            ExportStats.recordWireBodyParamsReplaced();
            ExportStats.recordWireBodyParamsDropped(10);
            ExportStats.recordSupplementalBodyParamsUsed();
            ExportStats.recordSkipPathBodyRescued();
            ExportStats.recordSupplementalRejectedNonForm();
            ParameterIntegritySessionLog.recordFormDecodingIssues(1, 2);
            UrlParameterTruncationLog.record(request("https://example.test/old"), null, Map.of(), 8);
            CompressedWireBodyParamsLog.flushPeriodicSummary();
            BodyEnumerationSkippedLog.flushPeriodicSummary();
            return null;
        });
        assertThat(ExportStats.getDocsBodyParamsTruncated()).isZero();
        assertThat(ExportStats.getDocsUrlParamsTruncated()).isZero();
        assertThat(ExportStats.getBodyParamsSourceCounts()).isEmpty();
        assertThat(ExportStats.getBodyParamsSkipReasonCounts()).isEmpty();
        assertThat(ExportStats.getBodyParamsEncodingCounts()).isEmpty();
        assertThat(ExportStats.getSynthesizedBodyParamsDropped()).isZero();
        assertThat(ExportStats.getDocsWireBodyParamsReplaced()).isZero();
        Object state = field(ParameterIntegritySessionLog.class, null, "state");
        assertThat(field(state.getClass(), state, "malformedFormComponents")).isEqualTo(0L);
        try (var entries = Files.list(root)) {
            assertThat(entries.toList()).isEmpty();
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void startupBucketsDetachAfterSummaryAndStopReleasesNoticeKeys(boolean url) throws Exception {
        start("parameter-retention");
        Class<?> owner = url ? UrlParameterTruncationLog.class : BodyParameterTruncationLog.class;
        HttpRequest request = request("https://example.test/startup");
        if (url) UrlParameterTruncationLog.record(request, null, Map.of(), 4);
        else BodyParameterTruncationLog.record(request, null, Map.of(), 4);
        Object state = field(owner, null, "state");
        Object original = field(state.getClass(), state, "startupUrlDroppedTotals");
        if (url) UrlParameterTruncationLog.flushStartupSummary();
        else BodyParameterTruncationLog.flushStartupSummary();
        assertThat(map(original)).hasSize(1);
        assertThat(map(field(state.getClass(), state, "startupUrlDroppedTotals"))).isEmpty();
        CompressedWireBodyParamsLog.flushStartupSummary();
        CompressedWireBodyParamsLog.record(request, null, Map.of(), CompressedWireBodyParamsLog.Category.REPLACED);
        Object notices = field(CompressedWireBodyParamsLog.class, null, "state");
        assertThat(set(field(notices.getClass(), notices, "liveNoticedUrls"))).hasSize(1);
        CompressedWireBodyParamsLog.stopPeriodicFlusher();
        Object cleared = field(CompressedWireBodyParamsLog.class, null, "state");
        assertThat(cleared).isNotSameAs(notices);
        assertThat(set(field(cleared.getClass(), cleared, "liveNoticedUrls"))).isEmpty();
    }

    private static Path start(String name) throws Exception {
        Path root = TestPathSupport.createDirectory(name);
        RuntimeConfig.updateState(new ConfigState.State(List.of(ConfigKeys.SRC_EXPORTER),
                ConfigKeys.SCOPE_ALL, List.of(),
                new ConfigState.Sinks(true, root.toString(), false, true, false, "", "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_FINDINGS_SEVERITIES, List.of(),
                ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS, null));
        RuntimeConfig.setExportRunning(true);
        RuntimeConfig.setExportStarting(false);
        ExportStats.resetForRun();
        BodyParameterTruncationLog.startForCurrentRun();
        UrlParameterTruncationLog.startForCurrentRun();
        CompressedWireBodyParamsLog.startForCurrentRun();
        BodyEnumerationSkippedLog.startForCurrentRun();
        ParameterIntegritySessionLog.startForCurrentRun();
        return root;
    }

    private static HttpRequest request(String url) {
        HttpRequest request = mock(HttpRequest.class);
        when(request.url()).thenReturn(url);
        return request;
    }

    private static Object field(Class<?> type, Object instance, String name) throws Exception {
        Field field = type.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(instance);
    }

    private static JsonNode read(ObjectMapper mapper, String line) {
        return mapper.readTree(line);
    }

    private static Map<?, ?> map(Object value) {
        if (value instanceof Map<?, ?> map) return map;
        throw new AssertionError("Expected a diagnostic map");
    }

    private static Set<?> set(Object value) {
        if (value instanceof Set<?> set) return set;
        throw new AssertionError("Expected a diagnostic set");
    }
}
