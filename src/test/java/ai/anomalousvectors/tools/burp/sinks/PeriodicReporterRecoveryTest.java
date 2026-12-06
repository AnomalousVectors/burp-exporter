package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.AbstractList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.testutils.LazySchedulers;
import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.SystemMetrics;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.concurrent.LazyScheduler;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.burpsuite.BurpSuite;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.sitemap.SiteMap;

/** Exercises failure and recovery on each reporter's owned scheduler without remote traffic. */
@Timeout(20)
class PeriodicReporterRecoveryTest {
    private static final String FAILURE = "Transient fixture failure password=private-marker\nforged-line";
    private final ConfigState.State previousState = RuntimeConfig.getState();
    private final MontoyaApi previousApi = MontoyaApiProvider.get();

    @TempDir
    Path directory;

    @AfterEach
    void cleanup() {
        ExportReporterLifecycle.resetForTests();
        MontoyaApiProvider.set(previousApi);
        RuntimeConfig.updateState(previousState);
    }

    @Test
    void settingsFallbackDoesNotPreventNextScheduledChangedSnapshot() throws Exception {
        MontoyaApi api = mock(MontoyaApi.class);
        BurpSuite suite = mock(BurpSuite.class);
        when(api.burpSuite()).thenReturn(suite);
        when(suite.exportProjectOptionsAsJson()).thenThrow(new IllegalStateException(FAILURE))
                .thenReturn("{\"marker\":\"recovered-settings\"}");
        when(suite.exportUserOptionsAsJson()).thenReturn("{}");
        configure(api);
        List<String> events = runTwoPasses(SettingsIndexReporter.class,
                SettingsIndexReporter::pushSnapshotIfChanged, SettingsIndexReporter::stop);
        assertThat(Files.readString(output("settings"))).contains("recovered-settings");
        assertSafeFailure(events, "project options export unavailable");
        assertThat(events).anyMatch(line -> line.contains("Settings: pushed to Files"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void failedSourceIterationDoesNotPreventNextScheduledSnapshot(boolean findings) throws Exception {
        MontoyaApi api = mock(MontoyaApi.class);
        SiteMap siteMap = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(siteMap);
        if (findings) {
            AuditIssue issue = mock(AuditIssue.class);
            HttpService service = service();
            when(issue.name()).thenReturn("recovered-finding");
            when(issue.baseUrl()).thenReturn("https://example.invalid/recovered");
            when(issue.severity()).thenReturn(AuditIssueSeverity.HIGH);
            when(issue.confidence()).thenReturn(AuditIssueConfidence.CERTAIN);
            when(issue.httpService()).thenReturn(service);
            when(siteMap.issues()).thenReturn(failingList()).thenReturn(List.of(issue));
        } else {
            HttpRequestResponse exchange = exchange();
            when(siteMap.requestResponses()).thenReturn(failingList()).thenReturn(List.of(exchange));
        }
        configure(api);
        Class<?> owner = findings ? FindingsIndexReporter.class : SitemapIndexReporter.class;
        List<String> events = runTwoPasses(owner,
                findings ? FindingsIndexReporter::pushNewIssuesOnly : SitemapIndexReporter::pushNewItemsOnly,
                findings ? FindingsIndexReporter::stop : SitemapIndexReporter::stop);
        assertThat(Files.readString(output(findings ? "findings" : "sitemap")))
                .contains(findings ? "recovered-finding" : "https://example.invalid/recovered");
        assertSafeFailure(events, findings ? "Findings: push failed" : "Sitemap: push failed");
        assertThat(events).anyMatch(line -> line.contains(findings ? "Findings: 1 new issue" : "Sitemap: 1 new item"));
    }

    @Test
    void failedStatsCollectionDoesNotPreventNextScheduledSnapshot() throws Exception {
        configure(mock(MontoyaApi.class));
        AtomicInteger calls = new AtomicInteger();
        List<String> events = runTwoPasses(ExporterIndexStatsReporter.class, () -> {
            if (calls.getAndIncrement() == 0) {
                try (var metrics = mockStatic(SystemMetrics.class)) {
                    metrics.when(SystemMetrics::snapshot).thenThrow(new IllegalStateException(FAILURE));
                    Reflect.callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
                }
            } else {
                Reflect.callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
            }
        }, ExporterIndexStatsReporter::stop);
        assertThat(Files.readString(output("exporter"))).contains("stats_snapshot");
        assertSafeFailure(events, "Exporter stats: push failed");
    }

    @Test
    void repeatedSitemapAccessFailuresLogOnceAndPollingRecovers() throws Exception {
        MontoyaApi api = mock(MontoyaApi.class);
        SiteMap siteMap = mock(SiteMap.class);
        HttpRequestResponse exchange = exchange();
        when(api.siteMap()).thenReturn(siteMap);
        when(siteMap.requestResponses()).thenThrow(new IllegalStateException(FAILURE))
                .thenThrow(new IllegalStateException(FAILURE)).thenReturn(List.of(exchange));
        configure(api);
        List<String> events = runPasses(SitemapIndexReporter.class,
                SitemapIndexReporter::pushNewItemsOnly, SitemapIndexReporter::stop, 3);
        assertThat(Files.readString(output("sitemap"))).contains("https://example.invalid/recovered");
        assertSafeFailure(events, "siteMap().requestResponses() unavailable");
        assertThat(events.stream().filter(line -> line.startsWith("WARN:[Sitemap]"))).hasSize(1);
    }

    @Test
    void oldSitemapReadCannotPublishOrConsumeNewRunNotice() throws Exception {
        MontoyaApi oldApi = mock(MontoyaApi.class);
        SiteMap oldSiteMap = mock(SiteMap.class);
        when(oldApi.siteMap()).thenReturn(oldSiteMap);
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        when(oldSiteMap.requestResponses()).thenAnswer(invocation -> {
            reading.countDown();
            if (!release.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Fixture read timeout");
            throw new IllegalStateException("old-source-failure");
        });
        MontoyaApi currentApi = mock(MontoyaApi.class);
        SiteMap currentSiteMap = mock(SiteMap.class);
        when(currentApi.siteMap()).thenReturn(currentSiteMap);
        when(currentSiteMap.requestResponses()).thenThrow(new IllegalStateException("current-source-failure"));
        configure(oldApi);
        var oldToken = RuntimeConfig.currentExportRunToken();
        List<String> events = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> events.add(level + ":" + message);
        Logger.registerListener(listener);
        try (var worker = Executors.newSingleThreadExecutor()) {
            var old = worker.submit(() -> ExportRunContext.call(oldToken,
                    () -> Reflect.callStatic(SitemapIndexReporter.class, "safeSiteMapItems", oldApi)));
            try {
                assertThat(reading.await(5, TimeUnit.SECONDS)).isTrue();
                RuntimeConfig.setExportRunning(false);
                SitemapIndexReporter.stop();
                RuntimeConfig.setExportRunning(true);
                Reflect.callStatic(SitemapIndexReporter.class, "safeSiteMapItems", currentApi);
                release.countDown();
                old.get(5, TimeUnit.SECONDS);
                Reflect.callStatic(SitemapIndexReporter.class, "safeSiteMapItems", currentApi);
                javax.swing.SwingUtilities.invokeAndWait(() -> { });
                assertThat(events).noneMatch(line -> line.contains("old-source-failure"));
                assertThat(events.stream().filter(line -> line.contains("current-source-failure"))).hasSize(1);
                RuntimeConfig.setExportRunning(false);
                SitemapIndexReporter.stop();
                RuntimeConfig.setExportRunning(true);
                Reflect.callStatic(SitemapIndexReporter.class, "safeSiteMapItems", currentApi);
                javax.swing.SwingUtilities.invokeAndWait(() -> { });
                assertThat(events.stream().filter(line -> line.contains("current-source-failure"))).hasSize(2);
            } finally {
                release.countDown();
            }
        } finally {
            Logger.unregisterListener(listener);
        }
    }

    @Test
    void statsCollectionFailuresCoalesceAndSuccessReopensTheNotice() throws Exception {
        configure(mock(MontoyaApi.class));
        AtomicInteger calls = new AtomicInteger();
        List<String> events = runPasses(ExporterIndexStatsReporter.class, () -> {
            int pass = calls.getAndIncrement();
            if (pass == 2) {
                Reflect.callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
            } else {
                try (var metrics = mockStatic(SystemMetrics.class)) {
                    metrics.when(SystemMetrics::snapshot).thenThrow(new IllegalStateException(FAILURE));
                    Reflect.callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
                }
            }
        }, ExporterIndexStatsReporter::stop, 4);
        assertThat(Files.readString(output("exporter"))).contains("stats_snapshot");
        assertSafeFailure(events, "Exporter stats: push failed");
        assertThat(events.stream().filter(line -> line.contains("Exporter stats: push failed"))).hasSize(2);
    }

    @Test
    void ordinaryFileDeliveryFailureDoesNotAddDuplicateStatsWarning() throws Exception {
        configure(mock(MontoyaApi.class));
        List<String> events = runTwoPasses(ExporterIndexStatsReporter.class, () -> {
            // The file owner reports this false outcome; the stats owner must not repeat it.
            try (var client = mockStatic(SearchClientWrapper.class)) {
                client.when(() -> SearchClientWrapper.pushDocument(
                        org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.eq("exporter"), org.mockito.ArgumentMatchers.anyMap()))
                        .thenReturn(false);
                Reflect.callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
                client.verify(() -> SearchClientWrapper.pushDocument(
                        org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.eq("exporter"), org.mockito.ArgumentMatchers.anyMap()));
            }
        }, ExporterIndexStatsReporter::stop);
        assertThat(events).noneMatch(line -> line.contains("Exporter stats: push failed"));
    }

    /** Uses the production holder and recurring run fence; only the test interval is shortened. */
    private static List<String> runTwoPasses(Class<?> owner, Runnable action, Runnable stop) throws Exception {
        return runPasses(owner, action, stop, 2);
    }

    private static List<String> runPasses(Class<?> owner, Runnable action, Runnable stop, int count) throws Exception {
        LazyScheduler scheduler = Reflect.getStatic(owner, "SCHEDULER", LazyScheduler.class);
        AtomicInteger passes = new AtomicInteger();
        CountDownLatch completed = new CountDownLatch(count);
        List<String> events = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> events.add(level + ":" + message);
        Logger.registerListener(listener);
        try {
            assertThat(scheduler.startRecurringForRun(RuntimeConfig.currentExportRunToken(), () -> {
                if (passes.getAndIncrement() >= count) return;
                try {
                    action.run();
                } finally {
                    completed.countDown();
                }
            }, 0, 10, TimeUnit.MILLISECONDS)).isTrue();
            assertThat(completed.await(8, TimeUnit.SECONDS)).isTrue();
            assertThat(scheduler.peek()).isNotNull();
            assertThat(scheduler.peek().isShutdown()).isFalse();
        } finally {
            stop.run();
            javax.swing.SwingUtilities.invokeAndWait(() -> { });
            Logger.unregisterListener(listener);
        }
        assertThat(LazySchedulers.peek(owner, "SCHEDULER")).isNull();
        return events;
    }

    private void configure(MontoyaApi api) {
        ExportReporterLifecycle.resetForTests();
        MontoyaApiProvider.set(api);
        RuntimeConfig.updateState(new ConfigState.State(
                List.of(ConfigKeys.SRC_SETTINGS, ConfigKeys.SRC_SITEMAP, ConfigKeys.SRC_FINDINGS, ConfigKeys.SRC_EXPORTER),
                ConfigKeys.SCOPE_ALL, List.of(),
                new ConfigState.Sinks(true, directory.toString(), false, true, false, "", "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_FINDINGS_SEVERITIES, ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS, null));
        RuntimeConfig.setExportRunning(true);
        RuntimeConfig.setExportStarting(false);
    }

    private Path output(String index) {
        return directory.resolve("tool-burp-" + index + ".ndjson");
    }

    private static void assertSafeFailure(List<String> events, String context) {
        assertThat(events).anyMatch(line -> line.contains(context) && line.contains("Transient fixture failure"));
        assertThat(events).noneMatch(line -> line.contains("private-marker") || line.contains("\nforged-line"));
    }

    private static <T> List<T> failingList() {
        return new AbstractList<>() {
            @Override public T get(int index) { throw new IllegalStateException(FAILURE); }
            @Override public int size() { return 1; }
        };
    }

    private static HttpService service() {
        HttpService service = mock(HttpService.class);
        when(service.host()).thenReturn("example.invalid");
        when(service.port()).thenReturn(443);
        when(service.secure()).thenReturn(true);
        return service;
    }

    private static HttpRequestResponse exchange() {
        byte[] raw = "GET /recovered HTTP/1.1\r\nHost: example.invalid\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        ByteArray bytes = mock(ByteArray.class);
        when(bytes.getBytes()).thenReturn(raw);
        when(bytes.length()).thenReturn(raw.length);
        HttpRequest request = mock(HttpRequest.class);
        when(request.url()).thenReturn("https://example.invalid/recovered");
        when(request.method()).thenReturn("GET");
        when(request.path()).thenReturn("/recovered");
        when(request.pathWithoutQuery()).thenReturn("/recovered");
        when(request.query()).thenReturn("");
        when(request.httpVersion()).thenReturn("HTTP/1.1");
        when(request.toByteArray()).thenReturn(bytes);
        HttpRequestResponse exchange = mock(HttpRequestResponse.class);
        HttpService service = service();
        when(exchange.request()).thenReturn(request);
        when(exchange.httpService()).thenReturn(service);
        return exchange;
    }
}
