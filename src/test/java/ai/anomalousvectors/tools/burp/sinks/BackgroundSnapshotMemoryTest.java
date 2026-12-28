package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotMemoryBudget;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.sitemap.SiteMap;

/** Verifies actual periodic reporter boundaries against the startup memory owner. */
@Timeout(15)
class BackgroundSnapshotMemoryTest {
    @TempDir Path directory;
    private final ConfigState.State previous = RuntimeConfig.getState();

    @AfterEach
    void cleanup() {
        ExportReporterLifecycle.resetForTests();
        RuntimeConfig.updateState(previous);
        assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
    }

    @ParameterizedTest
    @CsvSource({"false,false", "true,false", "false,true", "true,true"})
    void periodicPreparationWaitsForSharedCapacityAndRetainsDeduplication(boolean findings, boolean restart) throws Exception {
        MontoyaApi api = mock(MontoyaApi.class);
        SiteMap siteMap = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(siteMap);
        MontoyaApiProvider.set(api);
        RuntimeConfig.updateState(new ConfigState.State(List.of(findings ? "findings" : "sitemap"), "all", List.of(),
                new ConfigState.Sinks(true, directory.toString(), false, true, false, "", "", "", "verify"),
                ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null));
        RuntimeConfig.setExportRunning(true);
        CountDownLatch estimated = new CountDownLatch(1);
        AuditIssue issue = mock(AuditIssue.class);
        when(issue.severity()).thenReturn(AuditIssueSeverity.HIGH);
        when(issue.baseUrl()).thenReturn("https://example.test/memory");
        when(issue.name()).thenReturn("Fixture finding");
        when(issue.detail()).thenAnswer(call -> { estimated.countDown(); return "retained detail"; });
        when(siteMap.issues()).thenReturn(List.of(issue));
        HttpRequest request = mock(HttpRequest.class);
        HttpService service = mock(HttpService.class);
        when(service.host()).thenReturn("example.test");
        when(service.port()).thenReturn(443);
        when(service.secure()).thenReturn(true);
        when(request.url()).thenReturn("https://example.test/memory");
        when(request.path()).thenReturn("/memory");
        when(request.pathWithoutQuery()).thenReturn("/memory");
        when(request.method()).thenReturn("GET");
        when(request.httpVersion()).thenReturn("HTTP/1.1");
        when(request.httpService()).thenReturn(service);
        when(request.body()).thenAnswer(call -> { estimated.countDown(); return null; });
        ByteArray wire = mock(ByteArray.class);
        when(wire.getBytes()).thenReturn("GET /memory HTTP/1.1\r\nHost: example.test\r\n\r\n".getBytes(StandardCharsets.UTF_8));
        when(request.toByteArray()).thenReturn(wire);
        HttpRequestResponse item = mock(HttpRequestResponse.class);
        when(item.request()).thenReturn(request);
        when(item.httpService()).thenReturn(service);
        when(siteMap.requestResponses()).thenReturn(List.of(item));
        Runnable push = findings ? FindingsIndexReporter::pushNewIssuesOnly : SitemapIndexReporter::pushNewItemsOnly;
        try (var worker = Executors.newSingleThreadExecutor()) {
            java.util.concurrent.Future<?> pending;
            try (var held = SnapshotMemoryBudget.shared().acquire(Long.MAX_VALUE, () -> true)) {
                pending = worker.submit(push);
                assertThat(estimated.await(2, TimeUnit.SECONDS)).isTrue();
                if (findings) {
                    verify(issue, never()).definition();
                    verify(issue, never()).requestResponses();
                    verify(issue, never()).collaboratorInteractions();
                } else {
                    verify(wire, never()).getBytes();
                }
                if (restart) {
                    RuntimeConfig.setExportRunning(false);
                    RuntimeConfig.setExportRunning(true);
                }
                assertThat(held).isNotNull();
            }
            pending.get(5, TimeUnit.SECONDS);
        }
        Path file = directory.resolve(findings ? "tool-burp-findings.ndjson" : "tool-burp-sitemap.ndjson");
        if (restart) {
            assertThat(file).doesNotExist();
            push.run();
        }
        assertThat(Files.readAllLines(file)).hasSize(2);
        push.run();
        assertThat(Files.readAllLines(file)).hasSize(2);
        assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
    }
}
