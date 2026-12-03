package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mockStatic;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Verifies index revalidation preserves startup/source ownership after authorization returns. */
class SearchRecoveryBootstrapTest {
    @ParameterizedTest
    @ValueSource(strings = {"CREATED", "EXISTS", "FAILED"})
    void indexOutcomeDoesNotRestartSourceSnapshots(String status) {
        var previous = RuntimeConfig.getState();
        try (var indexes = mockStatic(SearchSink.class);
                var settings = mockStatic(SettingsIndexReporter.class);
                var findings = mockStatic(FindingsIndexReporter.class);
                var sitemap = mockStatic(SitemapIndexReporter.class);
                var history = mockStatic(ProxyHistoryIndexReporter.class);
                var sockets = mockStatic(ProxyWebSocketIndexReporter.class);
                var repeater = mockStatic(RepeaterTabsIndexReporter.class)) {
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("proxy_history", "repeater_tabs"));
            var outcome = SearchSink.IndexResult.Status.valueOf(status);
            indexes.when(() -> SearchSink.createSelectedIndexes(anyString(), any(),
                    any(ai.anomalousvectors.tools.burp.utils.search.SearchAuth.class),
                    any(java.util.function.BooleanSupplier.class)))
                    .thenReturn(List.of(new SearchSink.IndexResult(
                            "traffic", "tool-burp-traffic", outcome, "test detail")));
            var result = SearchRecoveryBootstrap.ensureSelectedIndexes(
                    "https://opensearch.url:9200", RuntimeConfig.currentExportRunToken());
            assertThat(result.ready()).isEqualTo(outcome != SearchSink.IndexResult.Status.FAILED);
            settings.verifyNoInteractions();
            findings.verifyNoInteractions();
            sitemap.verifyNoInteractions();
            history.verifyNoInteractions();
            sockets.verifyNoInteractions();
            repeater.verifyNoInteractions();
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previous);
        }
    }

    @Test
    void stoppedRunNeverCreatesIndexes() {
        var token = RuntimeConfig.currentExportRunToken();
        RuntimeConfig.setExportRunning(false);
        try (var indexes = mockStatic(SearchSink.class)) {
            assertThat(SearchRecoveryBootstrap.ensureSelectedIndexes(
                    "https://opensearch.url:9200", token).ready()).isFalse();
            indexes.verifyNoInteractions();
        }
    }

    @Test
    void stopDuringRevalidationCannotResumeRetiredWork() {
        var previous = RuntimeConfig.getState();
        try (var indexes = mockStatic(SearchSink.class)) {
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("proxy"));
            var token = RuntimeConfig.currentExportRunToken();
            AtomicInteger calls = new AtomicInteger();
            indexes.when(() -> SearchSink.createSelectedIndexes(anyString(), any(),
                    any(ai.anomalousvectors.tools.burp.utils.search.SearchAuth.class),
                    any(java.util.function.BooleanSupplier.class)))
                    .thenAnswer(invocation -> {
                        calls.incrementAndGet();
                        RuntimeConfig.setExportRunning(false);
                        return List.of();
                    });
            assertThat(SearchRecoveryBootstrap.ensureSelectedIndexes(
                    "https://opensearch.url:9200", token).ready()).isFalse();
            assertThat(calls).hasValue(1);
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previous);
        }
    }
}
