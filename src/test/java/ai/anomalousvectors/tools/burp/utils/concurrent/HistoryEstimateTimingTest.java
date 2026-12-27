package ai.anomalousvectors.tools.burp.utils.concurrent;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.callStatic;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.mockito.Answers;
import org.mockito.stubbing.Answer;

import ai.anomalousvectors.tools.burp.sinks.ProxyHistoryIndexReporter;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;

/** Attributes simulated accessor costs without relying on scheduler timing. */
class HistoryEstimateTimingTest {
    private final AtomicLong clock = new AtomicLong();
    private final HistoryEstimateTiming timing = new HistoryEstimateTiming(clock::get);
    private final ConfigState.State config = mock(ConfigState.State.class);

    @Test
    void measuresOnlyTheOriginalAccessorCallsAndExcludesTimeBetweenEstimates() {
        var api = mock(MontoyaApi.class, Answers.RETURNS_DEEP_STUBS);
        var item = mock(ProxyHttpRequestResponse.class);
        var request = mock(HttpRequest.class);
        var response = mock(HttpResponse.class);
        var requestBody = mock(ByteArray.class);
        var responseBody = mock(ByteArray.class);
        String url = "https://example.test/private";
        when(config.scopeType()).thenReturn("all");
        when(item.finalRequest()).thenAnswer(after(1, request)).thenAnswer(after(4, request));
        when(request.url()).thenAnswer(after(2, url));
        when(api.scope().isInScope(url)).thenAnswer(after(3, true));
        when(item.response()).thenAnswer(after(5, response));
        when(request.body()).thenAnswer(after(6, requestBody));
        when(response.body()).thenAnswer(after(7, responseBody));
        when(requestBody.length()).thenAnswer(after(8, 100));
        when(responseBody.length()).thenAnswer(after(9, 200));

        var scope = new SnapshotScopeCache(api);
        Object estimate = callStatic(ProxyHistoryIndexReporter.class, "estimateMemoryBytes",
                item, config, scope, timing);
        assertThat(estimate).isEqualTo(65_536L + 8L * 300L);
        verify(item, times(2)).finalRequest();
        verify(request).url();
        verify(item).response();
        verify(request).body();
        verify(response).body();
        verify(requestBody).length();
        verify(responseBody).length();
        clock.addAndGet(TimeUnit.SECONDS.toNanos(5));
        callStatic(ProxyHistoryIndexReporter.class, "estimateMemoryBytes",
                null, config, scope, timing);
        assertThat(timing.summary()).isEqualTo(" firstRequestMs=1 urlMs=2 scopeMs=3 repeatRequestMs=4"
                + " responseMs=5 requestBodyMs=6 responseBodyMs=7 requestLengthMs=8 responseLengthMs=9");
    }

    @Test
    void failedResponseAccessEndsTimingAndPropagatesToConservativeAdmission() {
        var item = mock(ProxyHttpRequestResponse.class);
        when(item.response()).thenAnswer(invocation -> {
            clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(12));
            throw new IllegalStateException("fixture");
        });
        var scope = new SnapshotScopeCache(null);
        assertThatThrownBy(() -> callStatic(ProxyHistoryIndexReporter.class, "estimateMemoryBytes",
                item, config, scope, timing)).hasCauseInstanceOf(IllegalStateException.class);
        clock.addAndGet(TimeUnit.SECONDS.toNanos(2));
        callStatic(ProxyHistoryIndexReporter.class, "estimateMemoryBytes", null, config, scope, timing);
        assertThat(timing.summary()).contains("responseMs=12 requestBodyMs=0").doesNotContain("fixture");
    }

    private <T> Answer<T> after(long millis, T value) {
        return invocation -> {
            clock.addAndGet(TimeUnit.MILLISECONDS.toNanos(millis));
            return value;
        };
    }
}
