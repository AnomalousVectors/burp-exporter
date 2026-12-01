package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

class ProxyWebSocketHandshakeIndexTest {

    private static final String KEY = "dGhlIHNhbXBsZSBub25jZQ==";

    @Test
    void matchingIndependentViews_useServicePathAndKeyWithoutReadingPayload() {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        HttpRequest nativeRequest = upgrade("EXAMPLE.test", 443, true, "/ws?q=1");
        HttpRequest creationRequest = upgrade("example.test", 443, true, "/ws?q=1");
        when(creationRequest.httpVersion()).thenReturn("HTTP/2");

        index.observe(nativeRequest, 8081);

        assertThat(index.associate(creationRequest).port()).isEqualTo(8081);
        verify(nativeRequest, never()).body();
        verify(nativeRequest, never()).toByteArray();
        verify(nativeRequest, never()).httpVersion();
        verify(creationRequest, never()).httpVersion();
    }

    @Test
    void servicePathQueryAndKeyDifferences_doNotCrossAssociate() {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        index.observe(upgrade("example.test", 443, true, "/ws?q=1"), 8080);
        assertThat(index.associate(upgrade("other.test", 443, true, "/ws?q=1"))).isNull();
        assertThat(index.associate(upgrade("example.test", 8443, true, "/ws?q=1"))).isNull();
        assertThat(index.associate(upgrade("example.test", 443, false, "/ws?q=1"))).isNull();
        assertThat(index.associate(upgrade("example.test", 443, true, "/WS?q=1"))).isNull();
        assertThat(index.associate(upgrade("example.test", 443, true, "/ws?q=2"))).isNull();
        HttpRequest rewritten = upgrade("example.test", 443, true, "/ws?q=1");
        stubHeaders(rewritten, headers("MDEyMzQ1Njc4OWFiY2RlZg=="));
        assertThat(index.associate(rewritten)).isNull();
    }

    @Test
    void samePortReplay_preservesPortButConflictingReplayInvalidatesExistingAssociations() {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        HttpRequest request = upgrade("example.test", 80, false, "/ws");
        index.observe(request, 8080);
        var established = index.associate(request);
        index.observe(request, 8080);
        assertThat(index.associate(request)).isSameAs(established);
        assertThat(established.port()).isEqualTo(8080);

        index.observe(request, 8081);
        assertThat(established.port()).isNull();
        index.observe(request, 8080);
        assertThat(index.associate(request).port()).isNull();
        assertThat(index.size()).isEqualTo(1);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1, 65536})
    void invalidNativePort_neverUsesDestinationPort(int port) {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        HttpRequest request = upgrade("example.test", 443, true, "/ws");
        index.observe(request, port);
        assertThat(index.associate(request).port()).isNull();
        index.observe(request, 8080);
        assertThat(index.associate(request).port()).isNull();
    }

    @Test
    void missingNativePort_invalidatesRatherThanIgnoringAConflictingObservation() {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        HttpRequest request = upgrade("example.test", 443, true, "/ws");
        index.observe(request, 8080);
        var association = index.associate(request);
        index.observe(request, null);
        assertThat(association.port()).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "not-base64", "dGhlIHNhbXBsZSBub25jZR==",
            "MDEyMzQ1Njc4OWFiY2RlZg=", "MDEyMzQ1Njc4OWFiY2RlZmc="})
    void malformedKeys_areNotRetained(String key) {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        HttpRequest request = upgrade("example.test", 80, false, "/ws");
        stubHeaders(request, headers(key));
        index.observe(request, 8080);
        assertThat(index.associate(request)).isNull();
        assertThat(index.size()).isZero();
    }

    @Test
    void duplicateKeyHeaders_areRejectedEvenWhenEqual() {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        HttpRequest request = upgrade("example.test", 80, false, "/ws");
        List<HttpHeader> duplicateHeaders = new ArrayList<>(headers(KEY));
        duplicateHeaders.add(header("sec-websocket-key", KEY));
        when(request.headers()).thenReturn(duplicateHeaders);
        index.observe(request, 8080);
        assertThat(index.associate(request)).isNull();
        assertThat(index.size()).isZero();
    }

    @Test
    void ordinaryHttpAndExtendedConnect_doNotReadHeadersOrPayloads() {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        HttpRequest ordinary = mock(HttpRequest.class);
        when(ordinary.method()).thenReturn("GET");
        HttpRequest connect = mock(HttpRequest.class);
        when(connect.method()).thenReturn("CONNECT");
        for (HttpRequest request : List.of(ordinary, connect)) {
            index.observe(request, 8080);
            assertThat(index.associate(request)).isNull();
            verify(request, never()).headers();
            verify(request, never()).body();
        }
        assertThat(index.size()).isZero();
    }

    @Test
    void malformedUpgradeServiceAndAccessorFailure_areOptionalMetadataFailures() {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        HttpRequest missingUpgrade = upgrade("example.test", 80, false, "/ws");
        stubHeaders(missingUpgrade, List.of(header("Sec-WebSocket-Key", KEY)));
        HttpRequest missingService = upgrade("example.test", 80, false, "/ws");
        when(missingService.httpService()).thenReturn(null);
        HttpRequest unavailable = upgrade("example.test", 80, false, "/ws");
        when(unavailable.headers()).thenThrow(new IllegalStateException("Unavailable"));
        for (HttpRequest request : List.of(missingUpgrade, missingService, unavailable)) {
            index.observe(request, 8080);
            assertThat(index.associate(request)).isNull();
        }
        index.observe(null, 8080);
        assertThat(index.associate(null)).isNull();
        assertThat(index.size()).isZero();
    }

    @Test
    void oversizedMetadata_isNotRetained() {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        HttpRequest tooManyHeaders = upgrade("example.test", 80, false, "/ws");
        HttpHeader filler = header("X-Filler", "value");
        when(tooManyHeaders.headers()).thenReturn(java.util.Collections.nCopies(257, filler));
        HttpRequest largeValue = upgrade("example.test", 80, false, "/ws");
        stubHeaders(largeValue, List.of(header("Sec-WebSocket-Key", "a".repeat(1025))));
        for (HttpRequest request : List.of(tooManyHeaders, largeValue,
                upgrade("h".repeat(1025), 80, false, "/ws"),
                upgrade("example.test", 80, false, "/".repeat(8193)))) {
            index.observe(request, 8080);
            assertThat(index.associate(request)).isNull();
        }
        assertThat(index.size()).isZero();
    }

    @Test
    void expiryAndCapacity_boundLookupButPreserveEstablishedConnectionMetadata() {
        AtomicLong clock = new AtomicLong();
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex(2, 100, clock::get);
        HttpRequest first = upgrade("example.test", 80, false, "/first");
        HttpRequest second = upgrade("example.test", 80, false, "/second");
        HttpRequest third = upgrade("example.test", 80, false, "/third");
        index.observe(first, 8080);
        var established = index.associate(first);
        clock.set(10);
        index.observe(second, 8081);
        clock.set(20);
        index.observe(first, 8080);
        index.observe(third, 8080);
        assertThat(index.size()).isEqualTo(2);
        assertThat(index.associate(second)).isNull();
        assertThat(index.associate(first)).isSameAs(established);
        clock.set(119);
        assertThat(index.associate(first)).isNotNull();
        clock.set(120);
        assertThat(index.associate(first)).isNull();
        assertThat(index.size()).isZero();
        assertThat(established.port()).isEqualTo(8080);
        index.observe(first, 8081);
        assertThat(index.associate(first).port()).isEqualTo(8081);
        assertThat(established.port()).isEqualTo(8080);
        index.clear();
        assertThat(index.size()).isZero();
    }

    @Test
    void concurrentConflicts_doNotChooseAnArrivalOrderWinner() throws Exception {
        ProxyWebSocketHandshakeIndex index = new ProxyWebSocketHandshakeIndex();
        HttpRequest request = upgrade("example.test", 80, false, "/ws");
        List<Callable<Void>> tasks = new ArrayList<>();
        for (int i = 0; i < 16; i++) {
            int port = 8080 + i % 2;
            tasks.add(() -> {
                index.observe(request, port);
                index.associate(request);
                return null;
            });
        }
        try (var executor = Executors.newFixedThreadPool(4)) {
            for (var future : executor.invokeAll(tasks)) {
                future.get(5, TimeUnit.SECONDS);
            }
        }
        assertThat(index.size()).isEqualTo(1);
        assertThat(index.associate(request).port()).isNull();
    }

    @Test
    void invalidBounds_areRejected() {
        assertThatIllegalArgumentException().isThrownBy(
                () -> new ProxyWebSocketHandshakeIndex(0, 100, System::nanoTime));
        assertThatIllegalArgumentException().isThrownBy(
                () -> new ProxyWebSocketHandshakeIndex(1, 0, System::nanoTime));
    }

    private static HttpRequest upgrade(String host, int port, boolean secure, String path) {
        HttpRequest request = mock(HttpRequest.class);
        HttpService service = mock(HttpService.class);
        when(service.host()).thenReturn(host);
        when(service.port()).thenReturn(port);
        when(service.secure()).thenReturn(secure);
        when(request.httpService()).thenReturn(service);
        when(request.method()).thenReturn("GET");
        when(request.path()).thenReturn(path);
        when(request.hasHeader("Sec-WebSocket-Key")).thenReturn(true);
        List<HttpHeader> headers = headers(KEY);
        when(request.headers()).thenReturn(headers);
        return request;
    }

    private static List<HttpHeader> headers(String key) {
        return List.of(header("sec-websocket-key", key), header("Upgrade", "WebSocket"),
                header("Connection", "keep-alive, Upgrade"), header("Sec-WebSocket-Version", "13"));
    }

    private static void stubHeaders(HttpRequest request, List<HttpHeader> headers) {
        when(request.headers()).thenReturn(headers);
    }

    private static HttpHeader header(String name, String value) {
        HttpHeader header = mock(HttpHeader.class);
        when(header.name()).thenReturn(name);
        when(header.value()).thenReturn(value);
        return header;
    }
}
