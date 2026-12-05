package ai.anomalousvectors.tools.burp.sinks;

import static ai.anomalousvectors.tools.burp.testutils.PartialFieldOpenSearchTestSupport.stringObjectMapList;
import static ai.anomalousvectors.tools.burp.testutils.PartialFieldOpenSearchTestSupport.nestedMap;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Collections;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.ContentType;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;

/** Original URL fidelity remains independent of bounded structured parameter collection. */
class RequestUrlIntegrityTest {

    @BeforeEach
    void resetBefore() {
        ExportReporterLifecycle.resetForTests();
    }

    @AfterEach
    void resetAfter() {
        ExportReporterLifecycle.resetForTests();
    }

    static Stream<Arguments> cappedRequests() {
        return Stream.of("traffic", "sitemap", "legacy").flatMap(shape ->
                Stream.of(999, 1_000, 1_001, 30_000).map(count -> Arguments.of(shape, count)));
    }

    @ParameterizedTest
    @MethodSource("cappedRequests")
    void originalUrlSurvivesEveryShapeAndCapBoundaryWithoutBinaryBodyEnumeration(String shape, int count) {
        String query = String.join("&", Collections.nCopies(count, "p=one%26two"));
        String url = "https://example.test/search?" + query;
        ParsedHttpParameter parameter = mock(ParsedHttpParameter.class);
        when(parameter.type()).thenReturn(HttpParameterType.URL);
        when(parameter.name()).thenReturn("p");
        when(parameter.value()).thenReturn("one%26two");
        byte[] binary = new byte[] {0, '&', '=', (byte) 0xff};
        ByteArray body = mock(ByteArray.class);
        when(body.length()).thenReturn(binary.length);
        when(body.getBytes()).thenReturn(binary);
        HttpHeader contentType = mock(HttpHeader.class);
        when(contentType.name()).thenReturn("Content-Type");
        when(contentType.value()).thenReturn("application/octet-stream");
        HttpRequest request = mock(HttpRequest.class);
        when(request.method()).thenReturn("POST");
        when(request.url()).thenReturn(url);
        when(request.path()).thenReturn("/search?" + query);
        when(request.pathWithoutQuery()).thenReturn("/search");
        when(request.query()).thenReturn(query);
        when(request.contentType()).thenReturn(ContentType.NONE);
        when(request.headers()).thenReturn(List.of(contentType));
        when(request.parameters(HttpParameterType.URL)).thenReturn(Collections.nCopies(count, parameter));
        when(request.body()).thenReturn(body);
        when(request.markers()).thenReturn(List.of());

        Map<String, Object> doc = switch (shape) {
            case "traffic" -> RequestResponseDocBuilder.buildTrafficRequestDoc(request);
            case "sitemap" -> RequestResponseDocBuilder.buildSitemapRequestDoc(request);
            case "legacy" -> RequestResponseDocBuilder.buildRequestDoc(request);
            default -> throw new IllegalArgumentException(shape);
        };
        assertThat(stringObjectMapList(doc.get("parameters"))).hasSize(Math.min(count, 1_000));
        String path = RequestResponseDocBuilder.requestPathWithQuery(doc);
        if (count > 1_000) {
            assertThat(path).hasSizeLessThan(query.length());
        } else {
            assertThat(path).isEqualTo("/search?" + query);
        }
        assertThat(RequestResponseDocBuilder.buildBestEffortUrl(request, null, doc, "URL integrity"))
                .isEqualTo(url);
        assertThat(ExportStats.getUrlParamsDroppedTotal()).isEqualTo(Math.max(0, count - 1_000));
        verify(request, never()).parameters();
        verify(request, never()).toByteArray();
        assertThat(nestedMap(doc, "body").get("b64"))
                .isEqualTo(Base64.getEncoder().encodeToString(binary));
    }

    @Test
    void originalUrlKeepsEncodingEmptySegmentsOrderAndFragmentWithoutRebuilding() {
        String url = "https://example.test/search?a=%26&a=+&&empty=&bare&encoded=%2526#fragment";
        HttpRequest request = mock(HttpRequest.class);
        when(request.url()).thenReturn(url);
        Map<String, Object> narrowed = Map.of("path", Map.of("with_query", "/search?a=%26"));

        assertThat(RequestResponseDocBuilder.buildBestEffortUrl(request, null, narrowed, "URL integrity"))
                .isEqualTo(url);
        verify(request, never()).path();
        verify(request, never()).query();
        verify(request, never()).parameters();
        verify(request, never()).toByteArray();
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void unavailableOriginalUrlRetainsTheExistingRecoveredPathFallback(boolean accessorThrows) {
        HttpRequest request = mock(HttpRequest.class);
        if (accessorThrows) {
            when(request.url()).thenThrow(new IllegalArgumentException("Malformed request"));
        } else {
            when(request.url()).thenReturn(" ");
        }
        HttpService service = mock(HttpService.class);
        when(service.host()).thenReturn("example.test");
        when(service.port()).thenReturn(8443);
        when(service.secure()).thenReturn(true);
        Map<String, Object> recovered = Map.of("path", Map.of("with_query", "/search?retained=1"));

        assertThat(RequestResponseDocBuilder.buildBestEffortUrl(request, service, recovered, "URL integrity"))
                .isEqualTo("https://example.test:8443/search?retained=1");
        verify(request, never()).parameters();
        verify(request, never()).toByteArray();
    }

}
