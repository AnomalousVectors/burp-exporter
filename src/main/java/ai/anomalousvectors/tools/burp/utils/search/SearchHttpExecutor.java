package ai.anomalousvectors.tools.burp.utils.search;

import java.io.IOException;
import java.util.concurrent.ExecutionException;

import org.apache.hc.client5.http.async.methods.SimpleHttpRequest;
import org.apache.hc.client5.http.async.methods.SimpleHttpResponse;
import org.apache.hc.client5.http.async.methods.SimpleRequestBuilder;
import org.apache.hc.core5.http.ClassicHttpRequest;
import org.apache.hc.core5.http.ClassicHttpResponse;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.HttpException;
import org.apache.hc.core5.http.HttpEntity;
import org.apache.hc.core5.http.io.HttpClientResponseHandler;
import org.apache.hc.core5.http.io.entity.ByteArrayEntity;
import org.apache.hc.core5.http.io.support.ClassicResponseBuilder;

/**
 * Executes raw search requests with authentication-aware transport selection.
 *
 * <p>Certificate requests share the negotiated async transport used by bulk delivery. Other
 * authentication modes retain classic HTTP and optional AWS signing. Clients remain owned by
 * {@link SearchConnector}; response handlers must not retain the supplied response.</p>
 *
 * <p>Stateless and safe for concurrent callers using separate requests. Calls block on transport
 * setup and response completion and must run off the EDT. Redirects are not followed.</p>
 */
public final class SearchHttpExecutor {

    private SearchHttpExecutor() {
        throw new AssertionError("No instances");
    }

    /**
     * Executes an index-management request and closes its response after handling.
     *
     * <p>Applies the supplied authentication and runtime AWS signing. Certificate responses use
     * the metadata acquisition limit; classic handlers must read through
     * {@link SearchResponseBodies}. Interruption cancels an async wait, restores the interrupt
     * flag and surfaces as {@link IOException}. HTTP error statuses remain available to callers.</p>
     *
     * @param baseUrl configured database endpoint
     * @param request caller-owned request with an endpoint-relative path and repeatable body
     * @param auth authentication descriptor; {@code null} selects no authentication
     * @param handler response handler invoked before response closure
     * @param <T> handler result type
     * @return handler result
     * @throws IOException when transport, signing, response acquisition or handling fails
     */
    public static <T> T execute(String baseUrl, ClassicHttpRequest request, SearchAuth auth,
            HttpClientResponseHandler<T> handler) throws IOException {
        return execute(SearchConnectionSettings.explicit(baseUrl, auth), request, handler);
    }

    /**
     * Executes a request without rereading live endpoint, credentials, trust or signing settings.
     * @param settings sensitive settings captured for this metadata operation
     * @param request caller-owned endpoint-relative request with a repeatable body
     * @param handler handler invoked before response closure
     * @param <T> handler result type
     * @return handler result
     * @throws IOException when setup, transport or response handling fails
     */
    public static <T> T execute(SearchConnectionSettings settings, ClassicHttpRequest request,
            HttpClientResponseHandler<T> handler) throws IOException {
        return settings.withDiagnostics(() -> executeCaptured(settings, request, handler));
    }

    private static <T> T executeCaptured(SearchConnectionSettings settings, ClassicHttpRequest request,
            HttpClientResponseHandler<T> handler) throws IOException {
        String baseUrl = settings.baseUrl();
        SearchAuth resolvedAuth = settings.auth();
        if (resolvedAuth.mode() == SearchAuth.Mode.CERTIFICATE) {
            SimpleRequestBuilder builder = SimpleRequestBuilder.create(request.getMethod())
                    .setUri(SearchEndpoint.parse(baseUrl).resolve(request.getRequestUri()))
                    .setHeaders(request.getHeaders());
            if (request.getEntity() != null) {
                builder.setBody(bodyBytes(request.getEntity()),
                        ContentType.parse(request.getEntity().getContentType()));
            }
            return executeCertificate(settings, builder.build(),
                    SearchResponseBodies.METADATA_LIMIT_BYTES, handler);
        }
        resolvedAuth.applyTo(request);
        if (settings.signed()) {
            byte[] body = request.getEntity() == null ? new byte[0]
                    : bodyBytes(request.getEntity());
            AmazonOpenSearchSigV4.sign(request, request.getMethod(), settings,
                    request.getRequestUri(), body);
        }
        return SearchConnector.getClassicHttpClient(settings)
                .execute(SearchClassicHttpSupport.hostForBaseUrl(baseUrl), request, handler);
    }

    private static byte[] bodyBytes(HttpEntity entity) throws IOException {
        try (var input = entity.getContent()) {
            return input.readAllBytes();
        }
    }

    // Bulk callers supply their existing byte array directly, avoiding another entity/body copy.
    static <T> T executeCertificate(SearchConnectionSettings settings, SimpleHttpRequest request,
            int responseLimit, HttpClientResponseHandler<T> handler) throws IOException {
        settings.auth().applyTo(request);
        try {
            var client = SearchConnector.getAsyncHttpClient(settings);
            SimpleHttpResponse response = SearchResponseBodies.execute(client, request, responseLimit);
            try (ClassicHttpResponse adapted = adapt(response)) {
                return handler.handleResponse(adapted);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("Interrupted while awaiting certificate-authenticated database response.", e);
        } catch (ExecutionException e) {
            throw new IOException("Certificate-authenticated database request failed.",
                    e.getCause() == null ? e : e.getCause());
        } catch (HttpException e) {
            throw new IOException("Certificate-authenticated database response handling failed.", e);
        }
    }

    private static ClassicHttpResponse adapt(SimpleHttpResponse response) throws IOException {
        ClassicHttpResponse adapted = ClassicResponseBuilder.create(response.getCode())
                .setEntity(response.getBody() == null ? null
                        : new ByteArrayEntity(response.getBodyBytes(), response.getContentType()))
                .build();
        adapted.setVersion(response.getVersion());
        adapted.setReasonPhrase(response.getReasonPhrase());
        adapted.setHeaders(response.getHeaders());
        return adapted;
    }
}
