package ai.anomalousvectors.tools.burp.utils.search;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.Logger;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.RequestConfig;
import org.apache.hc.client5.http.impl.DefaultHttpRequestRetryStrategy;
import org.apache.hc.client5.http.impl.async.CloseableHttpAsyncClient;
import org.apache.hc.client5.http.impl.classic.CloseableHttpClient;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManagerBuilder;
import org.apache.hc.client5.http.impl.nio.PoolingAsyncClientConnectionManagerBuilder;
import org.apache.hc.client5.http.protocol.HttpClientContext;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.HttpResponse;
import org.apache.hc.core5.http.protocol.HttpContext;
import org.apache.hc.core5.io.CloseMode;
import org.apache.hc.core5.util.Timeout;
import org.opensearch.client.json.JsonpMapper;
import org.opensearch.client.json.jackson3.JacksonJsonpMapper;
import org.opensearch.client.opensearch.OpenSearchClient;
import org.opensearch.client.transport.OpenSearchTransport;
import org.opensearch.client.transport.httpclient5.ApacheHttpClient5TransportBuilder;
import org.opensearch.client.transport.httpclient5.ApacheHttpClient5Options;
import org.opensearch.client.transport.httpclient5.HttpAsyncResponseConsumerFactory;

import ai.anomalousvectors.tools.burp.utils.config.ConfigState;

/**
 * Factory/cache for search database transport clients.
 *
 * <p>Clients are cached per URL, authentication fingerprint, and effective TLS settings. Do not
 * close a returned client; lifecycle is managed by {@link #closeAll()}. Automatic redirects are
 * disabled so credentials and exported content stay at the configured destination.</p>
 *
 * <p>Thread-safe. Client creation and cache detachment are serialized so callers do not receive a
 * client that has already been selected for closure.</p>
 */
public final class SearchConnector {

    /** Matches certificate-bulk async response timeout so classic hangs fail within a known budget. */
    static final Timeout CLASSIC_BULK_RESPONSE_TIMEOUT = Timeout.ofMinutes(2);
    /** Bounds how long a sender waits for a free pooled connection before failing with a timeout. */
    static final Timeout CLASSIC_CONNECTION_REQUEST_TIMEOUT = Timeout.ofSeconds(30);
    /** Bounds TCP connect / TLS handshake so classic bulks cannot hang indefinitely on dial. */
    static final Timeout CLASSIC_CONNECT_TIMEOUT = Timeout.ofSeconds(15);

    // Each bulk POST needs a fresh permit. Let the sender see the first pressure response
    // and its Retry-After header, including on one-shot shutdown writes.
    static final DefaultHttpRequestRetryStrategy RETRY_STRATEGY = new DefaultHttpRequestRetryStrategy() {
        @Override
        public boolean retryRequest(HttpResponse response, int execCount, HttpContext context) {
            if (context != null && (response.getCode() == 429 || response.getCode() == 503)) {
                var request = HttpClientContext.cast(context).getRequest();
                if (request != null && "POST".equals(request.getMethod()) && request.getPath().endsWith("/_bulk")) {
                    return false;
                }
            }
            return super.retryRequest(response, execCount, context);
        }
    };

    private static final ConcurrentHashMap<String, SearchAsyncResource<OpenSearchClient>> clientCache =
            new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, CloseableHttpClient> classicClientCache = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, SearchAsyncResource<CloseableHttpAsyncClient>> asyncClientCache =
            new ConcurrentHashMap<>();
    private static final Object clientLifecycleLock = new Object();

    private SearchConnector() {
        throw new AssertionError("No instances");
    }

    /**
     * Returns a cached client for the given base URL, creating it on first use (no auth).
     *
     * @param baseUrl e.g., https://opensearch.url:9200
     * @return shared client
     * @throws SearchClientBuildException when the client cannot be constructed
     */
    public static OpenSearchClient getClient(String baseUrl) {
        return getClient(baseUrl, SearchAuth.none());
    }

    /**
     * Returns a cached client for the given base URL and optional basic-auth credentials.
     * When both username and password are non-null and non-empty, basic auth is configured.
     *
     * @param baseUrl  e.g., https://opensearch.url:9200
     * @param username optional; null or empty to skip auth
     * @param password optional; null or empty to skip auth
     * @return shared client
     * @throws SearchClientBuildException when the client cannot be constructed
     */
    public static OpenSearchClient getClient(String baseUrl, String username, String password) {
        return getClient(baseUrl, SearchAuth.basicOrNone(username, password));
    }

    /**
     * Returns a cached client for a base URL and selected authentication mode.
     *
     * @param baseUrl configured database base URL
     * @param auth authentication descriptor; {@code null} selects no authentication
     * @return shared client owned by this connector
     * @throws SearchClientBuildException when the client cannot be constructed
     */
    public static OpenSearchClient getClient(String baseUrl, SearchAuth auth) {
        return getClientFor(SearchConnectionSettings.explicit(baseUrl, auth));
    }

    /**
     * Returns a shared SDK client whose cache identity and construction use the same snapshot.
     * @param settings sensitive operation settings
     * @return cached client owned by this connector
     */
    public static OpenSearchClient getClientFor(SearchConnectionSettings settings) {
        SearchEndpoint endpoint = SearchEndpoint.parse(settings.baseUrl());
        String key = cacheKey(endpoint, settings);
        synchronized (clientLifecycleLock) {
            return clientCache.computeIfAbsent(
                    key, k -> buildClient(endpoint, settings)).client();
        }
    }

    /**
     * Returns a cached classic HTTP client with the same TLS/auth behavior as {@link #getClient}.
     *
     * <p>Used by raw/chunked HTTP paths that call search database APIs directly, so they stay
     * behaviorally aligned with connector/test-connection.</p>
     */
    static CloseableHttpClient getClassicHttpClient(String baseUrl, String username, String password) {
        return getClassicHttpClient(baseUrl, SearchAuth.basicOrNone(username, password));
    }

    /**
     * Returns a cached classic HTTP client for the selected database destination.
     *
     * <p>The pooled client uses a 15-second connect timeout, a 2-minute response timeout, and a
     * 30-second connection-request timeout so hung database bulks fail with a timed
     * transport error instead of blocking flush or traffic workers indefinitely.</p>
     *
     * @param baseUrl configured database base URL
     * @param auth resolved authentication descriptor
     * @return pooled classic HTTP client owned by this connector
     * @throws SearchClientBuildException when TLS or client construction fails
     */
    public static CloseableHttpClient getClassicHttpClient(String baseUrl, SearchAuth auth) {
        return getClassicHttpClient(SearchConnectionSettings.explicit(baseUrl, auth));
    }

    /**
     * Returns a shared classic client built only from the captured authentication and trust.
     * @param settings sensitive operation settings
     * @return pooled client owned by this connector
     */
    public static CloseableHttpClient getClassicHttpClient(SearchConnectionSettings settings) {
        SearchEndpoint endpoint = SearchEndpoint.parse(settings.baseUrl());
        String key = cacheKey(endpoint, settings);
        synchronized (clientLifecycleLock) {
            return classicClientCache.computeIfAbsent(
                    key, k -> buildClassicClient(endpoint, settings));
        }
    }

    /**
     * Returns a cached async HTTP client for certificate-auth bulk and related mTLS paths.
     *
     * <p>Clients are started on first use and reused for the export run. Do not close the returned
     * client; {@link #closeAll()} owns lifecycle.</p>
     *
     * @param baseUrl configured database base URL
     * @param auth resolved authentication descriptor (typically certificate mode)
     * @return started async client owned by this connector
     * @throws SearchClientBuildException when TLS or client construction fails
     */
    public static CloseableHttpAsyncClient getAsyncHttpClient(String baseUrl, SearchAuth auth) {
        return getAsyncHttpClient(SearchConnectionSettings.explicit(baseUrl, auth));
    }

    /**
     * Returns a shared async client without rereading live connection settings during construction.
     * @param settings sensitive operation settings
     * @return started client owned by this connector
     */
    public static CloseableHttpAsyncClient getAsyncHttpClient(SearchConnectionSettings settings) {
        SearchEndpoint endpoint = SearchEndpoint.parse(settings.baseUrl());
        String key = "async|" + cacheKey(endpoint, settings);
        synchronized (clientLifecycleLock) {
            return asyncClientCache.computeIfAbsent(key, k -> {
                try {
                    HttpHost host = new HttpHost(endpoint.scheme(), endpoint.host(), endpoint.port());
                    SearchAsyncResource<CloseableHttpAsyncClient> resource =
                            SearchRawGet.buildAsyncClientForBulk(host, settings);
                    try {
                        resource.client().start();
                        return resource;
                    } catch (RuntimeException e) {
                        try {
                            resource.close();
                        } catch (IOException | RuntimeException closeFailure) {
                            e.addSuppressed(closeFailure);
                        }
                        throw e;
                    }
                } catch (GeneralSecurityException | RuntimeException e) {
                    throw new SearchClientBuildException(
                            "Failed to build async search database HTTP client for " + endpoint.displayValue(), e);
                }
            }).client();
        }
    }

    private static final String INSECURE_PROP = "OPENSEARCH_INSECURE";

    static boolean isInsecureEnabled() {
        return isInsecureEnabled(ConfigState.SearchDestination.OPEN_SEARCH);
    }

    static boolean isInsecureEnabled(ConfigState.SearchDestination destination) {
        return "true".equalsIgnoreCase(System.getProperty(INSECURE_PROP, "").trim())
                || SearchTlsSupport.isInsecureMode(destination);
    }

    private static String cacheKey(SearchEndpoint endpoint, SearchConnectionSettings settings) {
        return endpoint.baseUrl() + "|" + settings.auth().cacheKey()
                + "|destination=" + settings.destination().configKey()
                + "|insecure=" + settings.insecure() + "|tls=" + settings.tlsMode() + "|pin="
                + settings.pinFingerprint();
    }

    private static SearchAsyncResource<OpenSearchClient> buildClient(
            SearchEndpoint endpoint,
            SearchConnectionSettings settings) {
        try {
            SearchAuth auth = settings.auth();
            HttpHost host = new HttpHost(endpoint.scheme(), endpoint.host(), endpoint.port());
            JsonpMapper mapper = new JacksonJsonpMapper();

            ApacheHttpClient5TransportBuilder builder = ApacheHttpClient5TransportBuilder
                    .builder(host)
                    .setMapper(mapper);
            builder.setDefaultHeaders(auth.defaultHeaders());
            var transportOptions = ApacheHttpClient5Options.DEFAULT.toBuilder();
            transportOptions.setHttpAsyncResponseConsumerFactory(
                    new HttpAsyncResponseConsumerFactory.HeapBufferedResponseConsumerFactory(
                            SearchResponseBodies.METADATA_LIMIT_BYTES));
            builder.setOptions(transportOptions.build());

            boolean useHttps = "https".equals(endpoint.scheme());

            PoolingAsyncClientConnectionManagerBuilder connManagerBuilder =
                    PoolingAsyncClientConnectionManagerBuilder.create();
            if (useHttps) {
                try {
                    SearchHttpTlsSupport.configureAsyncTls(connManagerBuilder, settings);
                } catch (IOException | GeneralSecurityException e) {
                    throw new SearchClientBuildException("Failed to build OpenSearch TLS context", e);
                }
            } else {
                connManagerBuilder.setDefaultTlsConfig(org.apache.hc.client5.http.config.TlsConfig.custom()
                        .setVersionPolicy(org.apache.hc.core5.http2.HttpVersionPolicy.NEGOTIATE)
                        .build());
            }
            var connManager = connManagerBuilder.build();
            try {
                builder.setHttpClientConfigCallback(httpBuilder -> httpBuilder
                        .disableRedirectHandling().setConnectionManager(connManager));
                OpenSearchTransport transport = builder.build();
                return new SearchAsyncResource<>(new OpenSearchClient(transport), transport, connManager);
            } catch (RuntimeException e) {
                // Construction has not published a client or accepted any requests.
                connManager.close(CloseMode.IMMEDIATE);
                throw e;
            }
        } catch (RuntimeException e) {
            throw new SearchClientBuildException(
                    "Failed to build OpenSearch client for " + endpoint.displayValue(), e);
        }
    }

    private static CloseableHttpClient buildClassicClient(
            SearchEndpoint endpoint,
            SearchConnectionSettings settings) {
        try {
            SearchAuth auth = settings.auth();
            boolean useHttps = "https".equals(endpoint.scheme());

            PoolingHttpClientConnectionManagerBuilder connManagerBuilder =
                    PoolingHttpClientConnectionManagerBuilder.create()
                            .setDefaultConnectionConfig(ConnectionConfig.custom()
                                    .setConnectTimeout(CLASSIC_CONNECT_TIMEOUT)
                                    .build());
            if (useHttps) {
                SearchHttpTlsSupport.configureClassicTls(connManagerBuilder, settings);
            } else {
                connManagerBuilder.setDefaultTlsConfig(org.apache.hc.client5.http.config.TlsConfig.custom()
                        .setVersionPolicy(org.apache.hc.core5.http2.HttpVersionPolicy.NEGOTIATE)
                        .build());
            }

            // Sized for overlapping snapshot flushes + live traffic drain + retry drain.
            connManagerBuilder.setMaxConnTotal(16).setMaxConnPerRoute(8);
            var httpBuilder = HttpClients.custom()
                    .disableRedirectHandling()
                    .setRetryStrategy(RETRY_STRATEGY)
                    .setConnectionManager(connManagerBuilder.build())
                    .evictExpiredConnections()
                    .evictIdleConnections(org.apache.hc.core5.util.TimeValue.ofSeconds(30L))
                    .setDefaultRequestConfig(RequestConfig.custom()
                            .setResponseTimeout(CLASSIC_BULK_RESPONSE_TIMEOUT)
                            .setConnectionRequestTimeout(CLASSIC_CONNECTION_REQUEST_TIMEOUT)
                            .build());
            org.apache.hc.core5.http.Header[] defaultHeaders = auth.defaultHeaders();
            if (defaultHeaders.length > 0) {
                httpBuilder.setDefaultHeaders(Arrays.asList(defaultHeaders));
            }
            return httpBuilder.build();
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            throw new SearchClientBuildException(
                    "Failed to build classic search database HTTP client for " + endpoint.displayValue(), e);
        }
    }

    /**
     * Closes cached database clients and retires the run's AWS profile credentials provider.
     *
     * <p>Each client owns a pooled connection manager, TLS session cache, and reactor/scheduler
     * threads that hold substantial off-heap state (direct {@code ByteBuffer}s, SSL session state).
     * Because the caches are {@code static}, those resources outlive any Stop/Start cycle unless
     * this method runs; otherwise they are released only on extension unload via classloader GC.</p>
     *
     * <p>Close exceptions are logged at debug and swallowed so a single misbehaving client cannot
     * prevent the other entries from being released. The method is idempotent: subsequent calls
     * on an already-empty cache are no-ops, and a later {@link #getClient(String)} rebuilds a
     * fresh client rather than returning a closed one.</p>
     *
     * <p>Safe for concurrent callers. A client requested after cache detachment belongs to a new
     * cache generation and is not closed by the in-progress call. Idle async sessions are retired
     * before reactor shutdown; active exchanges retain the transport's graceful close policy.
     * Callers must stop submitting work to the detached clients before invoking this method.</p>
     */
    public static void closeAll() {
        AmazonOpenSearchSigV4.closeProfileProvider();
        AtomicInteger failures = new AtomicInteger();

        // Drain entries out of each cache *before* closing them. If we instead closed-then-cleared,
        // a concurrent getClient(...) call (e.g., the async stop-reclaim thread racing with a later
        // request) could observe an entry whose transport was already closed and return that
        // instance to the caller, surfacing as "Connection pool shut down" on the next request.
        List<Map.Entry<String, SearchAsyncResource<OpenSearchClient>>> drainedClients;
        List<Map.Entry<String, CloseableHttpClient>> drainedClassic;
        List<Map.Entry<String, SearchAsyncResource<CloseableHttpAsyncClient>>> drainedAsync;
        synchronized (clientLifecycleLock) {
            drainedClients = new ArrayList<>(clientCache.entrySet());
            clientCache.clear();
            drainedClassic = new ArrayList<>(classicClientCache.entrySet());
            classicClientCache.clear();
            drainedAsync = new ArrayList<>(asyncClientCache.entrySet());
            asyncClientCache.clear();
        }
        // Begin retiring idle sessions in every detached pool before waiting on any reactor.
        // Active exchanges retain the client's existing graceful shutdown allowance.
        drainedClients.forEach(entry -> entry.getValue().retireIdleConnections());
        drainedAsync.forEach(entry -> entry.getValue().retireIdleConnections());
        for (Map.Entry<String, SearchAsyncResource<OpenSearchClient>> entry : drainedClients) {
            try {
                entry.getValue().close();
            } catch (IOException | RuntimeException e) {
                failures.incrementAndGet();
                Logger.logDebug("[Search] SearchConnector failed to close transport for "
                        + redactKey(entry.getKey()) + ": "
                        + DiagnosticText.singleLine(
                                e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage(),
                                512));
            }
        }

        for (Map.Entry<String, CloseableHttpClient> entry : drainedClassic) {
            try {
                entry.getValue().close();
            } catch (IOException | RuntimeException e) {
                failures.incrementAndGet();
                Logger.logDebug("[Search] SearchConnector failed to close classic client for "
                        + redactKey(entry.getKey()) + ": "
                        + DiagnosticText.singleLine(
                                e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage(),
                                512));
            }
        }

        for (Map.Entry<String, SearchAsyncResource<CloseableHttpAsyncClient>> entry : drainedAsync) {
            try {
                entry.getValue().close();
            } catch (IOException | RuntimeException e) {
                failures.incrementAndGet();
                Logger.logDebug("[Search] SearchConnector failed to close async client for "
                        + redactKey(entry.getKey()) + ": "
                        + DiagnosticText.singleLine(
                                e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage(),
                                512));
            }
        }

        // Per-client failures land in the debug log (high-frequency tabs only). Promote a single
        // aggregate WARN to the panel so an operator who unloads the extension still sees that
        // not every cached client closed cleanly, without having to enable debug logging.
        int total = failures.get();
        if (total > 0) {
            Logger.logWarnPanelOnly("[Search] closeAll: " + total
                    + " cached client(s) failed to close cleanly; see debug log for details.");
        }
    }

    /**
     * Strips the credential segment from a cache key so it is safe to log. Package-private so
     * the redaction contract can be exercised directly without forcing real connection failures.
     */
    static String redactKey(String key) {
        if (key == null) {
            return "null";
        }
        int firstPipe = key.indexOf('|');
        if (firstPipe < 0) {
            return DiagnosticText.value(key);
        }
        int insecureMarker = key.indexOf("|insecure=");
        if (insecureMarker < 0 || insecureMarker <= firstPipe) {
            return DiagnosticText.value(key.substring(0, firstPipe));
        }
        return DiagnosticText.value(key.substring(0, firstPipe) + key.substring(insecureMarker));
    }
}
