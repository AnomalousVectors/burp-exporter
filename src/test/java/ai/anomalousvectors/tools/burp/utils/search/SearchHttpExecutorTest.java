package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.classic.methods.HttpGet;
import org.apache.hc.client5.http.classic.methods.HttpUriRequestBase;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Covers shared raw transport routing without depending on a live database service. */
class SearchHttpExecutorTest {

    @TempDir
    private Path temporaryDirectory;
    private String previousInsecure;

    @BeforeEach
    void prepare() {
        previousInsecure = System.getProperty("OPENSEARCH_INSECURE");
        System.setProperty("OPENSEARCH_INSECURE", "true");
        SearchConnector.closeAll();
    }

    @AfterEach
    void restore() {
        SearchConnector.closeAll();
        if (previousInsecure == null) System.clearProperty("OPENSEARCH_INSECURE");
        else System.setProperty("OPENSEARCH_INSECURE", previousInsecure);
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void certificateMetadataUsesSharedAsyncOwnerAndAllowsHttp11OnlyServer(
            ConfigState.SearchDestination destination) throws Exception {
        try (TlsTestServer server = TlsTestServer.start(true);
                var runtime = mockStatic(RuntimeConfig.class, CALLS_REAL_METHODS);
                var connector = mockStatic(SearchConnector.class, CALLS_REAL_METHODS)) {
            runtime.when(RuntimeConfig::searchDestinationKind).thenReturn(destination);
            var pem = server.writeClientPem(temporaryDirectory);
            SearchAuth auth = SearchAuth.certificate(
                    pem.certificatePath().toString(), pem.privateKeyPath().toString(), "");
            String baseUrl = "https://localhost:" + server.port();
            var settings = SearchConnectionSettings.explicit(baseUrl, auth);

            String version = SearchHttpExecutor.execute(settings, new HttpGet("/"), response -> {
                assertThat(response.getCode()).isEqualTo(200);
                assertThat(SearchResponseBodies.read(response)).contains("fixture");
                return response.getVersion().toString();
            });

            assertThat(version).isEqualTo("HTTP/1.1");
            connector.verify(() -> SearchConnector.getAsyncHttpClient(settings));
            connector.verify(() -> SearchConnector.getClassicHttpClient(settings), never());
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void methodsPathsBodiesHeadersAndCharsetsSurviveTransportSelection(boolean certificate) throws Exception {
        List<String> received = new CopyOnWriteArrayList<>();
        HttpServer server = server();
        server.createContext("/", exchange -> {
            try (exchange) {
                received.add(exchange.getRequestMethod() + " " + exchange.getRequestURI() + " "
                        + new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                assertThat(exchange.getRequestHeaders().getFirst("X-Fixture")).isEqualTo("metadata");
                assertThat(exchange.getRequestHeaders().getFirst("Authorization"))
                        .isEqualTo(certificate ? null : "Bearer fixture-token");
                byte[] body = "caf\u00e9".getBytes(StandardCharsets.ISO_8859_1);
                exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=ISO-8859-1");
                exchange.sendResponseHeaders(200, "HEAD".equals(exchange.getRequestMethod()) ? -1 : body.length);
                if (!"HEAD".equals(exchange.getRequestMethod())) exchange.getResponseBody().write(body);
            }
        });
        server.start();
        try {
            SearchAuth auth = certificate ? cleartextCertificateMode() : SearchAuth.bearerToken("fixture-token");
            for (String method : List.of("GET", "HEAD", "PUT")) {
                var request = new HttpUriRequestBase(method, java.net.URI.create("/index?flat_settings=true"));
                request.setHeader("X-Fixture", "metadata");
                if ("PUT".equals(method)) request.setEntity(new StringEntity("{\"key\":\"\u00e9\"}", ContentType.APPLICATION_JSON));
                String responseBody = SearchHttpExecutor.execute(url(server), request, auth, SearchResponseBodies::read);
                assertThat(responseBody).isEqualTo("HEAD".equals(method) ? "" : "caf\u00e9");
            }
            assertThat(received).containsExactly("GET /index?flat_settings=true ",
                    "HEAD /index?flat_settings=true ", "PUT /index?flat_settings=true {\"key\":\"\u00e9\"}");
        } finally {
            server.stop(0);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void redirectsRemainResponsesAndNeverForwardCredentials(boolean certificate) throws Exception {
        List<String> paths = new CopyOnWriteArrayList<>();
        HttpServer server = server();
        server.createContext("/", exchange -> {
            try (exchange) {
                paths.add(exchange.getRequestURI().getPath());
                exchange.getResponseHeaders().set("Location", url(server) + "/other");
                exchange.sendResponseHeaders(302, -1);
            }
        });
        server.start();
        try {
            SearchAuth auth = certificate ? cleartextCertificateMode() : SearchAuth.basic("u", "p");
            int status = SearchHttpExecutor.execute(url(server), new HttpGet("/first"), auth,
                    response -> response.getCode());
            assertThat(status).isEqualTo(302);
            assertThat(paths).containsExactly("/first");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void signedMetadataUsesTheExactMethodPathAndUtf8BodyOnClassicTransport() throws Exception {
        AtomicReference<String> received = new AtomicReference<>();
        HttpServer server = server();
        server.createContext("/", exchange -> {
            try (exchange) {
                received.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                assertThat(exchange.getRequestHeaders().getFirst("X-Fixture-Signed")).isEqualTo("yes");
                exchange.sendResponseHeaders(200, -1);
            }
        });
        server.start();
        String baseUrl = url(server);
        String body = "{\"name\":\"\u00e9\"}";
        SearchAuth auth = SearchAuth.none();
        var previous = RuntimeConfig.getState();
        RuntimeConfig.updateState(SearchConnectionSettingsTest.state(ConfigState.SearchDestination.OPEN_SEARCH_AMAZON,
                baseUrl, ConfigState.OPEN_SEARCH_AMAZON_AUTH_STATIC, "", ConfigState.OPEN_SEARCH_TLS_VERIFY));
        var settings = SearchConnectionSettings.explicit(baseUrl, auth);
        var request = new HttpUriRequestBase("PUT", java.net.URI.create("/index"));
        request.setEntity(new StringEntity(body, ContentType.APPLICATION_JSON));
        try (var signing = mockStatic(AmazonOpenSearchSigV4.class);
                var connector = mockStatic(SearchConnector.class, CALLS_REAL_METHODS)) {
            signing.when(() -> AmazonOpenSearchSigV4.sign(request, "PUT", settings, "/index",
                    body.getBytes(StandardCharsets.UTF_8))).thenAnswer(invocation -> {
                        request.setHeader("X-Fixture-Signed", "yes");
                        return null;
                    });
            int status = SearchHttpExecutor.execute(settings, request, response -> response.getCode());
            assertThat(status).isEqualTo(200);
            signing.verify(() -> AmazonOpenSearchSigV4.sign(request, "PUT", settings, "/index",
                    body.getBytes(StandardCharsets.UTF_8)));
            connector.verify(() -> SearchConnector.getClassicHttpClient(settings));
            connector.verify(() -> SearchConnector.getAsyncHttpClient(settings), never());
            assertThat(received.get()).isEqualTo(body);
        } finally {
            RuntimeConfig.updateState(previous);
            server.stop(0);
        }
    }

    @Test
    void oversizedCertificateMetadataFailsRatherThanReturningPartialSuccess() throws Exception {
        HttpServer server = server();
        server.createContext("/", exchange -> {
            try (exchange) {
                exchange.sendResponseHeaders(200, SearchResponseBodies.METADATA_LIMIT_BYTES + 1L);
            }
        });
        server.start();
        try {
            assertThatThrownBy(() -> SearchHttpExecutor.execute(url(server), new HttpGet("/"),
                    cleartextCertificateMode(), response -> response.getCode()))
                    .isInstanceOf(IOException.class).hasRootCauseMessage(
                            "Database response exceeded the 8388608-byte reply budget.");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void interruptedCertificateMetadataRestoresInterruptAndReleasesTheWait() throws Exception {
        HttpServer server = server();
        CountDownLatch received = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        server.createContext("/", exchange -> {
            try (exchange) {
                received.countDown();
                try {
                    release.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
        });
        server.start();
        AtomicReference<Throwable> failure = new AtomicReference<>();
        AtomicReference<Boolean> interrupted = new AtomicReference<>();
        Thread worker = new Thread(() -> {
            try {
                SearchHttpExecutor.execute(url(server), new HttpGet("/"), cleartextCertificateMode(),
                        response -> response.getCode());
            } catch (IOException e) {
                failure.set(e);
                interrupted.set(Thread.currentThread().isInterrupted());
            }
        }, "certificate-metadata-test");
        try {
            worker.start();
            assertThat(received.await(5, TimeUnit.SECONDS)).isTrue();
            worker.interrupt();
            worker.join(5_000L);
            assertThat(worker.isAlive()).isFalse();
            assertThat(failure.get()).isInstanceOf(IOException.class);
            assertThat(interrupted.get()).isTrue();
        } finally {
            release.countDown();
            worker.interrupt();
            worker.join(5_000L);
            server.stop(0);
        }
    }

    // Plain HTTP fixtures test routing and replies without reading certificate files.
    private static SearchAuth cleartextCertificateMode() {
        return SearchAuth.certificate("fixture.pem", "fixture-key.pem", "");
    }

    private static HttpServer server() throws IOException {
        return HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    }

    private static String url(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }
}
