package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;

import java.net.InetSocketAddress;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import com.sun.net.httpserver.HttpServer;
import org.apache.hc.client5.http.async.methods.SimpleRequestBuilder;
import org.apache.hc.client5.http.impl.async.HttpAsyncClients;
import org.apache.hc.client5.http.impl.nio.PoolingAsyncClientConnectionManagerBuilder;
import org.apache.hc.core5.reactor.IOReactorStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import ai.anomalousvectors.tools.burp.utils.config.ConfigState;

/** Exercises idle and leased connections through the actual Apache shutdown path. */
class SearchAsyncShutdownTransportTest {

    @Test
    void idleRetirementRemovesReusableSessionsBeforeTransportClosure() throws Exception {
        HttpServer server = server(new CountDownLatch(0), new CountDownLatch(0));
        var pool = PoolingAsyncClientConnectionManagerBuilder.create().build();
        var client = HttpAsyncClients.custom().setConnectionManager(pool).build();
        try (var resource = new SearchAsyncResource<>(client, client, pool)) {
            client.start();
            assertThat(client.execute(SimpleRequestBuilder.get(url(server)).build(), null)
                    .get(5, TimeUnit.SECONDS).getCode()).isEqualTo(200);
            await(() -> pool.getTotalStats().getLeased() == 0);
            assertThat(pool.getTotalStats().getAvailable()).isEqualTo(1);

            resource.retireIdleConnections();

            assertThat(pool.getTotalStats().getAvailable()).isZero();
            assertThat(client.getStatus()).isEqualTo(IOReactorStatus.ACTIVE);
        } finally {
            server.stop(0);
        }
        assertThat(client.getStatus()).isEqualTo(IOReactorStatus.SHUT_DOWN);
    }

    @Test
    void gracefulCloseAllowsAnAlreadyLeasedExchangeToFinish() throws Exception {
        CountDownLatch received = new CountDownLatch(1);
        CountDownLatch reply = new CountDownLatch(1);
        HttpServer server = server(received, reply);
        var pool = PoolingAsyncClientConnectionManagerBuilder.create().build();
        var client = HttpAsyncClients.custom().setConnectionManager(pool).build();
        var resource = new SearchAsyncResource<>(client, client, pool);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        Thread closer = new Thread(() -> {
            try {
                resource.close();
            } catch (Throwable e) {
                failure.set(e);
            }
        }, "search-test-graceful-close");
        try {
            client.start();
            var response = client.execute(SimpleRequestBuilder.get(url(server)).build(), null);
            assertThat(received.await(5, TimeUnit.SECONDS)).isTrue();
            assertThat(pool.getTotalStats().getLeased()).isEqualTo(1);
            resource.retireIdleConnections();
            assertThat(pool.getTotalStats().getLeased()).isEqualTo(1);

            closer.start();
            await(() -> client.getStatus() != IOReactorStatus.ACTIVE);
            reply.countDown();

            assertThat(response.get(5, TimeUnit.SECONDS).getCode()).isEqualTo(200);
            closer.join(10_000L);
            assertThat(closer.isAlive()).isFalse();
            assertThat(failure.get()).isNull();
            assertThat(client.getStatus()).isEqualTo(IOReactorStatus.SHUT_DOWN);
        } finally {
            reply.countDown();
            closer.join(10_000L);
            resource.close();
            server.stop(0);
        }
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void sharedBulkOwnerClosesActualClientForEveryDestination(
            ConfigState.SearchDestination destination) throws Exception {
        HttpServer server = server(new CountDownLatch(0), new CountDownLatch(0));
        org.apache.hc.client5.http.impl.async.CloseableHttpAsyncClient client;
        try (var resource = SearchRawGet.buildAsyncClientForBulk(
                org.apache.hc.core5.http.HttpHost.create(url(server)),
                SearchConnectionSettings.capture(destination, url(server), SearchAuth.none()))) {
            client = resource.client();
            client.start();
            assertThat(SearchResponseBodies.execute(client, SimpleRequestBuilder.get(url(server)).build(),
                    SearchResponseBodies.METADATA_LIMIT_BYTES).getCode()).isEqualTo(200);
        } finally {
            server.stop(0);
        }
        assertThat(client.getStatus()).isEqualTo(IOReactorStatus.SHUT_DOWN);
    }

    @Test
    void cacheGenerationCreatedDuringShutdownRemainsUsable() throws Exception {
        SearchConnector.closeAll();
        CountDownLatch received = new CountDownLatch(1);
        CountDownLatch reply = new CountDownLatch(1);
        HttpServer server = server(received, reply);
        Thread closer = new Thread(SearchConnector::closeAll, "search-test-cache-close");
        try {
            var oldClient = SearchConnector.getAsyncHttpClient(url(server), SearchAuth.none());
            var oldResponse = oldClient.execute(SimpleRequestBuilder.get(url(server)).build(), null);
            assertThat(received.await(5, TimeUnit.SECONDS)).isTrue();

            closer.start();
            await(() -> oldClient.getStatus() != IOReactorStatus.ACTIVE);
            var newClient = SearchConnector.getAsyncHttpClient(url(server), SearchAuth.none());
            assertThat(newClient).isNotSameAs(oldClient);
            reply.countDown();
            assertThat(oldResponse.get(5, TimeUnit.SECONDS).getCode()).isEqualTo(200);
            closer.join(10_000L);
            assertThat(closer.isAlive()).isFalse();
            assertThat(oldClient.getStatus()).isEqualTo(IOReactorStatus.SHUT_DOWN);
            assertThat(newClient.execute(SimpleRequestBuilder.get(url(server)).build(), null)
                    .get(5, TimeUnit.SECONDS).getCode()).isEqualTo(200);
            assertThat(newClient.getStatus()).isEqualTo(IOReactorStatus.ACTIVE);
        } finally {
            reply.countDown();
            closer.join(10_000L);
            SearchConnector.closeAll();
            server.stop(0);
        }
    }

    private static HttpServer server(CountDownLatch received, CountDownLatch reply) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            try (exchange) {
                received.countDown();
                try {
                    if (!reply.await(10, TimeUnit.SECONDS)) {
                        throw new java.io.IOException("Fixture response was not released");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new java.io.IOException("Fixture interrupted", e);
                }
                exchange.sendResponseHeaders(200, 2);
                exchange.getResponseBody().write(new byte[] {'{', '}'});
            }
        });
        server.start();
        return server;
    }

    private static String url(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private static void await(BooleanSupplier condition) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!condition.getAsBoolean() && System.nanoTime() < deadline) {
            TimeUnit.MILLISECONDS.sleep(1L);
        }
        assertThat(condition.getAsBoolean()).isTrue();
    }
}
