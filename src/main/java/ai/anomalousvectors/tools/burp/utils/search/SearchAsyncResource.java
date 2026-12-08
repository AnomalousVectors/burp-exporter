package ai.anomalousvectors.tools.burp.utils.search;

import java.io.Closeable;
import java.io.IOException;
import java.util.Objects;

import org.apache.hc.client5.http.impl.nio.PoolingAsyncClientConnectionManager;
import org.apache.hc.core5.util.TimeValue;

/**
 * Owns an async search client and its pool through graceful transport shutdown.
 *
 * <p>Idle sessions are retired before the reactor waits for active exchanges. Leased connections
 * retain the transport's normal graceful shutdown allowance. Callers must stop submitting work
 * before closure; concurrent retirement and closure calls are serialized and idempotent.</p>
 *
 * @param <T> client exposed to request senders
 */
final class SearchAsyncResource<T> implements Closeable {

    private final T client;
    private final Closeable transport;
    private final PoolingAsyncClientConnectionManager pool;
    private boolean retirementStarted;
    private boolean closed;
    private RuntimeException retirementFailure;

    SearchAsyncResource(T client, Closeable transport, PoolingAsyncClientConnectionManager pool) {
        this.client = Objects.requireNonNull(client);
        this.transport = Objects.requireNonNull(transport);
        this.pool = Objects.requireNonNull(pool);
    }

    T client() {
        return client;
    }

    /**
     * Retires idle sessions once without closing leased connections or waiting for the reactor.
     * Any failure is reported by {@link #close()}, after transport cleanup is attempted.
     */
    synchronized void retireIdleConnections() {
        if (!retirementStarted) {
            retirementStarted = true;
            try {
                pool.closeIdle(TimeValue.ZERO_MILLISECONDS);
            } catch (RuntimeException e) {
                retirementFailure = e;
            }
        }
    }

    /**
     * Retires idle sessions and closes the transport with its existing graceful shutdown policy.
     *
     * <p>Cleanup is attempted once even when idle-session retirement fails. Transport failures
     * retain an earlier retirement failure as a suppressed exception.</p>
     *
     * @throws IOException when transport cleanup fails
     */
    @Override
    public synchronized void close() throws IOException {
        if (closed) {
            return;
        }
        closed = true;
        retireIdleConnections();
        try {
            transport.close();
        } catch (IOException | RuntimeException e) {
            if (retirementFailure != null && retirementFailure != e) {
                e.addSuppressed(retirementFailure);
            }
            throw e;
        }
        if (retirementFailure != null) {
            throw retirementFailure;
        }
    }
}
