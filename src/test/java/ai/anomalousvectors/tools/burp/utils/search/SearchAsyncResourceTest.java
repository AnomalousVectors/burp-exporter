package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.io.Closeable;
import java.io.IOException;

import org.apache.hc.client5.http.impl.nio.PoolingAsyncClientConnectionManager;
import org.apache.hc.core5.util.TimeValue;
import org.junit.jupiter.api.Test;

/** Verifies graceful cleanup ordering, single ownership and failure visibility. */
class SearchAsyncResourceTest {

    @Test
    void closeRetiresIdleConnectionsBeforeClosingTransportExactlyOnce() throws Exception {
        var pool = mock(PoolingAsyncClientConnectionManager.class);
        var transport = mock(Closeable.class);
        Object client = new Object();
        var resource = new SearchAsyncResource<>(client, transport, pool);

        resource.close();
        resource.close();
        resource.retireIdleConnections();

        assertThat(resource.client()).isSameAs(client);
        var order = inOrder(pool, transport);
        order.verify(pool).closeIdle(TimeValue.ZERO_MILLISECONDS);
        order.verify(transport).close();
        order.verifyNoMoreInteractions();
    }

    @Test
    void retirementCanBeginAcrossPoolsBeforeEitherTransportWaits() throws Exception {
        var firstPool = mock(PoolingAsyncClientConnectionManager.class);
        var secondPool = mock(PoolingAsyncClientConnectionManager.class);
        var firstTransport = mock(Closeable.class);
        var secondTransport = mock(Closeable.class);
        var first = new SearchAsyncResource<>(firstTransport, firstTransport, firstPool);
        var second = new SearchAsyncResource<>(secondTransport, secondTransport, secondPool);

        first.retireIdleConnections();
        second.retireIdleConnections();
        first.close();
        second.close();

        var order = inOrder(firstPool, secondPool, firstTransport, secondTransport);
        order.verify(firstPool).closeIdle(TimeValue.ZERO_MILLISECONDS);
        order.verify(secondPool).closeIdle(TimeValue.ZERO_MILLISECONDS);
        order.verify(firstTransport).close();
        order.verify(secondTransport).close();
        order.verifyNoMoreInteractions();
    }

    @Test
    void retirementFailureStillClosesTransportAndIsReportedOnce() throws Exception {
        var pool = mock(PoolingAsyncClientConnectionManager.class);
        var transport = mock(Closeable.class);
        var failure = new IllegalStateException("retirement failed");
        doThrow(failure).when(pool).closeIdle(TimeValue.ZERO_MILLISECONDS);
        var resource = new SearchAsyncResource<>(transport, transport, pool);

        resource.retireIdleConnections();
        assertThatThrownBy(resource::close).isSameAs(failure);
        resource.close();

        verify(transport, times(1)).close();
        verify(pool, times(1)).closeIdle(TimeValue.ZERO_MILLISECONDS);
    }

    @Test
    void transportFailureRetainsRetirementFailureAsSuppressed() throws Exception {
        var pool = mock(PoolingAsyncClientConnectionManager.class);
        var transport = mock(Closeable.class);
        var retirement = new IllegalStateException("retirement failed");
        var closure = new IOException("closure failed");
        doThrow(retirement).when(pool).closeIdle(TimeValue.ZERO_MILLISECONDS);
        doThrow(closure).when(transport).close();
        var resource = new SearchAsyncResource<>(transport, transport, pool);

        assertThatThrownBy(resource::close).isSameAs(closure);
        assertThat(closure.getSuppressed()).containsExactly(retirement);
        resource.close();
        verify(transport, times(1)).close();
    }

    @Test
    void runtimeTransportFailureIsNotSwallowed() throws Exception {
        var pool = mock(PoolingAsyncClientConnectionManager.class);
        var transport = mock(Closeable.class);
        var failure = new IllegalStateException("closure failed");
        doThrow(failure).when(transport).close();
        var resource = new SearchAsyncResource<>(transport, transport, pool);

        assertThatThrownBy(resource::close).isSameAs(failure);
        resource.close();
        verify(transport, times(1)).close();
    }
}
