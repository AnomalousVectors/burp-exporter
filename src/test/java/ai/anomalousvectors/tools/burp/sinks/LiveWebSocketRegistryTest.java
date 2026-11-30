package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.lang.ref.Reference;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import burp.api.montoya.core.Registration;

class LiveWebSocketRegistryTest {
    private final List<LiveWebSocketRegistry.Binding> bindings = new ArrayList<>();
    private final List<Registration> registrations = new ArrayList<>();
    private LiveWebSocketRegistry<Object, LiveWebSocketRegistry.Binding> registry;
    private final Object socket = new Object();

    @BeforeEach
    void setUp() {
        RuntimeConfig.setExportStopping(false);
        TrafficExportQueueTestSupport.configureRunningTraffic(List.of("proxy", "repeater"));
        RuntimeConfig.setExportRunning(false);
        registry = new LiveWebSocketRegistry<>((connection, binding) -> {
            Registration registration = mock(Registration.class);
            registrations.add(registration);
            return registration;
        }, binding -> {});
    }

    @AfterEach
    void tearDown() {
        registry.clearSession();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStopping(false);
    }

    @Test
    void stoppedConnectionAttachesOnlyAfterBootstrapAndResumesAcrossRuns() {
        track("proxy");
        assertThat(registrations).isEmpty();

        RuntimeConfig.beginExportStart();
        assertThat(registrations).isEmpty();
        RuntimeConfig.setExportStarting(false);
        assertThat(registrations).hasSize(1);
        var first = bindings.getFirst();
        assertThat(first.isActive()).isTrue();

        RuntimeConfig.setExportStopping(true);
        verify(registrations.getFirst()).deregister();
        assertThat(first.isActive()).isFalse();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportStopping(false);
        RuntimeConfig.beginExportStart();
        assertThat(registrations).hasSize(1);
        RuntimeConfig.setExportStarting(false);
        assertThat(registrations).hasSize(2);
        assertThat(bindings.getLast().isActive()).isTrue();
        assertThat(first.isActive()).isFalse();
        int[] staleObservations = {0};
        first.observe(() -> staleObservations[0]++);
        assertThat(staleObservations[0]).isZero();
    }

    @Test
    void deselectionDetachesAndReselectionAttachesOnceOnTheSameRun() {
        RuntimeConfig.setExportRunning(true);
        track("proxy");
        var config = RuntimeConfig.getState();
        TrafficExportQueueTestSupport.updateTrafficTools(List.of("repeater"));
        verify(registrations.getFirst()).deregister();
        assertThat(bindings.getFirst().isActive()).isFalse();
        RuntimeConfig.updateState(config);
        RuntimeConfig.updateState(config);
        assertThat(registrations).hasSize(2);
        assertThat(bindings.getLast().isActive()).isTrue();
    }

    @Test
    void closedConnectionAndStaleCloseDoNotInterfereWithRestart() {
        RuntimeConfig.setExportRunning(true);
        track("repeater");
        var first = bindings.getFirst();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportRunning(true);
        var second = bindings.getLast();
        first.close();
        assertThat(second.isActive()).isTrue();
        second.close();
        RuntimeConfig.setExportRunning(false);
        RuntimeConfig.setExportRunning(true);
        assertThat(registrations).hasSize(2);
    }

    @Test
    void explicitRunInvalidationDetachesBeforeOtherShutdownWork() {
        RuntimeConfig.setExportRunning(true);
        track("proxy");
        RuntimeConfig.invalidateExportRun();
        verify(registrations.getFirst()).deregister();
        assertThat(bindings.getFirst().isActive()).isFalse();
    }

    @Test
    void failedDetachmentRemainsRetiredAndCanBeRetried() {
        RuntimeConfig.setExportRunning(true);
        track("proxy");
        Registration registration = registrations.getFirst();
        doThrow(new IllegalStateException("synthetic detach failure")).doNothing()
                .when(registration).deregister();
        RuntimeConfig.setExportStopping(true);
        assertThat(bindings.getFirst().isActive()).isFalse();
        RuntimeConfig.setExportRunning(false);
        verify(registration, times(2)).deregister();
    }

    @Test
    void collectedFacadeRetiresItsRegistrationBeforeTrackingAnotherConnection() throws Exception {
        RuntimeConfig.setExportRunning(true);
        track("proxy");
        var first = bindings.getFirst();
        Reference<?> reference = trackedReference();
        reference.clear();
        assertThat(reference.enqueue()).isTrue();

        track("repeater");

        verify(registrations.getFirst()).deregister();
        assertThat(first.isActive()).isFalse();
        assertThat(bindings.getLast().isActive()).isTrue();
        assertThat(trackedEntries()).hasSize(1);
    }

    @Test
    void collectedFacadeRetainsFailedDetachmentForTheNextTransition() throws Exception {
        RuntimeConfig.setExportRunning(true);
        track("proxy");
        Registration registration = registrations.getFirst();
        doThrow(new IllegalStateException("synthetic detach failure")).doNothing()
                .when(registration).deregister();
        Reference<?> reference = trackedReference();
        reference.clear();
        assertThat(reference.enqueue()).isTrue();

        track("repeater");
        assertThat(bindings.getFirst().isActive()).isFalse();
        assertThat(trackedEntries()).hasSize(2);
        RuntimeConfig.setExportStopping(true);

        verify(registration, times(2)).deregister();
        assertThat(trackedEntries()).hasSize(1);
    }

    @Test
    void synchronousCloseDuringAttachmentDoesNotLeaveARegistration() {
        registry.clearSession();
        Registration registration = mock(Registration.class);
        registry = new LiveWebSocketRegistry<>((connection, binding) -> {
            binding.close();
            return registration;
        }, binding -> {});
        RuntimeConfig.setExportRunning(true);
        track("proxy");
        verify(registration).deregister();
        assertThat(bindings.getFirst().isActive()).isFalse();
    }

    @Test
    void stopDuringAttachmentRetiresItBeforeTheTransitionReturns() throws Exception {
        registry.clearSession();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Registration registration = mock(Registration.class);
        AtomicReference<Throwable> failure = new AtomicReference<>();
        registry = new LiveWebSocketRegistry<>((connection, binding) -> {
            entered.countDown();
            try {
                if (!release.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("test release timeout");
            } catch (InterruptedException error) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(error);
            }
            return registration;
        }, binding -> {});
        RuntimeConfig.setExportRunning(true);
        Thread attach = new Thread(() -> {
            try { track("proxy"); } catch (Throwable error) { failure.set(error); }
        });
        Thread stop = new Thread(() -> RuntimeConfig.setExportStopping(true));
        try {
            attach.start();
            assertThat(entered.await(5, TimeUnit.SECONDS)).isTrue();
            stop.start();
            release.countDown();
            attach.join(5_000);
            stop.join(5_000);
            assertThat(attach.isAlive()).isFalse();
            assertThat(stop.isAlive()).isFalse();
            assertThat(failure.get()).isNull();
            verify(registration).deregister();
            assertThat(bindings.getFirst().isActive()).isFalse();
        } finally {
            release.countDown();
            attach.join(5_000);
            stop.join(5_000);
        }
    }

    private void track(String tool) {
        registry.track(socket, tool, binding -> {
            bindings.add(binding);
            return binding;
        });
    }

    private Reference<?> trackedReference() throws Exception {
        Object reference = trackedEntries().keySet().iterator().next();
        if (reference instanceof Reference<?> tracked) {
            return tracked;
        }
        throw new IllegalStateException("Unexpected registry reference type");
    }

    private Map<?, ?> trackedEntries() throws Exception {
        var field = LiveWebSocketRegistry.class.getDeclaredField("entries");
        field.setAccessible(true);
        Object value = field.get(registry);
        if (value instanceof Map<?, ?> tracked) {
            return tracked;
        }
        throw new IllegalStateException("Unexpected registry storage type");
    }
}
