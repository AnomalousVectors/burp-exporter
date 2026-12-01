package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.ExportAdmissionController;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.Registration;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;

/** Exercises real worker handoff, callback ownership and optional comparison pressure. */
class LiveWebSocketCaptureTest {
    private final List<LiveWebSocketRegistry.Binding> bindings = new ArrayList<>();
    private final LiveWebSocketRegistry<Object, LiveWebSocketRegistry.Binding> registry =
            new LiveWebSocketRegistry<>((socket, binding) -> mock(Registration.class), binding -> { });
    private final List<Object> sockets = new ArrayList<>();

    @BeforeEach
    void setUp() {
        LiveTrafficPreparation.setInlineForTests(false);
        TrafficExportQueueTestSupport.configureRunningTraffic(List.of("proxy", "repeater"));
    }

    @AfterEach
    void tearDown() {
        LiveTrafficPreparation.setInlineForTests(false);
        registry.clearSession();
        RuntimeConfig.setExportRunning(false);
        LiveTrafficPreparation.stop();
        TrafficExportQueue.stopWorker();
        TrafficExportQueue.clearPendingWork();
        ExportAdmissionController.resetForTests();
        MontoyaApiProvider.set(null);
    }

    @Test
    void callbackReturnsWhileWorkerIsBusyAndWorkerUsesOnlyOwnedInputsInOrder() throws Exception {
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            var binding = binding();
            HttpRequest request = upgrade();
            ByteArray payload = mock(ByteArray.class);
            byte[] original = {1, 2, 3};
            when(payload.length()).thenReturn(original.length);
            when(payload.getBytes()).thenReturn(original);
            var release = new CountDownLatch(1);
            holdWorker(release);
            try {
                LiveWebSocketCapture.export(binding, request, "Repeater", null, null,
                        reserve -> new LiveWebSocketCapture.Frame(LiveWebSocketCapture.binary(payload, reserve),
                                "CLIENT_TO_SERVER", "BINARY", null, null), null);
                LiveWebSocketCapture.export(binding, request, "Repeater", null, null,
                        reserve -> new LiveWebSocketCapture.Frame(LiveWebSocketCapture.text("second", reserve),
                                "SERVER_TO_CLIENT", "TEXT", null, null), null);
                assertThat(TrafficExportQueue.getCurrentSize()).isZero();
                assertThat(LiveTrafficPreparation.isIdle()).isFalse();
                original[0] = 99;
                when(payload.getBytes()).thenThrow(new IllegalStateException("callback expired"));
                when(request.httpService()).thenThrow(new IllegalStateException("callback expired"));
                when(request.headers()).thenThrow(new IllegalStateException("callback expired"));
            } finally {
                release.countDown();
            }
            awaitPreparation();
            var frames = documents().stream().filter(doc -> doc.containsKey("websocket")).toList();
            assertThat(frames).hasSize(2);
            assertThat(payload(frames.get(0)).get("b64")).isEqualTo("AQID");
            assertThat(payload(frames.get(1)).get("text")).isEqualTo("second");
            TrafficExportQueue.clearPendingWork();
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
        });
    }

    @Test
    void stopAndRestartCancelQueuedFramesWithoutLeakingOwnershipOrPublishingIntoNewRun() throws Exception {
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            var binding = binding();
            var release = new CountDownLatch(1);
            holdWorker(release);
            try {
                LiveWebSocketCapture.export(binding, upgrade(), "Repeater", null, null,
                        reserve -> new LiveWebSocketCapture.Frame(LiveWebSocketCapture.text("old", reserve),
                                "CLIENT_TO_SERVER", "TEXT", null, null), null);
                assertThat(ExportAdmissionController.liveBytesHeld()).isPositive();
                RuntimeConfig.setExportRunning(false);
                RuntimeConfig.setExportRunning(true);
            } finally {
                release.countDown();
            }
            awaitPreparation();
            assertThat(TrafficExportQueue.getCurrentSize()).isZero();
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
        });
    }

    @Test
    void finalCaptureCanDiscardItsOptionalComparisonToFitTheSharedBudget() throws Exception {
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            LiveTrafficPreparation.setInlineForTests(true);
            var binding = binding();
            HttpRequest request = upgrade();
            var comparison = LiveWebSocketCapture.receive(binding, request,
                    reserve -> LiveWebSocketCapture.text("x".repeat(4_000), reserve));
            assertThat(comparison).isNotNull();
            ExportAdmissionController.setMemBudgetOverrideForTests(100_000L);
            LiveWebSocketCapture.export(binding, request, "Repeater", null, null,
                    reserve -> new LiveWebSocketCapture.Frame(LiveWebSocketCapture.text("final", reserve),
                            "CLIENT_TO_SERVER", "TEXT", null, null), comparison);
            assertThat(documents()).hasSize(1);
            assertThat(payload(documents().getFirst()).get("text")).isEqualTo("final");
            assertThat(((Map<?, ?>) documents().getFirst().get("websocket")).get("change_stages")).isNull();
            TrafficExportQueue.clearPendingWork();
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
        });
    }

    private LiveWebSocketRegistry.Binding binding() {
        Object socket = new Object();
        sockets.add(socket);
        registry.track(socket, "repeater", binding -> {
            bindings.add(binding);
            return binding;
        });
        return bindings.getLast();
    }

    private static void holdWorker(CountDownLatch release) throws InterruptedException {
        var entered = new CountDownLatch(1);
        var owner = LiveTrafficPreparation.begin(RuntimeConfig.currentExportRunToken(), "Repeater");
        owner.defer(new LinkedHashMap<>(Map.of("burp", Map.of("reporting_tool", "Repeater"))), null, () -> {
            entered.countDown();
            try {
                if (!release.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Release timed out");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
        assertThat(LiveTrafficPreparation.submit(owner)).isTrue();
        assertThat(entered.await(2, TimeUnit.SECONDS)).isTrue();
    }

    private static void awaitPreparation() throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (!LiveTrafficPreparation.isIdle() && System.nanoTime() < deadline) Thread.sleep(5);
        assertThat(LiveTrafficPreparation.isIdle()).isTrue();
    }

    private static List<Map<String, Object>> documents() {
        LinkedBlockingQueue<?> queue = Reflect.getStatic(TrafficExportQueue.class, "queue", LinkedBlockingQueue.class);
        return queue.stream().map(entry -> ((TrafficQueueEntry) entry).document()).toList();
    }

    private static Map<?, ?> payload(Map<String, Object> document) {
        return (Map<?, ?>) ((Map<?, ?>) document.get("websocket")).get("payload");
    }

    private static HttpRequest upgrade() {
        HttpRequest request = mock(HttpRequest.class);
        HttpService service = mock(HttpService.class);
        when(service.host()).thenReturn("example.test");
        when(service.port()).thenReturn(80);
        when(request.httpService()).thenReturn(service);
        when(request.url()).thenReturn("http://example.test/ws");
        when(request.method()).thenReturn("GET");
        when(request.path()).thenReturn("/ws");
        when(request.pathWithoutQuery()).thenReturn("/ws");
        when(request.httpVersion()).thenReturn("HTTP/1.1");
        when(request.headers()).thenReturn(List.of());
        when(request.parameters()).thenReturn(List.of());
        when(request.markers()).thenReturn(List.of());
        return request;
    }
}
