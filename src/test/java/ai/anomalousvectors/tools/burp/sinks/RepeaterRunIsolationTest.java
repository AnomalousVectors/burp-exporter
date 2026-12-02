package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;

/** Exercises run retirement while Burp accessors still own an earlier Repeater observation. */
class RepeaterRunIsolationTest {

    private ConfigState.State previousState;
    private boolean previousRunning;

    @BeforeEach
    void configure() {
        previousState = RuntimeConfig.getState();
        previousRunning = RuntimeConfig.isExportRunning();
        RuntimeConfig.setExportRunning(false);
        clearRepeaterState();
        TrafficExportQueue.setDrainDisabledForTests(true);
        TrafficExportQueue.stopWorker();
        TrafficExportQueue.clearPendingWork();
        TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater", "repeater_tabs"));
    }

    @AfterEach
    void restore() {
        RuntimeConfig.setExportRunning(false);
        clearRepeaterState();
        TrafficExportQueue.setDrainDisabledForTests(false);
        TrafficExportQueue.stopWorker();
        TrafficExportQueue.clearPendingWork();
        RuntimeConfig.updateState(previousState);
        RuntimeConfig.setExportRunning(previousRunning);
    }

    static Stream<Arguments> liveCases() {
        return Stream.of("request", "request_bytes", "response", "response_bytes")
                .flatMap(stage -> Stream.of("stopped", "restarted", "retired")
                        .flatMap(transition -> Stream.of(false, true)
                                .filter(fresh -> !fresh || !"stopped".equals(transition))
                                .map(fresh -> Arguments.of(stage, transition, fresh))));
    }

    @ParameterizedTest(name = "{0}, {1}, fresh={2}")
    @MethodSource("liveCases")
    void lateLiveObservationCannotSupplyOrConfuseCurrentMetadata(
            String stage, String transition, boolean fresh) throws Exception {
        HttpRequestResponse oldExchange = exchange();
        Pause pause = pauseAt(oldExchange, stage);
        var token = RuntimeConfig.currentExportRunToken();
        CompletableFuture<Void> work = CompletableFuture.runAsync(() -> ExportRunContext.run(token,
                () -> RepeaterLiveMetadataTracker.observe(oldExchange, metadata("Old"), 1_000L)));
        try {
            pause.awaitEntry();
            transition(transition);
            HttpRequestResponse current = exchange();
            if (fresh) RepeaterLiveMetadataTracker.observe(current, metadata("New"), 1_001L);
            pause.release();
            work.get(10, TimeUnit.SECONDS);

            assertResolution(RepeaterLiveMetadataTracker.resolveRequestResolution(
                    current.request(), 1_002L), fresh);
            HttpRequestResponse clone = exchange();
            assertResolution(RepeaterLiveMetadataTracker.resolveRequestResolution(
                    clone.request(), 1_002L), fresh);
            assertResolution(RepeaterLiveMetadataTracker.resolveExchangeResolution(
                    clone.request(), clone.response(), 1_002L), fresh);
            Object indexes = Reflect.getStatic(RepeaterLiveMetadataTracker.class, "indexes");
            for (String index : List.of("byRequestIdentity", "byRequestHash", "byExchangeHash")) {
                assertThat(map(indexes, index)).hasSize(fresh ? 1 : 0);
            }
        } finally {
            pause.release();
            work.get(10, TimeUnit.SECONDS);
        }
    }

    static Stream<Arguments> historicCases() {
        return Stream.of("request_bytes", "persistent_copy")
                .flatMap(stage -> Stream.of("stopped", "restarted", "retired")
                        .flatMap(transition -> Stream.of(false, true)
                                .filter(fresh -> !fresh || !"stopped".equals(transition))
                                .map(fresh -> Arguments.of(stage, transition, fresh))));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void delayedResolutionCannotReturnRetiredMetadata(boolean exchangeResolution) throws Exception {
        HttpRequestResponse observed = exchange();
        RepeaterLiveMetadataTracker.observe(observed, metadata("Old"), 1_000L);
        HttpRequestResponse clone = exchange();
        HttpRequest request = clone.request();
        HttpResponse response = clone.response();
        Pause pause = pauseAt(clone, "request_bytes");
        var token = RuntimeConfig.currentExportRunToken();
        CompletableFuture<RepeaterLiveMetadataTracker.Resolution> work = CompletableFuture.supplyAsync(() ->
                ExportRunContext.call(token, () -> exchangeResolution
                        ? RepeaterLiveMetadataTracker.resolveExchangeResolution(request, response, 1_002L)
                        : RepeaterLiveMetadataTracker.resolveRequestResolution(request, 1_002L)));
        try {
            pause.awaitEntry();
            transition("restarted");
            HttpRequestResponse fresh = exchange();
            RepeaterLiveMetadataTracker.observe(fresh, metadata("New"), 1_001L);
            pause.release();
            assertResolution(work.get(10, TimeUnit.SECONDS), false);
            assertResolution(RepeaterLiveMetadataTracker.resolveRequestResolution(fresh.request(), 1_003L), true);
        } finally {
            pause.release();
            work.get(10, TimeUnit.SECONDS);
        }
    }

    @ParameterizedTest(name = "{0}, {1}, fresh={2}")
    @MethodSource("historicCases")
    void lateHistoricCaptureCannotRetainPayloadOrClaimANewRunsSlot(
            String stage, String transition, boolean fresh) throws Exception {
        RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
        HttpRequestResponse oldExchange = exchange();
        Pause pause = pauseAt(oldExchange, stage);
        var token = RuntimeConfig.currentExportRunToken();
        Object retired = Reflect.getStatic(RepeaterTabsIndexReporter.class, "runState");
        CompletableFuture<Boolean> work = CompletableFuture.supplyAsync(() -> ExportRunContext.call(token,
                () -> capture(oldExchange, "Old")));
        try {
            pause.awaitEntry();
            transition(transition);
            assertThat(map(retired, "captured")).isEmpty();
            assertThat(map(retired, "startupSlotFingerprints")).isEmpty();
            if (RuntimeConfig.isExportRunning()) RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            if (fresh) assertThat(capture(exchange(), "New")).isTrue();
            pause.release();
            assertThat(work.get(10, TimeUnit.SECONDS)).isFalse();
            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isEqualTo(fresh ? 1 : 0);

            Object state = Reflect.getStatic(RepeaterTabsIndexReporter.class, "runState");
            assertThat(map(state, "startupSlotFingerprints")).hasSize(fresh ? 1 : 0);
            assertThat(map(state, "duplicateSlotTraceCounts")).isEmpty();
            java.util.Set<?> traces = Reflect.get(state, "startupTraceLogged", java.util.Set.class);
            assertThat(traces).hasSize(fresh ? 1 : 0);
            if (RuntimeConfig.isExportRunning()) {
                if (!fresh) assertThat(capture(exchange(), "New")).isTrue();
                assertThat(capture(exchange(), "New")).isFalse();
                Map<?, ?> captures = Reflect.get(state, "captured", Map.class);
                assertThat(captures).hasSize(1);
                assertThat(Reflect.get(captures.values().iterator().next(), "repeaterTabName")).isEqualTo("New");
                RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
                RepeaterTabsIndexReporter.pushSnapshotNow();
                RepeaterTabsIndexReporter.pushSnapshotNow();
                assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
            } else {
                assertThat(TrafficExportQueue.getCurrentSize()).isZero();
            }
        } finally {
            pause.release();
            work.get(10, TimeUnit.SECONDS);
        }
    }

    private static boolean capture(HttpRequestResponse exchange, String tab) {
        Object state = Reflect.getStatic(RepeaterTabsIndexReporter.class, "runState");
        return Boolean.TRUE.equals(Reflect.callStatic(RepeaterTabsIndexReporter.class, "capture", state, exchange,
                "request_editor", new RepeaterTabsIndexReporter.RepeaterTabMetadata(tab, "Group", null, "slot")));
    }

    private static Map<?, ?> map(Object owner, String field) {
        return Reflect.get(owner, field, Map.class);
    }

    private static void assertResolution(RepeaterLiveMetadataTracker.Resolution resolution, boolean fresh) {
        assertThat(resolution.ambiguous()).isFalse();
        assertThat(resolution.metadata()).isEqualTo(fresh ? metadata("New") : RepeaterMetadataFields.Metadata.empty());
    }

    private static RepeaterMetadataFields.Metadata metadata(String tab) {
        return new RepeaterMetadataFields.Metadata(tab, "Group");
    }

    private static void transition(String transition) {
        if (!"retired".equals(transition)) RuntimeConfig.setExportRunning(false);
        clearRepeaterState();
        if ("restarted".equals(transition)) RuntimeConfig.setExportRunning(true);
    }

    private static void clearRepeaterState() {
        RepeaterTabsIndexReporter.clearRunState();
        RepeaterLiveMetadataTracker.clear();
    }

    private static Pause pauseAt(HttpRequestResponse exchange, String stage) {
        Pause pause = new Pause();
        HttpRequest request = exchange.request();
        HttpResponse response = exchange.response();
        ByteArray requestBytes = request.toByteArray();
        ByteArray responseBytes = response.toByteArray();
        switch (stage) {
            case "request" -> when(exchange.request()).thenAnswer(ignored -> { pause.enter(); return request; });
            case "request_bytes" -> when(request.toByteArray()).thenAnswer(ignored -> {
                pause.enter(); return requestBytes;
            });
            case "response" -> when(exchange.response()).thenAnswer(ignored -> { pause.enter(); return response; });
            case "response_bytes" -> when(response.toByteArray()).thenAnswer(ignored -> {
                pause.enter(); return responseBytes;
            });
            case "persistent_copy" -> when(exchange.copyToTempFile()).thenAnswer(ignored -> {
                pause.enter(); return exchange;
            });
            default -> throw new IllegalArgumentException(stage);
        }
        return pause;
    }

    private static HttpRequestResponse exchange() {
        HttpRequest request = mock(HttpRequest.class);
        ByteArray requestBytes = bytes("GET /run-isolation HTTP/1.1\r\nHost: example.test\r\n\r\n");
        when(request.toByteArray()).thenReturn(requestBytes);
        when(request.url()).thenReturn("https://example.test/run-isolation");
        when(request.method()).thenReturn("GET");
        when(request.path()).thenReturn("/run-isolation");
        when(request.pathWithoutQuery()).thenReturn("/run-isolation");
        when(request.httpVersion()).thenReturn("HTTP/1.1");
        when(request.headers()).thenReturn(List.of());
        when(request.parameters()).thenReturn(List.of());
        when(request.markers()).thenReturn(List.of());
        HttpResponse response = mock(HttpResponse.class);
        ByteArray responseBytes = bytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        when(response.toByteArray()).thenReturn(responseBytes);
        when(response.headers()).thenReturn(List.of());
        HttpService service = mock(HttpService.class);
        when(service.host()).thenReturn("example.test");
        when(service.port()).thenReturn(443);
        when(service.secure()).thenReturn(true);
        HttpRequestResponse exchange = mock(HttpRequestResponse.class);
        when(exchange.request()).thenReturn(request);
        when(exchange.response()).thenReturn(response);
        when(exchange.httpService()).thenReturn(service);
        when(exchange.copyToTempFile()).thenReturn(exchange);
        return exchange;
    }

    private static ByteArray bytes(String text) {
        ByteArray bytes = mock(ByteArray.class);
        when(bytes.getBytes()).thenReturn(text.getBytes(StandardCharsets.UTF_8));
        return bytes;
    }

    private static final class Pause {
        private final CountDownLatch entered = new CountDownLatch(1);
        private final CountDownLatch released = new CountDownLatch(1);

        private void enter() throws InterruptedException {
            entered.countDown();
            assertThat(released.await(10, TimeUnit.SECONDS)).isTrue();
        }

        private void awaitEntry() throws InterruptedException {
            assertThat(entered.await(10, TimeUnit.SECONDS)).isTrue();
        }

        private void release() {
            released.countDown();
        }
    }
}
