package ai.anomalousvectors.tools.burp.sinks;

import static ai.anomalousvectors.tools.burp.testutils.Reflect.callStatic;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.getStatic;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import static org.mockito.ArgumentMatchers.anyString;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.lang.reflect.Constructor;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.awt.FlowLayout;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Answers;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import ai.anomalousvectors.tools.burp.utils.IndexNaming;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotMemoryBudget;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;

class RepeaterTabsIndexReporterTest {

    private static Object captureState() {
        return getStatic(RepeaterTabsIndexReporter.class, "runState");
    }

    @Test
    void hiddenEditorProvidersKeepInitialAndNullBindingsUnmodified() throws Exception {
        boolean previousRunning = RuntimeConfig.isExportRunning();
        try {
            RuntimeConfig.setExportRunning(false);
            EditorCreationContext context = repeaterEditorContext();
            SwingUtilities.invokeAndWait(() -> {
                var requestEditor = RepeaterTabsIndexReporter.requestEditorProvider().provideHttpRequestEditor(context);
                var responseEditor = RepeaterTabsIndexReporter.responseEditorProvider().provideHttpResponseEditor(context);
                assertBoundEditorMessages(requestEditor, responseEditor, null);
                assertThat(requestEditor.isEnabledFor(null)).isFalse();
                assertThat(responseEditor.isEnabledFor(null)).isFalse();
                requestEditor.setRequestResponse(null);
                responseEditor.setRequestResponse(null);
                assertBoundEditorMessages(requestEditor, responseEditor, null);
            });
        } finally {
            RuntimeConfig.setExportRunning(previousRunning);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"stopped", "disabled", "startup"})
    void hiddenEditorProvidersPreserveMessagesAcrossAvailabilityChecksAndRebinding(String scenario)
            throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        try {
            TrafficExportQueueTestSupport.configureRunningTraffic(
                    List.of("disabled".equals(scenario) ? "scanner" : "repeater_tabs"));
            if ("stopped".equals(scenario)) RuntimeConfig.setExportRunning(false);
            boolean startup = "startup".equals(scenario);
            EditorCreationContext context = repeaterEditorContext();
            Object metadata = repeaterTabMetadata("Provider tab", "Provider group", "provider-slot");
            String firstRequest = "POST /provider?x=1&x=2 HTTP/1.1\r\nHost: example.test\r\n"
                    + "Content-Length: 10\r\n\r\n\0π中🙂";
            String firstResponse = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n\0π中🙂";
            String secondRequest = "GET /rebound HTTP/1.1\r\nHost: example.test\r\nX-Wire: second\r\n\r\n";
            String secondResponse = "HTTP/1.1 204 No Content\r\nX-Wire: second\r\n\r\n";
            List<HttpRequestResponse> exchanges = List.of(
                    repeaterRequestResponseWithResponse(firstRequest, firstResponse),
                    repeaterRequestResponseWithResponse(secondRequest, secondResponse));
            List<String> requests = List.of(firstRequest, secondRequest);
            List<String> responses = List.of(firstResponse, secondResponse);
            SwingUtilities.invokeAndWait(() -> {
                if (startup) {
                    RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
                    ai.anomalousvectors.tools.burp.testutils.Reflect.setStatic(
                            RepeaterTabsIndexReporter.class, "currentStartupSelectionMetadata", metadata);
                }
                var requestEditor = RepeaterTabsIndexReporter.requestEditorProvider().provideHttpRequestEditor(context);
                var responseEditor = RepeaterTabsIndexReporter.responseEditorProvider().provideHttpResponseEditor(context);
                HttpRequestResponse previous = null;
                for (int index = 0; index < exchanges.size(); index++) {
                    HttpRequestResponse exchange = exchanges.get(index);
                    assertThat(requestEditor.isEnabledFor(exchange)).isFalse();
                    assertThat(responseEditor.isEnabledFor(exchange)).isFalse();
                    assertBoundEditorMessages(requestEditor, responseEditor, previous);
                    requestEditor.setRequestResponse(exchange);
                    responseEditor.setRequestResponse(exchange);
                    assertBoundEditorMessages(requestEditor, responseEditor, exchange);
                    assertThat(requestEditor.getRequest().toByteArray().getBytes())
                            .containsExactly(requests.get(index).getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    assertThat(responseEditor.getResponse().toByteArray().getBytes())
                            .containsExactly(responses.get(index).getBytes(java.nio.charset.StandardCharsets.UTF_8));
                    assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isEqualTo(startup ? 1 : 0);
                    previous = exchange;
                }
                requestEditor.setRequestResponse(null);
                assertThat(requestEditor.getRequest()).isNull();
                assertThat(responseEditor.getResponse()).isSameAs(exchanges.getLast().response());
                responseEditor.setRequestResponse(null);
                assertBoundEditorMessages(requestEditor, responseEditor, null);
            });
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void hiddenEditorProvidersPreserveIndependentlyAbsentMessages(boolean requestAbsent) throws Exception {
        boolean previousRunning = RuntimeConfig.isExportRunning();
        try {
            RuntimeConfig.setExportRunning(false);
            HttpRequestResponse exchange = repeaterRequestResponseWithResponse(
                    "GET /partial HTTP/1.1\r\nHost: example.test\r\n\r\n", "HTTP/1.1 204 No Content\r\n\r\n");
            if (requestAbsent) when(exchange.request()).thenReturn(null);
            else when(exchange.response()).thenReturn(null);
            EditorCreationContext context = repeaterEditorContext();
            SwingUtilities.invokeAndWait(() -> {
                var requestEditor = RepeaterTabsIndexReporter.requestEditorProvider().provideHttpRequestEditor(context);
                var responseEditor = RepeaterTabsIndexReporter.responseEditorProvider().provideHttpResponseEditor(context);
                requestEditor.setRequestResponse(exchange);
                responseEditor.setRequestResponse(exchange);
                assertBoundEditorMessages(requestEditor, responseEditor, exchange);
                assertThat(requestEditor.isEnabledFor(exchange)).isFalse();
                assertThat(responseEditor.isEnabledFor(exchange)).isFalse();
                assertBoundEditorMessages(requestEditor, responseEditor, exchange);
            });
        } finally {
            RuntimeConfig.setExportRunning(previousRunning);
        }
    }

    /** Checks the real provider contracts on the EDT without replacing their capture callbacks. */
    private static void assertBoundEditorMessages(
            ExtensionProvidedHttpRequestEditor requestEditor,
            ExtensionProvidedHttpResponseEditor responseEditor,
            HttpRequestResponse expected) {
        assertThat(requestEditor.getRequest()).isSameAs(expected == null ? null : expected.request());
        assertThat(responseEditor.getResponse()).isSameAs(expected == null ? null : expected.response());
        for (ExtensionProvidedEditor editor : List.of(requestEditor, responseEditor)) {
            assertThat(editor.isModified()).isFalse();
            assertThat(editor.selectedData()).isNull();
            assertThat(editor.caption()).isNotBlank();
            assertThat(editor.uiComponent()).isInstanceOfSatisfying(JPanel.class,
                    panel -> assertThat(panel.getComponentCount()).isZero());
        }
    }

    @Test
    void disabledRepeaterSourcesNeverReadEditorPayload() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        try {
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("scanner", "extensions"));
            EditorCreationContext context = repeaterEditorContext();
            HttpRequestResponse exchange = mock(HttpRequestResponse.class);
            SwingUtilities.invokeAndWait(() -> RepeaterTabsIndexReporter.captureFromEditorContext(
                    context, exchange, "request_editor", null));
            org.mockito.Mockito.verifyNoInteractions(exchange);
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
        }
    }

    @Test
    void historicOnlyCaptureDoesNotHashForLiveMetadata() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        try {
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater_tabs"));
            HttpRequestResponse exchange = capturedStartupFixture();
            HttpRequest request = exchange.request();
            org.mockito.Mockito.verify(request, org.mockito.Mockito.times(1)).toByteArray();
            assertThat(RepeaterLiveMetadataTracker.resolveRequestResolution(request).metadata().isPresent()).isFalse();
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterLiveMetadataTracker.clear();
        }
    }

    @Test
    void liveMetadataAccessorFailureDoesNotEscapeEditorCallback() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        try {
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater"));
            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            Field selection = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
            selection.setAccessible(true);
            selection.set(null, repeaterTabMetadata("Tab", "Group", "slot-failure"));
            HttpRequestResponse exchange = mock(HttpRequestResponse.class);
            when(exchange.request()).thenThrow(new IllegalStateException("Unavailable"));
            EditorCreationContext context = repeaterEditorContext();
            SwingUtilities.invokeAndWait(() -> RepeaterTabsIndexReporter.captureFromEditorContext(
                    context, exchange, "request_editor", null));
            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isZero();
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterLiveMetadataTracker.clear();
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void uiPreparationWaitsOffEdtAndReleasesOwnershipOnDeliveryOrCancellation(boolean cancel) throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        RuntimeConfig.ExportRunToken token = null;
        var held = SnapshotMemoryBudget.shared().tryAcquire(Long.MAX_VALUE, () -> true);
        try {
            assertThat(held).isNotNull();
            TrafficExportQueue.setDrainDisabledForTests(true);
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater_tabs"));
            token = RuntimeConfig.currentExportRunToken();
            HttpRequestResponse exchange = capturedStartupFixture();
            HttpRequest request = exchange.request();
            ByteArray bytes = request.toByteArray();
            when(request.toByteArray()).thenAnswer(invocation -> {
                assertThat(SwingUtilities.isEventDispatchThread()).isFalse();
                return bytes;
            });
            SwingUtilities.invokeAndWait(() -> {
                RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
                for (int index = 0; index < 10; index++) RepeaterTabsIndexReporter.pushSnapshotNow();
            });
            assertThat(TrafficExportQueue.getCurrentSize()).isZero();
            SwingUtilities.invokeAndWait(() -> { });
            if (cancel) {
                RuntimeConfig.setExportRunning(false);
                StartupSnapshotCoordinator.cancelRun(token);
                RepeaterTabsIndexReporter.clearRunState();
            }
            held.close();
            assertThat(StartupSnapshotCoordinator.awaitIdle(token, 5_000L)).isTrue();
            assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(cancel ? 0 : 1);
            assertThat(ai.anomalousvectors.tools.burp.utils.ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
            if (cancel) {
                RuntimeConfig.setExportRunning(true);
                capturedStartupFixture();
                SwingUtilities.invokeAndWait(RepeaterTabsIndexReporter::pushSnapshotNow);
                assertThat(StartupSnapshotCoordinator.awaitIdle(RuntimeConfig.currentExportRunToken(), 5_000L)).isTrue();
                assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
            }
        } finally {
            if (held != null) held.close();
            RuntimeConfig.setExportRunning(false);
            StartupSnapshotCoordinator.resetForTests();
            TrafficExportQueue.setDrainDisabledForTests(false);
            TrafficExportQueue.stopWorker();
            TrafficExportQueue.clearPendingWork();
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
        }
    }

    private static HttpRequestResponse capturedStartupFixture() throws Exception {
        HttpRequestResponse exchange = capturedStartupFixture("slot-preparation");
        assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isEqualTo(1);
        return exchange;
    }

    private static HttpRequestResponse capturedStartupFixture(String slot) throws Exception {
        Field selection = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        selection.setAccessible(true);
        Object metadata = repeaterTabMetadata("Tab", "Group", slot);
        HttpRequestResponse exchange = repeaterRequestResponseWithResponse(
                "GET /tab HTTP/1.1\r\nHost: example.test\r\n\r\n",
                "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nx");
        EditorCreationContext context = repeaterEditorContext();
        SwingUtilities.invokeAndWait(() -> {
            // A pending cancelled-walk cleanup must finish before the next fixture binds its slot.
            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            try {
                selection.set(null, metadata);
            } catch (IllegalAccessException failure) {
                throw new IllegalStateException(failure);
            }
            RepeaterTabsIndexReporter.captureFromEditorContext(context, exchange, "request_editor", null);
        });
        return exchange;
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"accepted", "refused_once", "refused_twice", "uncertain"})
    void admissionRetriesOnlyDefiniteRefusalsAndReleasesCapturedPayloads(String scenario) throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        try (var queue = org.mockito.Mockito.mockStatic(TrafficExportQueue.class,
                org.mockito.Mockito.CALLS_REAL_METHODS)) {
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater_tabs"));
            capturedStartupFixture();
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            List<PreparedExportDocument> attempts = new ArrayList<>();
            queue.when(() -> TrafficExportQueue.offerPreparedForRun(
                    org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                    .thenAnswer(invocation -> {
                        assertThat(SwingUtilities.isEventDispatchThread()).isFalse();
                        attempts.add(invocation.getArgument(0));
                        if ("uncertain".equals(scenario)) throw new IllegalStateException("uncertain admission");
                        return "accepted".equals(scenario)
                                || ("refused_once".equals(scenario) && attempts.size() == 2);
                    });
            RepeaterTabsIndexReporter.pushSnapshotNow();
            assertThat(attempts).hasSize(scenario.startsWith("refused") ? 2 : 1);
            assertThat(attempts.stream().map(document -> document.operationId()).distinct()).hasSize(1);
            assertThat(attempts).allSatisfy(document ->
                    assertThat(document.trafficRouteKey()).isEqualTo(TrafficRouteBucket.fromToolType("REPEATER_TABS").key()));
            Map<?, ?> captures = getStaticMap("captured");
            Object payload = ai.anomalousvectors.tools.burp.testutils.Reflect.get(
                    captures.values().iterator().next(), "payload", Object.class);
            AtomicReference<?> exchange = ai.anomalousvectors.tools.burp.testutils.Reflect.get(
                    payload, "exchange", AtomicReference.class);
            assertThat(exchange.get()).isNull();
            int count = attempts.size();
            for (int repeat = 0; repeat < 5; repeat++) RepeaterTabsIndexReporter.pushSnapshotNow();
            assertThat(attempts).hasSize(count);
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previous);
        }
    }

    @Test
    void initialSetFinishesBeforeOneRetryPass() throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        try (var queue = org.mockito.Mockito.mockStatic(TrafficExportQueue.class,
                org.mockito.Mockito.CALLS_REAL_METHODS)) {
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater_tabs"));
            capturedStartupFixture("first");
            capturedStartupFixture("second");
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            List<String> attempts = new ArrayList<>();
            queue.when(() -> TrafficExportQueue.offerPreparedForRun(
                    org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                    .thenAnswer(invocation -> {
                        PreparedExportDocument document = invocation.getArgument(0);
                        attempts.add(document.operationId());
                        return attempts.size() > 2;
                    });
            RepeaterTabsIndexReporter.pushSnapshotNow();
            assertThat(attempts).hasSize(4);
            assertThat(attempts.subList(0, 2)).doesNotHaveDuplicates();
            assertThat(attempts.subList(2, 4)).containsExactlyElementsOf(attempts.subList(0, 2));
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previous);
        }
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(booleans = {false, true})
    void preparationFailureUsesOnePostPassRetryAndReleasesPayload(boolean recover) throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        try (var queue = org.mockito.Mockito.mockStatic(TrafficExportQueue.class,
                org.mockito.Mockito.CALLS_REAL_METHODS)) {
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater_tabs"));
            HttpRequestResponse exchange = capturedStartupFixture();
            HttpRequest original = exchange.request();
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            AtomicInteger reads = new AtomicInteger();
            // The estimate is best effort; only document acquisition counts as a failed attempt.
            when(exchange.request()).thenAnswer(invocation -> {
                reads.incrementAndGet();
                throw new IllegalStateException("synthetic preparation failure");
            });
            List<PreparedExportDocument> admitted = new ArrayList<>();
            queue.when(() -> TrafficExportQueue.offerPreparedForRun(
                    org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                    .thenAnswer(invocation -> { admitted.add(invocation.getArgument(0)); return true; });
            List<String> notices = new ArrayList<>();
            Logger.LogListener listener = (level, message) -> {
                if (message.contains("preparation_failed") && recover) {
                    org.mockito.Mockito.doReturn(original).when(exchange).request();
                }
                notices.add(message);
            };
            Logger.registerListener(listener);
            try {
                RepeaterTabsIndexReporter.pushSnapshotNow();
            } finally {
                Logger.unregisterListener(listener);
            }
            assertThat(admitted).hasSize(recover ? 1 : 0);
            Object payload = ai.anomalousvectors.tools.burp.testutils.Reflect.get(
                    getStaticMap("captured").values().iterator().next(), "payload", Object.class);
            assertThat(ai.anomalousvectors.tools.burp.testutils.Reflect.get(
                    payload, "attempts", AtomicInteger.class)).hasValue(2);
            assertThat(ai.anomalousvectors.tools.burp.testutils.Reflect.get(
                    payload, "exchange", AtomicReference.class).get()).isNull();
            int finalReads = reads.get();
            for (int i = 0; i < 5; i++) RepeaterTabsIndexReporter.pushSnapshotNow();
            assertThat(reads).hasValue(finalReads);
            assertThat(notices).anyMatch(message -> message.contains("preparation_failed"));
            if (!recover) {
                assertThat(notices).anyMatch(message -> message.contains("preparation_exhausted=1")
                        && message.contains("terminal payloads released"));
            }
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previous);
        }
    }

    private static Map<?, ?> getStaticMap(String field) {
        return ai.anomalousvectors.tools.burp.testutils.Reflect.get(captureState(), field, Map.class);
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {"normal", "coalesced", "cancelled", "elapsed"})
    void slicedPreparationRetriesAfterInitialSetAndHonorsCancellation(String scenario) throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        try {
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater_tabs"));
            capturedStartupFixture("first");
            capturedStartupFixture("second");
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            java.util.ArrayDeque<Runnable> slices = new java.util.ArrayDeque<>();
            List<String> attempts = new ArrayList<>();
            try (var coordinator = org.mockito.Mockito.mockStatic(StartupSnapshotCoordinator.class,
                    org.mockito.Mockito.CALLS_REAL_METHODS);
                    var queue = org.mockito.Mockito.mockStatic(TrafficExportQueue.class,
                            org.mockito.Mockito.CALLS_REAL_METHODS)) {
                coordinator.when(() -> StartupSnapshotCoordinator.nextSliceItemCount(
                        StartupSnapshotCoordinator.Lane.REPEATER_TABS))
                        .thenReturn("elapsed".equals(scenario) ? 50 : 1);
                if ("elapsed".equals(scenario)) {
                    var budget = mock(StartupSnapshotCoordinator.SliceBudget.class);
                    when(budget.allowsNext(org.mockito.ArgumentMatchers.anyInt()))
                            .thenAnswer(invocation -> invocation.<Integer>getArgument(0) == 0);
                    coordinator.when(StartupSnapshotCoordinator::startSlice).thenReturn(budget);
                }
                coordinator.when(() -> StartupSnapshotCoordinator.submit(
                        org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any(),
                        org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.any()))
                        .thenAnswer(invocation -> {
                            slices.add(invocation.getArgument(3));
                            return null;
                        });
                queue.when(() -> TrafficExportQueue.offerPreparedForRun(
                        org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.any()))
                        .thenAnswer(invocation -> {
                            PreparedExportDocument document = invocation.getArgument(0);
                            attempts.add(document.operationId());
                            if ("coalesced".equals(scenario) && attempts.size() == 1) {
                                callStatic(RepeaterTabsIndexReporter.class, "requestPreparation");
                            }
                            return attempts.size() > 2;
                        });
                callStatic(RepeaterTabsIndexReporter.class, "requestPreparation");
                int count = 0;
                while (!slices.isEmpty()) {
                    assertThat(++count).isLessThan(20);
                    slices.remove().run();
                    if ("cancelled".equals(scenario) && attempts.size() == 2) {
                        RuntimeConfig.setExportRunning(false);
                        RepeaterTabsIndexReporter.clearRunState();
                    }
                }
                assertThat(attempts).hasSize("cancelled".equals(scenario) ? 2 : 4);
                assertThat(attempts.subList(0, 2)).doesNotHaveDuplicates();
                if (!"cancelled".equals(scenario)) {
                    assertThat(attempts.subList(2, 4)).containsExactlyElementsOf(attempts.subList(0, 2));
                }
                assertThat(getStatic(RepeaterTabsIndexReporter.class, "preparationPass")).isNull();
            }
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previous);
        }
    }

    private static EditorCreationContext repeaterEditorContext() {
        EditorCreationContext context = mock(EditorCreationContext.class);
        ToolSource source = mock(ToolSource.class);
        when(source.toolType()).thenReturn(ToolType.REPEATER);
        when(context.toolSource()).thenReturn(source);
        return context;
    }

    @Test
    void manualCapturePersistsOnCallbackAndPreparesOffEdt() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        var held = SnapshotMemoryBudget.shared().tryAcquire(Long.MAX_VALUE, () -> true);
        try {
            assertThat(held).isNotNull();
            TrafficExportQueue.setDrainDisabledForTests(true);
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater_tabs"));
            HttpRequestResponse exchange = repeaterRequestResponseWithResponse(
                    "GET /manual HTTP/1.1\r\nHost: example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            when(exchange.copyToTempFile()).thenAnswer(invocation -> {
                assertThat(SwingUtilities.isEventDispatchThread()).isTrue();
                return exchange;
            });
            var event = mock(burp.api.montoya.ui.contextmenu.ContextMenuEvent.class);
            when(event.toolType()).thenReturn(ToolType.REPEATER);
            when(event.invocationType()).thenReturn(
                    burp.api.montoya.ui.contextmenu.InvocationType.MESSAGE_EDITOR_REQUEST);
            when(event.messageEditorRequestResponse()).thenReturn(java.util.Optional.empty());
            when(event.selectedRequestResponses()).thenReturn(List.of(exchange));
            SwingUtilities.invokeAndWait(() ->
                    assertThat(RepeaterTabsIndexReporter.captureCurrentRepeaterTab(event)).isTrue());
            assertThat(TrafficExportQueue.getCurrentSize()).isZero();
            held.close();
            assertThat(StartupSnapshotCoordinator.awaitIdle(RuntimeConfig.currentExportRunToken(), 5_000L)).isTrue();
            assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
            assertThat(ai.anomalousvectors.tools.burp.utils.ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
        } finally {
            if (held != null) held.close();
            RuntimeConfig.setExportRunning(false);
            StartupSnapshotCoordinator.resetForTests();
            TrafficExportQueue.setDrainDisabledForTests(false);
            TrafficExportQueue.stopWorker();
            TrafficExportQueue.clearPendingWork();
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
        }
    }

    @Test
    void metadataFailureDoesNotPreventIndependentHistoricCapture() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        try {
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater", "repeater_tabs"));
            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            Field selection = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
            selection.setAccessible(true);
            selection.set(null, repeaterTabMetadata("Tab", "Group", "slot-metadata-failure"));
            HttpRequestResponse exchange = repeaterRequestResponseWithResponse(
                    "GET /tab HTTP/1.1\r\nHost: example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            HttpResponse response = exchange.response();
            when(exchange.response()).thenThrow(new IllegalStateException("Unavailable")).thenReturn(response);
            EditorCreationContext context = repeaterEditorContext();
            SwingUtilities.invokeAndWait(() -> RepeaterTabsIndexReporter.captureFromEditorContext(
                    context, exchange, "request_editor", null));
            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isEqualTo(1);
        } finally {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterLiveMetadataTracker.clear();
        }
    }

    @BeforeEach
    void prepareReporterState() throws Exception {
        resetReporterStateAndDrainEdt();
    }

    @AfterEach
    void cleanReporterState() throws Exception {
        resetReporterStateAndDrainEdt();
    }

    private static void resetReporterStateAndDrainEdt() throws Exception {
        RepeaterTabsIndexReporter.clearSessionState();
        SwingUtilities.invokeAndWait(() -> { });
    }

    @Test
    void delayedTabBuild_cannotQueueOrSuppressSameTabInNextRun() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        CountDownLatch building = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CompletableFuture<Void> completion = null;
        try {
            TrafficExportQueue.setDrainDisabledForTests(true);
            TrafficExportQueueTestSupport.configureRunningTraffic(List.of("repeater_tabs"));
            HttpRequestResponse exchange = scopedRepeaterRequestResponse("https://example.test/tab");
            HttpRequest request = exchange.request();
            when(exchange.request()).thenAnswer(invocation -> {
                building.countDown();
                if (!release.await(10, TimeUnit.SECONDS)) {
                    throw new IllegalStateException("Timed out releasing the tab build");
                }
                return request;
            });
            Class<?> itemType = Class.forName(
                    "ai.anomalousvectors.tools.burp.sinks.RepeaterTabsIndexReporter$CapturedRepeaterItem");
            Constructor<?> constructor = itemType.getDeclaredConstructor(
                    String.class, String.class, HttpRequestResponse.class, long.class, String.class, String.class);
            constructor.setAccessible(true);
            Object item = constructor.newInstance("slot-1", "fingerprint", exchange, 1L, "Tab", null);
            Field capturedField = captureState().getClass().getDeclaredField("captured");
            capturedField.setAccessible(true);
            Object captured = capturedField.get(captureState());
            // Reflection keeps the private capture type out of the test's generic API.
            Method put = Map.class.getMethod("put", Object.class, Object.class);
            put.invoke(captured, "slot-1", item);
            Object second = constructor.newInstance("slot-2", "fingerprint-2",
                    scopedRepeaterRequestResponse("https://example.test/second"), 2L, "Second", null);
            put.invoke(captured, "slot-2", second);
            completion = CompletableFuture.runAsync(RepeaterTabsIndexReporter::pushSnapshotNow);
            assertThat(building.await(5, TimeUnit.SECONDS)).isTrue();
            RuntimeConfig.setExportRunning(false);
            RepeaterTabsIndexReporter.clearRunState();
            TrafficExportQueue.clearPendingWork();
            RuntimeConfig.setExportRunning(true);
            release.countDown();
            completion.get(5, TimeUnit.SECONDS);
            assertThat(TrafficExportQueue.getCurrentSize()).isZero();
            Set<?> queued = ai.anomalousvectors.tools.burp.testutils.Reflect.get(captureState(), "queued", Set.class);
            assertThat(queued).isEmpty();

            AtomicReference<?> retiredPayload = ai.anomalousvectors.tools.burp.testutils.Reflect.get(
                    ai.anomalousvectors.tools.burp.testutils.Reflect.get(item, "payload", Object.class),
                    "exchange", AtomicReference.class);
            assertThat(retiredPayload.get()).isNull();
            Object freshItem = constructor.newInstance("slot-1", "fingerprint",
                    scopedRepeaterRequestResponse("https://example.test/tab"), 3L, "Tab", null);
            put.invoke(capturedField.get(captureState()), "slot-1", freshItem);
            callStatic(RepeaterTabsIndexReporter.class, "queueForCurrentRun", captureState(), freshItem);
            assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
        } finally {
            release.countDown();
            if (completion != null) completion.get(5, TimeUnit.SECONDS);
            RuntimeConfig.setExportRunning(false);
            TrafficExportQueue.setDrainDisabledForTests(false);
            TrafficExportQueue.stopWorker();
            TrafficExportQueue.clearPendingWork();
            RepeaterTabsIndexReporter.clearRunState();
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
        }
    }

    @Test
    void buildDocument_returnsNull_whenBurpScopeRejectsRepeaterTab() {
        ConfigState.State previousState = RuntimeConfig.getState();
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_BURP,
                    java.util.List.of(),
                    null,
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    null));
            MontoyaApi api = mock(MontoyaApi.class, Answers.RETURNS_DEEP_STUBS);
            when(api.scope().isInScope(anyString())).thenReturn(false);
            MontoyaApiProvider.set(api);

            Object doc = callStatic(
                    RepeaterTabsIndexReporter.class,
                    "buildDocument",
                    scopedRepeaterRequestResponse("https://out.example/smoke"),
                    "Out Tab",
                    null);

            assertThat(doc).isNull();
        } finally {
            RuntimeConfig.updateState(previousState);
            MontoyaApiProvider.set(null);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void buildDocument_returnsNull_whenCustomScopeRejectsRepeaterTab() {
        ConfigState.State previousState = RuntimeConfig.getState();
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_CUSTOM,
                    java.util.List.of(new ConfigState.ScopeEntry("in.example", ConfigState.Kind.STRING)),
                    null,
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    null));
            MontoyaApi api = mock(MontoyaApi.class, Answers.RETURNS_DEEP_STUBS);
            when(api.scope().isInScope(anyString())).thenReturn(true);
            MontoyaApiProvider.set(api);

            Object doc = callStatic(
                    RepeaterTabsIndexReporter.class,
                    "buildDocument",
                    scopedRepeaterRequestResponse("https://out.example/smoke"),
                    "Out Tab",
                    null);

            assertThat(doc).isNull();
        } finally {
            RuntimeConfig.updateState(previousState);
            MontoyaApiProvider.set(null);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void buildDocument_returnsDocument_whenCustomScopeAcceptsRepeaterTab() {
        ConfigState.State previousState = RuntimeConfig.getState();
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_CUSTOM,
                    java.util.List.of(new ConfigState.ScopeEntry("in.example", ConfigState.Kind.STRING)),
                    null,
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    null));
            MontoyaApi api = mock(MontoyaApi.class, Answers.RETURNS_DEEP_STUBS);
            when(api.scope().isInScope(anyString())).thenReturn(false);
            MontoyaApiProvider.set(api);

            Object doc = callStatic(
                    RepeaterTabsIndexReporter.class,
                    "buildDocument",
                    scopedRepeaterRequestResponse("https://in.example/smoke"),
                    "In Tab",
                    null);

            assertThat(doc).isInstanceOf(Map.class);
        } finally {
            RuntimeConfig.updateState(previousState);
            MontoyaApiProvider.set(null);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_queuesOncePerCaptureKey_evenWhenPushSnapshotNowRuns() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(
                            false,
                            "",
                            false,
                            false,
                            false,
                            0,
                            false,
                            0,
                            true,
                            "https://opensearch.url:9200",
                            "",
                            "",
                            "insecure",
                            null),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);
            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            startupSelectionField.set(null, repeaterTabMetadata("GetGateway", "Concurrent", "startup-slot-7"));

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            HttpRequestResponse requestResponse = repeaterRequestResponseWithResponse(
                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");

            TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
                SwingUtilities.invokeAndWait(() ->
                        RepeaterTabsIndexReporter.captureFromEditorContext(
                                context, requestResponse, "request_editor", null));
                assertThat(TrafficExportQueue.getCurrentSize()).isZero();

                RepeaterTabsIndexReporter.pushSnapshotNow();
                assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);

                SwingUtilities.invokeAndWait(() ->
                        RepeaterTabsIndexReporter.captureFromEditorContext(
                                context, requestResponse, "response_editor", null));
                assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);

                RepeaterTabsIndexReporter.pushSnapshotNow();
                assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
            });
        } finally {
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_ignoresCompleteBindingsWhileExporterStopped() {
        boolean previousRunning = RuntimeConfig.isExportRunning();
        try {
            RuntimeConfig.setExportRunning(false);
            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            HttpRequestResponse requestResponse = repeaterRequestResponseWithResponse(
                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");

            RepeaterTabsIndexReporter.captureFromEditorContext(context, requestResponse, "request_editor", null);

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isZero();
        } finally {
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_ignoresPartialBindings_withoutResponse() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);
            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            startupSelectionField.set(null, repeaterTabMetadata("Partial", null, "startup-slot-partial"));

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            SwingUtilities.invokeAndWait(() -> RepeaterTabsIndexReporter.captureFromEditorContext(
                    context,
                    repeaterRequestResponse("GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n"),
                    "request_editor",
                    null));

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isZero();
            assertThat(ai.anomalousvectors.tools.burp.testutils.Reflect.get(captureState(), "startupObservedSlots"))
                    .isEqualTo(java.util.Set.of("startup-slot-partial"));
            RepeaterTabsIndexReporter.clearRunState();
            assertThat(ai.anomalousvectors.tools.burp.testutils.Reflect.get(captureState(), "startupObservedSlots"))
                    .isEqualTo(java.util.Set.of());
        } finally {
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_ignoresNonRepeaterEditors() {
        try {
            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.PROXY);

            RepeaterTabsIndexReporter.captureFromEditorContext(
                    context,
                    repeaterRequestResponseWithResponse(
                            "GET /proxy HTTP/1.1\r\nHost: example.test\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
                    "request_editor",
                    null);

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isZero();
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void markStartupSlotForCurrentRun_allowsOnlyFirstCapture_forSameTabSlot() {
        try {
            assertThat(RepeaterTabsIndexReporter.markStartupSlotForCurrentRun("Group Alpha|3", "fp-1")).isTrue();
            assertThat(RepeaterTabsIndexReporter.markStartupSlotForCurrentRun("Group Alpha|3", "fp-1")).isFalse();
            assertThat(RepeaterTabsIndexReporter.markStartupSlotForCurrentRun("Group Alpha|3", "fp-2")).isFalse();

            RepeaterTabsIndexReporter.clearRunState();

            assertThat(RepeaterTabsIndexReporter.markStartupSlotForCurrentRun("Group Alpha|3", "fp-2")).isTrue();
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void clearRunState_discardsCapturedRepeaterSnapshots() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);
            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            startupSelectionField.set(null, repeaterTabMetadata("Run Tab", null, "startup-slot-run"));

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);
            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            repeaterRequestResponseWithResponse(
                                    "GET /run HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
                            "request_editor",
                            null));
            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isEqualTo(1);

            RepeaterTabsIndexReporter.clearRunState();

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isZero();
        } finally {
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_ignoresLiveRunRebinds_afterStartupCaptureWindowCloses() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            SwingUtilities.invokeAndWait(() -> {
                try {
                    startupSelectionField.set(null, repeaterTabMetadata("HistoricTab", null, "startup-slot-live-window"));
                } catch (Exception e) {
                    throw new RuntimeException(e);
                }
                RepeaterTabsIndexReporter.captureFromEditorContext(
                        context,
                        repeaterRequestResponseWithResponse(
                                "GET /historic HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
                        "request_editor",
                        null);
            });
            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isEqualTo(1);

            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            RepeaterTabsIndexReporter.captureFromEditorContext(
                    context,
                    repeaterRequestResponseWithResponse(
                            "GET /after-window HTTP/1.1\r\nHost: example.test\r\n\r\n",
                            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
                    "request_editor",
                    null);
            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isEqualTo(1);
        } finally {
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void startupSlotKey_usesSlotIdentityWhenPresent() throws Exception {
        try {
            RepeaterTabsIndexReporter.RepeaterTabMetadata metadata =
                    (RepeaterTabsIndexReporter.RepeaterTabMetadata) repeaterTabMetadata(
                    "myRepeaterGroupTwoTabOne",
                    "myRepeaterGroupTwo",
                    "startup-slot-5");

            assertThat(RepeaterTabsCapturePolicy.startupSlotKey(metadata)).isEqualTo("startup-slot-5");
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void isAuxiliaryRepeaterTabLabel_recognizesMessageViews_notRequestTabNames() {
        assertThat(RepeaterTabMetadataHeuristics.isAuxiliaryRepeaterTabLabel("Explanations")).isTrue();
        assertThat(RepeaterTabMetadataHeuristics.isAuxiliaryRepeaterTabLabel("Raw")).isTrue();
        assertThat(RepeaterTabMetadataHeuristics.isAuxiliaryRepeaterTabLabel("GetGateway")).isFalse();
        assertThat(RepeaterTabMetadataHeuristics.isAuxiliaryRepeaterTabLabel(null)).isFalse();
    }

    @Test
    void capturePolicy_decide_ignoresAuxiliaryRightRailTabNamesDuringStartup() throws Exception {
        try {
            RepeaterTabsIndexReporter.RepeaterTabMetadata metadata =
                    (RepeaterTabsIndexReporter.RepeaterTabMetadata) repeaterTabMetadata(
                            "Explanations",
                            "Concurrent",
                            "startup-slot-rail");

            RepeaterTabsCapturePolicy.CaptureDecision decision =
                    RepeaterTabsCapturePolicy.decide("fp-1", metadata, true);

            assertThat(decision.ignoreAuxiliaryTabNameBinding()).isTrue();
            assertThat(decision.captureKey()).isEqualTo("slot:startup-slot-rail");
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void capturePolicy_decide_ignoresAuxiliaryTabNameOutsideStartupWindow() throws Exception {
        try {
            RepeaterTabsIndexReporter.RepeaterTabMetadata metadata =
                    (RepeaterTabsIndexReporter.RepeaterTabMetadata) repeaterTabMetadata(
                            "Notes",
                            "Concurrent",
                            null);

            RepeaterTabsCapturePolicy.CaptureDecision decision =
                    RepeaterTabsCapturePolicy.decide("fp-notes", metadata, false);

            assertThat(decision.ignoreAuxiliaryTabNameBinding()).isTrue();
            assertThat(decision.captureKey()).isEqualTo("fp-notes");
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_skipsAuxiliaryRightRailTabNameDuringStartup() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);
            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            startupSelectionField.set(null, repeaterTabMetadata("Explanations", "Concurrent", "startup-slot-rail"));
            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            repeaterRequestResponseWithResponse(
                                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
                            "request_editor",
                            null));

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isZero();
        } finally {
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_skipsAuxiliaryRightRailTabNameAfterStartupWindowClosed() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);
            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            startupSelectionField.set(null, repeaterTabMetadata("Inspector", "Concurrent", "slot-rail-live"));
            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            repeaterRequestResponseWithResponse(
                                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
                            "request_editor",
                            null));

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isZero();
        } finally {
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_keepsLatestCompleteBinding_forSameStartupSlot() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        Field capturedField = captureState().getClass().getDeclaredField("captured");
        capturedField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);
            startupSelectionField.set(null, repeaterTabMetadata(
                    "myRepeaterGroupTwoTabOne",
                    "myRepeaterGroupTwo",
                    "startup-slot-5"));

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            HttpRequestResponse firstBinding = repeaterRequestResponseWithResponse(
                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA");
            HttpRequestResponse reboundBinding = repeaterRequestResponseWithResponse(
                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nB");

            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            SwingUtilities.invokeAndWait(() -> {
                RepeaterTabsIndexReporter.captureFromEditorContext(context, firstBinding, "request_editor", null);
                RepeaterTabsIndexReporter.captureFromEditorContext(context, reboundBinding, "request_editor", null);
            });

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isEqualTo(1);
            Object capturedItem = ((Map<?, ?>) capturedField.get(captureState())).values().iterator().next();
            Field fingerprintField = capturedItem.getClass().getDeclaredField("fingerprint");
            fingerprintField.setAccessible(true);
            assertThat(fingerprintField.get(capturedItem))
                    .isEqualTo(callStatic(RepeaterTabsIndexReporter.class, "fingerprintFor", reboundBinding))
                    .isNotEqualTo(callStatic(RepeaterTabsIndexReporter.class, "fingerprintFor", firstBinding));
        } finally {
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_keepsIdenticalFingerprints_forDifferentStartupSlots() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        Field capturedField = captureState().getClass().getDeclaredField("captured");
        capturedField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            HttpRequestResponse firstTabBinding = repeaterRequestResponseWithResponse(
                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA");
            HttpRequestResponse secondTabBinding = repeaterRequestResponseWithResponse(
                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA");

            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            startupSelectionField.set(null, repeaterTabMetadata("GetGateway", "Concurrent", "startup-slot-7"));
            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            firstTabBinding,
                            "request_editor",
                            null));

            startupSelectionField.set(null, repeaterTabMetadata("385", "Concurrent", "startup-slot-8"));
            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            secondTabBinding,
                            "request_editor",
                            null));

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isEqualTo(2);
            assertThat(((java.util.Map<?, ?>) capturedField.get(captureState())).keySet().stream()
                    .map(String::valueOf)
                    .toList())
                    .containsExactlyInAnyOrder("slot:startup-slot-7", "slot:startup-slot-8");
        } finally {
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_ignoresStartupBindings_withoutLogicalTabIdentity() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            startupSelectionField.set(null, repeaterTabMetadata(null, null, null));
            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            repeaterRequestResponseWithResponse(
                                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"),
                            "response_editor",
                            null));

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isZero();
        } finally {
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_ignoresStartupBindings_withReadableMetadataButNoApprovedSlot() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            startupSelectionField.set(null, repeaterTabMetadata("ReadableTab", null, null));
            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            repeaterRequestResponseWithResponse(
                                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"),
                            "request_editor",
                            null));

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isZero();
        } finally {
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void describeStartupMetadataSummary_keepsPerTabDetailAtTrace_only() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Method recordMethod = RepeaterTabsIndexReporter.class.getDeclaredMethod(
                "recordStartupMetadataObservation",
                captureState().getClass(),
                String.class,
                String.class,
                String.class,
                Class.forName("ai.anomalousvectors.tools.burp.sinks.RepeaterTabsIndexReporter$RepeaterTabMetadata"));
        recordMethod.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);

            List<String> seen = new ArrayList<>();
            Logger.LogListener listener = (level, message) -> seen.add(level + ":" + message);
            Logger.registerListener(listener);

            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            recordMethod.invoke(
                    null,
                    captureState(),
                    "request_editor",
                    "slot:slot-1",
                    "fp-1",
                    repeaterTabMetadata("GetUserToken", null, "slot-1"));
            recordMethod.invoke(
                    null,
                    captureState(),
                    "response_editor",
                    "fp-2",
                    "fp-2",
                    repeaterTabMetadata("SensitiveContentInUrl", "Findings", "slot-2"));
            SwingUtilities.invokeAndWait(() -> { });

            assertThat(seen).hasSize(2);
            assertThat(seen).allMatch(entry -> entry.startsWith("TRACE:[RepeaterTabs] Startup metadata via "));
            assertThat(seen.getFirst())
                    .contains("startupSession=g")
                    .contains("metadataSource=startup_slot")
                    .contains("captureKey=slot:slot-1")
                    .contains("tab=GetUserToken")
                    .contains("group=<null>");
            assertThat(seen.get(1))
                    .contains("startupSession=g")
                    .contains("metadataSource=startup_fingerprint")
                    .contains("captureKey=fp-2")
                    .contains("tab=SensitiveContentInUrl")
                    .contains("group=Findings");
            assertThat(RepeaterTabsIndexReporter.describeStartupMetadataSummary())
                    .contains("observations=2")
                    .contains("logicalSlotObservations=2")
                    .contains("groupedLogicalSlotObservations=1")
                    .contains("standaloneLogicalSlotObservations=1")
                    .contains("uniqueLogicalSlots=2")
                    .contains("uniqueLogicalTabGroupPairs=2")
                    .contains("groups=[Findings=1]")
                    .contains("noIdentityObservationsSkipped=0")
                    .contains("alreadyCapturedSlotObservations=0")
                    .contains("metadataUpgrades=0")
                    .contains("request_editor=1")
                    .contains("response_editor=1")
                    .doesNotContain("GetUserToken")
                    .doesNotContain("SensitiveContentInUrl");

            RepeaterTabsIndexReporter.clearRunState();

            assertThat(RepeaterTabsIndexReporter.describeStartupMetadataSummary()).isEqualTo("none");
        } finally {
            Logger.resetState();
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void startupMetadataSummary_reportsIgnoredDuplicateAndUpgradeCounters_withoutPerTabLeakage() {
        RepeaterTabsStartupMetadataSummary summary = new RepeaterTabsStartupMetadataSummary();
        RepeaterTabsIndexReporter.RepeaterTabMetadata standalone =
                new RepeaterTabsIndexReporter.RepeaterTabMetadata("GetUserToken", null, "root", "slot-1");
        RepeaterTabsIndexReporter.RepeaterTabMetadata grouped =
                new RepeaterTabsIndexReporter.RepeaterTabMetadata("SensitiveContentInUrl", "Findings", "root", "slot-2");
        RepeaterTabsIndexReporter.RepeaterTabMetadata noLogicalSlot =
                new RepeaterTabsIndexReporter.RepeaterTabMetadata(null, null, "root", null);

        summary.recordObservation("request_editor", standalone);
        summary.recordObservation("response_editor", grouped);
        summary.recordObservation("response_editor", noLogicalSlot);
        summary.recordIgnoredAnonymousBinding("response_editor");
        summary.recordDuplicateSlotSuppression("request_editor", "slot-1");
        summary.recordMetadataUpgrade("response_editor");

        assertThat(summary.describe())
                .contains("observations=3")
                .contains("logicalSlotObservations=2")
                .contains("groupedLogicalSlotObservations=1")
                .contains("standaloneLogicalSlotObservations=1")
                .contains("uniqueLogicalSlots=2")
                .contains("uniqueLogicalTabGroupPairs=2")
                .contains("groups=[Findings=1]")
                .contains("noIdentityObservationsSkipped=1")
                .contains("alreadyCapturedSlotObservations=1")
                .contains("metadataUpgrades=1")
                .contains("capturePaths=[request_editor=1, response_editor=2]")
                .contains("noIdentityPaths=[response_editor=1]")
                .contains("alreadyCapturedSlotPaths=[request_editor=1]")
                .contains("alreadyCapturedSlotHighlights=[slot-1|request_editor=1]")
                .contains("upgradedPaths=[response_editor=1]")
                .doesNotContain("GetUserToken")
                .doesNotContain("SensitiveContentInUrl");
    }

    @Test
    void captureFromEditorContext_coalescesDuplicateStartupSlotTraceAfterThreshold() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            List<String> seen = new ArrayList<>();
            Logger.LogListener listener = (level, message) -> seen.add(level + ":" + message);
            Logger.registerListener(listener);

            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();
            startupSelectionField.set(null, repeaterTabMetadata("GetUserToken", null, "slot-1"));

            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            repeaterRequestResponseWithResponse(
                                    "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"),
                            "request_editor",
                            null));
            for (int i = 0; i < 5; i++) {
                SwingUtilities.invokeAndWait(() ->
                        RepeaterTabsIndexReporter.captureFromEditorContext(
                                context,
                                repeaterRequestResponseWithResponse(
                                        "GET /repeat HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"),
                                "request_editor",
                                null));
            }

            List<String> duplicateLogs = seen.stream()
                    .filter(entry -> entry.contains(
                            "Skipped additional startup editor observation for logical slot already captured"))
                    .toList();
            List<String> coalescedLogs = seen.stream()
                    .filter(entry -> entry.contains(
                            "will be summarized instead of logged individually"))
                    .toList();

            assertThat(duplicateLogs).hasSize(3);
            assertThat(coalescedLogs).hasSize(1);
            assertThat(RepeaterTabsIndexReporter.describeStartupMetadataSummary())
                    .contains("alreadyCapturedSlotObservations=5")
                    .contains("alreadyCapturedSlotHighlights=[slot-1|request_editor=5]");
        } finally {
            Logger.resetState();
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void captureFromEditorContext_mixedStartupBindings_doNotLeaveAnonymousCapturedEntries() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previousRunning = RuntimeConfig.isExportRunning();
        Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
        startupSelectionField.setAccessible(true);
        Field capturedField = captureState().getClass().getDeclaredField("captured");
        capturedField.setAccessible(true);
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    new ConfigState.Sinks(false, null, false, null, null, null, false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("repeater_tabs"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                    ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    null));
            RuntimeConfig.setExportRunning(true);

            EditorCreationContext context = mock(EditorCreationContext.class);
            ToolSource toolSource = mock(ToolSource.class);
            when(context.toolSource()).thenReturn(toolSource);
            when(toolSource.toolType()).thenReturn(ToolType.REPEATER);

            RepeaterTabsIndexReporter.openCaptureWindowForCurrentRun();

            startupSelectionField.set(null, repeaterTabMetadata("GetBearerToken", null, "slot-1"));
            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            repeaterRequestResponseWithResponse(
                                    "GET /first HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA"),
                            "request_editor",
                            null));

            startupSelectionField.set(null, repeaterTabMetadata(null, null, null));
            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            repeaterRequestResponseWithResponse(
                                    "GET /anonymous HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nB"),
                            "response_editor",
                            null));

            startupSelectionField.set(null, repeaterTabMetadata("GetUserToken", null, "slot-2"));
            SwingUtilities.invokeAndWait(() ->
                    RepeaterTabsIndexReporter.captureFromEditorContext(
                            context,
                            repeaterRequestResponseWithResponse(
                                    "GET /second HTTP/1.1\r\nHost: example.test\r\n\r\n",
                                    "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nC"),
                            "request_editor",
                            null));

            Field tabNameField = Class.forName(
                    "ai.anomalousvectors.tools.burp.sinks.RepeaterTabsIndexReporter$CapturedRepeaterItem")
                    .getDeclaredField("repeaterTabName");
            tabNameField.setAccessible(true);
            Field groupNameField = Class.forName(
                    "ai.anomalousvectors.tools.burp.sinks.RepeaterTabsIndexReporter$CapturedRepeaterItem")
                    .getDeclaredField("repeaterGroupName");
            groupNameField.setAccessible(true);

            assertThat(RepeaterTabsIndexReporter.capturedItemCount()).isEqualTo(2);
            assertThat(((Map<?, ?>) capturedField.get(captureState())).values().stream()
                    .map(item -> {
                        try {
                            return String.valueOf(tabNameField.get(item)) + "|" + String.valueOf(groupNameField.get(item));
                        } catch (IllegalAccessException e) {
                            throw new RuntimeException(e);
                        }
                    })
                    .toList())
                    .containsExactlyInAnyOrder("GetBearerToken|null", "GetUserToken|null");
        } finally {
            RepeaterTabsIndexReporter.closeCaptureWindowForCurrentRun();
            startupSelectionField.set(null, null);
            RuntimeConfig.updateState(previousState);
            RuntimeConfig.setExportRunning(previousRunning);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void buildDocument_includesRepeaterTabAndGroupNames_whenProvided() {
        ConfigState.State previousState = RuntimeConfig.getState();
        try {
            RuntimeConfig.updateState(unrestrictedRepeaterDocumentState());
            Map<String, Object> document = objectMap(callStatic(
                    RepeaterTabsIndexReporter.class,
                    "buildDocument",
                    repeaterRequestResponse("GET /grouped HTTP/1.1\r\nHost: example.test\r\n\r\n"),
                    "2",
                    "Group Alpha"));

            assertThat(burpRepeater(document)).containsEntry("tab_name", "2");
            assertThat(burpRepeater(document)).containsEntry("tab_group", "Group Alpha");
        } finally {
            RuntimeConfig.updateState(previousState);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void buildDocument_sameHttpDifferentTabNames_produceDistinctPreparedDocuments() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        try {
            RuntimeConfig.updateState(unrestrictedRepeaterDocumentState());
            HttpRequestResponse sharedHttp = repeaterRequestResponseWithResponse(
                    "GET /shared HTTP/1.1\r\nHost: example.test\r\n\r\n",
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            Map<String, Object> tab385 = objectMap(callStatic(
                    RepeaterTabsIndexReporter.class,
                    "buildDocument",
                    sharedHttp,
                    "385",
                    "Group A"));
            Map<String, Object> tab391 = objectMap(callStatic(
                    RepeaterTabsIndexReporter.class,
                    "buildDocument",
                    sharedHttp,
                    "391",
                    "Group A"));

            String indexName = IndexNaming.indexNameForShortName("traffic");
            PreparedExportDocument prepared385 = ExportDocumentIdentity.prepare(indexName, "traffic", tab385);
            PreparedExportDocument prepared391 = ExportDocumentIdentity.prepare(indexName, "traffic", tab391);

            assertThat(prepared385.document()).isNotSameAs(prepared391.document());
            assertThat(metaString(tab385, "schema_version")).isEqualTo("1");
            assertThat(metaString(tab391, "schema_version")).isEqualTo("1");
            assertThat(objectMap(tab385.get("meta")).containsKey("export_id")).isFalse();
            assertThat(objectMap(tab391.get("meta")).containsKey("identity_key")).isFalse();
        } finally {
            RuntimeConfig.updateState(previousState);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void buildDocument_survivesMalformedRequestAccessors_byFallingBackToRawRequestLine() {
        ConfigState.State previousState = RuntimeConfig.getState();
        try {
            RuntimeConfig.updateState(unrestrictedRepeaterDocumentState());
            HttpRequest request = mock(HttpRequest.class);
            HttpResponse response = mock(HttpResponse.class);
            HttpService service = mock(HttpService.class);
            HttpRequestResponse requestResponse = mock(HttpRequestResponse.class);
            ByteArray requestBytes = mock(ByteArray.class);
            ByteArray responseBytes = mock(ByteArray.class);

            when(requestResponse.request()).thenReturn(request);
            when(requestResponse.response()).thenReturn(response);
            when(requestResponse.httpService()).thenReturn(service);
            when(service.host()).thenReturn("example.test");
            when(service.port()).thenReturn(443);
            when(service.secure()).thenReturn(true);

            when(request.url()).thenThrow(new IllegalArgumentException("URL is invalid."));
            when(request.method()).thenThrow(new IllegalArgumentException("URL is invalid."));
            when(request.path()).thenThrow(new IllegalArgumentException("URL is invalid."));
            when(request.pathWithoutQuery()).thenThrow(new IllegalArgumentException("URL is invalid."));
            when(request.query()).thenThrow(new IllegalArgumentException("URL is invalid."));
            when(request.fileExtension()).thenThrow(new IllegalArgumentException("URL is invalid."));
            when(request.httpVersion()).thenThrow(new IllegalArgumentException("URL is invalid."));
            when(request.headers()).thenReturn(java.util.List.of());
            when(request.parameters()).thenReturn(java.util.List.of());
            when(request.body()).thenReturn(null);
            when(request.bodyOffset()).thenReturn(0);
            when(request.markers()).thenReturn(java.util.List.of());
            when(request.contentType()).thenReturn(null);
            when(requestBytes.getBytes()).thenReturn(
                    "POST /fallback/path?q=1 HTTP/2\r\nHost: example.test\r\n\r\n".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            when(request.toByteArray()).thenReturn(requestBytes);
            when(requestResponse.annotations()).thenReturn(null);

            when(response.statusCode()).thenReturn((short) 200);
            when(response.reasonPhrase()).thenReturn("OK");
            when(response.httpVersion()).thenReturn("HTTP/1.1");
            when(response.headers()).thenReturn(java.util.List.of());
            when(response.cookies()).thenReturn(java.util.List.of());
            when(response.mimeType()).thenReturn(null);
            when(response.body()).thenReturn(null);
            when(response.bodyOffset()).thenReturn(0);
            when(response.markers()).thenReturn(java.util.List.of());
            when(responseBytes.getBytes()).thenReturn("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                    .getBytes(java.nio.charset.StandardCharsets.UTF_8));
            when(response.toByteArray()).thenReturn(responseBytes);

            Map<String, Object> document = objectMap(callStatic(
                    RepeaterTabsIndexReporter.class,
                    "buildDocument",
                    requestResponse,
                    "FallbackTab",
                    null));

            assertThat(burpRepeater(document)).containsEntry("tab_name", "FallbackTab");

            Map<String, Object> requestDoc = objectMap(document.get("request"));
            assertThat(objectMap(requestDoc.get("url")).get("raw"))
                    .isEqualTo("https://example.test/fallback/path?q=1");
            assertThat(requestDoc.get("method")).isEqualTo("POST");
            Map<String, Object> path = objectMap(requestDoc.get("path"));
            assertThat(path.get("with_query")).isEqualTo("/fallback/path?q=1");
            assertThat(path.get("without_query")).isEqualTo("/fallback/path");
            assertThat(path.get("query")).isEqualTo("q=1");
            Map<String, Object> protocol = objectMap(requestDoc.get("protocol"));
            assertThat(protocol.get("http_version")).isEqualTo("HTTP/2");
        } finally {
            RuntimeConfig.updateState(previousState);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    /** Builds an explicit all-scope fixture for document tests that do not exercise filtering. */
    private static ConfigState.State unrestrictedRepeaterDocumentState() {
        return new ConfigState.State(
                List.of(ConfigKeys.SRC_TRAFFIC),
                ConfigKeys.SCOPE_ALL,
                List.of(),
                null,
                ConfigState.DEFAULT_SETTINGS_SUB,
                List.of("repeater_tabs"),
                ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                null);
    }

    @Test
    void currentRepeaterTabMetadata_prefersAnchorOverStaleStartupSelection() throws Exception {
        try {
            Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
            startupSelectionField.setAccessible(true);
            startupSelectionField.set(null, repeaterTabMetadata("383", "myOtherRepeaterGroup", "slot-383"));

            JTabbedPane pane = new JTabbedPane();
            JPanel tabTwo = new JPanel();
            JPanel tabThree = new JPanel();
            JPanel anchor = new JPanel();
            tabTwo.add(anchor);
            pane.addTab("2", tabTwo);
            pane.addTab("3", tabThree);
            pane.setSelectedIndex(0);

            Object[] resultHolder = new Object[1];
            SwingUtilities.invokeAndWait(() -> {
                try {
                    Method method = RepeaterTabsIndexReporter.class.getDeclaredMethod(
                            "currentRepeaterTabMetadata",
                            java.awt.Component.class);
                    method.setAccessible(true);
                    resultHolder[0] = method.invoke(null, anchor);
                } catch (ReflectiveOperationException e) {
                    throw new RuntimeException(e);
                }
            });

            Object metadata = resultHolder[0];
            Method tabName = metadata.getClass().getDeclaredMethod("tabName");
            tabName.setAccessible(true);
            Method groupName = metadata.getClass().getDeclaredMethod("groupName");
            groupName.setAccessible(true);

            assertThat(tabName.invoke(metadata)).isEqualTo("2");
            assertThat(groupName.invoke(metadata)).isNull();
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
            Field startupSelectionField = RepeaterTabsIndexReporter.class.getDeclaredField("currentStartupSelectionMetadata");
            startupSelectionField.setAccessible(true);
            startupSelectionField.set(null, null);
        }
    }

    @Test
    void inferRepeaterGroupName_usesNearestPaneGroupForNumericLeafTabs() throws Exception {
        try {
            JTabbedPane pane = new JTabbedPane();
            pane.addTab("2", new JPanel());
            pane.addTab("myRepeaterGroup", new JPanel());
            pane.addTab("3", new JPanel());
            pane.addTab("382", new JPanel());
            pane.addTab("myOtherRepeaterGroup", new JPanel());
            pane.addTab("383", new JPanel());

            SwingUtilities.invokeAndWait(() -> {
                pane.setTabComponentAt(1, groupHeader("myRepeaterGroup", "2"));
                pane.setTabComponentAt(4, groupHeader("myOtherRepeaterGroup", "1"));

                pane.setSelectedIndex(0);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane)).isEqualTo("2");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane)).isNull();

                pane.setSelectedIndex(2);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane)).isEqualTo("3");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane))
                        .isEqualTo("myRepeaterGroup");

                pane.setSelectedIndex(3);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane)).isEqualTo("382");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane))
                        .isEqualTo("myRepeaterGroup");

                pane.setSelectedIndex(5);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane)).isEqualTo("383");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane))
                        .isEqualTo("myOtherRepeaterGroup");
            });
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void inferRepeaterGroupName_usesNearestPaneGroupForNamedLeafTabs() throws Exception {
        try {
            JTabbedPane pane = new JTabbedPane();
            pane.addTab("myStandAloneTab", new JPanel());
            pane.addTab("myRepeaterGroupOne", new JPanel());
            pane.addTab("myRepeaterGroupOneTabOne", new JPanel());
            pane.addTab("myRepeaterGroupOneTabTwo", new JPanel());
            pane.addTab("myRepeaterGroupTwo", new JPanel());
            pane.addTab("myRepeaterGroupTwoTabOne", new JPanel());

            SwingUtilities.invokeAndWait(() -> {
                pane.setTabComponentAt(1, groupHeader("myRepeaterGroupOne", "2"));
                pane.setTabComponentAt(4, groupHeader("myRepeaterGroupTwo", "1"));

                pane.setSelectedIndex(0);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane))
                        .isEqualTo("myStandAloneTab");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane)).isNull();

                pane.setSelectedIndex(2);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane))
                        .isEqualTo("myRepeaterGroupOneTabOne");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane))
                        .isEqualTo("myRepeaterGroupOne");

                pane.setSelectedIndex(3);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane))
                        .isEqualTo("myRepeaterGroupOneTabTwo");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane))
                        .isEqualTo("myRepeaterGroupOne");

                pane.setSelectedIndex(5);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane))
                        .isEqualTo("myRepeaterGroupTwoTabOne");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane))
                        .isEqualTo("myRepeaterGroupTwo");
            });
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void inferRepeaterGroupName_returnsNull_whenRepeatedSiblingLabelCouldBeTabNotGroup() throws Exception {
        try {
            JTabbedPane pane = new JTabbedPane();
            pane.addTab("DeletePiggybank", new JPanel());
            pane.addTab("149", new JPanel());
            pane.addTab("150", new JPanel());
            pane.addTab("DeletePiggybank", new JPanel());
            pane.addTab("151", new JPanel());
            pane.addTab("DeletePiggybank", new JPanel());

            SwingUtilities.invokeAndWait(() -> {
                pane.setSelectedIndex(4);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane)).isEqualTo("151");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane)).isNull();
            });
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void inferRepeaterGroupName_returnsNull_whenSinglePrefixedSiblingLooksLikeStandaloneTab() throws Exception {
        try {
            JTabbedPane pane = new JTabbedPane();
            pane.addTab("DeletePiggy", new JPanel());
            pane.addTab("DeletePiggybank", new JPanel());
            pane.addTab("151", new JPanel());

            SwingUtilities.invokeAndWait(() -> {
                pane.setSelectedIndex(1);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane)).isEqualTo("DeletePiggybank");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane)).isNull();
            });
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void inferRepeaterGroupName_stopsAtExplicitHeaderCountBoundary() throws Exception {
        try {
            JTabbedPane pane = new JTabbedPane();
            pane.addTab("Findings", new JPanel());
            pane.addTab("SensitiveContentInUrl", new JPanel());
            pane.addTab("CAPTCHARemoved", new JPanel());
            pane.addTab("Web-InaccurateBalance", new JPanel());
            pane.addTab("Mobile-AccurateBalance", new JPanel());
            pane.addTab("CardNumber-Invalid", new JPanel());
            pane.addTab("1", new JPanel());
            pane.addTab("2", new JPanel());
            pane.addTab("3", new JPanel());
            pane.addTab("4", new JPanel());

            SwingUtilities.invokeAndWait(() -> {
                pane.setTabComponentAt(0, groupHeader("Findings", "5"));

                pane.setSelectedIndex(1);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane)).isEqualTo("Findings");

                pane.setSelectedIndex(5);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane)).isEqualTo("Findings");

                pane.setSelectedIndex(6);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane)).isNull();

                pane.setSelectedIndex(9);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane)).isNull();
            });
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void inferRepeaterGroupName_returnsNull_whenStandaloneNamedTabHasNoExplicitGroupMarker() throws Exception {
        try {
            JTabbedPane pane = new JTabbedPane();
            pane.addTab("Web-Update", new JPanel());
            pane.addTab("72", new JPanel());
            pane.addTab("73", new JPanel());

            SwingUtilities.invokeAndWait(() -> {
                pane.setSelectedIndex(1);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane)).isEqualTo("72");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane)).isNull();

                pane.setSelectedIndex(2);
                assertThat(RepeaterTabsIndexReporter.inferRepeaterTabName(pane)).isEqualTo("73");
                assertThat(RepeaterTabsIndexReporter.inferRepeaterGroupName(pane)).isNull();
            });
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void inferRepeaterTabMetadata_treatsSingleStandaloneCandidateAsTabName_whenPrimaryMissing()
            throws Exception {
        try {
            Method method = RepeaterTabsIndexReporter.class.getDeclaredMethod(
                    "inferRepeaterTabMetadata",
                    java.util.List.class,
                    String.class);
            method.setAccessible(true);

            Object snapshot = selectedTabSnapshot(
                    null,
                    java.util.List.of("myStandAloneTab"),
                    java.util.List.of("myStandAloneTab"),
                    java.util.List.of(),
                    java.util.List.of(),
                    "burp.Zr4u",
                    0,
                    1);

            Object metadata = method.invoke(null, java.util.List.of(snapshot), "burp.Zr4u");
            Method tabName = metadata.getClass().getDeclaredMethod("tabName");
            tabName.setAccessible(true);
            Method groupName = metadata.getClass().getDeclaredMethod("groupName");
            groupName.setAccessible(true);

            assertThat(tabName.invoke(metadata)).isEqualTo("myStandAloneTab");
            assertThat(groupName.invoke(metadata)).isNull();
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    @Test
    void inferRepeaterTabMetadataFromAnchor_ignoresAuxiliaryNestedTabsInSlotIdentity() throws Exception {
        try {
            JTabbedPane outerPane = new JTabbedPane();
            JPanel standalone = new JPanel();
            JPanel groupedTab = new JPanel();
            JTabbedPane messageViewTabs = new JTabbedPane();
            messageViewTabs.addTab("Inspector", new JPanel());
            messageViewTabs.addTab("Notes", new JPanel());
            messageViewTabs.addTab("Explanations", new JPanel());
            JPanel customActions = new JPanel();
            JPanel anchor = new JPanel();
            customActions.add(anchor);
            messageViewTabs.addTab("Custom actions", customActions);
            messageViewTabs.setSelectedIndex(3);
            groupedTab.add(messageViewTabs);
            outerPane.addTab("myStandAloneTab", standalone);
            outerPane.addTab("myRepeaterGroupTwoTabOne", groupedTab);
            outerPane.setSelectedIndex(1);

            Object[] metadataHolder = new Object[1];
            SwingUtilities.invokeAndWait(() -> {
                try {
                    Method method = RepeaterTabsIndexReporter.class.getDeclaredMethod(
                            "inferRepeaterTabMetadataFromAnchor",
                            java.awt.Component.class);
                    method.setAccessible(true);
                    metadataHolder[0] = method.invoke(null, anchor);
                } catch (ReflectiveOperationException e) {
                    throw new RuntimeException(e);
                }
            });

            Object metadata = metadataHolder[0];
            Method slotIdentityKey = metadata.getClass().getDeclaredMethod("slotIdentityKey");
            slotIdentityKey.setAccessible(true);
            Method tabName = metadata.getClass().getDeclaredMethod("tabName");
            tabName.setAccessible(true);

            assertThat(slotIdentityKey.invoke(metadata)).isEqualTo("javax.swing.JTabbedPane#1");
            assertThat(tabName.invoke(metadata)).isEqualTo("myRepeaterGroupTwoTabOne");
        } finally {
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    private static HttpRequestResponse repeaterRequestResponse(String rawRequest) {
        HttpRequest request = mock(HttpRequest.class);
        ByteArray requestBytes = mock(ByteArray.class);
        when(requestBytes.getBytes()).thenReturn(rawRequest.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        when(request.toByteArray()).thenReturn(requestBytes);

        HttpRequestResponse requestResponse = mock(HttpRequestResponse.class);
        when(requestResponse.request()).thenReturn(request);
        when(requestResponse.copyToTempFile()).thenReturn(requestResponse);
        return requestResponse;
    }

    private static HttpRequestResponse repeaterRequestResponseWithResponse(String rawRequest, String rawResponse) {
        HttpRequestResponse requestResponse = repeaterRequestResponse(rawRequest);
        HttpResponse response = mock(HttpResponse.class);
        ByteArray responseBytes = mock(ByteArray.class);
        when(responseBytes.getBytes()).thenReturn(rawResponse.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        when(response.toByteArray()).thenReturn(responseBytes);
        when(requestResponse.response()).thenReturn(response);
        return requestResponse;
    }

    private static HttpRequestResponse scopedRepeaterRequestResponse(String url) {
        URI uri = URI.create(url);
        String query = uri.getQuery() == null ? "" : uri.getQuery();
        String path = uri.getRawPath() == null || uri.getRawPath().isBlank() ? "/" : uri.getRawPath();
        String pathWithQuery = query.isBlank() ? path : path + "?" + query;

        HttpRequest request = mock(HttpRequest.class);
        when(request.url()).thenReturn(url);
        when(request.method()).thenReturn("GET");
        when(request.path()).thenReturn(pathWithQuery);
        when(request.pathWithoutQuery()).thenReturn(path);
        when(request.query()).thenReturn(query);
        when(request.fileExtension()).thenReturn("");
        when(request.httpVersion()).thenReturn("HTTP/1.1");
        when(request.headers()).thenReturn(List.of());
        when(request.parameters()).thenReturn(List.of());
        when(request.body()).thenReturn(null);
        when(request.markers()).thenReturn(List.of());
        when(request.contentType()).thenReturn(null);

        HttpService service = mock(HttpService.class);
        when(service.host()).thenReturn(uri.getHost());
        when(service.port()).thenReturn(uri.getPort() < 0 ? 443 : uri.getPort());
        when(service.secure()).thenReturn("https".equalsIgnoreCase(uri.getScheme()));

        HttpResponse response = mock(HttpResponse.class);
        ByteArray responseBytes = mock(ByteArray.class);
        when(responseBytes.getBytes()).thenReturn("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                .getBytes(java.nio.charset.StandardCharsets.UTF_8));
        when(response.toByteArray()).thenReturn(responseBytes);

        HttpRequestResponse requestResponse = mock(HttpRequestResponse.class);
        when(requestResponse.request()).thenReturn(request);
        when(requestResponse.response()).thenReturn(response);
        when(requestResponse.httpService()).thenReturn(service);
        when(requestResponse.annotations()).thenReturn(null);
        when(requestResponse.copyToTempFile()).thenReturn(requestResponse);
        return requestResponse;
    }

    private static Object repeaterTabMetadata(
            String tabName,
            String groupName,
            String slotIdentityKey) throws Exception {
        Class<?> metadataClass = Class.forName(
                "ai.anomalousvectors.tools.burp.sinks.RepeaterTabsIndexReporter$RepeaterTabMetadata");
        Constructor<?> constructor = metadataClass.getDeclaredConstructor(
                String.class,
                String.class,
                String.class,
                String.class);
        constructor.setAccessible(true);
        return constructor.newInstance(
                tabName,
                groupName,
                "test-root",
                slotIdentityKey);
    }

    private static Object selectedTabSnapshot(
            String primaryLabel,
            java.util.List<String> candidateLabels,
            java.util.List<String> paneCandidateLabels,
            java.util.List<Object> paneTabs,
            java.util.List<String> panePrimaryLabels,
            String paneClass,
            int selectedIndex,
            int tabCount) throws Exception {
        Class<?> snapshotClass = Class.forName(
                "ai.anomalousvectors.tools.burp.sinks.RepeaterTabMetadataHeuristics$SelectedTabSnapshot");
        Constructor<?> constructor = snapshotClass.getDeclaredConstructor(
                String.class,
                java.util.List.class,
                java.util.List.class,
                java.util.List.class,
                java.util.List.class,
                String.class,
                int.class,
                int.class);
        constructor.setAccessible(true);
        return constructor.newInstance(
                primaryLabel,
                candidateLabels,
                paneCandidateLabels,
                paneTabs,
                panePrimaryLabels,
                paneClass,
                selectedIndex,
                tabCount);
    }

    private static JPanel groupHeader(String groupName, String childCount) {
        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        header.add(new JLabel(groupName));
        header.add(new JLabel(childCount));
        return header;
    }

    private static Map<String, Object> burpRepeater(Map<String, Object> doc) {
        return objectMap(objectMap(doc.get("burp")).get("repeater"));
    }

    @Test
    void scheduleStartupTabWalk_doesNotOpenCaptureWindow_whenRepeaterTabsDisabled() throws Exception {
        ConfigState.State previousState = RuntimeConfig.getState();
        boolean previouslyRunning = RuntimeConfig.isExportRunning();
        try {
            RuntimeConfig.updateState(new ConfigState.State(
                    java.util.List.of(ConfigKeys.SRC_TRAFFIC),
                    ConfigKeys.SCOPE_ALL,
                    java.util.List.of(),
                    null,
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    java.util.List.of("proxy"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    null));
            RuntimeConfig.setExportRunning(true);
            RepeaterTabsIndexReporter.clearRunState();

            SwingUtilities.invokeAndWait(RepeaterTabsIndexReporter::scheduleStartupTabWalk);

            AtomicInteger captureWindowGeneration = getStatic(
                    RepeaterTabsIndexReporter.class, "CAPTURE_WINDOW_GENERATION", AtomicInteger.class);
            assertThat(captureWindowGeneration.get()).isEqualTo(-1);
        } finally {
            RuntimeConfig.setExportRunning(previouslyRunning);
            RuntimeConfig.updateState(previousState);
            RepeaterTabsIndexReporter.clearSessionState();
        }
    }

    private static Map<String, Object> objectMap(Object value) {
        if (!(value instanceof Map<?, ?> source)) {
            return Map.of();
        }
        Map<String, Object> out = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : source.entrySet()) {
            if (entry.getKey() instanceof String key) {
                out.put(key, entry.getValue());
            }
        }
        return out;
    }

    private static String metaString(Map<String, Object> doc, String key) {
        return String.valueOf(objectMap(doc.get("meta")).get(key));
    }
}
