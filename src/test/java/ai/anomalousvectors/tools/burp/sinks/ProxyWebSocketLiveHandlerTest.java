package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.LinkedHashMap;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.stream.Stream;

import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.Answers;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.ExportAdmissionController;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.ui.ConfigPanel;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.websocket.InterceptedTextMessage;
import burp.api.montoya.proxy.websocket.InterceptedBinaryMessage;
import burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction;
import burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction;
import burp.api.montoya.proxy.websocket.ProxyMessageHandler;
import burp.api.montoya.proxy.websocket.ProxyWebSocket;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreation;
import burp.api.montoya.proxy.websocket.TextMessageReceivedAction;
import burp.api.montoya.proxy.websocket.TextMessageToBeSentAction;
import burp.api.montoya.websocket.Direction;

class ProxyWebSocketLiveHandlerTest {

    @BeforeEach
    void inlinePreparation() {
        LiveTrafficPreparation.setInlineForTests(true);
    }

    @AfterEach
    void tearDown() {
        ProxyWebSocketLiveHandler.clearSessionState();
        LiveTrafficPreparation.setInlineForTests(false);
        LiveTrafficPreparation.stop();
        TrafficExportQueue.setDrainDisabledForTests(false);
        TrafficExportQueue.stopWorker();
        TrafficExportQueue.clearPendingWork();
        RuntimeConfig.setExportRunning(false);
        MontoyaApiProvider.set(null);
    }

    @Test
    void finalTextFrame_exportsOnceWithExactTypeAndObservableChangeStage() throws Exception {
        configureProxyExport();
        ProxyMessageHandler handler = registerHandler();
        InterceptedTextMessage received = textMessage("before", Direction.CLIENT_TO_SERVER);
        InterceptedTextMessage sent = textMessage("after", Direction.CLIENT_TO_SERVER);

        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            withTextActionFactories(() -> {
                handler.handleTextMessageReceived(received);
                assertThat(TrafficExportQueue.getCurrentSize()).isZero();

                handler.handleTextMessageToBeSent(sent);
                assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
                Map<?, ?> websocket = nestedMap(queuedDocument(), "websocket");
                Map<?, ?> payload = nestedMap(websocket, "payload");
                assertThat(listenerPort(queuedDocument())).isNull();
                assertThat(websocket.get("message_type")).isEqualTo("TEXT");
                assertThat(websocket.get("inferred_message_type")).isEqualTo("TEXT");
                assertThat(websocket.get("history_has_edited_payload")).isNull();
                assertThat(websocket.get("change_stages")).isEqualTo(List.of("RECEIVED_TO_SENT"));
                assertThat(payload.get("text")).isEqualTo("after");
            });
        });
    }

    @Test
    void nativeHandshakeBeforeStart_enrichesFramesAcrossStopAndRestart() throws Exception {
        configureProxyExport();
        RuntimeConfig.setExportRunning(false);
        ProxyWebSocketCreation creation = handshakeCreation();
        InterceptedRequest nativeRequest = mock(InterceptedRequest.class);
        stubHandshake(nativeRequest);
        when(nativeRequest.listenerInterface()).thenReturn("[::1]:8081");
        try (var actions = mockStatic(ProxyRequestToBeSentAction.class)) {
            new TrafficProxyHttpHandler().handleRequestToBeSent(nativeRequest);
            actions.verify(() -> ProxyRequestToBeSentAction.continueWith(nativeRequest));
        }
        ProxyWebSocketLiveHandler.instance().handleWebSocketCreation(creation);
        verify(creation.proxyWebSocket(), never()).registerProxyMessageHandler(
                org.mockito.ArgumentMatchers.any());
        RuntimeConfig.setExportRunning(true);
        ProxyMessageHandler first = attachedHandler(creation, 1);

        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            withTextActionFactories(() -> {
                first.handleTextMessageToBeSent(textMessage("first", Direction.CLIENT_TO_SERVER));
                assertThat(listenerPort(queuedDocument())).isEqualTo(8081);
                TrafficExportQueue.clearPendingWork();
                RuntimeConfig.setExportRunning(false);
                ProxyWebSocketLiveHandler.clearRunState();
                first.handleTextMessageToBeSent(textMessage("stopped", Direction.CLIENT_TO_SERVER));
                assertThat(TrafficExportQueue.getCurrentSize()).isZero();
                RuntimeConfig.setExportRunning(true);
                first.handleTextMessageToBeSent(textMessage("stale", Direction.CLIENT_TO_SERVER));
                assertThat(TrafficExportQueue.getCurrentSize()).isZero();
                ProxyMessageHandler restarted = attachedHandler(creation, 2);
                restarted.handleTextMessageToBeSent(textMessage("restarted", Direction.CLIENT_TO_SERVER));
                assertThat(listenerPort(queuedDocument())).isEqualTo(8081);
                assertThat(nestedMap(nestedMap(queuedDocument(), "request"), "url").get("port"))
                        .isEqualTo(443);
            });
        });
    }

    @Test
    void laterConflictingHandshake_leavesNewFramesUnknownWithoutRewritingPreviousExport() throws Exception {
        configureProxyExport();
        ProxyWebSocketCreation creation = handshakeCreation();
        ProxyWebSocketLiveHandler.observeHandshake(creation.upgradeRequest(), 8080);
        ProxyWebSocketLiveHandler.instance().handleWebSocketCreation(creation);
        ProxyMessageHandler handler = attachedHandler(creation, 1);
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            withTextActionFactories(() -> {
                handler.handleTextMessageToBeSent(textMessage("first", Direction.SERVER_TO_CLIENT));
                Map<String, Object> previous = queuedDocument();
                assertThat(listenerPort(previous)).isEqualTo(8080);
                TrafficExportQueue.clearPendingWork();
                ProxyWebSocketLiveHandler.observeHandshake(creation.upgradeRequest(), 8081);
                handler.handleTextMessageToBeSent(textMessage("second", Direction.SERVER_TO_CLIENT));
                assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
                assertThat(listenerPort(queuedDocument())).isNull();
                assertThat(listenerPort(previous)).isEqualTo(8080);
                assertThat(nestedMap(nestedMap(queuedDocument(), "websocket"), "payload").get("text"))
                        .isEqualTo("second");
            });
        });
    }

    @Test
    void sessionClear_forgetsHandshakeLookupWithoutPreventingCapture() throws Exception {
        configureProxyExport();
        ProxyWebSocketCreation creation = handshakeCreation();
        ProxyWebSocketLiveHandler.observeHandshake(creation.upgradeRequest(), 8080);
        ProxyWebSocketLiveHandler.clearSessionState();
        ProxyWebSocketLiveHandler.instance().handleWebSocketCreation(creation);
        ProxyMessageHandler handler = attachedHandler(creation, 1);
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            withTextActionFactories(() -> {
                handler.handleTextMessageToBeSent(textMessage("captured", Direction.CLIENT_TO_SERVER));
                assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
                assertThat(listenerPort(queuedDocument())).isNull();
            });
        });
    }

    private static Object listenerPort(Map<?, ?> document) {
        return nestedMap(nestedMap(document, "burp"), "proxy").get("listener_port");
    }

    private static ProxyWebSocketCreation handshakeCreation() {
        ProxyWebSocketCreation creation = mock(ProxyWebSocketCreation.class);
        ProxyWebSocket socket = mock(ProxyWebSocket.class);
        HttpRequest upgrade = mock(HttpRequest.class);
        HttpRequest durable = mock(HttpRequest.class);
        stubHandshake(upgrade);
        stubUpgrade(durable, mock(HttpService.class));
        when(upgrade.copyToTempFile()).thenReturn(durable);
        when(creation.proxyWebSocket()).thenReturn(socket);
        when(creation.upgradeRequest()).thenReturn(upgrade);
        when(socket.registerProxyMessageHandler(org.mockito.ArgumentMatchers.any()))
                .thenReturn(mock(burp.api.montoya.core.Registration.class));
        return creation;
    }

    private static ProxyMessageHandler attachedHandler(ProxyWebSocketCreation creation, int count) {
        ArgumentCaptor<ProxyMessageHandler> captor = ArgumentCaptor.forClass(ProxyMessageHandler.class);
        verify(creation.proxyWebSocket(), times(count)).registerProxyMessageHandler(captor.capture());
        return captor.getAllValues().getLast();
    }

    private static void stubHandshake(HttpRequest request) {
        stubUpgrade(request, mock(HttpService.class));
        when(request.hasHeader("Sec-WebSocket-Key")).thenReturn(true);
        HttpHeader key = header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==");
        HttpHeader upgrade = header("Upgrade", "websocket");
        HttpHeader connection = header("Connection", "Upgrade");
        HttpHeader version = header("Sec-WebSocket-Version", "13");
        when(request.headers()).thenReturn(List.of(key, upgrade, connection, version));
    }

    private static HttpHeader header(String name, String value) {
        HttpHeader header = mock(HttpHeader.class);
        when(header.name()).thenReturn(name);
        when(header.value()).thenReturn(value);
        return header;
    }

    @Test
    void clearRunState_discardsReceivedStageBeforeFinalCallback() throws Exception {
        configureProxyExport();
        ProxyMessageHandler handler = registerHandler();
        InterceptedTextMessage received = textMessage("before", Direction.SERVER_TO_CLIENT);
        InterceptedTextMessage sent = textMessage("after", Direction.SERVER_TO_CLIENT);

        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            withTextActionFactories(() -> {
                handler.handleTextMessageReceived(received);
                ProxyWebSocketLiveHandler.clearRunState();
                handler.handleTextMessageToBeSent(sent);

                Map<?, ?> websocket = nestedMap(queuedDocument(), "websocket");
                assertThat(websocket.get("change_stages")).isNull();
            });
        });
    }

    @ParameterizedTest
    @MethodSource("stageVariants")
    void activeClearPreservesComparisonPositionsAcrossOverlappingFrames(Direction direction, boolean binary)
            throws Exception {
        configureProxyExport();
        ProxyMessageHandler handler = registerHandler();
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> withFrameActionFactories(() -> {
            receive(handler, "first", direction, binary);
            assertThat(ExportAdmissionController.liveBytesHeld()).isPositive();
            ProxyWebSocketLiveHandler.clearRunState();
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
            receive(handler, "second", direction, binary);

            assertFinalFrame(handler, "first", direction, binary, null);
            assertFinalFrame(handler, "second", direction, binary, List.of());
            receive(handler, "original", direction, binary);
            assertFinalFrame(handler, "modified", direction, binary, List.of("RECEIVED_TO_SENT"));
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
        }));
    }

    @ParameterizedTest
    @MethodSource("stageVariants")
    void repeatedClearsPreserveRejectedAndDiscardedSlotsWithoutRetainingPayloads(Direction direction, boolean binary)
            throws Exception {
        configureProxyExport();
        ProxyMessageHandler handler = registerHandler();
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> withFrameActionFactories(() -> {
            receive(handler, "first", direction, binary);
            ExportAdmissionController.setMemBudgetOverrideForTests(1L);
            receive(handler, "rejected", direction, binary);
            ExportAdmissionController.setMemBudgetOverrideForTests(4_000_000L);
            ProxyWebSocketLiveHandler.clearRunState();
            receive(handler, "middle", direction, binary);
            ProxyWebSocketLiveHandler.clearRunState();
            ProxyWebSocketLiveHandler.clearRunState();
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
            receive(handler, "last", direction, binary);

            assertFinalFrame(handler, "first", direction, binary, null);
            assertFinalFrame(handler, "rejected", direction, binary, null);
            assertFinalFrame(handler, "middle", direction, binary, null);
            assertFinalFrame(handler, "last", direction, binary, List.of());
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
        }));
    }

    @ParameterizedTest
    @MethodSource("stageVariants")
    void clearingOneStageDoesNotConsumeAnotherDirectionOrMessageType(Direction direction, boolean binary)
            throws Exception {
        configureProxyExport();
        ProxyMessageHandler handler = registerHandler();
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> withFrameActionFactories(() -> {
            receive(handler, "old", direction, binary);
            ProxyWebSocketLiveHandler.clearRunState();
            receive(handler, "new", direction, binary);
            for (Direction other : Direction.values()) {
                for (boolean otherBinary : new boolean[] {false, true}) {
                    if (other != direction || otherBinary != binary) {
                        receive(handler, "independent", other, otherBinary);
                        assertFinalFrame(handler, "independent", other, otherBinary, List.of());
                    }
                }
            }
            assertFinalFrame(handler, "old", direction, binary, null);
            assertFinalFrame(handler, "new", direction, binary, List.of());
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
        }));
    }

    @ParameterizedTest
    @ValueSource(strings = {"stop", "deselect", "close"})
    void terminalTransitionsReleaseComparisonsAndFenceOldHandlers(String transition) throws Exception {
        configureProxyExport();
        var creation = handshakeCreation();
        ProxyWebSocketLiveHandler.instance().handleWebSocketCreation(creation);
        ProxyMessageHandler handler = attachedHandler(creation, 1);
        var state = RuntimeConfig.getState();
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> withFrameActionFactories(() -> {
            for (Direction direction : Direction.values()) {
                receive(handler, "old-text", direction, false);
                receive(handler, "old-binary", direction, true);
            }
            ProxyWebSocketLiveHandler.clearRunState();
            receive(handler, "pending", Direction.CLIENT_TO_SERVER, false);
            assertThat(ExportAdmissionController.liveBytesHeld()).isPositive();
            switch (transition) {
                case "stop" -> RuntimeConfig.setExportRunning(false);
                case "deselect" -> TrafficExportQueueTestSupport.updateTrafficTools(List.of("repeater"));
                case "close" -> handler.onClose();
                default -> throw new AssertionError("Unknown terminal transition");
            }
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
            for (Direction direction : Direction.values()) {
                handler.handleTextMessageToBeSent(textMessage("old-text", direction));
                handler.handleBinaryMessageToBeSent(binaryMessage("old-binary", direction));
            }
            assertThat(TrafficExportQueue.getCurrentSize()).isZero();
            RuntimeConfig.updateState(state);
            RuntimeConfig.setExportRunning(true);
            ProxyMessageHandler current = "close".equals(transition)
                    ? registerHandler() : attachedHandler(creation, 2);
            handler.handleTextMessageToBeSent(textMessage("stale", Direction.CLIENT_TO_SERVER));
            assertThat(TrafficExportQueue.getCurrentSize()).isZero();
            for (Direction direction : Direction.values()) {
                for (boolean binary : new boolean[] {false, true}) {
                    receive(current, "fresh", direction, binary);
                    assertFinalFrame(current, "fresh", direction, binary, List.of());
                }
            }
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
        }));
    }

    @Test
    void clearsNeverReplaceContinuationMessages() throws Exception {
        configureProxyExport();
        ProxyMessageHandler handler = registerHandler();
        var text = textMessage("text-\u03bb", Direction.CLIENT_TO_SERVER);
        var binary = binaryMessage("binary-\u03bb", Direction.SERVER_TO_CLIENT);
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            try (var receivedText = mockStatic(TextMessageReceivedAction.class);
                    var sentText = mockStatic(TextMessageToBeSentAction.class);
                    var receivedBinary = mockStatic(BinaryMessageReceivedAction.class);
                    var sentBinary = mockStatic(BinaryMessageToBeSentAction.class)) {
                handler.handleTextMessageReceived(text);
                handler.handleBinaryMessageReceived(binary);
                ProxyWebSocketLiveHandler.clearRunState();
                handler.handleTextMessageToBeSent(text);
                handler.handleBinaryMessageToBeSent(binary);
                receivedText.verify(() -> TextMessageReceivedAction.continueWith(text));
                sentText.verify(() -> TextMessageToBeSentAction.continueWith(text));
                receivedBinary.verify(() -> BinaryMessageReceivedAction.continueWith(binary));
                sentBinary.verify(() -> BinaryMessageToBeSentAction.continueWith(binary));
            }
        });
    }

    @Test
    void configPanelPublicationPreservesComparisonPositionsWithoutReplacingTheRun() throws Exception {
        ConfigPanel[] panels = new ConfigPanel[1];
        SwingUtilities.invokeAndWait(() -> panels[0] = new ConfigPanel());
        try {
            configureProxyExport();
            var run = RuntimeConfig.currentExportRunToken();
            var state = RuntimeConfig.getState();
            var edited = new ConfigState.State(List.of("traffic", "sitemap"), state.scopeType(),
                    state.customEntries(), state.sinks(), state.settingsSub(), state.trafficToolTypes(),
                    state.findingsSeverities(), state.exporterSubOptions(), state.exporterStatsIntervalSeconds(),
                    state.indexNameBaseTemplate(), state.enabledExportFieldsByIndex(), state.uiPreferences());
            ProxyMessageHandler handler = registerHandler();
            TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> withTextActionFactories(() -> {
                handler.handleTextMessageReceived(textMessage("first", Direction.CLIENT_TO_SERVER));
                try {
                    SwingUtilities.invokeAndWait(() -> Reflect.call(panels[0], "publishRuntimeConfig", edited,
                            (Runnable) () -> { }));
                } catch (Exception failure) {
                    throw new AssertionError(failure);
                }
                assertThat(RuntimeConfig.currentExportRunToken()).isSameAs(run);
                assertThat(RuntimeConfig.getState().dataSources()).contains("sitemap");
                assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
                receive(handler, "second", Direction.CLIENT_TO_SERVER, false);
                assertFinalFrame(handler, "first", Direction.CLIENT_TO_SERVER, false, null);
                assertFinalFrame(handler, "second", Direction.CLIENT_TO_SERVER, false, List.of());
            }));
        } finally {
            SwingUtilities.invokeAndWait(panels[0]::closeForUnload);
        }
    }

    private static Stream<Arguments> stageVariants() {
        return Stream.of(Direction.values()).flatMap(direction -> Stream.of(false, true)
                .map(binary -> Arguments.of(direction, binary)));
    }

    private static void receive(ProxyMessageHandler handler, String payload, Direction direction, boolean binary) {
        if (binary) {
            handler.handleBinaryMessageReceived(binaryMessage(payload, direction));
        } else {
            handler.handleTextMessageReceived(textMessage(payload, direction));
        }
    }

    private static void assertFinalFrame(ProxyMessageHandler handler, String payload, Direction direction,
            boolean binary, List<String> changes) {
        if (binary) {
            handler.handleBinaryMessageToBeSent(binaryMessage(payload, direction));
        } else {
            handler.handleTextMessageToBeSent(textMessage(payload, direction));
        }
        assertThat(TrafficExportQueue.getCurrentSize()).isEqualTo(1);
        Map<?, ?> websocket = nestedMap(queuedDocument(), "websocket");
        assertThat(websocket.get("change_stages")).isEqualTo(changes);
        assertThat(websocket.get("direction")).isEqualTo(direction.name());
        assertThat(websocket.get("message_type")).isEqualTo(binary ? "BINARY" : "TEXT");
        assertThat(nestedMap(websocket, "payload").get("b64"))
                .isEqualTo(Base64.getEncoder().encodeToString(payload.getBytes(StandardCharsets.UTF_8)));
        TrafficExportQueue.clearPendingWork();
    }

    private static InterceptedBinaryMessage binaryMessage(String payload, Direction direction) {
        var bytes = mock(ByteArray.class);
        byte[] value = payload.getBytes(StandardCharsets.UTF_8);
        when(bytes.length()).thenReturn(value.length);
        when(bytes.getBytes()).thenReturn(value);
        var message = mock(InterceptedBinaryMessage.class);
        when(message.payload()).thenReturn(bytes);
        when(message.direction()).thenReturn(direction);
        var annotations = mock(Annotations.class);
        when(message.annotations()).thenReturn(annotations);
        return message;
    }

    private static void withFrameActionFactories(Runnable action) {
        var received = mockStatic(BinaryMessageReceivedAction.class);
        var sent = mockStatic(BinaryMessageToBeSentAction.class);
        try (received; sent) {
            withTextActionFactories(action);
        }
    }

    @Test
    void proxyDeselection_preventsFinalFrameExport() {
        configureProxyExport();
        ProxyMessageHandler handler = registerHandler();
        InterceptedTextMessage received = textMessage("before", Direction.CLIENT_TO_SERVER);
        withTextActionFactories(() -> {
            handler.handleTextMessageReceived(received);

            RuntimeConfig.updateState(new ConfigState.State(
                    List.of("traffic"),
                    "all",
                    List.of(),
                    new ConfigState.Sinks(
                            false,
                            null,
                            true,
                            "https://opensearch.url:9200",
                            null,
                            null,
                            false),
                    ConfigState.DEFAULT_SETTINGS_SUB,
                    List.of("repeater"),
                    ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                    null));
            handler.handleTextMessageToBeSent(textMessage("after", Direction.CLIENT_TO_SERVER));
        });

        assertThat(TrafficExportQueue.getCurrentSize()).isZero();
    }

    @Test
    void outOfScopeFramesNeverReadPayloadsAndStillContinueUnchanged() {
        configureProxyExport();
        ProxyMessageHandler handler = registerHandler();
        var state = RuntimeConfig.getState();
        RuntimeConfig.updateState(new ConfigState.State(state.dataSources(), "burp", List.of(), state.sinks(),
                ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy"), ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
        when(MontoyaApiProvider.get().scope().isInScope(anyString())).thenReturn(false);
        var message = textMessage("outside", Direction.CLIENT_TO_SERVER);
        try (var received = mockStatic(TextMessageReceivedAction.class);
                var sent = mockStatic(TextMessageToBeSentAction.class)) {
            handler.handleTextMessageReceived(message);
            handler.handleTextMessageToBeSent(message);
            received.verify(() -> TextMessageReceivedAction.continueWith(message));
            sent.verify(() -> TextMessageToBeSentAction.continueWith(message));
        }
        verify(message, never()).payload();
        assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
    }

    @Test
    void comparisonRejectionDoesNotShiftNeighborsOrSuppressFinalFrames() throws Exception {
        configureProxyExport();
        ProxyMessageHandler handler = registerHandler();
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> withTextActionFactories(() -> {
            handler.handleTextMessageReceived(textMessage("first", Direction.CLIENT_TO_SERVER));
            ExportAdmissionController.setMemBudgetOverrideForTests(1L);
            handler.handleTextMessageReceived(textMessage("rejected", Direction.CLIENT_TO_SERVER));
            ExportAdmissionController.setMemBudgetOverrideForTests(4_000_000L);
            handler.handleTextMessageReceived(textMessage("third", Direction.CLIENT_TO_SERVER));
            handler.handleTextMessageToBeSent(textMessage("first", Direction.CLIENT_TO_SERVER));
            assertThat(nestedMap(queuedDocument(), "websocket").get("change_stages")).isNull();
            TrafficExportQueue.clearPendingWork();
            handler.handleTextMessageToBeSent(textMessage("second", Direction.CLIENT_TO_SERVER));
            assertThat(nestedMap(queuedDocument(), "websocket").get("change_stages")).isNull();
            TrafficExportQueue.clearPendingWork();
            handler.handleTextMessageToBeSent(textMessage("third", Direction.CLIENT_TO_SERVER));
            assertThat(nestedMap(queuedDocument(), "websocket").get("change_stages")).isEqualTo(List.of());
            TrafficExportQueue.clearPendingWork();
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
        }));
    }

    @Test
    void receivedStagesAcrossConnectionsShareOneBudgetAndReleaseOnStop() throws Exception {
        configureProxyExport();
        var handlers = List.of(registerHandler(), registerHandler(), registerHandler());
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> withTextActionFactories(() -> {
            ExportAdmissionController.setMemBudgetOverrideForTests(20_000L);
            long before = ExportStats.getSkipReasonCount("websocket_comparison_unavailable");
            for (var handler : handlers) {
                handler.handleTextMessageReceived(textMessage("x".repeat(400), Direction.SERVER_TO_CLIENT));
            }
            assertThat(ExportAdmissionController.liveBytesHeld()).isBetween(1L, 20_000L);
            assertThat(ExportStats.getSkipReasonCount("websocket_comparison_unavailable")).isGreaterThan(before);
            ProxyWebSocketLiveHandler.clearRunState();
            ProxyWebSocketLiveHandler.clearRunState();
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
        }));
    }

    @Test
    void saturatedBinaryCaptureRejectsBeforeCopyAndCountsEveryExportWithoutChangingContinuation() throws Exception {
        configureProxyExport();
        ProxyMessageHandler handler = registerHandler();
        TrafficExportQueueTestSupport.withDrainWorkerDisabled(() -> {
            ExportAdmissionController.setMemBudgetOverrideForTests(20_000L);
            var bytes = mock(burp.api.montoya.core.ByteArray.class);
            when(bytes.length()).thenReturn(10_000);
            var message = mock(burp.api.montoya.proxy.websocket.InterceptedBinaryMessage.class);
            when(message.payload()).thenReturn(bytes);
            when(message.direction()).thenReturn(Direction.CLIENT_TO_SERVER);
            long before = ExportStats.getTrafficDropReasonCount("capture_capacity");
            long failures = ExportStats.getTrafficSourceFailureCount(
                    TrafficRouteBucket.SOURCE_PROXY_WEBSOCKET_LIVE);
            try (var actions = mockStatic(burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction.class)) {
                for (int i = 0; i < 100; i++) handler.handleBinaryMessageToBeSent(message);
                actions.verify(() -> burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction.continueWith(message),
                        times(100));
            }
            verify(bytes, never()).getBytes();
            assertThat(ExportStats.getTrafficDropReasonCount("capture_capacity")).isEqualTo(before + 100);
            assertThat(ExportStats.getTrafficSourceFailureCount(TrafficRouteBucket.SOURCE_PROXY_WEBSOCKET_LIVE))
                    .isEqualTo(failures + 100);
            assertThat(TrafficExportQueue.getCurrentSize()).isZero();
            assertThat(ExportAdmissionController.liveBytesHeld()).isZero();
        });
    }

    private static void configureProxyExport() {
        RuntimeConfig.updateState(new ConfigState.State(
                List.of("traffic"),
                "all",
                List.of(),
                new ConfigState.Sinks(
                        false,
                        null,
                        true,
                        "https://opensearch.url:9200",
                        null,
                        null,
                        false),
                ConfigState.DEFAULT_SETTINGS_SUB,
                List.of("proxy"),
                ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                null));
        RuntimeConfig.setExportRunning(true);
        MontoyaApi api = mock(MontoyaApi.class, Answers.RETURNS_DEEP_STUBS);
        when(api.scope().isInScope(anyString())).thenReturn(true);
        MontoyaApiProvider.set(api);
    }

    private static ProxyMessageHandler registerHandler() {
        ProxyWebSocketCreation creation = mock(ProxyWebSocketCreation.class);
        ProxyWebSocket webSocket = mock(ProxyWebSocket.class);
        HttpRequest upgrade = mock(HttpRequest.class);
        HttpRequest durableUpgrade = mock(HttpRequest.class);
        HttpService service = mock(HttpService.class);
        when(creation.proxyWebSocket()).thenReturn(webSocket);
        when(webSocket.registerProxyMessageHandler(org.mockito.ArgumentMatchers.any()))
                .thenReturn(mock(burp.api.montoya.core.Registration.class));
        when(creation.upgradeRequest()).thenReturn(upgrade);
        when(upgrade.copyToTempFile()).thenReturn(durableUpgrade);
        stubUpgrade(durableUpgrade, service);

        ProxyWebSocketLiveHandler.instance().handleWebSocketCreation(creation);

        ArgumentCaptor<ProxyMessageHandler> captor = ArgumentCaptor.forClass(ProxyMessageHandler.class);
        verify(webSocket).registerProxyMessageHandler(captor.capture());
        return captor.getValue();
    }

    private static void stubUpgrade(HttpRequest upgrade, HttpService service) {
        when(upgrade.httpService()).thenReturn(service);
        when(service.host()).thenReturn("example.com");
        when(service.port()).thenReturn(443);
        when(service.secure()).thenReturn(true);
        when(upgrade.url()).thenReturn("https://example.com/ws");
        when(upgrade.method()).thenReturn("GET");
        when(upgrade.path()).thenReturn("/ws");
        when(upgrade.pathWithoutQuery()).thenReturn("/ws");
        when(upgrade.query()).thenReturn("");
        when(upgrade.fileExtension()).thenReturn("");
        when(upgrade.httpVersion()).thenReturn("HTTP/1.1");
        when(upgrade.headers()).thenReturn(List.of());
        when(upgrade.parameters()).thenReturn(List.of());
        when(upgrade.markers()).thenReturn(List.of());
    }

    private static InterceptedTextMessage textMessage(String payload, Direction direction) {
        InterceptedTextMessage message = mock(InterceptedTextMessage.class);
        Annotations annotations = mock(Annotations.class);
        when(message.payload()).thenReturn(payload);
        when(message.direction()).thenReturn(direction);
        when(message.annotations()).thenReturn(annotations);
        return message;
    }

    private static void withTextActionFactories(Runnable action) {
        MockedStatic<TextMessageReceivedAction> receivedActions =
                mockStatic(TextMessageReceivedAction.class);
        MockedStatic<TextMessageToBeSentAction> sentActions =
                mockStatic(TextMessageToBeSentAction.class);
        try (receivedActions; sentActions) {
            action.run();
        }
    }

    private static Map<String, Object> queuedDocument() {
        LinkedBlockingQueue<?> queue =
                Reflect.getStatic(TrafficExportQueue.class, "queue", LinkedBlockingQueue.class);
        Object head = queue.peek();
        if (head instanceof TrafficQueueEntry entry) {
            return entry.document();
        }
        if (!(head instanceof Map<?, ?> source)) {
            return Map.of();
        }
        Map<String, Object> result = new LinkedHashMap<>();
        for (Map.Entry<?, ?> entry : source.entrySet()) {
            if (entry.getKey() instanceof String key) {
                result.put(key, entry.getValue());
            }
        }
        return result;
    }

    private static Map<?, ?> nestedMap(Map<?, ?> parent, String key) {
        assertThat(parent.get(key)).isInstanceOf(Map.class);
        return (Map<?, ?>) parent.get(key);
    }
}
