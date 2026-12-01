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
import java.util.List;
import java.util.Map;
import java.util.concurrent.LinkedBlockingQueue;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.mockito.Answers;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.http.InterceptedRequest;
import burp.api.montoya.proxy.http.ProxyRequestToBeSentAction;
import burp.api.montoya.proxy.websocket.InterceptedTextMessage;
import burp.api.montoya.proxy.websocket.ProxyMessageHandler;
import burp.api.montoya.proxy.websocket.ProxyWebSocket;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreation;
import burp.api.montoya.proxy.websocket.TextMessageReceivedAction;
import burp.api.montoya.proxy.websocket.TextMessageToBeSentAction;
import burp.api.montoya.websocket.Direction;

class ProxyWebSocketLiveHandlerTest {

    @AfterEach
    void tearDown() {
        ProxyWebSocketLiveHandler.clearSessionState();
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
