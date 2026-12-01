package ai.anomalousvectors.tools.burp.sinks;

import java.time.Instant;
import java.util.Map;

import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.websocket.BinaryMessage;
import burp.api.montoya.websocket.BinaryMessageAction;
import burp.api.montoya.websocket.Direction;
import burp.api.montoya.websocket.MessageHandler;
import burp.api.montoya.websocket.TextMessage;
import burp.api.montoya.websocket.TextMessageAction;
import burp.api.montoya.websocket.WebSocket;
import burp.api.montoya.websocket.WebSocketCreated;
import burp.api.montoya.websocket.WebSocketCreatedHandler;

/**
 * Live WebSocket export for non-proxy Burp tools (Repeater, Intruder, Scanner, Extensions, etc.).
 *
 * <p>Live Proxy WebSocket frames are exported by {@link ProxyWebSocketLiveHandler}; historic
 * Proxy WebSocket frames are exported by {@link ProxyWebSocketIndexReporter}. This handler uses
 * {@code api.websockets()} and sets
 * {@code websocket.id} / {@code websocket.message_id} to null because Montoya live message types
 * do not expose Burp history identifiers.</p>
 */
public final class ToolWebSocketLiveHandler implements WebSocketCreatedHandler {
    private static final LiveWebSocketRegistry<WebSocket, LiveMessageHandler> CONNECTIONS =
            new LiveWebSocketRegistry<>((socket, handler) -> socket.registerMessageHandler(handler), handler -> {});

    private ToolWebSocketLiveHandler() {}

    /** Returns the singleton handler registered on {@code api.websockets()}. */
    public static WebSocketCreatedHandler instance() {
        return Holder.INSTANCE;
    }

    /** Detaches message handlers and forgets connection metadata on unload or test teardown. */
    public static void clearSessionState() {
        CONNECTIONS.clearSession();
    }

    /** {@inheritDoc} */
    @Override
    public void handleWebSocketCreated(WebSocketCreated creation) {
        if (creation == null) {
            return;
        }
        ToolSource toolSource = creation.toolSource();
        ToolType toolType = toolSource == null ? null : toolSource.toolType();
        if (toolType == ToolType.PROXY) {
            return;
        }
        String toolTypeKey = RuntimeConfig.normalizedToolTypeKey(toolType);
        if (toolTypeKey == null) {
            return;
        }
        WebSocket webSocket = creation.webSocket();
        HttpRequest upgrade = creation.upgradeRequest();
        if (webSocket == null) {
            return;
        }
        CONNECTIONS.track(webSocket, toolTypeKey,
                binding -> new LiveMessageHandler(toolType, upgrade, binding));
    }

    private static final class Holder {
        private static final ToolWebSocketLiveHandler INSTANCE = new ToolWebSocketLiveHandler();
    }

    private static final class LiveMessageHandler implements MessageHandler {

        private final ToolType toolType;
        private final HttpRequest upgradeRequest;
        private final LiveWebSocketRegistry.Binding binding;

        LiveMessageHandler(ToolType toolType, HttpRequest upgradeRequest,
                LiveWebSocketRegistry.Binding binding) {
            this.toolType = toolType;
            this.upgradeRequest = upgradeRequest;
            this.binding = binding;
        }

        /** {@inheritDoc} */
        @Override
        public TextMessageAction handleTextMessage(TextMessage message) {
            if (message != null) {
                binding.observe(() -> {
                    LiveWebSocketCapture.export(binding, upgradeRequest, toolType.toolName(),
                            TrafficRouteBucket.fromToolLabel(toolType.toolName()), null,
                            reserve -> new LiveWebSocketCapture.Frame(
                                    LiveWebSocketCapture.text(message.payload(), reserve),
                                    direction(message.direction()), "TEXT", null, null), null);
                });
            }
            return message == null ? TextMessageAction.continueWith("") : TextMessageAction.continueWith(message);
        }

        /** {@inheritDoc} */
        @Override
        public BinaryMessageAction handleBinaryMessage(BinaryMessage message) {
            if (message != null) binding.observe(() -> LiveWebSocketCapture.export(
                    binding, upgradeRequest, toolType.toolName(),
                    TrafficRouteBucket.fromToolLabel(toolType.toolName()), null,
                    reserve -> new LiveWebSocketCapture.Frame(
                            LiveWebSocketCapture.binary(message.payload(), reserve),
                            direction(message.direction()), "BINARY", null, null), null));
            return message == null
                    ? BinaryMessageAction.continueWith(ByteArray.byteArray(new byte[0]))
                    : BinaryMessageAction.continueWith(message);
        }

        /** {@inheritDoc} */
        @Override
        public void onClose() {
            binding.close();
        }

        private static String direction(Direction direction) {
            return direction == null ? null : direction.name();
        }
    }

    /**
     * Builds a traffic-index WebSocket document for a live tool frame.
     *
     * @param toolType Burp tool that owns the socket
     * @param upgrade WebSocket upgrade request
     * @param payloadBytes frame payload bytes
     * @param direction frame direction
     * @return document map, or {@code null} when filtered or inputs are incomplete
     */
    static Map<String, Object> buildLiveDocument(
            ToolType toolType,
            HttpRequest upgrade,
            byte[] payloadBytes,
            Direction direction) {
        return buildLiveDocument(
                toolType,
                upgrade,
                payloadBytes,
                direction,
                WebSocketTrafficDocumentBuilder.inferPayloadType(payloadBytes));
    }

    static Map<String, Object> buildLiveDocument(
            ToolType toolType,
            HttpRequest upgrade,
            byte[] payloadBytes,
            Direction direction,
            String messageType) {
        MontoyaApi api = MontoyaApiProvider.get();
        String wsTime = Instant.now().toString();
        String reporter = toolType == null ? null : toolType.toolName();
        return WebSocketTrafficDocumentBuilder.build(new WebSocketTrafficDocumentBuilder.Input(
                api,
                upgrade,
                "ToolWebSocketLive",
                reporter,
                null,
                null,
                null,
                null,
                direction == null ? null : direction.name(),
                payloadBytes,
                messageType,
                null,
                null,
                wsTime,
                null,
                null));
    }
}
