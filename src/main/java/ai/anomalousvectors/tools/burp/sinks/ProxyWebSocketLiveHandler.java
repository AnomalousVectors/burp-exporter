package ai.anomalousvectors.tools.burp.sinks;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;

import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.websocket.BinaryMessageReceivedAction;
import burp.api.montoya.proxy.websocket.BinaryMessageToBeSentAction;
import burp.api.montoya.proxy.websocket.InterceptedBinaryMessage;
import burp.api.montoya.proxy.websocket.InterceptedTextMessage;
import burp.api.montoya.proxy.websocket.ProxyMessageHandler;
import burp.api.montoya.proxy.websocket.ProxyWebSocket;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreation;
import burp.api.montoya.proxy.websocket.ProxyWebSocketCreationHandler;
import burp.api.montoya.proxy.websocket.TextMessageReceivedAction;
import burp.api.montoya.proxy.websocket.TextMessageToBeSentAction;
import burp.api.montoya.websocket.Direction;

/** Captures final live Proxy WebSocket frames from Proxy-specific Montoya callbacks. */
public final class ProxyWebSocketLiveHandler implements ProxyWebSocketCreationHandler {

    static final String RECEIVED_TO_SENT = "RECEIVED_TO_SENT";
    private static final int MAX_PENDING_FRAMES_PER_CONNECTION = 1_024;
    private static final long MAX_PENDING_BYTES_PER_CONNECTION = 8L * 1_024L * 1_024L;
    private static final ProxyWebSocketLiveHandler INSTANCE = new ProxyWebSocketLiveHandler();
    private static final ProxyWebSocketHandshakeIndex HANDSHAKES = new ProxyWebSocketHandshakeIndex();
    private static final LiveWebSocketRegistry<ProxyWebSocket, LiveConnectionHandler> CONNECTIONS =
            new LiveWebSocketRegistry<>(
                    (socket, handler) -> socket.registerProxyMessageHandler(handler),
                    handler -> handler.clearPending());

    private ProxyWebSocketLiveHandler() {}

    /**
     * Returns the singleton creation handler registered with the Proxy API.
     *
     * @return shared handler
     */
    public static ProxyWebSocketCreationHandler instance() {
        return INSTANCE;
    }

    /**
     * Releases received payloads while preserving comparison positions for active registrations.
     *
     * <p>Runtime transitions own handler detachment. Later final callbacks consume discarded
     * positions without comparing another frame's payload. Safe to call repeatedly.</p>
     */
    public static void clearRunState() {
        CONNECTIONS.clearPayloads();
    }

    /** Detaches message handlers and forgets connection metadata on unload or test teardown. */
    public static void clearSessionState() {
        CONNECTIONS.clearSession();
        HANDSHAKES.clear();
    }

    /** Observes native upgrade metadata even while export is stopped, without retaining payloads. */
    static void observeHandshake(HttpRequest request, Integer listenerPort) {
        HANDSHAKES.observe(request, listenerPort);
    }

    /** {@inheritDoc} */
    @Override
    public void handleWebSocketCreation(ProxyWebSocketCreation creation) {
        if (creation == null) {
            return;
        }
        ProxyWebSocket webSocket = creation.proxyWebSocket();
        if (webSocket == null) {
            return;
        }
        HttpRequest original = creation.upgradeRequest();
        ProxyWebSocketHandshakeIndex.Association association = HANDSHAKES.associate(original);
        HttpRequest upgrade = durableRequest(original);
        CONNECTIONS.track(webSocket, "proxy",
                binding -> new LiveConnectionHandler(upgrade, association, binding));
    }

    private static HttpRequest durableRequest(HttpRequest request) {
        if (request == null) {
            return null;
        }
        try {
            return request.copyToTempFile();
        } catch (RuntimeException ignored) {
            return request;
        }
    }

    private static final class LiveConnectionHandler implements ProxyMessageHandler {

        private final HttpRequest upgradeRequest;
        private final ProxyWebSocketHandshakeIndex.Association association;
        private final LiveWebSocketRegistry.Binding binding;
        private final Map<StageKey, StageBuffer> receivedByStage = new java.util.EnumMap<>(StageKey.class);
        private int pendingFrames;
        private long pendingBytes;

        private LiveConnectionHandler(HttpRequest upgradeRequest,
                ProxyWebSocketHandshakeIndex.Association association,
                LiveWebSocketRegistry.Binding binding) {
            this.upgradeRequest = upgradeRequest;
            this.association = association;
            this.binding = binding;
            for (StageKey key : StageKey.values()) {
                receivedByStage.put(key, new StageBuffer());
            }
        }

        /** {@inheritDoc} */
        @Override
        public TextMessageReceivedAction handleTextMessageReceived(InterceptedTextMessage message) {
            if (message != null) {
                binding.observe(() -> remember(
                        StageKey.of(message.direction(), true),
                        reserve -> LiveWebSocketCapture.text(message.payload(), reserve).orEmpty()));
                return TextMessageReceivedAction.continueWith(message);
            }
            return TextMessageReceivedAction.continueWith("");
        }

        /** {@inheritDoc} */
        @Override
        public TextMessageToBeSentAction handleTextMessageToBeSent(InterceptedTextMessage message) {
            if (message != null) {
                binding.observe(() -> exportFinal(
                        StageKey.of(message.direction(), true),
                        reserve -> LiveWebSocketCapture.text(message.payload(), reserve).orEmpty(),
                        message.direction(),
                        "TEXT",
                        () -> message.annotations()));
                return TextMessageToBeSentAction.continueWith(message);
            }
            return TextMessageToBeSentAction.continueWith("");
        }

        /** {@inheritDoc} */
        @Override
        public BinaryMessageReceivedAction handleBinaryMessageReceived(InterceptedBinaryMessage message) {
            if (message != null) {
                binding.observe(() -> remember(
                        StageKey.of(message.direction(), false),
                        reserve -> LiveWebSocketCapture.binary(message.payload(), reserve).orEmpty()));
                return BinaryMessageReceivedAction.continueWith(message);
            }
            return BinaryMessageReceivedAction.continueWith(ByteArray.byteArray(new byte[0]));
        }

        /** {@inheritDoc} */
        @Override
        public BinaryMessageToBeSentAction handleBinaryMessageToBeSent(InterceptedBinaryMessage message) {
            if (message != null) {
                binding.observe(() -> exportFinal(
                        StageKey.of(message.direction(), false),
                        reserve -> LiveWebSocketCapture.binary(message.payload(), reserve).orEmpty(),
                        message.direction(),
                        "BINARY",
                        () -> message.annotations()));
                return BinaryMessageToBeSentAction.continueWith(message);
            }
            return BinaryMessageToBeSentAction.continueWith(ByteArray.byteArray(new byte[0]));
        }

        /** {@inheritDoc} */
        @Override
        public void onClose() {
            binding.close();
        }

        private synchronized void remember(StageKey key, LiveWebSocketCapture.PayloadSource source) {
            if (!binding.isActive() || key == null) {
                return;
            }
            StageBuffer stage = receivedByStage.get(key);
            LiveWebSocketCapture.Received snapshot = LiveWebSocketCapture.receive(binding, upgradeRequest, source);
            if (snapshot == null || pendingFrames >= MAX_PENDING_FRAMES_PER_CONNECTION
                    || snapshot.payload().lengthBound() > MAX_PENDING_BYTES_PER_CONNECTION - pendingBytes) {
                if (snapshot != null) {
                    snapshot.close();
                    LiveTrafficPreparation.comparisonUnavailable(binding.run(), null);
                }
                // Losing a middle slot must not compare the next final frame with its neighbor.
                // Collapse the stage to a constant-size unavailable prefix, releasing every owner.
                stage.unavailable += stage.pending.size() + 1L;
                releaseStage(stage);
                return;
            }
            stage.pending.addLast(snapshot);
            pendingFrames++;
            pendingBytes += snapshot.payload().lengthBound();
        }

        private void exportFinal(
                StageKey key,
                LiveWebSocketCapture.PayloadSource source,
                Direction direction,
                String messageType,
                java.util.function.Supplier<Annotations> annotations) {
            LiveWebSocketCapture.Received received = take(key);
            LiveWebSocketCapture.export(binding, upgradeRequest, "Proxy", TrafficRouteBucket.proxyWebSocketLive(),
                    association == null ? null : association.port(), reserve -> {
                        var payload = source.snapshot(reserve);
                        var notes = annotations.get();
                        return new LiveWebSocketCapture.Frame(payload,
                                direction == null ? null : direction.name(), messageType,
                                annotationNotes(notes), annotationHighlight(notes));
                    }, received);
        }

        private synchronized LiveWebSocketCapture.Received take(StageKey key) {
            if (key == null) {
                return null;
            }
            StageBuffer stage = receivedByStage.get(key);
            if (stage.unavailable > 0) {
                stage.unavailable--;
                return null;
            }
            var value = stage.pending.pollFirst();
            if (value != null) {
                pendingFrames--;
                pendingBytes -= value.payload().lengthBound();
            }
            return value;
        }

        private void releaseStage(StageBuffer stage) {
            for (var value : stage.pending) {
                pendingFrames--;
                pendingBytes -= value.payload().lengthBound();
                value.close();
            }
            stage.pending.clear();
        }

        private synchronized void clearPending() {
            boolean active = binding.isActive();
            for (StageBuffer stage : receivedByStage.values()) {
                // An active registration can still receive final callbacks for released payloads.
                stage.unavailable = active ? stage.unavailable + stage.pending.size() : 0L;
                releaseStage(stage);
            }
            pendingFrames = 0;
            pendingBytes = 0L;
        }

        private static final class StageBuffer {
            private final Deque<LiveWebSocketCapture.Received> pending = new ArrayDeque<>();
            private long unavailable;
        }
    }

    private enum StageKey {
        CLIENT_TEXT,
        SERVER_TEXT,
        CLIENT_BINARY,
        SERVER_BINARY;

        private static StageKey of(Direction direction, boolean text) {
            if (direction == null) {
                return null;
            }
            if (direction == Direction.CLIENT_TO_SERVER) {
                return text ? CLIENT_TEXT : CLIENT_BINARY;
            }
            return text ? SERVER_TEXT : SERVER_BINARY;
        }
    }

    private static String annotationNotes(Annotations annotations) {
        return annotations != null && annotations.hasNotes() ? annotations.notes() : null;
    }

    private static String annotationHighlight(Annotations annotations) {
        if (annotations == null || !annotations.hasHighlightColor() || annotations.highlightColor() == null) {
            return null;
        }
        return annotations.highlightColor().name();
    }
}
