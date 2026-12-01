package ai.anomalousvectors.tools.burp.sinks;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.function.LongConsumer;
import java.util.function.Function;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.requests.HttpRequest;

/** Shares source-thread snapshots and deferred frame representations across live WebSocket sources. */
final class LiveWebSocketCapture {
    private LiveWebSocketCapture() { }

    @FunctionalInterface
    interface PayloadSource {
        Payload snapshot(LongConsumer reserve);
    }

    record Payload(String text, byte[] binary) {
        byte[] bytes() {
            return text == null ? binary : text.getBytes(StandardCharsets.UTF_8);
        }

        long lengthBound() {
            return text == null ? binary == null ? 0L : binary.length : 3L * text.length();
        }

        Payload orEmpty() {
            return text == null && binary == null ? new Payload(null, new byte[0]) : this;
        }
    }

    record Frame(Payload payload, String direction, String type, String notes, String highlight) { }

    static Payload text(String value, LongConsumer reserve) {
        // Include UTF-8, Base64 and decoded text while the immutable source String is retained.
        reserve.accept(128L + (value == null ? 0L : 24L * value.length()));
        return new Payload(value, null);
    }

    static Payload binary(ByteArray value, LongConsumer reserve) {
        long length = value == null ? 0L : Math.max(0, value.length());
        reserve.accept(128L + 8L * length);
        byte[] bytes = value == null ? null : value.getBytes();
        if (bytes == null) return new Payload(null, null);
        if (bytes.length > length) reserve.accept(8L * (bytes.length - length));
        return new Payload(null, bytes.clone());
    }

    /** Optional comparison ownership shares the same byte pool as accepted export work. */
    static final class Received implements AutoCloseable {
        private Payload payload;
        private final LiveTrafficPreparation.Capture owner;

        private Received(Payload payload, LiveTrafficPreparation.Capture owner) {
            this.payload = payload;
            this.owner = owner;
        }

        Payload payload() {
            return payload;
        }

        /** Releases comparison ownership exactly once. */
        @Override
        public void close() {
            payload = null;
            owner.close();
        }
    }

    static Received receive(LiveWebSocketRegistry.Binding binding, HttpRequest request, PayloadSource source) {
        var owner = LiveTrafficPreparation.begin(binding.run(), "Proxy");
        try {
            owner.reserveBodyBytes(128L);
            if (WebSocketTrafficDocumentBuilder.prepareUpgrade(MontoyaApiProvider.get(), request,
                    "LiveWebSocket", owner::reserveBodyBytes) == null) {
                owner.close();
                return null;
            }
            return new Received(source.snapshot(owner::reserveBodyBytes), owner);
        } catch (LiveTrafficPreparation.CapacityException e) {
            owner.close();
            LiveTrafficPreparation.comparisonUnavailable(binding.run(), null);
            return null;
        } catch (RuntimeException e) {
            owner.close();
            LiveTrafficPreparation.comparisonUnavailable(binding.run(), e);
            return null;
        }
    }

    /** Snapshots before returning to Burp; capacity rejection never waits or forwards work inline. */
    static void export(LiveWebSocketRegistry.Binding binding, HttpRequest request, String reporter,
            TrafficRouteBucket.Route route, Integer listenerPort, Function<LongConsumer, Frame> snapshot,
            Received received) {
        var capture = LiveTrafficPreparation.begin(binding.run(), reporter);
        capture.route(route);
        if (received != null) {
            capture.whenClosed(received::close);
            capture.releaseOptionalOnPressure(() -> {
                received.close();
                LiveTrafficPreparation.comparisonUnavailable(binding.run(), null);
            });
        }
        boolean transferred = false;
        try {
            if (!binding.isActive()) return;
            var upgrade = WebSocketTrafficDocumentBuilder.prepareUpgrade(
                    MontoyaApiProvider.get(), request, "LiveWebSocket", capture::reserveBodyBytes);
            if (upgrade == null) {
                ExportStats.recordSkipReason(ExportStats.SKIP_REASON_SCOPE, 1);
                return;
            }
            // The supplier is evaluated only after scope acceptance, still on the callback thread.
            Frame frame = snapshot.apply(capture::reserveBodyBytes);
            var input = new WebSocketTrafficDocumentBuilder.Input(null, null, "LiveWebSocket", reporter,
                    null, listenerPort, null, null, frame.direction(), null, frame.type(), null, null,
                    Instant.now().toString(), frame.notes(), frame.highlight());
            var document = WebSocketTrafficDocumentBuilder.metadata(input, upgrade);
            capture.defer(document, route, () -> {
                byte[] bytes = frame.payload().bytes();
                WebSocketTrafficDocumentBuilder.completePayload(document, bytes);
                if (received != null && received.payload() != null) {
                    var websocket = ai.anomalousvectors.tools.burp.utils.StringKeyedMaps.nested(
                            document, "websocket", java.util.LinkedHashMap::new);
                    websocket.put("change_stages", Arrays.equals(received.payload().bytes(), bytes)
                            ? List.of() : List.of(ProxyWebSocketLiveHandler.RECEIVED_TO_SENT));
                }
            }, upgrade.request().message());
            if (binding.isActive()) transferred = LiveTrafficPreparation.submit(capture);
        } catch (LiveTrafficPreparation.CapacityException e) {
            capture.reject("capture_capacity", null);
        } catch (RuntimeException e) {
            capture.reject("capture_failed", e);
        } finally {
            if (!transferred) capture.close();
        }
    }
}
