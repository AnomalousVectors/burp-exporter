package ai.anomalousvectors.tools.burp.sinks;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.function.LongSupplier;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

/**
 * Bounded best-effort association of native Proxy upgrade metadata with live WebSockets.
 *
 * <p>Only fixed-size fingerprints, observed ports and timestamps are retained. Lookups do not
 * read payloads, query History or establish exchange identity. Conflicting observations invalidate
 * subsequent enrichment, not capture or already exported documents. Synchronized map operations
 * serialize admission and expiry; frame handlers read only their connection's volatile port.</p>
 */
final class ProxyWebSocketHandshakeIndex {

    private static final int MAX_ENTRIES = 4_096;
    private static final long RETENTION_NANOS = Duration.ofMinutes(5).toNanos();
    private static final int MAX_HEADERS = 256;
    private static final int MAX_HEADER_LENGTH = 1_024;
    private static final int MAX_HOST_LENGTH = 1_024;
    private static final int MAX_PATH_LENGTH = 8_192;

    private final int capacity;
    private final long retentionNanos;
    private final LongSupplier nanoTime;
    private final LinkedHashMap<String, Candidate> candidates = new LinkedHashMap<>();

    ProxyWebSocketHandshakeIndex() {
        this(MAX_ENTRIES, RETENTION_NANOS, System::nanoTime);
    }

    ProxyWebSocketHandshakeIndex(int capacity, long retentionNanos, LongSupplier nanoTime) {
        if (capacity < 1 || retentionNanos < 1) {
            throw new IllegalArgumentException("Handshake bounds must be positive");
        }
        this.capacity = capacity;
        this.retentionNanos = retentionNanos;
        this.nanoTime = Objects.requireNonNull(nanoTime);
    }

    /** Records optional metadata independently of export readiness; malformed metadata is ignored. */
    void observe(HttpRequest request, Integer listenerPort) {
        String fingerprint = fingerprint(request);
        if (fingerprint == null) {
            return;
        }
        Integer port = listenerPort != null && listenerPort >= 1 && listenerPort <= 65535
                ? listenerPort : null;
        synchronized (this) {
            long now = nanoTime.getAsLong();
            expire(now);
            Candidate candidate = candidates.remove(fingerprint);
            if (candidate == null) {
                candidate = new Candidate(new Association(port), now);
            } else {
                // Retain ambiguity until expiry instead of choosing a request by arrival order.
                if (!Objects.equals(candidate.association.port(), port)) {
                    candidate.association.invalidate();
                }
                candidate.observedAt = now;
            }
            candidates.put(fingerprint, candidate);
            while (candidates.size() > capacity) {
                candidates.pollFirstEntry();
            }
        }
    }

    /** Returns connection-owned metadata, or null when no recent valid candidate is available. */
    Association associate(HttpRequest request) {
        String fingerprint = fingerprint(request);
        if (fingerprint == null) {
            return null;
        }
        synchronized (this) {
            expire(nanoTime.getAsLong());
            Candidate candidate = candidates.get(fingerprint);
            return candidate == null ? null : candidate.association;
        }
    }

    synchronized void clear() {
        candidates.clear();
    }

    synchronized int size() {
        expire(nanoTime.getAsLong());
        return candidates.size();
    }

    private void expire(long now) {
        while (!candidates.isEmpty()) {
            Candidate first = candidates.firstEntry().getValue();
            if (now - first.observedAt < retentionNanos) {
                return;
            }
            candidates.pollFirstEntry();
        }
    }

    private static String fingerprint(HttpRequest request) {
        try {
            // Burp can expose HTTP/2 traffic through an HTTP/1 view; version strings are not gates.
            if (request == null || !"GET".equals(request.method())
                    || !request.hasHeader("Sec-WebSocket-Key")) {
                return null;
            }
            List<HttpHeader> headers = request.headers();
            if (headers == null || headers.size() > MAX_HEADERS) {
                return null;
            }
            String key = null;
            boolean upgrade = false;
            boolean connection = false;
            boolean version = false;
            for (HttpHeader header : headers) {
                if (header == null || header.name() == null) {
                    return null;
                }
                String name = header.name();
                boolean relevant = name.equalsIgnoreCase("Sec-WebSocket-Key")
                        || name.equalsIgnoreCase("Upgrade") || name.equalsIgnoreCase("Connection")
                        || name.equalsIgnoreCase("Sec-WebSocket-Version");
                if (!relevant) {
                    continue;
                }
                String value = header.value();
                if (value == null || value.length() > MAX_HEADER_LENGTH) {
                    return null;
                }
                if (name.equalsIgnoreCase("Sec-WebSocket-Key")) {
                    if (key != null) {
                        return null;
                    }
                    key = value.trim();
                    if (!validKey(key)) {
                        return null;
                    }
                } else if (name.equalsIgnoreCase("Upgrade")) {
                    upgrade |= containsToken(value, "websocket");
                } else if (name.equalsIgnoreCase("Connection")) {
                    connection |= containsToken(value, "upgrade");
                } else {
                    if (version || !"13".equals(value.trim())) {
                        return null;
                    }
                    version = true;
                }
            }
            if (key == null || !upgrade || !connection || !version) {
                return null;
            }
            HttpService service = request.httpService();
            if (service == null) {
                return null;
            }
            String host = service.host();
            String path = request.path();
            int port = service.port();
            if (host == null || host.isEmpty() || host.length() > MAX_HOST_LENGTH
                    || path == null || path.isEmpty() || path.length() > MAX_PATH_LENGTH
                    || port < 1 || port > 65535) {
                return null;
            }
            MessageDigest digest = sha256();
            addPart(digest, host.toLowerCase(Locale.ROOT));
            addPart(digest, Integer.toString(port));
            addPart(digest, Boolean.toString(service.secure()));
            addPart(digest, path);
            addPart(digest, key);
            return HexFormat.of().formatHex(digest.digest());
        } catch (RuntimeException ignored) {
            // Optional enrichment must not interfere with HTTP or WebSocket forwarding/capture.
            return null;
        }
    }

    private static boolean validKey(String key) {
        if (key.length() != 24) {
            return false;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(key);
            return decoded.length == 16 && Base64.getEncoder().encodeToString(decoded).equals(key);
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    private static boolean containsToken(String value, String token) {
        for (String part : value.split(",")) {
            if (token.equalsIgnoreCase(part.trim())) {
                return true;
            }
        }
        return false;
    }

    private static MessageDigest sha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the Java platform", e);
        }
    }

    private static void addPart(MessageDigest digest, String value) {
        byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
        int length = bytes.length;
        digest.update((byte) (length >>> 24));
        digest.update((byte) (length >>> 16));
        digest.update((byte) (length >>> 8));
        digest.update((byte) length);
        digest.update(bytes);
    }

    /** Port validity shared by matching connections without retaining their sockets or requests. */
    static final class Association {
        private volatile Integer listenerPort;

        private Association(Integer listenerPort) {
            this.listenerPort = listenerPort;
        }

        Integer port() {
            return listenerPort;
        }

        private void invalidate() {
            listenerPort = null;
        }
    }

    private static final class Candidate {
        private final Association association;
        private long observedAt;

        private Candidate(Association association, long observedAt) {
            this.association = association;
            this.observedAt = observedAt;
        }
    }
}
