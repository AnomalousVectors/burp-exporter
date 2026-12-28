package ai.anomalousvectors.tools.burp.sinks;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.concurrent.CancellationException;
import java.util.function.Supplier;

import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueDefinition;

/**
 * Stable in-memory item keys for sitemap/findings periodic export deduplication.
 *
 * <p>Keys are never written to OpenSearch documents. Sitemap dedupe always uses
 * {@link #sitemapEntryFingerprint(HttpRequestResponse)} so rows that share method and URL but differ
 * in body or annotations remain distinct. Findings use {@link #findingItemKey(AuditIssue)}.</p>
 */
final class SnapshotExportFingerprints {

    private SnapshotExportFingerprints() {}

    /**
     * SHA-256 fingerprint of request bytes, response bytes, and Burp annotations.
     *
     * <p>Used for sitemap periodic deduplication and Repeater tab correlation. Distinct site-map
     * rows that share method and URL but differ in body or annotations produce distinct keys.</p>
     *
     * @param requestResponse site-map or Repeater item; {@code null} yields empty string
     * @return lowercase hex digest, or empty string when {@code requestResponse} is {@code null}
     */
    static String sitemapEntryFingerprint(HttpRequestResponse requestResponse) {
        if (requestResponse == null) {
            return "";
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update((byte) 1);
            updateDigestWithMessage(digest, requestResponse.request());
            digest.update((byte) 2);
            updateDigestWithMessage(digest, requestResponse.response());
            updateDigestWithAnnotations(digest, requestResponse.annotations());
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 digest unavailable", e);
        }
    }

    /**
     * Stable in-memory key for findings periodic deduplication.
     *
     * <p>Combines issue type index, name, base URL, and a SHA-256 digest of {@link AuditIssue#detail()}
     * so distinct issues that share type/name/URL remain separate.</p>
     *
     * @param issue Montoya audit issue; {@code null} yields empty string
     * @return pipe-delimited key; never {@code null}
     */
    static String findingItemKey(AuditIssue issue) {
        return findingItemKey(issue, false);
    }

    static String findingItemKey(AuditIssue issue, boolean requireComplete) {
        return issue == null ? "" : findingIdentity(issue, findingUrl(issue), requireComplete).key();
    }

    /**
     * Shares one admitted read between comparison and document construction. Only the key
     * survives preparation. Null type or detail denotes a failed read; a successful missing
     * value is normalized to zero or empty before constructing the identity.
     */
    record FindingIdentity(AuditIssueDefinition definition, Integer typeId, String name, String url, String detail) {
        String key() {
            // Neither an integer nor a hex digest can contain '?'.
            String digest = detail == null ? "?" : detail.isBlank() ? "" : sha256HexUtf8(detail);
            return (typeId == null ? "?" : typeId.toString()) + "|" + name + "|" + url + "|" + digest;
        }
    }

    static String findingUrl(AuditIssue issue) {
        return nullToEmpty(readField(issue::baseUrl, true));
    }

    static FindingIdentity findingIdentity(AuditIssue issue, String url, boolean requireComplete) {
        AuditIssueDefinition definition = null;
        Integer typeId = null;
        // Reacquire the definition as well if its type accessor rejected a stale object.
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                definition = issue.definition();
                typeId = definition == null ? 0 : definition.typeIndex();
                break;
            } catch (RuntimeException failure) {
                checkFailure(failure, attempt, requireComplete);
            }
        }
        String name = nullToEmpty(readField(issue::name, true));
        String detail = readField(() -> nullToEmpty(issue.detail()), requireComplete);
        return new FindingIdentity(definition, typeId, name, url, detail);
    }

    private static String readField(Supplier<String> reader, boolean required) {
        for (int attempt = 0; attempt < 2; attempt++) {
            try {
                return reader.get();
            } catch (RuntimeException failure) {
                checkFailure(failure, attempt, required);
            }
        }
        return null;
    }

    private static void checkFailure(RuntimeException failure, int attempt, boolean required) {
        if (failure instanceof CancellationException || Thread.currentThread().isInterrupted()
                || ExportRunContext.isStale() || (attempt == 1 && required)) {
            throw failure;
        }
    }

    private static String sha256HexUtf8(String text) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update(text.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest.digest());
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 digest unavailable", e);
        }
    }

    private static void updateDigestWithMessage(MessageDigest digest, HttpRequest request) {
        if (request == null) {
            updateDigestWithBytes(digest, null);
            return;
        }
        updateDigestWithBytes(digest, request.toByteArray().getBytes());
    }

    private static void updateDigestWithMessage(MessageDigest digest, HttpResponse response) {
        if (response == null) {
            updateDigestWithBytes(digest, null);
            return;
        }
        updateDigestWithBytes(digest, response.toByteArray().getBytes());
    }

    private static void updateDigestWithAnnotations(MessageDigest digest, Annotations annotations) {
        digest.update((byte) 3);
        if (annotations == null) {
            digest.update((byte) 0);
            return;
        }
        digest.update((byte) 1);
        String notes = annotations.hasNotes() ? annotations.notes() : null;
        updateDigestWithBytes(digest, notes == null ? null : notes.getBytes(StandardCharsets.UTF_8));
        digest.update((byte) 4);
        HighlightColor color = annotations.hasHighlightColor() ? annotations.highlightColor() : null;
        updateDigestWithBytes(digest, color == null ? null : color.name().getBytes(StandardCharsets.UTF_8));
    }

    // Presence and fixed-width byte lengths prevent field boundaries from moving into content.
    static void updateDigestWithBytes(MessageDigest digest, byte[] bytes) {
        digest.update((byte) (bytes == null ? 0 : 1));
        if (bytes == null) return;
        int length = bytes.length;
        digest.update((byte) (length >>> 24));
        digest.update((byte) (length >>> 16));
        digest.update((byte) (length >>> 8));
        digest.update((byte) length);
        digest.update(bytes);
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }
}
