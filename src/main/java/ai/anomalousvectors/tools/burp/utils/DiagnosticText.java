package ai.anomalousvectors.tools.burp.utils;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.HexFormat;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;

/**
 * Normalizes untrusted text before it reaches user-facing diagnostics.
 *
 * <p>Exceptions, configuration files, databases, and intermediary gateways can supply captured
 * field values, credentials, multi-line text, or very large details. This boundary applies known
 * credential redaction and UTF-8 byte limits before a message reaches the shared logging listener
 * bus. It does not claim to discover arbitrary secrets.</p>
 *
 * <p>Thread-safe. The lazy fingerprint key is private to this loaded class. Credential values
 * are copied from the in-memory session store while constructing a diagnostic string. Explicit
 * operation credentials remain thread-confined until their diagnostic owner returns.</p>
 */
public final class DiagnosticText {
    private static final ThreadLocal<List<String>> OPERATION_CREDENTIALS = new ThreadLocal<>();

    /**
     * A diagnostic-owning operation that may throw its original checked exception.
     * @param <T> result type
     * @param <E> checked failure type
     */
    @FunctionalInterface
    public interface Operation<T, E extends Exception> {
        /**
         * Runs on the caller's thread.
         * @return operation result
         * @throws E when the operation fails
         */
        T run() throws E;
    }

    /**
     * Runs an operation with additional short-lived credential redaction.
     *
     * <p>Only credential references are retained, never requests, responses or log entries.
     * Diagnostic calls do not buffer log entries or wait for response arrival. The context is
     * confined to the calling thread, is not inherited by workers, and is removed even on failure.
     * Nested calls extend the current operation so downstream diagnostics retain the credentials
     * actually used by its transport. Async response handlers must return to this owner before
     * publishing diagnostics.</p>
     *
     * @param credentials sensitive values; empty values are ignored
     * @param operation bounded-lifetime owner of response/error conversion
     * @param <T> result type
     * @param <E> checked failure type
     * @return operation result
     * @throws E original operation failure
     */
    public static <T, E extends Exception> T withCredentials(
            List<String> credentials, Operation<T, E> operation) throws E {
        boolean owner = OPERATION_CREDENTIALS.get() == null;
        if (owner) OPERATION_CREDENTIALS.set(new ArrayList<>());
        try {
            addOperationCredentials(credentials);
            return operation.run();
        } finally {
            if (owner) OPERATION_CREDENTIALS.remove();
        }
    }

    /**
     * Adds resolved signing or transport credentials to the current diagnostic operation.
     *
     * <p>Does nothing outside an operation. Never retains values in a global or worker-inherited
     * registry. Callers must not include message payloads or credential-file contents.</p>
     * @param credentials sensitive credential values; empty values are ignored
     */
    public static void addOperationCredentials(List<String> credentials) {
        List<String> active = OPERATION_CREDENTIALS.get();
        if (active != null) {
            for (String value : credentials) addIfPresent(active, value);
        }
    }

    /** Maximum UTF-8 bytes retained from a response body. */
    public static final int RESPONSE_BODY_PREVIEW_BYTES = 4 * 1024;

    /** Maximum UTF-8 bytes emitted for one complete response diagnostic. */
    public static final int RESPONSE_DIAGNOSTIC_BYTES = 8 * 1024;

    /** Maximum UTF-8 bytes in an exception summary, including its type. */
    public static final int EXCEPTION_BYTES = 1_024;

    /** Maximum UTF-8 bytes in a configuration value, path, or display label preview. */
    public static final int VALUE_BYTES = 512;

    private static final int MAX_SOURCE_CHARS = 16 * 1024;
    private static final String REDACTED = "***";
    private static final String TRUNCATED = "... [truncated]";
    private static final String TOKEN_CHARACTER = "[\\p{L}\\p{N}._~+/@=\\-]";

    private static final Pattern AUTHORIZATION_SCHEME = Pattern.compile(
            "(?i)(\\b(?:basic|bearer|apikey)\\s+)([^\\s,;]+)");
    private static final Pattern SENSITIVE_HEADER = Pattern.compile(
            "(?im)^((?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|"
                    + "x-amz-security-token|x-amz-signature)\\s*:)\\s*.*$");
    private static final Pattern SENSITIVE_INLINE_HEADER = Pattern.compile(
            "(?i)(\\b(?:x-api-key|x-auth-token|x-amz-security-token|x-amz-signature)\\s*:\\s*)"
                    + "([^\\s,;]+)");
    private static final Pattern SENSITIVE_JSON_FIELD = Pattern.compile(
            "(?i)([\\\"](?:password|passwd|passphrase|api[_-]?key|apikey|client[_-]?secret|"
                    + "bearer[_-]?token|token|session[_-]?token|secret[_-]?access[_-]?key|"
                    + "access[_-]?key[_-]?id|authorization)"
                    + "[\\\"]\\s*:\\s*[\\\"])([^\\\"]*)([\\\"])");
    private static final Pattern SENSITIVE_PARAMETER = Pattern.compile(
            "(?i)((?:^|[?&;\\s])(?:password|passwd|passphrase|api[_-]?key|apikey|client[_-]?secret|"
                    + "bearer[_-]?token|token|session[_-]?token|secret[_-]?access[_-]?key|"
                    + "access[_-]?key[_-]?id|authorization|x-amz-credential|x-amz-signature|"
                    + "x-amz-security-token)"
                    + "\\s*=\\s*)([^&;\\s]+)");
    private static final Pattern FIELD_VALUE_PREVIEW = Pattern.compile(
            "(?i)(preview of field(?:'s)? value\\s*:\\s*)(?:\\[[^\\]]*]|\\\"[^\\\"]*\\\"|'[^']*'|\\S+)");

    private static final Pattern URI_USER_INFO = Pattern.compile("(?i)(https?://)[^\\s/?#]*@");

    private DiagnosticText() {
        throw new AssertionError("No instances");
    }

    /**
     * Returns a bounded, redacted, single-line diagnostic value with distinct truncation identity.
     *
     * <p>Short values use the existing normalization policy. Shortened values include their
     * original UTF-16 length and a keyed fingerprint of the complete original value. Fingerprints
     * are stable within this extension load; the private ephemeral key prevents a diagnostic from
     * exposing an offline guessable digest of an embedded credential. Hashing is performed only
     * for shortened details, with fixed-size scratch storage. This is not a traffic identity.</p>
     *
     * @param value diagnostic detail; {@code null} produces empty text
     * @param maxUtf8Bytes inclusive output budget; non-positive produces empty text
     * @return normalized preview; the original text is not retained
     */
    public static String preview(String value, int maxUtf8Bytes) {
        if (value == null || value.isEmpty() || maxUtf8Bytes <= 0) return "";
        String normalized = singleLine(value, MAX_SOURCE_CHARS * 4);
        if (value.length() <= MAX_SOURCE_CHARS
                && normalized.getBytes(StandardCharsets.UTF_8).length <= maxUtf8Bytes) {
            return normalized;
        }
        String marker = "... [truncated; chars=" + value.length()
                + "; id=" + fingerprint(value) + "]";
        return truncateUtf8(normalized, maxUtf8Bytes, marker, true);
    }

    /**
     * Returns a standard preview for a configuration value, path, or user-supplied label.
     *
     * @param value untrusted diagnostic detail; may be {@code null}
     * @return single-line preview bounded by {@link #VALUE_BYTES}
     */
    public static String value(String value) {
        return preview(value, VALUE_BYTES);
    }

    /**
     * Returns a bounded exception type and message without retaining its throwable or stack.
     *
     * @param failure exception whose detail is displayed; {@code null} produces {@code unknown}
     * @return redacted single-line summary bounded by {@link #EXCEPTION_BYTES}
     */
    public static String exceptionMessage(Throwable failure) {
        if (failure == null) return "unknown";
        String type = singleLine(failure.getClass().getSimpleName(), 128);
        if (type.isBlank()) type = "Exception";
        String message = failure.getMessage();
        if (message == null || message.isBlank()) return type;
        return type + ": " + preview(message,
                EXCEPTION_BYTES - type.getBytes(StandardCharsets.UTF_8).length - 2);
    }

    /** Fingerprints UTF-16 code units so malformed surrogate sequences remain distinguishable. */
    private static String fingerprint(String value) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(FingerprintKey.VALUE);
            byte[] block = new byte[4_096];
            int used = 0;
            for (int i = 0; i < value.length(); i++) {
                char unit = value.charAt(i);
                block[used++] = (byte) (unit >>> 8);
                block[used++] = (byte) unit;
                if (used == block.length) {
                    mac.update(block);
                    used = 0;
                }
            }
            if (used > 0) mac.update(block, 0, used);
            return HexFormat.of().formatHex(mac.doFinal());
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("Diagnostic fingerprint unavailable", failure);
        }
    }

    /** Initialized only when a diagnostic actually needs truncation identity. */
    private static final class FingerprintKey {
        private static final SecretKey VALUE = create();

        private static SecretKey create() {
            try {
                KeyGenerator generator = KeyGenerator.getInstance("HmacSHA256");
                generator.init(256);
                return generator.generateKey();
            } catch (GeneralSecurityException failure) {
                throw new IllegalStateException("Diagnostic fingerprint key unavailable", failure);
            }
        }
    }

    /**
     * Returns one bounded line suitable for a structured diagnostic field.
     *
     * @param value untrusted diagnostic value; {@code null} becomes empty
     * @param maxUtf8Bytes inclusive UTF-8 byte limit; non-positive returns empty
     * @return redacted, line-normalized, byte-bounded text
     */
    public static String singleLine(String value, int maxUtf8Bytes) {
        if (value == null || maxUtf8Bytes <= 0) {
            return "";
        }
        List<String> credentials = knownCredentialValues();
        String lineStructured = redactKnownValues(boundedSource(value, credentials), credentials)
                .replace("\r\n", "\n")
                .replace('\r', '\n')
                .replace('\u0085', '\n')
                .replace('\u2028', '\n')
                .replace('\u2029', '\n')
                .replaceAll("[\\p{Cc}&&[^\\n\\t]]", " ");
        String normalized = redactPatterns(lineStructured)
                .replaceAll("[\\n\\t\\f]+", " ")
                .replaceAll(" +", " ")
                .strip();
        return truncateUtf8(normalized, maxUtf8Bytes, TRUNCATED, false);
    }

    /**
     * Returns a bounded, redacted response-body preview.
     *
     * <p>Line structure is retained for JSON and gateway HTML readability. Callers must indent or
     * otherwise label the returned text so continuation lines cannot resemble independent log
     * events.</p>
     *
     * @param body raw response body; {@code null} becomes empty
     * @return bounded preview with a truncation marker when applicable
     */
    public static String responseBodyPreview(String body) {
        if (body == null || body.isBlank()) {
            return "";
        }
        boolean sourceTruncated = body.length() > MAX_SOURCE_CHARS;
        List<String> credentials = knownCredentialValues();
        String normalized = redactKnownValues(boundedSource(body, credentials), credentials)
                .replace("\r\n", "\n")
                .replace('\r', '\n')
                .replaceAll("[\\p{Cc}&&[^\\n\\t]]", " ")
                .stripTrailing();
        String redacted = redactPatterns(normalized);
        String bounded = truncateUtf8(redacted, RESPONSE_BODY_PREVIEW_BYTES, "", false);
        boolean byteTruncated = !bounded.equals(redacted);
        if (!sourceTruncated && !byteTruncated) {
            return bounded;
        }
        return truncateUtf8(redacted, RESPONSE_BODY_PREVIEW_BYTES, "\n" + TRUNCATED, true);
    }

    /**
     * Returns a bounded, redacted multi-line diagnostic.
     *
     * <p>Line structure is retained, carriage returns are normalized, and control characters other
     * than newlines and tabs are replaced. This is the final envelope boundary for a response
     * diagnostic after its status, headers, and body preview have been assembled.</p>
     *
     * @param value assembled diagnostic text; {@code null} becomes empty
     * @param maxUtf8Bytes inclusive UTF-8 byte limit; non-positive returns empty
     * @return redacted, normalized, byte-bounded text
     */
    public static String multiLine(String value, int maxUtf8Bytes) {
        if (value == null || maxUtf8Bytes <= 0) {
            return "";
        }
        boolean sourceTruncated = value.length() > MAX_SOURCE_CHARS;
        List<String> credentials = knownCredentialValues();
        String normalized = redactKnownValues(boundedSource(value, credentials), credentials)
                .replace("\r\n", "\n")
                .replace('\r', '\n')
                .replaceAll("[\\p{Cc}&&[^\\n\\t]]", " ")
                .stripTrailing();
        String redacted = redactPatterns(normalized);
        String bounded = truncateUtf8(redacted, maxUtf8Bytes, "", false);
        if (!sourceTruncated && bounded.equals(redacted)) {
            return bounded;
        }
        return truncateUtf8(redacted, maxUtf8Bytes, "\n" + TRUNCATED, true);
    }

    /**
     * Returns a bounded line for a response header already classified by its caller.
     *
     * @param line header name/value line
     * @return safe header line
     */
    public static String headerLine(String line) {
        return singleLine(line, 1_024);
    }

    /**
     * Returns a bounded description of an exception chain.
     *
     * @param failure exception chain root; may be {@code null}
     * @return non-empty single-line diagnostic
     */
    public static String exceptionChain(Throwable failure) {
        if (failure == null) {
            return "unknown";
        }
        StringBuilder detail = new StringBuilder(256);
        Throwable current = failure;
        int depth = 0;
        while (current != null && depth < 5) {
            if (detail.length() > 0) {
                detail.append(" <- ");
            }
            detail.append(current.getClass().getSimpleName());
            String message = singleLine(current.getMessage(), 256);
            if (!message.isBlank()) {
                detail.append(": ").append(message);
            }
            Throwable cause = current.getCause();
            if (cause == current) {
                break;
            }
            current = cause;
            depth++;
        }
        if (current != null) {
            detail.append(" <- ...");
        }
        return truncateUtf8(detail.toString(), 600, TRUNCATED, false);
    }

    private static String boundedSource(String value, List<String> credentials) {
        if (value.length() <= MAX_SOURCE_CHARS) return value;
        int limit = MAX_SOURCE_CHARS;
        // Do not expose the beginning of a known credential cut by the source-work envelope.
        for (String secret : credentials) {
            int start = Math.max(0, MAX_SOURCE_CHARS - secret.length() + 1);
            int end = (int) Math.min((long) value.length(), (long) MAX_SOURCE_CHARS + secret.length() - 1L);
            int crossing = value.indexOf(secret, start, end);
            if (crossing >= 0 && crossing < MAX_SOURCE_CHARS) limit = Math.min(limit, crossing);
        }
        return value.substring(0, limit) + (limit < MAX_SOURCE_CHARS ? REDACTED : "");
    }

    /** Matches opaque values before normalization can change their line endings or controls. */
    private static String redactKnownValues(String value, List<String> credentials) {
        String redacted = value;
        for (String secret : credentials) {
            redacted = redactKnownCredentialValue(redacted, secret);
        }
        return redacted;
    }

    private static String redactPatterns(String value) {
        String redacted = value;
        redacted = replaceGroup(AUTHORIZATION_SCHEME, redacted, 1);
        redacted = replaceGroup(SENSITIVE_HEADER, redacted, 1);
        redacted = replaceGroup(SENSITIVE_INLINE_HEADER, redacted, 1);
        redacted = replaceOuterGroups(SENSITIVE_JSON_FIELD, redacted);
        redacted = replaceGroup(SENSITIVE_PARAMETER, redacted, 1);
        redacted = URI_USER_INFO.matcher(redacted).replaceAll("$1***@");
        return replaceGroup(FIELD_VALUE_PREVIEW, redacted, 1);
    }

    private static String redactKnownCredentialValue(String input, String secret) {
        Pattern boundedSecret = Pattern.compile(
                "(?<!" + TOKEN_CHARACTER + ")"
                        + Pattern.quote(secret)
                        + "(?!" + TOKEN_CHARACTER + ")");
        return boundedSecret.matcher(input).replaceAll(Matcher.quoteReplacement(REDACTED));
    }

    private static String replaceGroup(Pattern pattern, String input, int preservedGroup) {
        Matcher matcher = pattern.matcher(input);
        StringBuffer output = new StringBuffer(input.length());
        while (matcher.find()) {
            matcher.appendReplacement(
                    output,
                    Matcher.quoteReplacement(matcher.group(preservedGroup) + REDACTED));
        }
        matcher.appendTail(output);
        return output.toString();
    }

    private static String replaceOuterGroups(Pattern pattern, String input) {
        Matcher matcher = pattern.matcher(input);
        StringBuffer output = new StringBuffer(input.length());
        while (matcher.find()) {
            matcher.appendReplacement(
                    output,
                    Matcher.quoteReplacement(matcher.group(1) + REDACTED + matcher.group(3)));
        }
        matcher.appendTail(output);
        return output.toString();
    }

    private static List<String> knownCredentialValues() {
        List<String> values = SecureCredentialStore.withSnapshot(DiagnosticText::sessionCredentialValues);
        List<String> active = OPERATION_CREDENTIALS.get();
        if (active != null) {
            for (String value : active) addIfPresent(values, value);
        }
        values.sort(Comparator.comparingInt((String value) -> value.length()).reversed());
        return values;
    }

    private static List<String> sessionCredentialValues() {
        List<String> values = new ArrayList<>();
        for (ConfigState.SearchDestination destination : ConfigState.SearchDestination.values()) {
            String key = destination.configKey();
            SecureCredentialStore.BasicCredentials basic =
                    SecureCredentialStore.loadBasicCredentials(key);
            SecureCredentialStore.ApiKeyCredentials apiKey =
                    SecureCredentialStore.loadApiKeyCredentials(key);
            SecureCredentialStore.JwtCredentials bearer =
                    SecureCredentialStore.loadJwtCredentials(key);
            SecureCredentialStore.CertificateCredentials certificate =
                    SecureCredentialStore.loadCertificateCredentials(key);
            SecureCredentialStore.AwsStaticCredentials aws =
                    SecureCredentialStore.loadAwsStaticCredentials(key);
            addIfPresent(values, basic.username());
            addIfPresent(values, basic.password());
            addIfPresent(values, apiKey.token());
            addIfPresent(values, bearer.token());
            addIfPresent(values, certificate.passphrase());
            addIfPresent(values, aws.accessKeyId());
            addIfPresent(values, aws.secretAccessKey());
            addIfPresent(values, aws.sessionToken());
        }
        return values;
    }

    private static void addIfPresent(List<String> values, String value) {
        if (value != null && !value.isEmpty() && !values.contains(value)) {
            values.add(value);
        }
    }

    private static String truncateUtf8(
            String value,
            int maxBytes,
            String marker,
            boolean forceMarker) {
        if (value == null || maxBytes <= 0) {
            return "";
        }
        if (!forceMarker && value.getBytes(StandardCharsets.UTF_8).length <= maxBytes) {
            return value;
        }
        String suffix = marker == null ? "" : marker;
        byte[] markerBytes = suffix.getBytes(StandardCharsets.UTF_8);
        if (markerBytes.length > maxBytes) {
            suffix = "";
            markerBytes = new byte[0];
        }
        int contentBudget = Math.max(0, maxBytes - markerBytes.length);
        StringBuilder output = new StringBuilder(Math.min(value.length(), contentBudget));
        int used = 0;
        for (int offset = 0; offset < value.length();) {
            int codePoint = value.codePointAt(offset);
            String next = new String(Character.toChars(codePoint));
            int nextBytes = next.getBytes(StandardCharsets.UTF_8).length;
            if (used + nextBytes > contentBudget) {
                break;
            }
            output.append(next);
            used += nextBytes;
            offset += Character.charCount(codePoint);
        }
        return output + suffix;
    }
}
