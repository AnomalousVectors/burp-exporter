package ai.anomalousvectors.tools.burp.utils.config;

import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Supplier;

/**
 * Stores database-destination credentials in memory for the current Burp session only.
 *
 * <p>Thread-safe. Null, blank, and unrecognized destination keys normalize to upstream
 * OpenSearch. Credential values preserve every non-null character exactly; null values become
 * empty. Credentials are held as immutable {@link String} values and therefore cannot be actively
 * zeroed before garbage collection.</p>
 */
public final class SecureCredentialStore {
    private static final String DEFAULT_DESTINATION = ConfigState.SearchDestination.OPEN_SEARCH.configKey();
    private static final ConcurrentHashMap<String, String> selectedAuthTypes = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, BasicCredentials> basicCredentials = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, ApiKeyCredentials> apiKeyCredentials = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, JwtCredentials> jwtCredentials = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, CertificateCredentials> certificateCredentials = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, AwsStaticCredentials> awsStaticCredentials = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, PinnedTlsCertificate> pinnedTlsCertificates = new ConcurrentHashMap<>();

    private SecureCredentialStore() {}

    /**
     * Copies or publishes related session and runtime values under one short-lived monitor.
     *
     * <p>The action must not perform I/O, notify listeners or wait for workers. Credential
     * mutations use this same monitor; actions may call the store's reentrant save methods.</p>
     *
     * @param action bounded in-memory operation
     * @param <T> result type
     * @return operation result
     * @throws NullPointerException if {@code action} is null
     */
    public static synchronized <T> T withSnapshot(Supplier<T> action) {
        return action.get();
    }

    /**
     * Immutable basic credentials pair read from session memory.
     *
     * @param username username; store load methods use empty when absent
     * @param password password; store load methods use empty when absent
     */
    public record BasicCredentials(String username, String password) {}
    /**
     * Immutable API key read from session memory.
     *
     * @param token API key token; store load methods use empty when absent
     */
    public record ApiKeyCredentials(String token) {}
    /**
     * Immutable bearer-token credentials read from session memory.
     *
     * @param token bearer token; store load methods use empty when absent
     */
    public record JwtCredentials(String token) {}
    /**
     * Immutable certificate credentials read from session memory.
     *
     * @param certPath certificate path; store load methods use empty when absent
     * @param keyPath private-key path; store load methods use empty when absent
     * @param passphrase private-key passphrase; store load methods use empty when absent
     */
    public record CertificateCredentials(String certPath, String keyPath, String passphrase) {}
    /**
     * Immutable AWS static credentials read from session memory.
     *
     * @param accessKeyId AWS access-key identifier; store load methods use empty when absent
     * @param secretAccessKey AWS secret access key; store load methods use empty when absent
     * @param sessionToken optional temporary session token
     */
    public record AwsStaticCredentials(String accessKeyId, String secretAccessKey, String sessionToken) {}
    /**
     * Immutable, validated X.509 pin material with a content-derived SHA-256 identity.
     *
     * <p>Parsing and hashing occur only on construction, never during a session snapshot. Encoded
     * bytes are canonical DER and are defensively copied on access. The source path is descriptive;
     * constructing or using a pin never reads that file.</p>
     */
    public static final class PinnedTlsCertificate {
        private static final PinnedTlsCertificate EMPTY = new PinnedTlsCertificate();
        private static final HexFormat FINGERPRINT_FORMAT = HexFormat.ofDelimiter(":").withUpperCase();
        private final String sourcePath;
        private final String fingerprintSha256;
        private final byte[] encodedBytes;

        private PinnedTlsCertificate() {
            sourcePath = "";
            fingerprintSha256 = "";
            encodedBytes = new byte[0];
        }

        /**
         * Validates a certificate and its supplied SHA-256 fingerprint.
         *
         * @param sourcePath descriptive, nonblank certificate source
         * @param fingerprintSha256 matching hexadecimal SHA-256, with optional colon separators
         * @param encodedBytes a single PEM or DER X.509 certificate
         * @throws IllegalArgumentException if any material is missing, malformed or inconsistent
         */
        public PinnedTlsCertificate(String sourcePath, String fingerprintSha256, byte[] encodedBytes) {
            this(sourcePath, encodedBytes);
            String supplied = normalizedValue(fingerprintSha256).replace(":", "");
            if (!this.fingerprintSha256.replace(":", "").equalsIgnoreCase(supplied)) {
                throw new IllegalArgumentException("Pinned TLS certificate SHA-256 fingerprint does not match its certificate.");
            }
        }

        private PinnedTlsCertificate(String sourcePath, byte[] encodedBytes) {
            this.sourcePath = normalizedValue(sourcePath);
            if (this.sourcePath.isEmpty() || encodedBytes == null || encodedBytes.length == 0) {
                throw new IllegalArgumentException("Pinned TLS certificate requires a source path and certificate bytes.");
            }
            try {
                var input = new ByteArrayInputStream(encodedBytes.clone());
                var factory = CertificateFactory.getInstance("X.509");
                var certificate = factory.generateCertificate(input);
                // The collection parser can consume and ignore trailing non-certificate bytes.
                for (int trailing = input.read(); trailing != -1; trailing = input.read()) {
                    if (trailing != ' ' && trailing != '\t' && trailing != '\r' && trailing != '\n') {
                        throw new CertificateException("Unexpected data after the certificate.");
                    }
                }
                this.encodedBytes = certificate.getEncoded();
                fingerprintSha256 = FINGERPRINT_FORMAT.formatHex(
                        MessageDigest.getInstance("SHA-256").digest(this.encodedBytes));
            } catch (CertificateException e) {
                throw new IllegalArgumentException("Pinned TLS certificate must contain one readable X.509 certificate.", e);
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 is unavailable.", e);
            }
        }

        /**
         * Creates a pin from certificate bytes and computes its fingerprint.
         * @param sourcePath descriptive, nonblank certificate source
         * @param encodedBytes a single PEM or DER X.509 certificate
         * @return validated immutable pin
         * @throws IllegalArgumentException if the source or certificate is invalid
         */
        public static PinnedTlsCertificate fromCertificate(String sourcePath, byte[] encodedBytes) {
            return new PinnedTlsCertificate(sourcePath, encodedBytes);
        }

        /**
         * Validates pin fields imported from configuration without reading the source path.
         * @param sourcePath descriptive certificate source; blank only when all fields are blank
         * @param fingerprintSha256 matching SHA-256 fingerprint
         * @param encodedBase64 Base64-encoded PEM or DER certificate
         * @return validated pin, or an empty pin when all three fields are blank
         * @throws IllegalArgumentException if supplied fields are incomplete or invalid
         */
        public static PinnedTlsCertificate fromConfig(
                String sourcePath, String fingerprintSha256, String encodedBase64) {
            if (normalizedValue(sourcePath).isEmpty() && normalizedValue(fingerprintSha256).isEmpty()
                    && normalizedValue(encodedBase64).isEmpty()) {
                return EMPTY;
            }
            final byte[] decoded;
            try {
                decoded = Base64.getDecoder().decode(normalizedValue(encodedBase64));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Pinned TLS certificate encoding is not valid Base64.", e);
            }
            return new PinnedTlsCertificate(sourcePath, fingerprintSha256, decoded);
        }

        /** Returns the descriptive source path, or blank for an empty pin. */
        public String sourcePath() { return sourcePath; }

        /** Returns the computed, uppercase colon-separated SHA-256, or blank for an empty pin. */
        public String fingerprintSha256() { return fingerprintSha256; }

        /** Returns a defensive copy of canonical DER bytes, or an empty array for an empty pin. */
        public byte[] encodedBytes() { return encodedBytes.clone(); }
    }

    /** Saves selected auth type for the current Burp session. */
    public static void saveSelectedAuthType(String authType) {
        saveSelectedAuthType(DEFAULT_DESTINATION, authType);
    }

    /** Saves selected auth type for one database destination in the current Burp session. */
    public static synchronized void saveSelectedAuthType(String destination, String authType) {
        selectedAuthTypes.put(destinationKey(destination), normalizeAuthType(authType));
    }

    /** Loads selected auth type for the current Burp session. */
    public static String loadSelectedAuthType() {
        return loadSelectedAuthType(DEFAULT_DESTINATION);
    }

    /** Loads selected auth type for one database destination in the current Burp session. */
    public static String loadSelectedAuthType(String destination) {
        return normalizeAuthType(selectedAuthTypes.getOrDefault(destinationKey(destination), "Basic"));
    }

    /** Returns whether an auth type has been selected for one database destination this session. */
    public static boolean hasSelectedAuthType(String destination) {
        return selectedAuthTypes.containsKey(destinationKey(destination));
    }

    /** Saves basic credentials for the current Burp session. Empty values clear stored credentials. */
    public static void saveOpenSearchCredentials(String username, String password) {
        saveBasicCredentials(DEFAULT_DESTINATION, username, password);
    }

    /** Saves basic credentials for one database destination. Empty values clear stored credentials. */
    public static synchronized void saveBasicCredentials(String destination, String username, String password) {
        String user = credentialValue(username);
        String pass = credentialValue(password);
        if (user.isEmpty() || pass.isEmpty()) {
            clearBasicCredentials(destination);
            return;
        }
        basicCredentials.put(destinationKey(destination), new BasicCredentials(user, pass));
    }

    /** Loads basic credentials for the current Burp session. */
    public static BasicCredentials loadOpenSearchCredentials() {
        return loadBasicCredentials(DEFAULT_DESTINATION);
    }

    /** Loads basic credentials for one database destination. */
    public static BasicCredentials loadBasicCredentials(String destination) {
        return basicCredentials.getOrDefault(destinationKey(destination), new BasicCredentials("", ""));
    }

    /** Saves API key for the current Burp session. */
    public static void saveApiKeyCredentials(String token) {
        saveApiKeyCredentials(DEFAULT_DESTINATION, token);
    }

    /** Saves API key for one database destination. */
    public static synchronized void saveApiKeyCredentials(String destination, String token) {
        String apiKeyToken = credentialValue(token);
        if (apiKeyToken.isEmpty()) {
            clearApiKeyCredentials(destination);
            return;
        }
        apiKeyCredentials.put(destinationKey(destination), new ApiKeyCredentials(apiKeyToken));
    }

    /** Loads API key credentials for the current Burp session. */
    public static ApiKeyCredentials loadApiKeyCredentials() {
        return loadApiKeyCredentials(DEFAULT_DESTINATION);
    }

    /** Loads API key credentials for one database destination. */
    public static ApiKeyCredentials loadApiKeyCredentials(String destination) {
        return apiKeyCredentials.getOrDefault(destinationKey(destination), new ApiKeyCredentials(""));
    }

    /** Saves bearer-token credentials for the current Burp session. */
    public static void saveJwtCredentials(String token) {
        saveJwtCredentials(DEFAULT_DESTINATION, token);
    }

    /** Saves bearer-token credentials for one database destination. */
    public static synchronized void saveJwtCredentials(String destination, String token) {
        String jwt = credentialValue(token);
        if (jwt.isEmpty()) {
            clearJwtCredentials(destination);
            return;
        }
        jwtCredentials.put(destinationKey(destination), new JwtCredentials(jwt));
    }

    /** Loads bearer-token credentials for the current Burp session. */
    public static JwtCredentials loadJwtCredentials() {
        return loadJwtCredentials(DEFAULT_DESTINATION);
    }

    /** Loads bearer-token credentials for one database destination. */
    public static JwtCredentials loadJwtCredentials(String destination) {
        return jwtCredentials.getOrDefault(destinationKey(destination), new JwtCredentials(""));
    }

    /** Saves certificate credentials for the current Burp session. */
    public static void saveCertificateCredentials(String certPath, String keyPath, String passphrase) {
        saveCertificateCredentials(DEFAULT_DESTINATION, certPath, keyPath, passphrase);
    }

    /** Saves certificate credentials for one database destination. */
    public static synchronized void saveCertificateCredentials(
            String destination, String certPath, String keyPath, String passphrase) {
        String cert = normalizedValue(certPath);
        String key = normalizedValue(keyPath);
        String pass = credentialValue(passphrase);
        if (cert.isBlank() || key.isBlank()) {
            clearCertificateCredentials(destination);
            return;
        }
        certificateCredentials.put(destinationKey(destination), new CertificateCredentials(cert, key, pass));
    }

    /** Loads certificate credentials for the current Burp session. */
    public static CertificateCredentials loadCertificateCredentials() {
        return loadCertificateCredentials(DEFAULT_DESTINATION);
    }

    /** Loads certificate credentials for one database destination. */
    public static CertificateCredentials loadCertificateCredentials(String destination) {
        return certificateCredentials.getOrDefault(destinationKey(destination), new CertificateCredentials("", "", ""));
    }

    /**
     * Validates and saves OpenSearch pin material, preserving the current pin on invalid input.
     * @param sourcePath descriptive certificate source; blank only when clearing all fields
     * @param fingerprintSha256 matching SHA-256 fingerprint
     * @param encodedBytes a single PEM or DER X.509 certificate
     * @throws IllegalArgumentException if supplied material is incomplete or invalid
     */
    public static void savePinnedTlsCertificate(String sourcePath, String fingerprintSha256, byte[] encodedBytes) {
        savePinnedTlsCertificate(DEFAULT_DESTINATION, sourcePath, fingerprintSha256, encodedBytes);
    }

    /**
     * Validates and saves pin material for one destination, preserving its pin on invalid input.
     * All-empty fields clear it; parsing occurs before acquiring the publication monitor.
     * @param destination destination key; null, blank or unknown selects upstream OpenSearch
     * @param sourcePath descriptive certificate source
     * @param fingerprintSha256 matching SHA-256 fingerprint
     * @param encodedBytes PEM or DER certificate bytes
     * @throws IllegalArgumentException if supplied material is incomplete or invalid
     */
    public static void savePinnedTlsCertificate(
            String destination, String sourcePath, String fingerprintSha256, byte[] encodedBytes) {
        boolean empty = normalizedValue(sourcePath).isEmpty() && normalizedValue(fingerprintSha256).isEmpty()
                && (encodedBytes == null || encodedBytes.length == 0);
        savePinnedTlsCertificate(destination, empty ? PinnedTlsCertificate.EMPTY
                : new PinnedTlsCertificate(sourcePath, fingerprintSha256, encodedBytes));
    }

    /**
     * Publishes already validated immutable pin material under the session monitor.
     * @param destination destination key; null, blank or unknown selects upstream OpenSearch
     * @param certificate validated pin; an empty pin clears the destination
     * @throws NullPointerException if {@code certificate} is null
     */
    public static synchronized void savePinnedTlsCertificate(String destination, PinnedTlsCertificate certificate) {
        if (certificate.encodedBytes.length == 0) {
            pinnedTlsCertificates.remove(destinationKey(destination));
        } else {
            pinnedTlsCertificates.put(destinationKey(destination), certificate);
        }
    }

    /** Loads pinned TLS certificate material for the current Burp session. */
    public static PinnedTlsCertificate loadPinnedTlsCertificate() {
        return loadPinnedTlsCertificate(DEFAULT_DESTINATION);
    }

    /** Loads pinned TLS certificate material for one database destination. */
    public static PinnedTlsCertificate loadPinnedTlsCertificate(String destination) {
        return pinnedTlsCertificates.getOrDefault(destinationKey(destination), PinnedTlsCertificate.EMPTY);
    }

    /**
     * Saves AWS static credentials for one database destination.
     *
     * <p>Empty required fields clear the stored credential. The session token is optional.</p>
     *
     * @param destination destination key; null, blank, or unknown selects upstream OpenSearch
     * @param accessKeyId required AWS access-key identifier
     * @param secretAccessKey required AWS secret access key
     * @param sessionToken optional temporary session token
     */
    public static synchronized void saveAwsStaticCredentials(
            String destination,
            String accessKeyId,
            String secretAccessKey,
            String sessionToken) {
        String accessKey = credentialValue(accessKeyId);
        String secretKey = credentialValue(secretAccessKey);
        String token = credentialValue(sessionToken);
        if (accessKey.isEmpty() || secretKey.isEmpty()) {
            clearAwsStaticCredentials(destination);
            return;
        }
        awsStaticCredentials.put(destinationKey(destination), new AwsStaticCredentials(accessKey, secretKey, token));
    }

    /**
     * Loads AWS static credentials for one database destination.
     *
     * @param destination destination key; null, blank, or unknown selects upstream OpenSearch
     * @return stored credentials, or an all-empty value when absent
     */
    public static AwsStaticCredentials loadAwsStaticCredentials(String destination) {
        return awsStaticCredentials.getOrDefault(destinationKey(destination), new AwsStaticCredentials("", "", ""));
    }

    /** Clears basic credentials for the current Burp session. */
    public static void clearOpenSearchCredentials() {
        clearBasicCredentials(DEFAULT_DESTINATION);
    }

    /** Clears basic credentials for one database destination. */
    public static synchronized void clearBasicCredentials(String destination) {
        basicCredentials.remove(destinationKey(destination));
    }

    /** Clears API key credentials for the current Burp session. */
    public static void clearApiKeyCredentials() {
        clearApiKeyCredentials(DEFAULT_DESTINATION);
    }

    /** Clears API key credentials for one database destination. */
    public static synchronized void clearApiKeyCredentials(String destination) {
        apiKeyCredentials.remove(destinationKey(destination));
    }

    /** Clears bearer-token credentials for the current Burp session. */
    public static void clearJwtCredentials() {
        clearJwtCredentials(DEFAULT_DESTINATION);
    }

    /** Clears bearer-token credentials for one database destination. */
    public static synchronized void clearJwtCredentials(String destination) {
        jwtCredentials.remove(destinationKey(destination));
    }

    /** Clears certificate credentials for the current Burp session. */
    public static void clearCertificateCredentials() {
        clearCertificateCredentials(DEFAULT_DESTINATION);
    }

    /** Clears certificate credentials for one database destination. */
    public static synchronized void clearCertificateCredentials(String destination) {
        certificateCredentials.remove(destinationKey(destination));
    }

    /** Clears pinned TLS certificate material for the current Burp session. */
    public static void clearPinnedTlsCertificate() {
        clearPinnedTlsCertificate(DEFAULT_DESTINATION);
    }

    /** Clears pinned TLS certificate material for one database destination. */
    public static synchronized void clearPinnedTlsCertificate(String destination) {
        pinnedTlsCertificates.remove(destinationKey(destination));
    }

    /**
     * Clears AWS static credentials for one database destination.
     *
     * @param destination destination key; null, blank, or unknown selects upstream OpenSearch
     */
    public static synchronized void clearAwsStaticCredentials(String destination) {
        awsStaticCredentials.remove(destinationKey(destination));
    }

    /** Clears all session-scoped auth values. Intended for tests and extension reload/reset paths. */
    public static synchronized void clearAll() {
        selectedAuthTypes.clear();
        basicCredentials.clear();
        apiKeyCredentials.clear();
        jwtCredentials.clear();
        certificateCredentials.clear();
        awsStaticCredentials.clear();
        pinnedTlsCertificates.clear();
    }

    private static String credentialValue(String value) {
        return value == null ? "" : value;
    }

    private static String normalizedValue(String value) {
        return value == null ? "" : value.trim();
    }

    private static String normalizeAuthType(String authType) {
        if (authType == null || authType.isBlank()) {
            return "None";
        }
        return switch (authType.trim().toLowerCase(Locale.ROOT)) {
            case "basic" -> "Basic";
            case "api key", "apikey" -> "API key";
            case "bearer token", "bearer", "jwt" -> "Bearer token";
            case "certificate", "cert" -> "Certificate";
            case "iam", "iam (sigv4)", "sigv4", "iam sigv4 - static credentials",
                    "iam sigv4 static credentials" -> ConfigState.OPEN_SEARCH_AMAZON_AUTH_STATIC;
            case "iam sigv4 - profile", "iam sigv4 profile", "profile" -> ConfigState.OPEN_SEARCH_AMAZON_AUTH_PROFILE;
            default -> "None";
        };
    }

    private static String destinationKey(String destination) {
        return ConfigState.normalizeSearchDestination(destination).configKey();
    }
}
