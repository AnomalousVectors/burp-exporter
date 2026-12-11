package ai.anomalousvectors.tools.burp.utils.search;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Base64;

import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore.PinnedTlsCertificate;

/** Supplies fixed public X.509 material for configuration and lifecycle tests without key generation. */
public final class TlsPinTestSupport {
    private static final PinnedTlsCertificate CERTIFICATE = loadCertificate();

    private TlsPinTestSupport() { }

    /** Returns the fixture's computed SHA-256 fingerprint. */
    public static String fingerprint() { return CERTIFICATE.fingerprintSha256(); }

    /** Returns a fresh copy of the public fixture's DER bytes. */
    public static byte[] encoded() { return CERTIFICATE.encodedBytes(); }

    /** Returns the public fixture's Base64-encoded DER bytes. */
    public static String base64() { return Base64.getEncoder().encodeToString(encoded()); }

    /**
     * Returns a validated pin with a caller-selected descriptive source.
     * @param source nonblank descriptive source
     * @return immutable public fixture pin
     */
    public static PinnedTlsCertificate certificate(String source) {
        return new PinnedTlsCertificate(source, fingerprint(), encoded());
    }

    private static PinnedTlsCertificate loadCertificate() {
        try (var input = TlsPinTestSupport.class.getResourceAsStream("/tls/different-server.pem")) {
            if (input == null) throw new IllegalStateException("Missing public TLS certificate fixture.");
            return PinnedTlsCertificate.fromCertificate("fixture.pem", input.readAllBytes());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
