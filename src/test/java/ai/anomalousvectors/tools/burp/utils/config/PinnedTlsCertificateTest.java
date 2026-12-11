package ai.anomalousvectors.tools.burp.utils.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore.PinnedTlsCertificate;
import ai.anomalousvectors.tools.burp.utils.search.TlsPinTestSupport;

/** Verifies immutable certificate identity and rejection before session state changes. */
class PinnedTlsCertificateTest {
    @ParameterizedTest
    @ValueSource(strings = {"upper-colons", "lower-colons", "upper-compact", "lower-compact"})
    void equivalentFingerprintsAndPemUseCanonicalDerIdentity(String format) throws Exception {
        String supplied = TlsPinTestSupport.fingerprint();
        if (format.startsWith("lower")) supplied = supplied.toLowerCase(Locale.ROOT);
        if (format.endsWith("compact")) supplied = supplied.replace(":", "");
        String pem = "-----BEGIN CERTIFICATE-----\n"
                + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(TlsPinTestSupport.encoded())
                + "\n-----END CERTIFICATE-----\n";
        byte[] input = pem.getBytes(StandardCharsets.US_ASCII);
        var pin = new PinnedTlsCertificate("nonexistent/source.pem", " " + supplied + " ", input);
        input[0] = 0;
        pin.encodedBytes()[0] = 0;
        assertThat(pin.encodedBytes()).isEqualTo(TlsPinTestSupport.encoded());
        assertThat(pin.fingerprintSha256()).isEqualTo(HexFormat.ofDelimiter(":").withUpperCase().formatHex(
                MessageDigest.getInstance("SHA-256").digest(pin.encodedBytes())));
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void invalidReplacementNeverChangesStoredPin(ConfigState.SearchDestination destination) {
        var previous = TlsPinTestSupport.certificate("original.pem");
        try {
            SecureCredentialStore.savePinnedTlsCertificate(destination.configKey(), previous);
            assertThatThrownBy(() -> SecureCredentialStore.savePinnedTlsCertificate(destination.configKey(),
                    "replacement.pem", "00".repeat(32), TlsPinTestSupport.encoded()))
                    .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("does not match");
            assertThat(SecureCredentialStore.loadPinnedTlsCertificate(destination.configKey())).isSameAs(previous);
            assertThatThrownBy(() -> SecureCredentialStore.savePinnedTlsCertificate(destination.configKey(),
                    "replacement.pem", TlsPinTestSupport.fingerprint(), new byte[]{1, 2, 3}))
                    .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("X.509");
            assertThat(SecureCredentialStore.loadPinnedTlsCertificate(destination.configKey())).isSameAs(previous);
            SecureCredentialStore.savePinnedTlsCertificate(destination.configKey(), "", "", new byte[0]);
            assertThat(SecureCredentialStore.loadPinnedTlsCertificate(destination.configKey()).encodedBytes()).isEmpty();
        } finally {
            SecureCredentialStore.clearPinnedTlsCertificate(destination.configKey());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"missing-source", "missing-fingerprint", "missing-bytes", "bad-base64",
            "not-x509", "wrong-fingerprint", "malformed-fingerprint", "multiple-certificates", "trailing-garbage"})
    void invalidConfigMaterialIsRejected(String scenario) {
        String path = scenario.equals("missing-source") ? "" : "fixture.pem";
        String fingerprint = switch (scenario) {
            case "missing-fingerprint" -> "";
            case "wrong-fingerprint" -> "00".repeat(32);
            case "malformed-fingerprint" -> "not-a-fingerprint";
            default -> TlsPinTestSupport.fingerprint();
        };
        byte[] certificate = TlsPinTestSupport.encoded();
        if (scenario.equals("multiple-certificates") || scenario.equals("trailing-garbage")) {
            byte[] suffix = scenario.equals("multiple-certificates") ? certificate : new byte[]{1, 2, 3};
            byte[] combined = java.util.Arrays.copyOf(certificate, certificate.length + suffix.length);
            System.arraycopy(suffix, 0, combined, certificate.length, suffix.length);
            certificate = combined;
        }
        String encoded = switch (scenario) {
            case "missing-bytes" -> "";
            case "bad-base64" -> "%%%";
            case "not-x509" -> "ZmFrZWNlcnQ=";
            default -> Base64.getEncoder().encodeToString(certificate);
        };
        assertThatThrownBy(() -> PinnedTlsCertificate.fromConfig(path, fingerprint, encoded))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Pinned TLS certificate");
    }

    @Test
    void allBlankConfigRepresentsNoPin() {
        var empty = PinnedTlsCertificate.fromConfig(null, " ", "");
        assertThat(empty.sourcePath()).isEmpty();
        assertThat(empty.fingerprintSha256()).isEmpty();
        assertThat(empty.encodedBytes()).isEmpty();
    }
}
