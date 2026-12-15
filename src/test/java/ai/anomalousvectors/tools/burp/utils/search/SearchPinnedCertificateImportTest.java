package ai.anomalousvectors.tools.burp.utils.search;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Verifies complete bounded pin-file parsing independently of dialog selection and session state. */
class SearchPinnedCertificateImportTest {
    @TempDir
    private Path directory;

    @ParameterizedTest
    @ValueSource(strings = {"DER", "PEM", "whitespace-DER", "whitespace-PEM"})
    void singleCertificateRetainsItsExactIdentityAndDoesNotChangeTheFile(String format) throws Exception {
        byte[] der = TlsPinTestSupport.encoded();
        byte[] bytes = format.endsWith("PEM") ? pem(der) : der;
        if (format.startsWith("whitespace")) bytes = concat(" \t\r\n".getBytes(StandardCharsets.US_ASCII), bytes,
                " \t\r\n".getBytes(StandardCharsets.US_ASCII));
        Path path = Files.write(directory.resolve("single.cer"), bytes);
        var modified = Files.getLastModifiedTime(path);

        var candidates = SearchTlsSupport.importPinnedCertificates(path);

        assertThat(candidates).hasSize(1);
        assertThat(candidates.getFirst().pin().encodedBytes()).isEqualTo(der);
        assertThat(candidates.getFirst().pin().fingerprintSha256()).isEqualTo(TlsPinTestSupport.fingerprint());
        assertThat(candidates.getFirst().subject()).isNotBlank();
        assertThat(candidates.getFirst().issuer()).isNotBlank();
        assertThat(Files.readAllBytes(path)).isEqualTo(bytes);
        assertThat(Files.getLastModifiedTime(path)).isEqualTo(modified);
    }

    @ParameterizedTest
    @ValueSource(strings = {"PEM", "DER", "reversed-PEM", "duplicates"})
    void bundlesReturnEveryCertificateWithoutChoosingOne(String scenario) throws Exception {
        byte[] first = TlsPinTestSupport.encoded();
        byte[] second;
        try (var input = getClass().getResourceAsStream("/tls/different-server.pem")) {
            assertThat(input).isNotNull();
            second = java.security.cert.CertificateFactory.getInstance("X.509")
                    .generateCertificate(input).getEncoded();
        }
        if (scenario.equals("duplicates")) second = first;
        if (scenario.equals("reversed-PEM")) {
            byte[] swap = first;
            first = second;
            second = swap;
        }
        byte[] bytes = scenario.equals("DER") ? concat(first, second) : concat(pem(first), pem(second));
        Path path = Files.write(directory.resolve("bundle.cer"), bytes);

        var candidates = SearchTlsSupport.importPinnedCertificates(path);

        assertThat(candidates).hasSize(2);
        assertThat(candidates.getFirst().pin().encodedBytes()).isEqualTo(first);
        assertThat(candidates.get(1).pin().encodedBytes()).isEqualTo(second);
        assertThatThrownBy(() -> candidates.clear()).isInstanceOf(UnsupportedOperationException.class);
        assertThat(Files.readAllBytes(path)).isEqualTo(bytes);
    }

    @ParameterizedTest
    @ValueSource(strings = {"trailing-text", "truncated-PEM", "truncated-DER", "empty", "invalid"})
    void malformedInputCannotProducePartialCandidates(String scenario) throws Exception {
        byte[] valid = pem(TlsPinTestSupport.encoded());
        byte[] bytes = switch (scenario) {
            case "trailing-text" -> concat(valid, "unexpected trailing data".getBytes(StandardCharsets.US_ASCII));
            case "truncated-PEM" -> concat(valid, "-----BEGIN CERTIFICATE-----\nMIIB".getBytes(StandardCharsets.US_ASCII));
            case "truncated-DER" -> concat(TlsPinTestSupport.encoded(), new byte[]{0x30, (byte) 0x82, 0x01});
            case "empty" -> new byte[0];
            case "invalid" -> new byte[]{1, 2, 3};
            default -> throw new IllegalArgumentException(scenario);
        };
        Path path = Files.write(directory.resolve("invalid.cer"), bytes);

        assertThatThrownBy(() -> SearchTlsSupport.importPinnedCertificates(path))
                .isInstanceOf(CertificateException.class);
        assertThat(Files.readAllBytes(path)).isEqualTo(bytes);
    }

    @Test
    void exactByteLimitAllowsWhitespaceAfterOneCertificate() throws Exception {
        byte[] bytes = new byte[SearchCertificateFiles.MAX_FILE_BYTES];
        Arrays.fill(bytes, (byte) ' ');
        byte[] der = TlsPinTestSupport.encoded();
        System.arraycopy(der, 0, bytes, 0, der.length);
        Path path = Files.write(directory.resolve("maximum.cer"), bytes);

        assertThat(SearchTlsSupport.importPinnedCertificates(path).getFirst().pin().encodedBytes()).isEqualTo(der);
    }

    @Test
    void oversizedPinFileIsRejectedBeforeParsing() throws Exception {
        Path path = directory.resolve("oversized.cer");
        try (var channel = Files.newByteChannel(path, java.nio.file.StandardOpenOption.CREATE_NEW,
                java.nio.file.StandardOpenOption.WRITE)) {
            channel.position(SearchCertificateFiles.MAX_FILE_BYTES);
            channel.write(ByteBuffer.wrap(new byte[]{1}));
        }

        assertThatThrownBy(() -> SearchTlsSupport.importPinnedCertificates(path))
                .isInstanceOf(IOException.class).hasMessageContaining("Pinned TLS certificate exceeds the 10 MiB limit");
        assertThat(Files.size(path)).isEqualTo(SearchCertificateFiles.MAX_FILE_BYTES + 1L);
    }

    @Test
    void absentOrUnreadableSelectionFailsClearly() {
        assertThatThrownBy(() -> SearchTlsSupport.importPinnedCertificates(null)).isInstanceOf(CertificateException.class);
        for (Path path : List.of(directory, directory.resolve("missing"))) {
            assertThatThrownBy(() -> SearchTlsSupport.importPinnedCertificates(path)).isInstanceOf(IOException.class);
        }
    }

    private static byte[] pem(byte[] bytes) {
        return ("-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'})
                .encodeToString(bytes) + "\n-----END CERTIFICATE-----\n").getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] concat(byte[]... arrays) throws IOException {
        var output = new java.io.ByteArrayOutputStream();
        for (byte[] bytes : arrays) output.write(bytes);
        return output.toByteArray();
    }
}
