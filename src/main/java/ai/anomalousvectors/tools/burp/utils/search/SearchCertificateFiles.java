package ai.anomalousvectors.tools.burp.utils.search;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Bounded file reading and complete certificate parsing shared by client identity and server pins. */
final class SearchCertificateFiles {
    static final int MAX_FILE_BYTES = 10 * 1024 * 1024;

    private SearchCertificateFiles() { }

    static void validateSize(Path path, String description) throws IOException {
        if (Files.size(path) > MAX_FILE_BYTES) throw fileTooLarge(path, description);
    }

    /** Checks both declared and consumed bytes; erases an oversized buffer that may contain a key. */
    static byte[] readBoundedFile(Path path, String description) throws IOException {
        validateSize(path, description);
        try (var input = Files.newInputStream(path)) {
            byte[] bytes = input.readNBytes(MAX_FILE_BYTES + 1);
            if (bytes.length > MAX_FILE_BYTES) {
                Arrays.fill(bytes, (byte) 0);
                throw fileTooLarge(path, description);
            }
            return bytes;
        }
    }

    static List<X509Certificate> readCertificates(Path path, String description)
            throws IOException, CertificateException {
        byte[] bytes = readBoundedFile(path, description);
        try (var input = new ByteArrayInputStream(bytes)) {
            CertificateFactory factory = CertificateFactory.getInstance("X.509");
            List<X509Certificate> certificates = new ArrayList<>();
            while (input.available() > 0) {
                input.mark(1);
                int next = input.read();
                if (next == ' ' || next == '\t' || next == '\r' || next == '\n') continue;
                input.reset();
                certificates.add((X509Certificate) factory.generateCertificate(input));
            }
            if (certificates.isEmpty()) throw new CertificateException(
                    description + " file contains no certificate.");
            return List.copyOf(certificates);
        } finally {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static IOException fileTooLarge(Path path, String description) {
        return new IOException(description + " exceeds the 10 MiB limit: " + path);
    }
}
