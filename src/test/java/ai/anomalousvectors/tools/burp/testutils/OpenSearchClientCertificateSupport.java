package ai.anomalousvectors.tools.burp.testutils;

import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.function.Function;

import org.opentest4j.TestAbortedException;

import ai.anomalousvectors.tools.burp.utils.search.SearchAuth;
import ai.anomalousvectors.tools.burp.utils.search.SearchRawGet;

/**
 * Validates existing client credentials for OpenSearch certificate integration tests.
 *
 * <p>Certificate and key paths must be supplied through {@code OPENSEARCH_CERT_PATH} and
 * {@code OPENSEARCH_CERT_KEY_PATH}, using system properties before environment variables.
 * Validation reads those files and compares authenticated and anonymous root GETs. It never provisions
 * credentials, discovers stack repositories, launches external tools or changes server settings.
 * No CA private key, admin credential or writable certificate directory is required.</p>
 */
public final class OpenSearchClientCertificateSupport {

    private static final String CERT_OPTION = "OPENSEARCH_CERT_PATH";
    private static final String KEY_OPTION = "OPENSEARCH_CERT_KEY_PATH";

    private OpenSearchClientCertificateSupport() { }

    /**
     * Existing client credentials supplied by the integration-test operator.
     *
     * @param certificatePath absolute path to the existing client certificate PEM
     * @param privateKeyPath absolute path to the existing, unencrypted private key PEM
     */
    public record Paths(Path certificatePath, Path privateKeyPath) { }

    /**
     * Validates the configured files and their acceptance by the existing OpenSearch server.
     *
     * <p>Caller must run off the EDT because the root GET blocks for its bounded transport
     * timeout. Each call validates the current options. Expected unavailable prerequisites abort
     * only the dependent integration test; unexpected programming errors propagate unchanged.</p>
     *
     * @return validated certificate and key paths
     * @throws TestAbortedException when the external certificate test prerequisites are unavailable
     */
    public static Paths ensureReady() {
        return validate(OpenSearchTestConfig.get().baseUrl(), resolvePaths(OpenSearchTestConfig::getOption));
    }

    /**
     * Returns whether OpenSearch connection or certificate options were explicitly configured.
     *
     * <p>Credential-free CI may skip these integration tests. An explicitly configured run must
     * report any unavailable prerequisites through {@link #ensureReady()} with a skip reason.</p>
     *
     * @return whether a connection or certificate option is present
     */
    public static boolean hasExplicitTestEnvironment() {
        return OpenSearchTestConfig.hasExplicitConfiguration()
                || OpenSearchTestConfig.getOption(CERT_OPTION) != null
                || OpenSearchTestConfig.getOption(KEY_OPTION) != null;
    }

    static Paths resolvePaths(Function<String, String> options) {
        return new Paths(requirePath(options.apply(CERT_OPTION), CERT_OPTION),
                requirePath(options.apply(KEY_OPTION), KEY_OPTION));
    }

    static Paths validate(String baseUrl, Paths paths) {
        requireReadableFile(paths.certificatePath(), "Client certificate");
        requireReadableFile(paths.privateKeyPath(), "Client private key");
        SearchAuth certificate = SearchAuth.certificate(
                paths.certificatePath().toString(), paths.privateKeyPath().toString(), "");
        requireAcceptedProbe(SearchRawGet.performRawGet(baseUrl, certificate));
        int anonymousStatus = SearchRawGet.performRawGet(baseUrl, SearchAuth.none()).statusCode();
        if (anonymousStatus == 0) {
            // A server requiring a client certificate may reject anonymous TLS before HTTP.
            // Recheck the authenticated request so an endpoint outage is not the only evidence.
            requireAcceptedProbe(SearchRawGet.performRawGet(baseUrl, certificate));
        } else if (anonymousStatus != 401 && anonymousStatus != 403) {
            throw unavailable(anonymousStatus == 200
                    ? "Anonymous root access also succeeds; certificate authentication cannot be established"
                    : "Anonymous control returned HTTP " + anonymousStatus + "; authentication control is inconclusive");
        }
        return paths;
    }

    private static void requireAcceptedProbe(SearchRawGet.RawGetResult result) {
        if (result.statusCode() != 200) {
            String detail = result.statusCode() == 0
                    ? "failed before an HTTP response; check PEM encoding, TLS and endpoint availability"
                    : "returned HTTP " + result.statusCode() + "; check client-certificate authentication and permissions";
            throw unavailable("Certificate-authenticated OpenSearch probe " + detail);
        }
    }

    private static Path requirePath(String value, String option) {
        if (value == null || value.isBlank()) {
            throw unavailable("Set " + CERT_OPTION + " and " + KEY_OPTION
                    + " to the existing client PEM/key paths; missing option: " + option
                    + ". Certificate integration tests do not provision credentials");
        }
        try {
            return Path.of(value.trim()).toAbsolutePath().normalize();
        } catch (InvalidPathException invalid) {
            throw new TestAbortedException("Invalid certificate prerequisite path in " + option + ".", invalid);
        }
    }

    private static void requireReadableFile(Path path, String label) {
        if (!Files.isRegularFile(path) || !Files.isReadable(path)) {
            throw unavailable(label + " is not a readable regular file: " + path
                    + "; check the configured path and access permissions");
        }
    }

    private static TestAbortedException unavailable(String reason) {
        return new TestAbortedException("OpenSearch certificate integration unavailable: " + reason
                + ". Existing credentials and server settings are unchanged.");
    }
}
