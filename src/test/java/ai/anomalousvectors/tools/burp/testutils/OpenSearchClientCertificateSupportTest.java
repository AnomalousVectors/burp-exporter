package ai.anomalousvectors.tools.burp.testutils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.times;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.opentest4j.TestAbortedException;

import ai.anomalousvectors.tools.burp.utils.search.SearchAuth;
import ai.anomalousvectors.tools.burp.utils.search.SearchRawGet;

/** Verifies unavailable certificate prerequisites skip only live coverage without changing files. */
class OpenSearchClientCertificateSupportTest {

    private static final String URL = "https://fixture.invalid:9200";

    @TempDir
    private Path directory;

    static Stream<Map<String, String>> incompleteOptions() {
        return Stream.of(Map.of(), Map.of("OPENSEARCH_CERT_PATH", "client.pem"),
                Map.of("OPENSEARCH_CERT_KEY_PATH", "key.pem"),
                Map.of("OPENSEARCH_CERT_PATH", " ", "OPENSEARCH_CERT_KEY_PATH", "key.pem"));
    }

    @ParameterizedTest
    @MethodSource("incompleteOptions")
    void missingOptions_skipClearlyWithoutDiscoveryOrProvisioning(Map<String, String> options)
            throws Exception {
        Files.writeString(directory.resolve(".env"), "DATA_VOLUME_ROOT=unrelated-stack\n");
        Map<Path, String> before = snapshot();
        try (var probe = mockStatic(SearchRawGet.class)) {
            assertThatThrownBy(() -> OpenSearchClientCertificateSupport.resolvePaths(options::get))
                    .isInstanceOf(TestAbortedException.class)
                    .hasMessageContaining("OPENSEARCH_CERT_PATH")
                    .hasMessageContaining("OPENSEARCH_CERT_KEY_PATH")
                    .hasMessageContaining("do not provision");
            probe.verifyNoInteractions();
        }
        assertThat(snapshot()).isEqualTo(before);
    }

    @Test
    void explicitPaths_preserveNamesAndIndependentKeyLocation() throws Exception {
        var paths = fixturePaths();
        Map<String, String> options = Map.of(
                "OPENSEARCH_CERT_PATH", " " + paths.certificatePath() + " ",
                "OPENSEARCH_CERT_KEY_PATH", paths.privateKeyPath().toString());
        Map<Path, String> before = snapshot();

        assertThat(OpenSearchClientCertificateSupport.resolvePaths(options::get)).isEqualTo(paths);
        assertThat(snapshot()).isEqualTo(before);
    }

    @Test
    void invalidPath_skipsWithOptionName() {
        assertThatThrownBy(() -> OpenSearchClientCertificateSupport.resolvePaths(
                option -> "invalid\u0000path"))
                .isInstanceOf(TestAbortedException.class)
                .hasMessageContaining("OPENSEARCH_CERT_PATH");
    }

    @ParameterizedTest
    @ValueSource(strings = { "missing-cert", "missing-key", "directory-cert", "directory-key" })
    void unusableFiles_skipBeforeNetworkAndRemainUnchanged(String scenario) throws Exception {
        var existing = fixturePaths();
        Path unusable = scenario.startsWith("directory")
                ? Files.createDirectory(directory.resolve("not-a-file")) : directory.resolve("absent.pem");
        var paths = scenario.endsWith("cert")
                ? new OpenSearchClientCertificateSupport.Paths(unusable, existing.privateKeyPath())
                : new OpenSearchClientCertificateSupport.Paths(existing.certificatePath(), unusable);
        Map<Path, String> before = snapshot();
        try (var probe = mockStatic(SearchRawGet.class)) {
            assertThatThrownBy(() -> OpenSearchClientCertificateSupport.validate(URL, paths))
                    .isInstanceOf(TestAbortedException.class)
                    .hasMessageContaining("not a readable regular file");
            probe.verifyNoInteractions();
        }
        assertThat(snapshot()).isEqualTo(before);
    }

    @ParameterizedTest
    @ValueSource(ints = { 0, 401, 403, 500, 503 })
    void rejectedOrFailedProbe_skipsOnceWithoutRepair(int status) throws Exception {
        var paths = fixturePaths();
        Map<Path, String> before = snapshot();
        try (var probe = mockStatic(SearchRawGet.class)) {
            probe.when(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)))
                    .thenReturn(response(status));
            assertThatThrownBy(() -> OpenSearchClientCertificateSupport.validate(URL, paths))
                    .isInstanceOf(TestAbortedException.class)
                    .hasMessageContaining(status == 0 ? "before an HTTP response" : "HTTP " + status)
                    .hasMessageContaining("unchanged");
            probe.verify(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)));
            probe.verifyNoMoreInteractions();
        }
        assertThat(snapshot()).isEqualTo(before);
    }

    @Test
    void unexpectedProgrammingFailure_isNotConvertedToASkip() throws Exception {
        var paths = fixturePaths();
        Map<Path, String> before = snapshot();
        var failure = new IllegalArgumentException("fixture connection failure");
        try (var probe = mockStatic(SearchRawGet.class)) {
            probe.when(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class))).thenThrow(failure);
            assertThatThrownBy(() -> OpenSearchClientCertificateSupport.validate(URL, paths))
                    .isSameAs(failure)
                    .isNotInstanceOf(TestAbortedException.class);
            probe.verify(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)));
            probe.verifyNoMoreInteractions();
        }
        assertThat(snapshot()).isEqualTo(before);
    }

    @Test
    void acceptedPair_needsNoCaPrivateKeyAdminFilesOrStamp_andIsRevalidated() throws Exception {
        var paths = fixturePaths();
        Map<Path, String> before = snapshot();
        try (var probe = mockStatic(SearchRawGet.class)) {
            probe.when(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)))
                    .thenReturn(response(200), response(401), response(401));
            assertThat(OpenSearchClientCertificateSupport.validate(URL, paths)).isEqualTo(paths);
            assertThatThrownBy(() -> OpenSearchClientCertificateSupport.validate(URL, paths))
                    .isInstanceOf(TestAbortedException.class).hasMessageContaining("HTTP 401");
            probe.verify(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)), times(3));
            probe.verifyNoMoreInteractions();
        }
        assertThat(snapshot()).isEqualTo(before);
    }

    @ParameterizedTest
    @ValueSource(ints = { 401, 403, 0 })
    void acceptedCertificate_requiresAnonymousRejectionWithoutEditingFiles(int anonymousStatus)
            throws Exception {
        var paths = fixturePaths();
        Map<Path, String> before = snapshot();
        SearchAuth expected = SearchAuth.certificate(
                paths.certificatePath().toString(), paths.privateKeyPath().toString(), "");
        try (var probe = mockStatic(SearchRawGet.class)) {
            probe.when(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)))
                    .thenAnswer(call -> {
                        SearchAuth auth = call.getArgument(1);
                        if (auth.mode() == SearchAuth.Mode.NONE) return response(anonymousStatus);
                        assertThat(auth.cacheKey()).isEqualTo(expected.cacheKey());
                        return response(200);
                    });
            assertThat(OpenSearchClientCertificateSupport.validate(URL, paths)).isEqualTo(paths);
            probe.verify(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)),
                    times(anonymousStatus == 0 ? 3 : 2));
            probe.verifyNoMoreInteractions();
        }
        assertThat(snapshot()).isEqualTo(before);
    }

    @ParameterizedTest
    @ValueSource(ints = { 200, 302, 404, 500, 503 })
    void inconclusiveAnonymousControl_skipsInsteadOfClaimingCertificateAuthentication(int status)
            throws Exception {
        var paths = fixturePaths();
        Map<Path, String> before = snapshot();
        try (var probe = mockStatic(SearchRawGet.class)) {
            probe.when(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)))
                    .thenReturn(response(200), response(status));
            assertThatThrownBy(() -> OpenSearchClientCertificateSupport.validate(URL, paths))
                    .isInstanceOf(TestAbortedException.class)
                    .hasMessageContaining(status == 200 ? "Anonymous root access also succeeds" : "inconclusive");
            probe.verify(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)), times(2));
            probe.verifyNoMoreInteractions();
        }
        assertThat(snapshot()).isEqualTo(before);
    }

    @Test
    void unavailableAnonymousTls_requiresAuthenticatedRecheckBeforeAcceptingPrerequisites()
            throws Exception {
        var paths = fixturePaths();
        Map<Path, String> before = snapshot();
        try (var probe = mockStatic(SearchRawGet.class)) {
            probe.when(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)))
                    .thenReturn(response(200), response(0), response(0));
            assertThatThrownBy(() -> OpenSearchClientCertificateSupport.validate(URL, paths))
                    .isInstanceOf(TestAbortedException.class).hasMessageContaining("before an HTTP response");
            probe.verify(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)), times(3));
            probe.verifyNoMoreInteractions();
        }
        assertThat(snapshot()).isEqualTo(before);
    }

    @Test
    void unavailablePreflight_doesNotEchoServerBodyOrUntrustedFailureText() throws Exception {
        var paths = fixturePaths();
        try (var probe = mockStatic(SearchRawGet.class)) {
            probe.when(() -> SearchRawGet.performRawGet(eq(URL), any(SearchAuth.class)))
                    .thenReturn(new SearchRawGet.RawGetResult(503, "HTTP/2", "sensitive-fixture-text",
                            "private-response-body", "", List.of()));
            assertThatThrownBy(() -> OpenSearchClientCertificateSupport.validate(URL, paths))
                    .isInstanceOf(TestAbortedException.class)
                    .hasMessageContaining("HTTP 503")
                    .hasMessageNotContaining("sensitive-fixture-text")
                    .hasMessageNotContaining("private-response-body");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = { "none", "basic", "certificate", "key" })
    void explicitEnvironment_gateDoesNotHideIncompleteCredentials(String scenario) {
        try (var config = mockStatic(OpenSearchTestConfig.class)) {
            config.when(OpenSearchTestConfig::hasExplicitConfiguration).thenReturn("basic".equals(scenario));
            config.when(() -> OpenSearchTestConfig.getOption("OPENSEARCH_CERT_PATH"))
                    .thenReturn("certificate".equals(scenario) ? "existing.pem" : null);
            config.when(() -> OpenSearchTestConfig.getOption("OPENSEARCH_CERT_KEY_PATH"))
                    .thenReturn("key".equals(scenario) ? "existing-key.pem" : null);
            assertThat(OpenSearchClientCertificateSupport.hasExplicitTestEnvironment())
                    .isEqualTo(!"none".equals(scenario));
        }
    }

    private OpenSearchClientCertificateSupport.Paths fixturePaths() throws Exception {
        Path certificate = Files.writeString(directory.resolve("custom-client.pem"), "fixture certificate");
        Path keyDirectory = Files.createDirectory(directory.resolve("separate-key-directory"));
        Path key = Files.writeString(keyDirectory.resolve("custom-key.pem"), "fixture private key");
        return new OpenSearchClientCertificateSupport.Paths(certificate, key);
    }

    private Map<Path, String> snapshot() throws Exception {
        Map<Path, String> result = new TreeMap<>();
        try (var paths = Files.walk(directory)) {
            for (Path path : paths.toList()) {
                result.put(directory.relativize(path), Files.isDirectory(path) ? "directory"
                        : HexFormat.of().formatHex(Files.readAllBytes(path)) + ":" + Files.getLastModifiedTime(path));
            }
        }
        return result;
    }

    private static SearchRawGet.RawGetResult response(int status) {
        return new SearchRawGet.RawGetResult(status, "HTTP/2", "fixture", "", "", List.of());
    }
}
