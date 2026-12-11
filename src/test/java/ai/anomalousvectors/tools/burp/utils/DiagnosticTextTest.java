package ai.anomalousvectors.tools.burp.utils;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;

class DiagnosticTextTest {
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {
            "line\r\nsecret", "tab\tsecret", "control\u0000secret", "unicode\u2028secret"})
    void opaqueCredentialIsRedactedBeforeDiagnosticNormalization(String secret) {
        String detail = "rejected '" + secret + "'";
        SecureCredentialStore.saveOpenSearchCredentials("fixture", secret);
        assertThat(DiagnosticText.singleLine(detail, 1_024)).isEqualTo("rejected '***'");
        assertThat(DiagnosticText.responseBodyPreview(detail)).isEqualTo("rejected '***'");
        assertThat(DiagnosticText.multiLine(detail, 1_024)).isEqualTo("rejected '***'");
        SecureCredentialStore.clearAll();
        DiagnosticText.withCredentials(List.of(secret), () -> {
            assertThat(DiagnosticText.value(detail)).isEqualTo("rejected '***'");
            assertThat(DiagnosticText.responseBodyPreview(detail)).isEqualTo("rejected '***'");
            return null;
        });
    }
    @Test
    void operationCredentials_surviveRotationAndAreReleasedOnReturnAndFailure() {
        String secret = "previous-operation-secret";
        DiagnosticText.withCredentials(List.of(secret), () -> {
            SecureCredentialStore.saveJwtCredentials("replacement-session-value");
            assertThat(DiagnosticText.exceptionMessage(new Exception("Rejected '" + secret + "'")))
                    .doesNotContain(secret).contains("***");
            DiagnosticText.withCredentials(List.of("nested-operation-secret"), () -> null);
            assertThat(DiagnosticText.value("nested-operation-secret")).isEqualTo("***");
            String crossing = "x".repeat(16_380) + secret;
            assertThat(DiagnosticText.singleLine(crossing, 20_000)).doesNotContain("previous");
            return null;
        });
        assertThat(DiagnosticText.value(secret)).isEqualTo(secret);
        assertThat(DiagnosticText.value("nested-operation-secret")).isEqualTo("nested-operation-secret");
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                DiagnosticText.withCredentials(List.of(secret), () -> {
                    throw new java.io.IOException("synthetic failure");
                })).isInstanceOf(java.io.IOException.class);
        assertThat(DiagnosticText.value(secret)).isEqualTo(secret);
    }

    @Test
    void requestLogPublishesBeforeResponseAndWorkerDoesNotRetainCredentials() throws Exception {
        String secret = "in-flight-operation-secret";
        var requestLogged = new CountDownLatch(1);
        var responseReady = new CountDownLatch(1);
        List<String> events = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            events.add(message);
            if (message.startsWith("request diagnostic")) requestLogged.countDown();
        };
        Logger.registerListener(listener);
        try (var worker = Executors.newSingleThreadExecutor()) {
            var completion = worker.submit(() -> DiagnosticText.withCredentials(List.of(secret), () -> {
                Logger.logDebug("request diagnostic " + DiagnosticText.value(secret));
                if (!responseReady.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Response gate timed out");
                Logger.logDebug("response diagnostic " + DiagnosticText.value(secret));
                return null;
            }));
            try {
                assertThat(requestLogged.await(5, TimeUnit.SECONDS)).isTrue();
                assertThat(events).contains("request diagnostic ***").doesNotContain("response diagnostic ***");
                assertThat(DiagnosticText.value(secret)).isEqualTo(secret);
            } finally {
                responseReady.countDown();
            }
            completion.get(5, TimeUnit.SECONDS);
            assertThat(events).contains("response diagnostic ***");
            assertThat(worker.submit(() -> DiagnosticText.value(secret)).get(5, TimeUnit.SECONDS)).isEqualTo(secret);
        } finally {
            responseReady.countDown();
            Logger.unregisterListener(listener);
        }
    }

    @Test
    void concurrentOperationsDoNotShareSecretsAndErrorReleasesContext() throws Exception {
        var started = new CountDownLatch(2);
        try (var workers = Executors.newFixedThreadPool(2)) {
            var first = workers.submit(() -> DiagnosticText.withCredentials(List.of("first-secret"), () -> {
                started.countDown();
                if (!started.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Concurrent gate timed out");
                return DiagnosticText.value("first-secret second-secret");
            }));
            var second = workers.submit(() -> DiagnosticText.withCredentials(List.of("second-secret"), () -> {
                started.countDown();
                if (!started.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Concurrent gate timed out");
                return DiagnosticText.value("first-secret second-secret");
            }));
            assertThat(first.get(5, TimeUnit.SECONDS)).isEqualTo("*** second-secret");
            assertThat(second.get(5, TimeUnit.SECONDS)).isEqualTo("first-secret ***");
        }
        org.assertj.core.api.Assertions.assertThatThrownBy(() ->
                DiagnosticText.withCredentials(List.of("error-secret"), () -> {
                    throw new AssertionError("synthetic error");
                })).isInstanceOf(AssertionError.class);
        assertThat(DiagnosticText.value("error-secret")).isEqualTo("error-secret");
    }

    @Test
    void preview_preservesShortValuesAndNormalizesControlCharacters() {
        assertThat(DiagnosticText.value("ordinary detail")).isEqualTo("ordinary detail");
        assertThat(DiagnosticText.value("one\r\ntwo\tthree\u0000four\u0085five\u2028six\u2029seven"))
                .isEqualTo("one two three four five six seven");
        assertThat(DiagnosticText.preview(null, 512)).isEmpty();
        assertThat(DiagnosticText.preview("value", 0)).isEmpty();
    }

    @Test
    void preview_boundsUnicodeAndDistinguishesSuffixesBeyondTheSourceWindow() {
        String prefix = "界🙂".repeat(12_000);
        String first = DiagnosticText.value(prefix + "A");
        String second = DiagnosticText.value(prefix + "B");

        assertThat(first.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(512);
        assertThat(first).contains("[truncated; chars=", "; id=").isNotEqualTo(second);
        assertThat(DiagnosticText.value(prefix + "A")).isEqualTo(first);
        assertThat(first.codePoints().anyMatch(codePoint -> codePoint >= Character.MIN_SURROGATE
                && codePoint <= Character.MAX_SURROGATE)).isFalse();
    }

    @Test
    void preview_redactsSessionCredentialsBeforeShowingThePrefix() {
        SecureCredentialStore.saveJwtCredentials(
                ConfigState.SearchDestination.OPEN_SEARCH.configKey(), "synthetic-session-token");
        String preview = DiagnosticText.value("Bearer synthetic-session-token " + "z".repeat(4_000));

        assertThat(preview).contains("Bearer ***", "[truncated;")
                .doesNotContain("synthetic-session-token");
        assertThat(preview.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(512);
    }

    @Test
    void preview_keepsTruncationIdentityWhenTheRetainedPrefixNormalizesToEmpty() {
        String prefix = " ".repeat(20_000);
        String first = DiagnosticText.value(prefix + "A");
        String second = DiagnosticText.value(prefix + "B");
        assertThat(first).contains("[truncated;", "id=").isNotEqualTo(second);
        assertThat(first.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(512);
    }

    @Test
    void exceptionMessage_keepsTypeAndBoundsDetailWithoutRetainingTheThrowable() {
        String summary = DiagnosticText.exceptionMessage(new IllegalArgumentException("e".repeat(100_000)));
        assertThat(summary).startsWith("IllegalArgumentException: ").contains("[truncated;");
        assertThat(summary.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(1_024);
        assertThat(DiagnosticText.exceptionMessage(new IllegalStateException())).isEqualTo("IllegalStateException");
        assertThat(DiagnosticText.exceptionMessage(null)).isEqualTo("unknown");
    }

    @Test
    void sourceWindow_doesNotExposeAPartialKnownCredentialAtItsBoundary() {
        String secret = "boundary-secret-value";
        SecureCredentialStore.saveJwtCredentials(
                ConfigState.SearchDestination.OPEN_SEARCH.configKey(), secret);
        String message = "x".repeat(16_380) + secret + " tail";
        assertThat(DiagnosticText.singleLine(message, 20_000))
                .doesNotContain("boundary", "secret-value").contains("***");
        assertThat(DiagnosticText.value("https://embedded-user:embedded-password@example.invalid/"))
                .isEqualTo("https://***@example.invalid/");
    }

    @AfterEach
    void clearCredentials() {
        SecureCredentialStore.clearAll();
    }

    @Test
    void singleLine_redactsEverySessionCredentialKind() {
        String openSearch = ConfigState.SearchDestination.OPEN_SEARCH.configKey();
        String elasticsearch = ConfigState.SearchDestination.ELASTICSEARCH.configKey();
        String amazon = ConfigState.SearchDestination.OPEN_SEARCH_AMAZON.configKey();
        SecureCredentialStore.saveBasicCredentials(
                openSearch, "basic-user-value", "basic-password-value");
        SecureCredentialStore.saveApiKeyCredentials(elasticsearch, "api-key-value");
        SecureCredentialStore.saveJwtCredentials(elasticsearch, "bearer-token-value");
        SecureCredentialStore.saveCertificateCredentials(
                openSearch, "cert.pem", "key.pem", "private-key-passphrase-value");
        SecureCredentialStore.saveAwsStaticCredentials(
                amazon, "AKIA-ACCESS-VALUE", "aws-secret-value", "aws-session-value");

        String input = String.join(" ",
                "basic-user-value",
                "basic-password-value",
                "api-key-value",
                "bearer-token-value",
                "private-key-passphrase-value",
                "AKIA-ACCESS-VALUE",
                "aws-secret-value",
                "aws-session-value");

        String diagnostic = DiagnosticText.singleLine(input, 4_096);

        assertThat(diagnostic).doesNotContain(
                "basic-user-value",
                "basic-password-value",
                "api-key-value",
                "bearer-token-value",
                "private-key-passphrase-value",
                "AKIA-ACCESS-VALUE",
                "aws-secret-value",
                "aws-session-value");
        assertThat(diagnostic).contains("***");
    }

    @Test
    void singleLine_knownCredentialRedactionDoesNotCorruptContainingTokens() {
        SecureCredentialStore.saveBasicCredentials(
                ConfigState.SearchDestination.OPEN_SEARCH.configKey(),
                "admin",
                "secret-value");

        String diagnostic = DiagnosticText.singleLine(
                "administrator admin secret-value-suffix secret-value",
                4_096);

        assertThat(diagnostic)
                .isEqualTo("administrator *** secret-value-suffix ***");
    }

    @Test
    void singleLine_redactsCredentialPatternsAndNormalizesForgedLines() {
        String diagnostic = DiagnosticText.singleLine(
                "failure\r\n[ERROR] forged Authorization: Bearer raw-token"
                        + " https://host/?api_key=query-secret"
                        + "&X-Amz-Credential=aws-credential"
                        + "&X-Amz-Signature=aws-signature"
                        + "\r\nX-Api-Key: header-secret"
                        + "\r\nCookie: session=cookie-secret"
                        + "\r\n{\"password\":\"json-secret\"}",
                4_096);

        assertThat(diagnostic)
                .doesNotContain(
                        "\r",
                        "\n",
                        "raw-token",
                        "query-secret",
                        "aws-credential",
                        "aws-signature",
                        "header-secret",
                        "cookie-secret",
                        "json-secret")
                .contains(
                        "Bearer ***",
                        "api_key=***",
                        "X-Amz-Credential=***",
                        "X-Amz-Signature=***",
                        "X-Api-Key:***",
                        "Cookie:***",
                        "\"password\":\"***\"");
    }

    @Test
    void responseBodyPreview_isUtf8BoundedAndMarksTruncation() {
        String preview = DiagnosticText.responseBodyPreview("é".repeat(10_000));

        assertThat(preview).endsWith("... [truncated]");
        assertThat(preview.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(DiagnosticText.RESPONSE_BODY_PREVIEW_BYTES);
    }

    @Test
    void responseBodyPreview_removesServerFieldValuePreview() {
        String preview = DiagnosticText.responseBodyPreview(
                "{\n  \"reason\": \"Preview of field's value: 'captured-value'\"\n}");

        assertThat(preview)
                .contains("Preview of field's value: ***")
                .doesNotContain("captured-value");
    }

    @Test
    void multiLine_boundsCompleteResponseEnvelope() {
        String diagnostic = DiagnosticText.multiLine(
                "HTTP/2 502 Bad Gateway\n" + "X-Large: value\n".repeat(2_000),
                DiagnosticText.RESPONSE_DIAGNOSTIC_BYTES);

        assertThat(diagnostic).endsWith("... [truncated]");
        assertThat(diagnostic.getBytes(StandardCharsets.UTF_8).length)
                .isLessThanOrEqualTo(DiagnosticText.RESPONSE_DIAGNOSTIC_BYTES);
    }

    @Test
    void exceptionChain_isBoundedNormalizedAndRedacted() {
        SecureCredentialStore.saveJwtCredentials("exception-secret");
        Exception failure = new IllegalStateException(
                "first\r\nforged exception-secret",
                new IllegalArgumentException("Bearer another-secret"));

        String diagnostic = DiagnosticText.exceptionChain(failure);

        assertThat(diagnostic)
                .contains("IllegalStateException", "IllegalArgumentException")
                .doesNotContain("\r", "\n", "exception-secret", "another-secret")
                .contains("Bearer ***");
        assertThat(diagnostic.getBytes(StandardCharsets.UTF_8).length).isLessThanOrEqualTo(600);
    }
}
