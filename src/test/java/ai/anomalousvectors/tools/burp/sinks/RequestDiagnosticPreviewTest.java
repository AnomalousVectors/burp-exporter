package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.utils.Logger;
import burp.api.montoya.http.message.requests.HttpRequest;

/** Verifies producer-side diagnostic bounds without changing malformed-request fallback results. */
class RequestDiagnosticPreviewTest {

    @Test
    void failedUrlLookup_boundsEachDistinctFailureAndKeepsItsFallbackResult() {
        try {
            Logger.resetState();
            List<String> seen = new ArrayList<>();
            Logger.registerListener((level, message) -> seen.add(message));
            HttpRequest request = mock(HttpRequest.class);
            String prefix = "detail".repeat(20_000);
            when(request.url()).thenThrow(new IllegalArgumentException(prefix + "A"),
                    new IllegalArgumentException(prefix + "B"));

            assertThat(RequestResponseDocBuilder.safeRequestUrl(request, "fixture")).isNull();
            assertThat(RequestResponseDocBuilder.safeRequestUrl(request, "fixture")).isNull();

            assertThat(seen).hasSize(2);
            assertThat(seen.getFirst()).contains("fixture", "IllegalArgumentException", "[truncated;")
                    .isNotEqualTo(seen.getLast());
            assertThat(seen).allSatisfy(message -> {
                assertThat(message.getBytes(StandardCharsets.UTF_8).length).isLessThan(1_200);
                assertThat(message).doesNotContain("\r", "\n");
            });
        } finally {
            Logger.resetState();
        }
    }
}
