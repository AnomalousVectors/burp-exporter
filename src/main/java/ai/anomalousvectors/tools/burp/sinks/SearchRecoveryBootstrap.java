package ai.anomalousvectors.tools.burp.sinks;

import java.util.List;
import java.io.IOException;

import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnectionSettings;

/** Revalidates selected destination indexes before pending delivery resumes after authorization. */
public final class SearchRecoveryBootstrap {

    private SearchRecoveryBootstrap() { }

    /**
     * Checks selected indexes and creates missing ones without restarting source exports.
     *
     * <p>Performs synchronous destination I/O and honors the originating run. Existing indexes
     * retain their contents; incompatible indexes keep pending database delivery paused. Caller
     * must invoke off the EDT.</p>
     *
     * @param baseUrl active destination URL
     * @param token export run that owns revalidation
     * @return readiness and concise failure detail when validation cannot complete
     */
    public static RecoveryPreparation ensureSelectedIndexes(String baseUrl, ExportRunToken token) {
        if (!RuntimeConfig.isExportRunActive(token)) {
            return new RecoveryPreparation(false, "export run is no longer active");
        }
        List<SearchSink.IndexResult> results;
        try {
            results = SearchSink.createSelectedIndexes(
                    SearchConnectionSettings.runtime(baseUrl), RuntimeConfig.getState().dataSources(),
                    () -> RuntimeConfig.isExportRunActive(token));
        } catch (IOException e) {
            return new RecoveryPreparation(false, e.getMessage());
        }
        SearchSink.IndexResult failed = results.stream()
                .filter(result -> result.status() == SearchSink.IndexResult.Status.FAILED)
                .findFirst().orElse(null);
        if (failed != null) {
            String detail = failed.error() == null || failed.error().isBlank()
                    ? "selected index validation failed" : failed.fullName() + ": " + failed.error();
            return new RecoveryPreparation(false, detail);
        }
        return new RecoveryPreparation(RuntimeConfig.isExportRunActive(token), "selected indexes verified");
    }

    /**
     * Selected-index readiness before resuming pending database writes.
     *
     * @param ready whether index validation completed in the active run
     * @param detail concise validation result
     */
    public record RecoveryPreparation(boolean ready, String detail) { }
}
