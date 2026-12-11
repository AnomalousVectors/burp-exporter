package ai.anomalousvectors.tools.burp.utils.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mockStatic;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.FileExportService;

/** Verifies shared destination enforcement independently of disabled Swing controls. */
class RuntimeConfigDestinationLockTest {
    @Test
    void failedStartupKeepsDestinationsLockedUntilArtifactCleanupCompletes() {
        ConfigState.State previous = RuntimeConfig.getState();
        RuntimeConfig.resetExportRunForTests();
        try (var files = mockStatic(FileExportService.class)) {
            AtomicBoolean checked = new AtomicBoolean();
            files.when(FileExportService::validateRunArtifacts).thenAnswer(invocation -> {
                assertThat(RuntimeConfig.areDestinationsLocked()).isTrue();
                checked.set(true);
                return null;
            });
            RuntimeConfig.beginExportStart();
            ExportReporterLifecycle.stopAndClearPendingExportWork();
            assertThat(checked).isTrue();
            assertThat(RuntimeConfig.areDestinationsLocked()).isFalse();
        } finally {
            RuntimeConfig.resetExportRunForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"starting", "running", "stopping"})
    void destinationAndCredentialPublicationWaitForCompleteStop(String phase) {
        ConfigState.State previous = RuntimeConfig.getState();
        RuntimeConfig.resetExportRunForTests();
        try {
            ConfigState.State baseline = state("first");
            ConfigState.State replacement = state("second");
            RuntimeConfig.updateState(baseline);
            RuntimeConfig.beginExportStart();
            if (!phase.equals("starting")) RuntimeConfig.setExportStarting(false);
            if (phase.equals("stopping")) {
                RuntimeConfig.setExportStopping(true);
                RuntimeConfig.setExportRunning(false);
            }
            AtomicBoolean credentialsChanged = new AtomicBoolean();
            RuntimeConfig.updateState(replacement, () -> credentialsChanged.set(true));
            assertThat(RuntimeConfig.areDestinationsLocked()).isTrue();
            assertThat(RuntimeConfig.getState().sinks()).isEqualTo(baseline.sinks());
            assertThat(RuntimeConfig.getState().indexNameBaseTemplate()).isEqualTo("first");
            assertThat(credentialsChanged).isFalse();
            assertThat(RuntimeConfig.getState().dataSources()).isEqualTo(replacement.dataSources());
            assertThat(RuntimeConfig.getState().scopeType()).isEqualTo(replacement.scopeType());
            assertThat(RuntimeConfig.getState().enabledExportFieldsByIndex())
                    .isEqualTo(replacement.enabledExportFieldsByIndex());
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.setExportStopping(false);
            RuntimeConfig.updateState(replacement, () -> credentialsChanged.set(true));
            assertThat(RuntimeConfig.areDestinationsLocked()).isFalse();
            assertThat(RuntimeConfig.getState()).isEqualTo(replacement);
            assertThat(credentialsChanged).isTrue();
        } finally {
            RuntimeConfig.resetExportRunForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    private static ConfigState.State state(String identity) {
        return new ConfigState.State(List.of(identity.equals("first") ? "settings" : "traffic"),
                identity.equals("first") ? "burp" : "all", List.of(),
                new ConfigState.Sinks(true, "C:/exports/" + identity, true, true,
                        true, 12.5, true, 90, true, "https://" + identity + ".example",
                        identity, identity, ConfigState.OPEN_SEARCH_TLS_VERIFY),
                ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy"), ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS, 30, identity,
                Map.of("traffic", Set.of(identity.equals("first") ? "request" : "response")),
                ConfigState.defaultUiPreferences());
    }
}
