package ai.anomalousvectors.tools.burp.ui.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.WholeFileSave;
import ai.anomalousvectors.tools.burp.utils.config.ConfigImportReport;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigParseResult;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.SearchTlsSupport.CertificateCandidate;
import ai.anomalousvectors.tools.burp.utils.search.SearchAuth;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnectionSettings;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnectionStatus;
import ai.anomalousvectors.tools.burp.utils.search.TlsPinTestSupport;

class ConfigControllerLifecycleTest {
    @Test
    void idleControllerDoesNotRetainItsUiThroughRuntimeObservers() {
        java.util.List<?> listeners = ai.anomalousvectors.tools.burp.testutils.Reflect.getStatic(
                RuntimeConfig.class, "trafficGateListeners", java.util.List.class);
        int before = listeners.size();
        try (var controller = new ConfigController(new TestUi())) {
            assertThat(listeners).hasSize(before);
            controller.cancelCertificateImports();
            assertThat(listeners).hasSize(before);
        }
        assertThat(listeners).hasSize(before);
    }

    @ParameterizedTest
    @ValueSource(strings = {"configuration", "certificate", "connection"})
    void startFencesPendingDestinationWorkEvenAfterStop(String operation) throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        RuntimeConfig.resetExportRunForTests();
        TestUi ui = new TestUi();
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(3);
        ConfigController controller = new ConfigController(ui, executor,
                path -> {
                    started.countDown();
                    awaitIgnoringInterrupt(release);
                    return emptyImport(previous);
                }, (path, json, replacement) -> { }, settings -> {
                    started.countDown();
                    awaitIgnoringInterrupt(release);
                    return connectionStatus("stale");
                }, path -> {
                    started.countDown();
                    awaitIgnoringInterrupt(release);
                    return List.of(new CertificateCandidate(
                            TlsPinTestSupport.certificate("stale"), "CN=Fixture", "CN=Fixture"));
                });
        var previousPin = ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore.loadPinnedTlsCertificate();
        try {
            switch (operation) {
                case "configuration" -> controller.importConfigAsync(Path.of("stale.json"));
                case "certificate" -> controller.importPinnedCertificateAsync(
                        ConfigState.SearchDestination.OPEN_SEARCH, Path.of("stale.pem"));
                case "connection" -> controller.testConnectionAsync("https://fixture.example");
                default -> throw new IllegalArgumentException(operation);
            }
            assertThat(started.await(2, TimeUnit.SECONDS)).isTrue();
            SwingUtilities.invokeAndWait(RuntimeConfig::beginExportStart);
            SwingUtilities.invokeAndWait(() -> RuntimeConfig.setExportRunning(false));
            release.countDown();
            awaitWorkerCompletions(executor);
            assertThat(ui.importedStates).isEmpty();
            assertThat(ui.databaseUpdates).isEmpty();
            assertThat(ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore.loadPinnedTlsCertificate())
                    .isSameAs(previousPin);
        } finally {
            release.countDown();
            controller.close();
            awaitWorkerCompletions(executor);
            RuntimeConfig.resetExportRunForTests();
            RuntimeConfig.updateState(previous);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"starting", "running", "stopping"})
    void lockedDestinationsRejectNewImportsAndConnectionTests(String phase) throws Exception {
        RuntimeConfig.resetExportRunForTests();
        ExecutorService executor = Executors.newSingleThreadExecutor();
        java.util.concurrent.atomic.AtomicInteger calls = new java.util.concurrent.atomic.AtomicInteger();
        ConfigController controller = new ConfigController(new TestUi(), executor,
                path -> { calls.incrementAndGet(); return emptyImport(RuntimeConfig.getState()); },
                (path, json, replacement) -> { },
                settings -> { calls.incrementAndGet(); return connectionStatus("unused"); },
                path -> { calls.incrementAndGet(); return List.of(
                        new CertificateCandidate(
                                TlsPinTestSupport.certificate("unused"), "CN=Fixture", "CN=Fixture")); });
        try {
            RuntimeConfig.beginExportStart();
            if (!phase.equals("starting")) RuntimeConfig.setExportStarting(false);
            if (phase.equals("stopping")) {
                RuntimeConfig.setExportStopping(true);
                RuntimeConfig.setExportRunning(false);
            }
            controller.importConfigAsync(Path.of("unused.json"));
            for (var destination : ConfigState.SearchDestination.values()) {
                controller.importPinnedCertificateAsync(destination, Path.of("unused.pem"));
                controller.testConnectionAsync(destination, "https://fixture.example");
            }
            awaitWorkerCompletions(executor);
            assertThat(calls).hasValue(0);
        } finally {
            controller.close();
            awaitWorkerCompletions(executor);
            RuntimeConfig.resetExportRunForTests();
        }
    }


    @Test
    void queuedConnectionProbeUsesTheCredentialsCapturedAtSubmission() throws Exception {
        var previous = RuntimeConfig.getState();
        CountDownLatch releaseWorker = new CountDownLatch(1);
        ExecutorService executor = Executors.newSingleThreadExecutor();
        AtomicReference<SearchConnectionSettings> observed = new AtomicReference<>();
        ConfigController controller = new ConfigController(new TestUi(), executor,
                path -> emptyImport(mock(ConfigState.State.class)), (path, json, replacement) -> { },
                settings -> {
                    observed.set(settings);
                    return connectionStatus("captured");
                });
        try {
            executor.submit(() -> awaitIgnoringInterrupt(releaseWorker));
            RuntimeConfig.updateState(connectionState("first"));
            controller.testConnectionAsync("https://first.example");
            RuntimeConfig.updateState(connectionState("second"));
            releaseWorker.countDown();
            executor.submit(() -> { }).get(2, TimeUnit.SECONDS);
            assertThat(observed.get().baseUrl()).isEqualTo("https://first.example");
            assertThat(observed.get().auth().authorizationHeaderValue())
                    .isEqualTo(SearchAuth.basic("first", "first").authorizationHeaderValue());
            controller.testConnectionAsync("https://second.example");
            executor.submit(() -> { }).get(2, TimeUnit.SECONDS);
            assertThat(observed.get().auth().authorizationHeaderValue())
                    .isEqualTo(SearchAuth.basic("second", "second").authorizationHeaderValue());
        } finally {
            releaseWorker.countDown();
            controller.close();
            awaitWorkerCompletions(executor);
            RuntimeConfig.updateState(previous);
        }
    }

    private static ConfigState.State connectionState(String identity) {
        var previous = RuntimeConfig.getState();
        return new ConfigState.State(previous.dataSources(), previous.scopeType(), previous.customEntries(),
                new ConfigState.Sinks(false, "", true, "https://" + identity + ".example", identity, identity, false),
                previous.settingsSub(), previous.trafficToolTypes(), previous.findingsSeverities(), null);
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void testConnection_successLogsOneLine_withoutChangingPanelStatus(
            ConfigState.SearchDestination destination) throws Exception {
        SearchConnectionStatus result = new SearchConnectionStatus(
                destination.displayName(), true, "", "3.7.0", "Connection successful",
                "Success", "Successful", "Verified");
        assertConnectionResult(
                destination,
                settings -> result,
                result.formattedStatus(),
                "INFO",
                "Connection: Success; Authentication: Successful; Trust: Verified; "
                        + destination.displayName() + " version: 3.7.0; Details: Connection successful");
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void testConnection_authFailureKeepsHintOnOneLogLine_withoutChangingPanelStatus(
            ConfigState.SearchDestination destination) throws Exception {
        SearchConnectionStatus result = new SearchConnectionStatus(
                destination.displayName(), false, "", "", "HTTP 401 Unauthorized",
                "Failed", "Failed", "Verified");
        assertConnectionResult(
                destination,
                settings -> result,
                result.formattedStatus(),
                "WARN",
                "Connection: Failed; Authentication: Failed; Trust: Verified; "
                        + destination.displayName() + " version: unknown; Details: HTTP 401 Unauthorized; "
                        + "Hint: Check credentials (bearer/API key/session token may have expired). "
                        + "Update Config, then re-test or Stop and Start.");
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void testConnection_thrownProbeUsesOneBoundedDetailWithinStructuredStatus(
            ConfigState.SearchDestination destination) throws Exception {
        String detail = "first\r\nsecond\rthird\nfourth\u2028fifth";
        String panelStatus = "Connection: Failed\nAuthentication: Not tested\nTrust: Not tested\n"
                + destination.displayName()
                + " version: unknown\nDetails: IllegalStateException: first second third fourth fifth";
        assertConnectionResult(
                destination,
                settings -> { throw new IllegalStateException(detail); },
                panelStatus,
                "WARN",
                "Connection: Failed; Authentication: Not tested; Trust: Not tested; "
                        + destination.displayName()
                        + " version: unknown; Details: IllegalStateException: first second third fourth fifth");
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void testConnection_largeThrownDetailIsBoundedBeforeStatusAndLogging(
            ConfigState.SearchDestination destination) throws Exception {
        IllegalStateException failure = new IllegalStateException("remote detail ".repeat(10_000));
        String detail = DiagnosticText.exceptionMessage(failure);
        String statusPrefix = "Connection: Failed\nAuthentication: Not tested\nTrust: Not tested\n";
        assertThat(detail).contains("[truncated;", "id=");
        assertConnectionResult(
                destination,
                settings -> { throw failure; },
                statusPrefix + destination.displayName() + " version: unknown\nDetails: " + detail,
                "WARN",
                "Connection: Failed; Authentication: Not tested; Trust: Not tested; "
                        + destination.displayName() + " version: unknown; Details: " + detail);
    }

    /** Await the owned worker before checking both EDT status and synchronous log publication. */
    private static void assertConnectionResult(
            ConfigState.SearchDestination destination,
            ConfigController.ConnectionProbe probe,
            String panelStatus,
            String level,
            String logStatus) throws Exception {
        TestUi ui = new TestUi();
        ExecutorService executor = Executors.newSingleThreadExecutor();
        ConfigController controller = new ConfigController(
                ui, executor,
                path -> emptyImport(mock(ConfigState.State.class)),
                (path, json, replacement) -> {},
                probe);
        List<String> resultLogs = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (eventLevel, message) -> {
            if (message.contains("Test connection result")) {
                resultLogs.add(eventLevel + ":" + message);
            }
        };
        try {
            Logger.registerListener(listener);
            controller.testConnectionAsync(destination, "https://opensearch.url:9200");
            awaitWorkerCompletions(executor);

            assertThat(ui.databaseUpdates).containsExactly(panelStatus);
            assertThat(ui.databaseStatus).contains("\n");
            assertThat(resultLogs).containsExactly(
                    level + ":[" + destination.displayName() + "] Test connection result: " + logStatus);
            assertThat(resultLogs.getFirst()).doesNotContain("\r", "\n", "\u0085", "\u2028", "\u2029");
        } finally {
            controller.close();
            try {
                awaitWorkerCompletions(executor);
            } finally {
                Logger.unregisterListener(listener);
            }
        }
    }

    @Test
    void testConnection_newerCompletionOwnsStatusWhenOlderProbeFinishesLast() throws Exception {
        TestUi ui = new TestUi();
        CountDownLatch firstStarted = new CountDownLatch(1);
        CountDownLatch releaseFirst = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(3);
        ConfigController controller = new ConfigController(
                ui,
                executor,
                path -> emptyImport(mock(ConfigState.State.class)),
                (path, json, replacement) -> { },
                settings -> {
                    if (settings.baseUrl().contains("first")) {
                        firstStarted.countDown();
                        awaitIgnoringInterrupt(releaseFirst);
                        return connectionStatus("first");
                    }
                    return connectionStatus("second");
                });
        try {
            controller.testConnectionAsync(ConfigState.SearchDestination.OPEN_SEARCH, "https://first.example");
            assertThat(firstStarted.await(2, TimeUnit.SECONDS)).isTrue();

            controller.testConnectionAsync(ConfigState.SearchDestination.OPEN_SEARCH, "https://second.example");
            assertThat(ui.databaseUpdated.await(2, TimeUnit.SECONDS)).isTrue();
            assertThat(ui.databaseStatus).contains("second");

            releaseFirst.countDown();
            awaitWorkerCompletions(executor);

            assertThat(ui.databaseStatus).contains("second");
            assertThat(ui.databaseUpdates).containsExactly(ui.databaseStatus);
        } finally {
            releaseFirst.countDown();
            controller.close();
            awaitWorkerCompletions(executor);
        }
    }

    @Test
    void import_newerCompletionOwnsStateWhenOlderReadFinishesLast() throws Exception {
        TestUi ui = new TestUi();
        ConfigState.State firstState = mock(ConfigState.State.class);
        ConfigState.State secondState = mock(ConfigState.State.class);
        CountDownLatch firstStarted = new CountDownLatch(1);
        CountDownLatch releaseFirst = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(3);
        ConfigController controller = new ConfigController(
                ui,
                executor,
                path -> {
                    if (path.getFileName().toString().startsWith("first")) {
                        firstStarted.countDown();
                        awaitIgnoringInterrupt(releaseFirst);
                        return emptyImport(firstState);
                    }
                    return emptyImport(secondState);
                },
                (path, json, replacement) -> { },
                settings -> connectionStatus("unused"));
        try {
            controller.importConfigAsync(Path.of("first.json"));
            assertThat(firstStarted.await(2, TimeUnit.SECONDS)).isTrue();

            controller.importConfigAsync(Path.of("second.json"));
            assertThat(ui.importApplied.await(2, TimeUnit.SECONDS)).isTrue();
            assertThat(ui.importedStates).containsExactly(secondState);

            releaseFirst.countDown();
            awaitWorkerCompletions(executor);

            assertThat(ui.importedStates).containsExactly(secondState);
            assertThat(ui.controlStatus).contains("second.json");
        } finally {
            releaseFirst.countDown();
            controller.close();
            awaitWorkerCompletions(executor);
        }
    }

    @Test
    void importPopulationFailureReportsFailureWithoutLoggingSuccess() throws Exception {
        var status = new java.util.concurrent.atomic.AtomicReference<String>();
        ConfigController.Ui ui = new ConfigController.Ui() {
            @Override public void onFileStatus(String message) { }
            @Override public void onDatabaseStatus(String message) { }
            @Override public void onControlStatus(String message) { status.set(message); }
            @Override public void onImportResult(ConfigState.State state) {
                throw new IllegalStateException("Population fixture");
            }
        };
        ExecutorService executor = Executors.newSingleThreadExecutor();
        var controller = new ConfigController(ui, executor,
                path -> emptyImport(mock(ConfigState.State.class)),
                (path, json, replacement) -> {},
                settings -> connectionStatus("unused"));
        List<String> messages = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if (message.startsWith("[Config]")) messages.add(level + ":" + message);
        };
        Logger.registerListener(listener);
        try {
            controller.importConfigAsync(Path.of("population-failure.json"));
            awaitWorkerCompletions(executor);
            assertThat(status.get()).contains("Population fixture");
            assertThat(messages).noneMatch(message -> message.contains("Imported"));
            assertThat(messages).anyMatch(message ->
                    message.startsWith("ERROR:") && message.contains("Population fixture"));
        } finally {
            controller.close();
            Logger.unregisterListener(listener);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"sinks\":{\"files\":{\"limits\":{\"totalGb\":1e309}}}}",
            "{\"sinks\":{\"files\":{\"limits\":{\"maxDiskUsedPercent\":0}}}}",
            "{\"dataSourceOptions\":{\"exporterStatsIntervalSeconds\":0}}",
            "{\"sinks\":{\"database\":{\"openSearch\":{\"auth\":{\"type\":\"unexpected\"}}}}}",
            "{\"sinks\":{\"database\":{\"openSearchAmazon\":{\"auth\":{\"type\":\"None\",\"username\":\"lab\"}}}}}",
            "{\"sinks\":{\"database\":{\"elasticsearch\":{\"auth\":{\"type\":\"unexpected\"}}}}}"
    })
    void invalidSinkValueKeepsItsSpecificErrorWithoutAnUnrelatedNestingHint(String json) throws Exception {
        TestUi ui = new TestUi();
        ExecutorService executor = Executors.newSingleThreadExecutor();
        var controller = new ConfigController(ui, executor,
                path -> ConfigJsonMapper.parse(json),
                (path, value, replacement) -> {},
                settings -> connectionStatus("unused"));
        try {
            controller.importConfigAsync(Path.of("invalid-config.json"));
            awaitWorkerCompletions(executor);
            assertThat(ui.controlStatus).startsWith("Import failed:").contains("Invalid config:")
                    .doesNotContain("Sink settings must use nested");
            assertThat(ui.importedStates).isEmpty();
        } finally {
            controller.close();
        }
    }

    @Test
    void legacyFlatSinkErrorRetainsTheParsersSpecificNestingGuidance() throws Exception {
        TestUi ui = new TestUi();
        ExecutorService executor = Executors.newSingleThreadExecutor();
        var controller = new ConfigController(ui, executor,
                path -> ConfigJsonMapper.parse("{\"sinks\":{\"openSearchEnabled\":true}}"),
                (path, value, replacement) -> {},
                settings -> connectionStatus("unused"));
        try {
            controller.importConfigAsync(Path.of("legacy-config.json"));
            awaitWorkerCompletions(executor);
            assertThat(ui.controlStatus).startsWith("Import failed:")
                    .contains("must live under nested 'sinks.database'");
            assertThat(ui.importedStates).isEmpty();
        } finally {
            controller.close();
        }
    }

    @ParameterizedTest
    @MethodSource({ "invalidAuthenticationImports", "invalidTlsImports", "invalidPinImports" })
    void invalidConnectionSettingImportPreservesAppliedStateAndReportsOneSafeFailure(
            String destination, String setting, String value)
            throws Exception {
        TestUi ui = new TestUi();
        ConfigState.State current = ConfigJsonMapper.parseState("{\"indexNameBaseTemplate\":\"retained\"}");
        String fields = switch (setting) {
            case "tlsMode" -> "\"tlsMode\":" + value;
            case "pinnedTlsCertificate" -> "\"pinnedTlsCertificate\":" + value;
            default -> "\"auth\":{\"type\":" + value + "}";
        };
        ExecutorService executor = Executors.newSingleThreadExecutor();
        var controller = new ConfigController(ui, executor,
                path -> path.getFileName().toString().equals("before.json")
                        ? emptyImport(current)
                        : ConfigJsonMapper.parse("""
                                {"indexNameBaseTemplate":"must-not-apply","sinks":{"database":{
                                 "%s":{%s}}}}
                                """.formatted(destination, fields)),
                (path, json, replacement) -> {},
                settings -> connectionStatus("unused"));
        List<String> failures = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if (message.startsWith("[Config] Import failed:")) failures.add(level + ":" + message);
        };
        Logger.registerListener(listener);
        try {
            controller.importConfigAsync(Path.of("before.json"));
            assertThat(ui.importApplied.await(2, TimeUnit.SECONDS)).isTrue();
            SwingUtilities.invokeAndWait(() -> {});
            controller.importConfigAsync(Path.of("invalid-connection-setting.json"));
            awaitWorkerCompletions(executor);

            assertThat(ui.importedStates).containsExactly(current);
            assertThat(ui.controlStatus).startsWith("Import failed:")
                    .contains("sinks.database." + destination + "." + setting)
                    .doesNotContain("untrusted-auth-fixture", "untrusted-tls-fixture", "[truncated");
            assertThat(failures).containsExactly("ERROR:[Config] " + ui.controlStatus);
        } finally {
            controller.close();
            Logger.unregisterListener(listener);
        }
    }

    private static Stream<Arguments> invalidAuthenticationImports() {
        return Stream.of("openSearch", "openSearchAmazon", "elasticsearch").flatMap(destination ->
                Stream.of("true", "false", "123", "1.5", "{}", "[]",
                                "{\"secret\":\"untrusted-auth-fixture\"}",
                                "\"" + "untrusted-auth-fixture-".repeat(100) + "\"")
                        .map(value -> Arguments.of(destination, "auth.type", value)));
    }

    private static Stream<Arguments> invalidTlsImports() {
        return Stream.of("openSearch", "openSearchAmazon", "elasticsearch").flatMap(destination ->
                Stream.of("true", "false", "123", "1.5", "{}", "[]", "\"\"", "\"   \"", "\"pinned-typo\"",
                                "{\"secret\":\"untrusted-tls-fixture\"}",
                                "\"" + "untrusted-tls-fixture-".repeat(100) + "\"")
                        .map(value -> Arguments.of(destination, "tlsMode", value)));
    }

    private static Stream<Arguments> invalidPinImports() {
        return Stream.of("openSearch", "openSearchAmazon", "elasticsearch").flatMap(destination ->
                Stream.of(
                        "{\"sourcePath\":\"fixture.pem\",\"fingerprintSha256\":\"" + "00".repeat(32)
                                + "\",\"encodedBase64\":\"" + TlsPinTestSupport.base64() + "\"}",
                        "{\"sourcePath\":\"fixture.pem\",\"fingerprintSha256\":\"" + TlsPinTestSupport.fingerprint()
                                + "\",\"encodedBase64\":\"%%%\"}",
                        "{\"sourcePath\":\"fixture.pem\",\"fingerprintSha256\":\"" + TlsPinTestSupport.fingerprint()
                                + "\",\"encodedBase64\":\"AAAA\"}")
                        .map(value -> Arguments.of(destination, "pinnedTlsCertificate", value)));
    }

    @Test
    void close_fencesCompletionFromTransportThatIgnoresInterruption() throws Exception {
        TestUi ui = new TestUi();
        CountDownLatch probeStarted = new CountDownLatch(1);
        CountDownLatch releaseProbe = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(3);
        ConfigController controller = new ConfigController(
                ui,
                executor,
                path -> emptyImport(mock(ConfigState.State.class)),
                (path, json, replacement) -> { },
                settings -> {
                    probeStarted.countDown();
                    awaitIgnoringInterrupt(releaseProbe);
                    return connectionStatus("after-close");
                });

        try {
            controller.testConnectionAsync(ConfigState.SearchDestination.OPEN_SEARCH, "https://example.com");
            assertThat(probeStarted.await(2, TimeUnit.SECONDS)).isTrue();
            controller.close();
            releaseProbe.countDown();
            awaitWorkerCompletions(executor);

            assertThat(ui.databaseUpdates).isEmpty();
        } finally {
            releaseProbe.countDown();
            controller.close();
            awaitWorkerCompletions(executor);
        }
    }

    @Test
    void export_completionDoesNotOverwriteNewerImportStatus() throws Exception {
        TestUi ui = new TestUi();
        ConfigState.State importedState = mock(ConfigState.State.class);
        CountDownLatch exportStarted = new CountDownLatch(1);
        CountDownLatch releaseExport = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(3);
        ConfigController controller = new ConfigController(
                ui,
                executor,
                path -> emptyImport(importedState),
                (path, json, replacement) -> {
                    exportStarted.countDown();
                    awaitIgnoringInterrupt(releaseExport);
                },
                settings -> connectionStatus("unused"));
        try {
            controller.exportConfigAsync(
                    Path.of("export.json"),
                    "{}",
                    WholeFileSave.Replacement.CREATE_NEW);
            assertThat(exportStarted.await(2, TimeUnit.SECONDS)).isTrue();

            controller.importConfigAsync(Path.of("newer.json"));
            assertThat(ui.importApplied.await(2, TimeUnit.SECONDS)).isTrue();
            // Application now precedes success reporting; await the rest of that EDT callback.
            SwingUtilities.invokeAndWait(() -> {});
            assertThat(ui.controlStatus).contains("newer.json");

            releaseExport.countDown();
            awaitWorkerCompletions(executor);

            assertThat(ui.controlStatus).contains("newer.json");
        } finally {
            releaseExport.countDown();
            controller.close();
            awaitWorkerCompletions(executor);
        }
    }

    private static ConfigParseResult emptyImport(ConfigState.State state) {
        return new ConfigParseResult(state, new ConfigImportReport());
    }

    private static SearchConnectionStatus connectionStatus(String detail) {
        return new SearchConnectionStatus(
                "OpenSearch", true, "", "1.0", detail, "Success", "Not used", "Verified");
    }

    private static void awaitIgnoringInterrupt(CountDownLatch latch) {
        boolean complete = false;
        while (!complete) {
            try {
                complete = latch.await(2, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                // Simulates a third-party transport that does not honor Future cancellation.
            }
        }
    }

    /** Stub return precedes EDT submission; cancelled Futures also need not mean worker exit. */
    private static void awaitWorkerCompletions(ExecutorService executor) throws Exception {
        // Graceful shutdown lets stale completions reach their real fences before controller.close().
        executor.shutdown();
        assertThat(executor.awaitTermination(2, TimeUnit.SECONDS)).isTrue();
        SwingUtilities.invokeAndWait(() -> { });
    }

    private static final class TestUi implements ConfigController.Ui {
        private final CountDownLatch databaseUpdated = new CountDownLatch(1);
        private final CountDownLatch importApplied = new CountDownLatch(1);
        private final List<String> databaseUpdates = new CopyOnWriteArrayList<>();
        private final List<ConfigState.State> importedStates = new CopyOnWriteArrayList<>();
        private volatile String databaseStatus;
        private volatile String controlStatus;

        @Override
        public void onFileStatus(String message) {
            // File status is outside these controller ordering scenarios.
        }

        @Override
        public void onDatabaseStatus(String message) {
            databaseStatus = message;
            databaseUpdates.add(message);
            databaseUpdated.countDown();
        }

        @Override
        public void onControlStatus(String message) {
            controlStatus = message;
        }

        @Override
        public void onImportResult(ConfigState.State state) {
            importedStates.add(state);
            importApplied.countDown();
        }
    }
}
