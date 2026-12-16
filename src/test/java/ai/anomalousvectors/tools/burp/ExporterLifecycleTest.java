package ai.anomalousvectors.tools.burp;

import static ai.anomalousvectors.tools.burp.testutils.LazySchedulers.peek;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.getStatic;
import static ai.anomalousvectors.tools.burp.testutils.Reflect.getStaticList;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.awt.Component;
import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Files;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.PopupFactory;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.InOrder;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.FindingsIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.ProxyHistoryIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.TrafficHttpHandler;
import ai.anomalousvectors.tools.burp.sinks.SettingsIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.SitemapIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexStatsReporter;
import ai.anomalousvectors.tools.burp.sinks.TrafficExportQueue;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexLogForwarder;
import ai.anomalousvectors.tools.burp.testutils.HeldExporterWrite;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.ui.ConfigPanel;
import ai.anomalousvectors.tools.burp.ui.ExportShutdownCoordinator;
import ai.anomalousvectors.tools.burp.ui.ExportShutdownStatus;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;
import ai.anomalousvectors.tools.burp.utils.BurpRuntimeMetadata;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.FileUtil;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.ProductInfo;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.burpsuite.BurpSuite;
import burp.api.montoya.core.Registration;
import burp.api.montoya.core.Version;
import burp.api.montoya.extension.Extension;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.Http;
import burp.api.montoya.logging.Logging;
import burp.api.montoya.project.Project;
import burp.api.montoya.proxy.Proxy;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.websocket.WebSockets;

class ExporterLifecycleTest {

    private static final Class<?> TRAFFIC_HTTP_HANDLER_SUPPORT = loadTrafficHttpHandlerSupport();

    private static Class<?> loadTrafficHttpHandlerSupport() {
        try {
            return Class.forName("ai.anomalousvectors.tools.burp.sinks.TrafficHttpHandlerSupport");
        } catch (ClassNotFoundException e) {
            throw new AssertionError("TrafficHttpHandlerSupport must be loadable for lifecycle tests.", e);
        }
    }

    @Test
    void initialize_registersUnloadHook_and_leavesRecurringReportersStopped_untilStart() {
        ApiFixture fixture = new ApiFixture();
        try {
            new Exporter().initialize(fixture.api);

            assertThat(fixture.unloadHandler.get()).isNotNull();
            assertThat(RuntimeConfig.isExportRunning()).isFalse();
            assertThat(MontoyaApiProvider.get()).isSameAs(fixture.api);
            assertThat(peek(ExporterIndexStatsReporter.class, "SCHEDULER")).isNull();
            assertThat(peek(SettingsIndexReporter.class, "SCHEDULER")).isNull();
            assertThat(peek(FindingsIndexReporter.class, "SCHEDULER")).isNull();
            assertThat(peek(SitemapIndexReporter.class, "SCHEDULER")).isNull();

            verify(fixture.extension).setName(ProductInfo.EXTENSION_NAME);
            verify(fixture.extension).registerUnloadingHandler(any(ExtensionUnloadingHandler.class));
            verify(fixture.userInterface).registerSuiteTab(eq(ProductInfo.SUITE_TAB_TITLE), any(Component.class));
            verify(fixture.http).registerHttpHandler(argThat(
                    handler -> handler instanceof TrafficHttpHandler));
            verify(fixture.proxy).registerRequestHandler(any());
            verify(fixture.proxy).registerResponseHandler(any());
            verify(fixture.webSockets).registerWebSocketCreatedHandler(any());
            verify(fixture.logging).logToOutput(argThat(msg ->
                    msg.contains("initialized successfully") && !msg.startsWith("[")));
        } finally {
            if (fixture.unloadHandler.get() != null) {
                fixture.unloadHandler.get().extensionUnloaded();
            }
            ExportReporterLifecycle.resetForTests();
            Logger.resetState();
        }
    }

    @Test
    void startupAndUnloadPreserveBurpRegistrationOrder() {
        ApiFixture fixture = new ApiFixture();
        try {
            new Exporter().initialize(fixture.api);

            InOrder startup = inOrder(fixture.extension, fixture.userInterface, fixture.http,
                    fixture.proxy, fixture.webSockets);
            startup.verify(fixture.extension).setName(ProductInfo.EXTENSION_NAME);
            startup.verify(fixture.extension).registerUnloadingHandler(any());
            startup.verify(fixture.userInterface).registerHttpRequestEditorProvider(any());
            startup.verify(fixture.userInterface).registerHttpResponseEditorProvider(any());
            startup.verify(fixture.userInterface).registerContextMenuItemsProvider(any());
            startup.verify(fixture.userInterface).registerSuiteTab(eq(ProductInfo.SUITE_TAB_TITLE), any());
            startup.verify(fixture.http).registerHttpHandler(any());
            startup.verify(fixture.proxy).registerRequestHandler(any());
            startup.verify(fixture.proxy).registerResponseHandler(any());
            startup.verify(fixture.proxy).registerWebSocketCreationHandler(any());
            startup.verify(fixture.webSockets).registerWebSocketCreatedHandler(any());

            fixture.unloadHandler.get().extensionUnloaded();

            InOrder cleanup = inOrder(fixture.webSocketRegistration, fixture.proxyWebSocketRegistration,
                    fixture.httpRegistration, fixture.proxyResponseRegistration, fixture.proxyRequestRegistration,
                    fixture.requestEditorRegistration, fixture.responseEditorRegistration,
                    fixture.contextMenuRegistration, fixture.suiteTabRegistration, fixture.unloadRegistration);
            cleanup.verify(fixture.webSocketRegistration).deregister();
            cleanup.verify(fixture.proxyWebSocketRegistration).deregister();
            cleanup.verify(fixture.httpRegistration).deregister();
            cleanup.verify(fixture.proxyResponseRegistration).deregister();
            cleanup.verify(fixture.proxyRequestRegistration).deregister();
            cleanup.verify(fixture.requestEditorRegistration).deregister();
            cleanup.verify(fixture.responseEditorRegistration).deregister();
            cleanup.verify(fixture.contextMenuRegistration).deregister();
            cleanup.verify(fixture.suiteTabRegistration).deregister();
            cleanup.verify(fixture.unloadRegistration).deregister();
        } finally {
            if (fixture.unloadHandler.get() != null) fixture.unloadHandler.get().extensionUnloaded();
            ExportReporterLifecycle.resetForTests();
            Logger.resetState();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"response_editor", "tool_websocket"})
    void registrationFailureCleansOnlyPreviouslyAcquiredHandles(String failedStage) {
        ApiFixture fixture = new ApiFixture();
        try {
            int acquired;
            if ("response_editor".equals(failedStage)) {
                when(fixture.userInterface.registerHttpResponseEditorProvider(any()))
                        .thenThrow(new IllegalStateException("registration refused"));
                acquired = 1;
            } else {
                when(fixture.webSockets.registerWebSocketCreatedHandler(any()))
                        .thenThrow(new IllegalStateException("registration refused"));
                acquired = 8;
            }

            new Exporter().initialize(fixture.api);

            List<Registration> handles = List.of(fixture.requestEditorRegistration,
                    fixture.responseEditorRegistration, fixture.contextMenuRegistration, fixture.suiteTabRegistration,
                    fixture.httpRegistration, fixture.proxyRequestRegistration, fixture.proxyResponseRegistration,
                    fixture.proxyWebSocketRegistration, fixture.webSocketRegistration);
            for (int i = 0; i < handles.size(); i++) {
                verify(handles.get(i), times(i < acquired ? 1 : 0)).deregister();
            }
            verify(fixture.unloadRegistration).deregister();
            verify(fixture.logging, never()).logToOutput(
                    argThat(message -> message.contains("initialized successfully")));
            assertThat(MontoyaApiProvider.get()).isNull();
            assertThat(getStaticList(Logger.class, "LISTENERS")).isEmpty();
        } finally {
            ExportReporterLifecycle.resetForTests();
            Logger.resetState();
        }
    }

    @Test
    void initialize_failureLogsOneConciseBurpErrorAndCleansPartialState() {
        try {
            ApiFixture fixture = new ApiFixture();
            when(fixture.userInterface.registerSuiteTab(
                    eq(ProductInfo.SUITE_TAB_TITLE), any(Component.class)))
                    .thenThrow(new IllegalStateException("boom"));

            new Exporter().initialize(fixture.api);

            verify(fixture.logging).logToError(argThat((String message) ->
                    message.contains("initialization failed")
                            && message.contains("IllegalStateException: boom")
                            && message.indexOf("boom") == message.lastIndexOf("boom")));
            verify(fixture.logging, never()).logToOutput(
                    argThat(message -> message.contains("initialized successfully")));
            verify(fixture.unloadRegistration).deregister();
            assertThat(MontoyaApiProvider.get()).isNull();
            assertThat(getStaticList(Logger.class, "LISTENERS")).isEmpty();
        } finally {
            ExportReporterLifecycle.resetForTests();
            Logger.resetState();
        }
    }


    @Test
    void unloadingHandler_deregistersResources_and_stopsBackgroundWork() throws IOException {
        PopupFactory popupFactoryBeforeInitialize = PopupFactory.getSharedInstance();
        try {
            ApiFixture fixture = new ApiFixture();
            new Exporter().initialize(fixture.api);

            Path temporaryFile = FileUtil.writeTempFile("unload-owned-", ".tmp", "sensitive");
            Path storageInstance = temporaryFile.getParent().getParent();
            RuntimeConfig.setExportRunning(true);
            ExporterIndexStatsReporter.start();
            SettingsIndexReporter.start();
            FindingsIndexReporter.start();
            SitemapIndexReporter.start();

            ExecutorService startupExecutorBeforeUnload =
                    getStatic(ConfigPanel.class, "startupExecutor", ExecutorService.class);
            fixture.unloadHandler.get().extensionUnloaded();

            assertThat(RuntimeConfig.isExportRunning()).isFalse();
            assertThat(MontoyaApiProvider.get()).isNull();
            assertThat(BurpRuntimeMetadata.burpVersion()).isNull();
            assertThat(BurpRuntimeMetadata.projectId()).isNull();
            assertThat(PopupFactory.getSharedInstance()).isSameAs(popupFactoryBeforeInitialize);
            assertAllWorkersTerminated(startupExecutorBeforeUnload);
            assertThat(getStaticList(Logger.class, "LISTENERS")).isEmpty();
            assertThat(storageInstance).doesNotExist();

            verify(fixture.httpRegistration).deregister();
            verify(fixture.proxyRequestRegistration).deregister();
            verify(fixture.proxyResponseRegistration).deregister();
            verify(fixture.proxyWebSocketRegistration).deregister();
            verify(fixture.suiteTabRegistration).deregister();
            verify(fixture.unloadRegistration, atLeastOnce()).deregister();
            verify(fixture.logging).logToOutput(argThat(msg ->
                    msg.contains("unloaded") && !msg.startsWith("[")));
        } finally {
            ExportReporterLifecycle.resetForTests();
            Logger.resetState();
        }
    }

    @Test
    void unloadingHandler_isSafeToInvokeMoreThanOnce() {
        try {
            ApiFixture fixture = new ApiFixture();
            new Exporter().initialize(fixture.api);

            ExecutorService startupExecutorBeforeUnload =
                    getStatic(ConfigPanel.class, "startupExecutor", ExecutorService.class);
            assertThatCode(() -> {
                fixture.unloadHandler.get().extensionUnloaded();
                fixture.unloadHandler.get().extensionUnloaded();
            }).doesNotThrowAnyException();

            assertThat(RuntimeConfig.isExportRunning()).isFalse();
            assertThat(MontoyaApiProvider.get()).isNull();
            assertThat(BurpRuntimeMetadata.burpVersion()).isNull();
            assertThat(BurpRuntimeMetadata.projectId()).isNull();
            assertAllWorkersTerminated(startupExecutorBeforeUnload);
            verify(fixture.logging, times(1)).logToOutput(
                    argThat(message -> message.contains("unloaded")));
            verify(fixture.logging, never()).logToError(any(String.class));
        } finally {
            ExportReporterLifecycle.resetForTests();
            Logger.resetState();
        }
    }

    @Test
    void unloadingHandler_forceAbortsAndAwaitsRegisteredStopOwner() throws Exception {
        Thread stopOwner = new Thread(() -> {
            try {
                Thread.sleep(30_000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, "test-export-stop-owner");
        try {
            ApiFixture fixture = new ApiFixture();
            new Exporter().initialize(fixture.api);
            RuntimeConfig.beginExportStop();
            getStatic(RuntimeConfig.class, "exportStopDeadlineNanos", AtomicLong.class)
                    .set(System.nanoTime() - 1L);
            RuntimeConfig.beginExportStopWorker(stopOwner);
            stopOwner.start();

            fixture.unloadHandler.get().extensionUnloaded();

            assertThat(stopOwner.isAlive()).isFalse();
            assertThat(RuntimeConfig.isExportStopping()).isFalse();
            assertThat(RuntimeConfig.isExportStopForceAbortRequested()).isFalse();
        } finally {
            stopOwner.interrupt();
            stopOwner.join(2_000L);
            RuntimeConfig.endExportStopWorker(stopOwner);
            ExportReporterLifecycle.resetForTests();
            Logger.resetState();
        }
    }

    @ParameterizedTest
    @CsvSource({"active,true", "active,false", "queued,true", "queued,false",
            "overlapping,true", "overlapping,false"})
    void unloadSettlesAcceptedWritesBeforeFinalSnapshot(String mode, boolean logSucceeds)
            throws Exception {
        ConfigState.State previous = RuntimeConfig.getState();
        Path root = TestPathSupport.createDirectory("unload-final-ordering");
        CountDownLatch waitingForSingles = new CountDownLatch(1);
        AtomicReference<Throwable> unloadFailure = new AtomicReference<>();
        ApiFixture fixture = new ApiFixture();
        Thread unload = new Thread(() -> {
            try {
                fixture.unloadHandler.get().extensionUnloaded();
            } catch (Throwable failure) {
                unloadFailure.set(failure);
            }
        }, "test-active-unload");
        Logger.LogListener progress = (level, message) -> {
            if (message.contains(ExportShutdownStatus.waitingForSingleDocumentsMessage())) {
                waitingForSingles.countDown();
            }
        };
        try (HeldExporterWrite destination = new HeldExporterWrite(logSucceeds, true)) {
            try {
                ExportReporterLifecycle.resetForTests();
                Exporter exporter = new Exporter();
                exporter.initialize(fixture.api);
                RuntimeConfig.updateState(new ConfigState.State(
                        List.of(ConfigKeys.SRC_EXPORTER), ConfigKeys.SCOPE_ALL, List.of(),
                        new ConfigState.Sinks(true, root.toString(), true, false,
                                true, destination.baseUrl(), "", "", false),
                        ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                        ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                        List.of(ConfigKeys.SRC_EXPORTER_ERROR, ConfigKeys.SRC_EXPORTER_STATS),
                        ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS, null));
                RuntimeConfig.setExportRunning(true);
                assertThat(RuntimeConfig.prepareIndexNamesForCurrentRun().valid()).isTrue();
                Logger.registerListener(progress);
                ExporterIndexLogForwarder forwarder = (ExporterIndexLogForwarder)
                        Reflect.get(exporter, "logForwarder");
                forwarder.onLog("ERROR", "controlled pending unload acknowledgement");
                assertThat(destination.awaitLog()).isTrue();
                long originalDeadline = 0L;
                if (!"active".equals(mode)) {
                    RuntimeConfig.beginExportStop();
                    RuntimeConfig.setExportStopping(true);
                    originalDeadline = getStatic(RuntimeConfig.class,
                            "exportStopDeadlineNanos", AtomicLong.class).get();
                    if ("overlapping".equals(mode)) {
                        ExportShutdownCoordinator.start(ExportShutdownStatus.capture(),
                                message -> Logger.logInfoPanelOnly("[Export] " + message), ignored -> { });
                        assertThat(waitingForSingles.await(5L, TimeUnit.SECONDS)).isTrue();
                    }
                }
                unload.start();
                assertThat(waitingForSingles.await(5L, TimeUnit.SECONDS)).isTrue();
                SwingUtilities.invokeAndWait(() -> { });
                assertThat(destination.snapshots()).isEmpty();
                assertThat(MontoyaApiProvider.get()).isSameAs(fixture.api);
                assertThat(RuntimeConfig.resolvedIndexNamesAt()).isNotEqualTo(java.time.Instant.EPOCH);
                assertThat(RuntimeConfig.isExportStopForceAbortRequested()).isFalse();
                if (originalDeadline != 0L) {
                    assertThat(getStatic(RuntimeConfig.class, "exportStopDeadlineNanos", AtomicLong.class)
                            .get()).isEqualTo(originalDeadline);
                }
                destination.releaseLog();
                unload.join(10_000L);
                assertThat(unload.isAlive()).isFalse();
                assertThat(unloadFailure.get()).isNull();
                assertThat(destination.failure()).isNull();
                assertThat(destination.snapshots()).hasSize(1);
                var snapshot = destination.snapshots().getFirst();
                assertThat(snapshot.path("event").path("data").path("indexes")
                        .path("exporter").path("exported").asLong()).isEqualTo(1L);
                assertThat(snapshot.path("event").path("data").path("indexes")
                        .path("exporter").path("file_written").asLong()).isEqualTo(1L);
                assertThat(snapshot.path("event").path("data").path("export")
                        .path("count_basis").asString()).isEqualTo("before_snapshot_delivery");
                assertThat(snapshot.path("event").path("data").path("export")
                        .path("running").asBoolean()).isFalse();
                assertThat(ExportStats.getExportedCount("exporter")).isEqualTo(2L);
                assertThat(ExportStats.getFailureCount("exporter")).isEqualTo(logSucceeds ? 0L : 1L);
                assertThat(ExportStats.getRecoveredFailureCount("exporter")).isEqualTo(logSucceeds ? 0L : 1L);
                assertThat(snapshot.path("event").path("data").path("indexes")
                        .path("exporter").path("failures").asLong()).isEqualTo(logSucceeds ? 0L : 1L);
                assertThat(Files.readAllLines(root.resolve("tool-burp-exporter.jsonl"))).hasSize(2);
                assertThat(MontoyaApiProvider.get()).isNull();
                assertThat(RuntimeConfig.isExportStopping()).isFalse();
                fixture.unloadHandler.get().extensionUnloaded();
                assertThat(destination.snapshots()).hasSize(1);
            } finally {
                destination.releaseLog();
                RuntimeConfig.requestExportStopForceAbort();
                RuntimeConfig.awaitExportStopWorker(5_000L);
                if (unload.isAlive()) unload.join(5_000L);
                Logger.unregisterListener(progress);
                if (fixture.unloadHandler.get() != null) fixture.unloadHandler.get().extensionUnloaded();
            }
        } finally {
            ExportReporterLifecycle.resetForTests();
            RuntimeConfig.updateState(previous);
            Logger.resetState();
            TestPathSupport.cleanupExportArtifacts(root);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void unloadRetainsForceAbortWhileNoncooperativeStopStillOwnsCleanup(boolean deadlineExpired)
            throws Exception {
        CountDownLatch release = new CountDownLatch(1);
        Thread owner = new Thread(() -> {
            while (release.getCount() > 0L) {
                try {
                    release.await();
                } catch (InterruptedException ignored) {
                    // Model an external operation that cannot be interrupted immediately.
                }
            }
        }, "test-noncooperative-unload-owner");
        try {
            ApiFixture fixture = new ApiFixture();
            new Exporter().initialize(fixture.api);
            RuntimeConfig.beginExportStop();
            RuntimeConfig.setExportStopping(true);
            if (deadlineExpired) {
                getStatic(RuntimeConfig.class, "exportStopDeadlineNanos", AtomicLong.class)
                        .set(System.nanoTime() - 1L);
            } else {
                RuntimeConfig.requestExportStopForceAbort();
            }
            RuntimeConfig.beginExportStopWorker(owner);
            owner.start();

            long started = System.nanoTime();
            fixture.unloadHandler.get().extensionUnloaded();

            assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)).isLessThan(5_000L);
            assertThat(owner.isAlive()).isTrue();
            assertThat(RuntimeConfig.isExportStopForceAbortRequested()).isTrue();
            assertThat(RuntimeConfig.awaitExportStopWorker(0L)).isFalse();
            assertThat(MontoyaApiProvider.get()).isNull();
        } finally {
            release.countDown();
            owner.join(2_000L);
            assertThat(owner.isAlive()).isFalse();
            RuntimeConfig.endExportStopWorker(owner);
            ExportReporterLifecycle.resetForTests();
            Logger.resetState();
        }
    }

    /**
     * Asserts that every extension-owned background worker is either null or terminated after
     * extension unload, and that {@link ConfigPanel}'s startup executor has been replaced with
     * a fresh instance so subsequent Start actions in the same JVM still work.
     *
     * @param startupExecutorBeforeUnload the {@code startupExecutor} reference captured before
     *                                    {@code extensionUnloaded()} was invoked
     */
    private static void assertAllWorkersTerminated(ExecutorService startupExecutorBeforeUnload) {
        assertThat(peek(ExporterIndexStatsReporter.class, "SCHEDULER")).isNull();
        assertThat(peek(SettingsIndexReporter.class, "SCHEDULER")).isNull();
        assertThat(peek(FindingsIndexReporter.class, "SCHEDULER")).isNull();
        assertThat(peek(SitemapIndexReporter.class, "SCHEDULER")).isNull();
        assertThat(peek(ProxyHistoryIndexReporter.class, "SCHEDULER")).isNull();
        assertThat(peek(TRAFFIC_HTTP_HANDLER_SUPPORT, "ORPHAN_SCHEDULER")).isNull();
        assertThat(getStatic(TrafficExportQueue.class, "drainWorker", Thread.class)).isNull();
        assertThat(IndexingRetryCoordinator.getInstance().isDrainThreadAlive()).isFalse();
        assertThat(startupExecutorBeforeUnload.isShutdown()).isTrue();
        assertThat(getStatic(ConfigPanel.class, "startupExecutor", ExecutorService.class))
                .isNotSameAs(startupExecutorBeforeUnload);
    }

    private static final class ApiFixture {
        final MontoyaApi api = mock(MontoyaApi.class);
        final Extension extension = mock(Extension.class);
        final UserInterface userInterface = mock(UserInterface.class);
        final Http http = mock(Http.class);
        final Proxy proxy = mock(Proxy.class);
        final Logging logging = mock(Logging.class);
        final BurpSuite burpSuite = mock(BurpSuite.class);
        final Version version = mock(Version.class);
        final Project project = mock(Project.class);
        final Registration unloadRegistration = mock(Registration.class);
        final Registration requestEditorRegistration = mock(Registration.class);
        final Registration responseEditorRegistration = mock(Registration.class);
        final Registration contextMenuRegistration = mock(Registration.class);
        final Registration suiteTabRegistration = mock(Registration.class);
        final Registration httpRegistration = mock(Registration.class);
        final Registration proxyRequestRegistration = mock(Registration.class);
        final Registration proxyResponseRegistration = mock(Registration.class);
        final Registration proxyWebSocketRegistration = mock(Registration.class);
        final Registration webSocketRegistration = mock(Registration.class);
        final WebSockets webSockets = mock(WebSockets.class);
        final AtomicReference<ExtensionUnloadingHandler> unloadHandler = new AtomicReference<>();

        ApiFixture() {
            when(api.extension()).thenReturn(extension);
            when(api.userInterface()).thenReturn(userInterface);
            when(api.http()).thenReturn(http);
            when(api.proxy()).thenReturn(proxy);
            when(api.websockets()).thenReturn(webSockets);
            when(api.logging()).thenReturn(logging);
            when(api.burpSuite()).thenReturn(burpSuite);
            when(api.project()).thenReturn(project);
            when(burpSuite.version()).thenReturn(version);
            when(version.edition()).thenReturn(BurpSuiteEdition.PROFESSIONAL);
            when(project.id()).thenReturn("project-123");
            when(extension.registerUnloadingHandler(any())).thenAnswer(invocation -> {
                unloadHandler.set(invocation.getArgument(0));
                return unloadRegistration;
            });
            when(userInterface.registerSuiteTab(eq(ProductInfo.SUITE_TAB_TITLE), any(Component.class)))
                    .thenReturn(suiteTabRegistration);
            when(userInterface.registerHttpRequestEditorProvider(any())).thenReturn(requestEditorRegistration);
            when(userInterface.registerHttpResponseEditorProvider(any())).thenReturn(responseEditorRegistration);
            when(userInterface.registerContextMenuItemsProvider(any())).thenReturn(contextMenuRegistration);
            when(http.registerHttpHandler(any())).thenReturn(httpRegistration);
            when(proxy.registerRequestHandler(any())).thenReturn(proxyRequestRegistration);
            when(proxy.registerResponseHandler(any())).thenReturn(proxyResponseRegistration);
            when(proxy.registerWebSocketCreationHandler(any())).thenReturn(proxyWebSocketRegistration);
            when(webSockets.registerWebSocketCreatedHandler(any())).thenReturn(webSocketRegistration);
        }
    }
}
