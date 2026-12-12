package ai.anomalousvectors.tools.burp;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;

import javax.swing.SwingUtilities;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexLogForwarder;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexStatsReporter;
import ai.anomalousvectors.tools.burp.sinks.ParameterIntegritySessionLog;
import ai.anomalousvectors.tools.burp.sinks.ProxyWebSocketLiveHandler;
import ai.anomalousvectors.tools.burp.sinks.RepeaterTabsIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.ToolWebSocketLiveHandler;
import ai.anomalousvectors.tools.burp.sinks.TrafficHttpHandler;
import ai.anomalousvectors.tools.burp.sinks.TrafficProxyHttpHandler;
import ai.anomalousvectors.tools.burp.ui.BurpExporterPanel;
import ai.anomalousvectors.tools.burp.ui.ConfigPanel;
import ai.anomalousvectors.tools.burp.utils.BurpRuntimeMetadata;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.ManagedDiskPaths;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.ProductInfo;
import ai.anomalousvectors.tools.burp.utils.Version;
import ai.anomalousvectors.tools.burp.utils.concurrent.Workers;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.BatchSizeController;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnector;
import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Registration;

/**
 * Burp extension entry point for the exporter.
 *
 * <p>This type wires lifecycle hooks, logging, runtime metadata, and the suite-tab UI. Swing UI
 * registration is delegated to the EDT during {@link #initialize(MontoyaApi)} when Burp invokes
 * startup from a background thread.</p>
 */
public class Exporter implements BurpExtension {
    private volatile Registration unloadRegistration;
    private volatile Registration suiteTabRegistration;
    private volatile Registration httpHandlerRegistration;
    private volatile Registration proxyRequestRegistration;
    private volatile Registration proxyResponseRegistration;
    private volatile Registration proxyWebSocketRegistration;
    private volatile Registration requestEditorRegistration;
    private volatile Registration responseEditorRegistration;
    private volatile Registration contextMenuRegistration;
    private volatile Registration webSocketCreatedRegistration;
    private volatile ExporterIndexLogForwarder logForwarder;
    private volatile BurpExporterPanel exporterPanel;
    private volatile boolean initialized;

    /**
     * Registers the extension with Burp, wiring logging and UI composition.
     *
     * <p>Suite tab UI is created on the EDT so Swing components are never built on a
     * background thread (Burp may call {@code initialize} from a non-EDT thread when
     * the extension is loaded at startup). Log panel message delivery is handled by
     * {@link ai.anomalousvectors.tools.burp.ui.LogPanel} addNotify/removeNotify and
     * {@link ai.anomalousvectors.tools.burp.utils.Logger} replay buffer.</p>
     *
     * @param api Montoya API handle provided by Burp
     */
    @Override
    public void initialize(MontoyaApi api) {
        String version = Version.get();

        try {
            api.extension().setName(ProductInfo.EXTENSION_NAME);
            unloadRegistration = api.extension().registerUnloadingHandler(this::cleanupExtensionState);
            initializeServices(api);
            registerRepeaterIntegrations(api);
            registerUiOnEdt(api);
            registerTrafficHandlers(api);

            String initLine = ProductInfo.EXTENSION_NAME + " v" + version + " initialized successfully.";
            initialized = true;
            Logger.logInfoPanelAndBurp("[Exporter] " + initLine, initLine);
        } catch (RuntimeException e) {
            String failureLine = ProductInfo.EXTENSION_NAME + " v" + version
                    + " initialization failed.";
            Logger.logErrorPanelAndBurp("[Exporter] " + failureLine, failureLine, e);
            cleanupExtensionState();
        }
    }

    private void initializeServices(MontoyaApi api) {
        Logger.initialize(api.logging());
        MontoyaApiProvider.set(api);
        BurpRuntimeMetadata.prime(api);
        initializeManagedStorage();
        logForwarder = new ExporterIndexLogForwarder();
        Logger.registerListener(logForwarder);
        BatchSizeController.getInstance().setOnChangeListener(
                size -> Logger.logDebug("[BatchSize] Shared batch size: " + size));
    }

    private void registerRepeaterIntegrations(MontoyaApi api) {
        requestEditorRegistration = api.userInterface().registerHttpRequestEditorProvider(
                RepeaterTabsIndexReporter.requestEditorProvider());
        responseEditorRegistration = api.userInterface().registerHttpResponseEditorProvider(
                RepeaterTabsIndexReporter.responseEditorProvider());
        contextMenuRegistration = api.userInterface().registerContextMenuItemsProvider(
                RepeaterTabsIndexReporter.contextMenuItemsProvider());
    }

    /** Registers Swing components on the EDT while preserving startup failure propagation. */
    private void registerUiOnEdt(MontoyaApi api) {
        if (SwingUtilities.isEventDispatchThread()) {
            registerUi(api, ProductInfo.SUITE_TAB_TITLE);
        } else {
            try {
                SwingUtilities.invokeAndWait(() -> registerUi(api, ProductInfo.SUITE_TAB_TITLE));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new RuntimeException("Extension UI registration interrupted", e);
            } catch (InvocationTargetException e) {
                Throwable cause = e.getCause();
                if (cause instanceof RuntimeException re) throw re;
                if (cause instanceof Error err) throw err;
                throw new RuntimeException(cause != null ? cause : e);
            }
        }
    }

    private void registerTrafficHandlers(MontoyaApi api) {
        httpHandlerRegistration = api.http().registerHttpHandler(new TrafficHttpHandler());
        TrafficProxyHttpHandler proxyHttpHandler = new TrafficProxyHttpHandler();
        proxyRequestRegistration = api.proxy().registerRequestHandler(proxyHttpHandler);
        proxyResponseRegistration = api.proxy().registerResponseHandler(proxyHttpHandler);
        proxyWebSocketRegistration = api.proxy()
                .registerWebSocketCreationHandler(ProxyWebSocketLiveHandler.instance());
        webSocketCreatedRegistration =
                api.websockets().registerWebSocketCreatedHandler(ToolWebSocketLiveHandler.instance());
    }

    /** Retires callbacks before releasing shared services; also handles partial startup. */
    private void cleanupExtensionState() {
        stopUiAndAwaitStopWorker();
        stopLogForwarder();
        deregisterBurpIntegrations();
        releaseExtensionResources();
        if (initialized) {
            initialized = false;
            String unloadLine = ProductInfo.EXTENSION_NAME + " unloaded.";
            Logger.logInfoPanelAndBurp("[Exporter] " + unloadLine, unloadLine);
        }
        Logger.resetState();

        safeDeregister(unloadRegistration);
        unloadRegistration = null;
    }

    private void stopUiAndAwaitStopWorker() {
        BurpExporterPanel panel = exporterPanel;
        exporterPanel = null;
        if (panel != null) {
            panel.closeForUnload();
        }
        RuntimeConfig.requestExportStopForceAbort();
        if (!RuntimeConfig.awaitExportStopWorker(Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS)) {
            Logger.logWarnPanelOnly(
                    "[Export] Stop worker did not terminate within the unload handoff budget; "
                            + "continuing bounded unload cleanup.");
        }
    }

    private void stopLogForwarder() {
        ExporterIndexLogForwarder forwarder = logForwarder;
        if (forwarder != null) {
            Logger.unregisterListener(forwarder);
            forwarder.stop();
            logForwarder = null;
        }
    }

    private void deregisterBurpIntegrations() {
        safeDeregister(webSocketCreatedRegistration);
        webSocketCreatedRegistration = null;
        safeDeregister(proxyWebSocketRegistration);
        proxyWebSocketRegistration = null;
        safeDeregister(httpHandlerRegistration);
        httpHandlerRegistration = null;
        safeDeregister(proxyResponseRegistration);
        proxyResponseRegistration = null;
        safeDeregister(proxyRequestRegistration);
        proxyRequestRegistration = null;
        safeDeregister(requestEditorRegistration);
        requestEditorRegistration = null;
        safeDeregister(responseEditorRegistration);
        responseEditorRegistration = null;
        safeDeregister(contextMenuRegistration);
        contextMenuRegistration = null;
        safeDeregister(suiteTabRegistration);
        suiteTabRegistration = null;
    }

    /** Publishes final statistics before clearing run/session context and closing transports. */
    private static void releaseExtensionResources() {
        BatchSizeController.getInstance().setOnChangeListener(null);
        if (ExporterIndexStatsReporter.shouldAttemptFinalPushOnUnload()) {
            ParameterIntegritySessionLog.logFinalExporterStatsPush(
                    ExporterIndexStatsReporter.pushFinalSnapshotNow());
        }
        ExportReporterLifecycle.stopAndClearSessionState();
        RuntimeConfig.setExportStopping(false);
        RuntimeConfig.clearExportStopForceAbort();
        // Cleanup after unload or failed initialization must release pooled connections, TLS
        // session caches, and transport-owned reactor/scheduler threads. Run synchronously so the
        // classloader can be GC'd cleanly; closeAll() is idempotent if a Stop-triggered async
        // closeAll() already ran.
        SearchConnector.closeAll();
        ConfigPanel.shutdownStartupExecutor();
        ManagedDiskPaths.CleanupResult managedCleanup = ManagedDiskPaths.closeInstance();
        if (!managedCleanup.complete()) {
            Logger.logWarnPanelOnly("[ManagedStorage] Unable to remove all current-instance "
                    + "temporary artifacts during unload: failures="
                    + managedCleanup.failures() + ".");
        }
    }

    private static void initializeManagedStorage() {
        try {
            ManagedDiskPaths.CleanupResult cleanup = ManagedDiskPaths.initialize();
            if (cleanup.bytesDeleted() > 0L) {
                Logger.logInfoPanelOnly("[ManagedStorage] Discarded abandoned temporary file contents: "
                        + cleanup.bytesDeleted() + " bytes; removed " + cleanup.entriesDeleted()
                        + " filesystem entries (including directories and lock files). "
                        + "Unfinished export state is not replayed.");
            } else if (cleanup.entriesDeleted() > 0L) {
                Logger.logDebug("[ManagedStorage] Removed " + cleanup.entriesDeleted()
                        + " empty temporary filesystem entries (directories/zero-byte files); "
                        + "no file-content bytes were discarded.");
            }
            if (cleanup.activeInstancesSkipped() > 0L) {
                Logger.logDebug("[ManagedStorage] Preserved " + cleanup.activeInstancesSkipped()
                        + " active instance director"
                        + (cleanup.activeInstancesSkipped() == 1L ? "y." : "ies."));
            }
            if (!cleanup.complete()) {
                Logger.logWarnPanelOnly("[ManagedStorage] Unable to remove all abandoned "
                        + "temporary artifacts: failures=" + cleanup.failures() + ".");
            }
        } catch (IOException e) {
            throw new IllegalStateException(
                    "Managed temporary storage failed validation: " + e.getMessage(), e);
        }
    }

    private void registerUi(MontoyaApi api, String tabTitle) {
        BurpExporterPanel panel = new BurpExporterPanel();
        exporterPanel = panel;
        suiteTabRegistration = api.userInterface().registerSuiteTab(tabTitle, panel);
    }

    private static void safeDeregister(Registration registration) {
        if (registration == null) {
            return;
        }
        try {
            registration.deregister();
        } catch (RuntimeException ignored) {
            // Burp may already be tearing the object down during unload.
        }
    }
}
