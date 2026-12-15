package ai.anomalousvectors.tools.burp.sinks;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.sinks.RepeaterTabMetadataHeuristics.InferenceResult;
import ai.anomalousvectors.tools.burp.sinks.RepeaterTabMetadataHeuristics.SelectedTabSnapshot;
import java.awt.Component;
import java.awt.Frame;
import java.lang.reflect.InvocationTargetException;
import java.util.Comparator;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.SwingUtilities;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.ExportPressureLogThrottler;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.ScopeFilter;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotMemoryBudget;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.export.ExportDocumentIdentity;
import ai.anomalousvectors.tools.burp.utils.export.PreparedExportDocument;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolSource;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import burp.api.montoya.ui.contextmenu.InvocationType;
import burp.api.montoya.ui.contextmenu.MessageEditorHttpRequestResponse;
import burp.api.montoya.ui.Selection;
import burp.api.montoya.ui.editor.extension.EditorCreationContext;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpRequestEditor;
import burp.api.montoya.ui.editor.extension.ExtensionProvidedHttpResponseEditor;
import burp.api.montoya.ui.editor.extension.HttpRequestEditorProvider;
import burp.api.montoya.ui.editor.extension.HttpResponseEditorProvider;

/**
 * Best-effort Repeater tab snapshot capture for historic request/response pairs.
 *
 * <p>Montoya does not currently expose a first-class Repeater tabs API, so this reporter uses
 * extension editor hooks plus a manual context-menu fallback to observe request/response pairs
 * currently bound into Repeater tabs. Captured items use a top-level tab-slot identity when the
 * Repeater tree exposes one and otherwise fall back to a request/response content hash. They are
 * retained until admission completes and exported to the traffic index with {@code tool=Repeater
 * Tabs} when that traffic option is enabled.</p>
 */
public final class RepeaterTabsIndexReporter {

    private static final String CAPTION = "AF Repeater Tabs Capture";
    private static final String REPEATER_TOOL_TITLE = "Repeater";
    private static final String TOOL_LABEL = "Repeater Tabs";
    private static final String TOOL_TYPE = "REPEATER_TABS";
    private static final String TOOL_TYPE_KEY = "repeater_tabs";
    private static final int STARTUP_TAB_WALK_DELAY_MS = 350;
    private static final int STARTUP_TAB_WALK_RETRY_DELAY_MS = 1_600;
    private static final int STARTUP_TAB_WALK_STEP_DELAY_MS = 25;
    private static final int STARTUP_EXPORT_SUMMARY_WAIT_MS = 5_000;
    private static final int STARTUP_DUPLICATE_SLOT_TRACE_LIMIT = 3;
    private static volatile CaptureState runState = new CaptureState();
    private static final Object PREPARATION_LOCK = new Object();
    private static PreparationPass preparationPass;

    /**
     * Retains capture and deduplication data for one lifecycle only.
     *
     * <p>Callbacks and preparation passes keep their original holder across slow Burp calls.
     * Retirement replaces the holder without acquiring its map locks or waiting for accessors.</p>
     */
    private static final class CaptureState {
        private final Map<String, CapturedRepeaterItem> captured = new ConcurrentHashMap<>();
        private final Set<String> queued = ConcurrentHashMap.newKeySet();
        private final Set<String> scopeFiltered = ConcurrentHashMap.newKeySet();
        private final Set<String> startupTraceLogged = ConcurrentHashMap.newKeySet();
        private final Set<String> startupObservedSlots = ConcurrentHashMap.newKeySet();
        private final Map<String, String> startupSlotFingerprints = new ConcurrentHashMap<>();
        private final Map<String, AtomicInteger> duplicateSlotTraceCounts = new ConcurrentHashMap<>();
        private final RepeaterTabsStartupMetadataSummary startupMetadataSummary =
                new RepeaterTabsStartupMetadataSummary();
        private final ExportPressureLogThrottler editorFailures = newEditorFailureLog();

        /** Releases retained payloads without waiting on any Burp accessor. */
        private void clear() {
            captured.values().forEach(item -> item.payload.exchange.set(null));
            captured.clear();
            queued.clear();
            scopeFiltered.clear();
            startupTraceLogged.clear();
            startupObservedSlots.clear();
            startupSlotFingerprints.clear();
            duplicateSlotTraceCounts.clear();
            startupMetadataSummary.clear();
        }
    }

    private static final AtomicInteger RUN_GENERATION = new AtomicInteger(0);
    private static final AtomicInteger STARTUP_SESSION_SEQUENCE = new AtomicInteger(0);
    private static final AtomicInteger CAPTURE_WINDOW_GENERATION = new AtomicInteger(-1);
    private static volatile RepeaterTabMetadata currentStartupSelectionMetadata;

    /** Publishes metadata selected by the current startup tab walk. */
    private static void setCurrentStartupSelectionMetadata(RepeaterTabMetadata metadata) {
        currentStartupSelectionMetadata = metadata;
    }
    private static volatile String currentStartupSessionId = RepeaterMetadataTraceLabels.NONE;
    private static volatile StartupExportStatsSnapshot startupExportStatsSnapshot =
            StartupExportStatsSnapshot.empty();
    private static final StartupTabWalkDelegate STARTUP_TAB_WALK_DELEGATE = new StartupTabWalkDelegate();
    private static final RepeaterSwingTabWalker<RepeaterTabMetadata> STARTUP_TAB_WALKER =
            new RepeaterSwingTabWalker<>(
                    REPEATER_TOOL_TITLE,
                    STARTUP_TAB_WALK_DELAY_MS,
                    STARTUP_TAB_WALK_RETRY_DELAY_MS,
                    STARTUP_TAB_WALK_STEP_DELAY_MS,
                    () -> List.of(Frame.getFrames()),
                    STARTUP_TAB_WALK_DELEGATE);

    private RepeaterTabsIndexReporter() {}

    /** Provider registered with Burp to observe request-side Repeater editor bindings. */
    public static HttpRequestEditorProvider requestEditorProvider() {
        return CaptureRequestEditor::new;
    }

    /** Provider registered with Burp to observe response-side Repeater editor bindings. */
    public static HttpResponseEditorProvider responseEditorProvider() {
        return CaptureResponseEditor::new;
    }

    /** Returns the Repeater-only context-menu provider used for manual fallback capture. */
    public static ContextMenuItemsProvider contextMenuItemsProvider() {
        return new RepeaterTabsContextMenuItemsProvider();
    }

    /**
     * Queues captured tabs when enabled, deferring preparation when invoked on the EDT.
     *
     * <p>Background callers prepare synchronously. UI callers share one coalesced coordinator
     * pass; no payload construction or memory-capacity wait runs on the EDT.</p>
     */
    public static void pushSnapshotNow() {
        if (!RuntimeConfig.isExportRunning()
                || !RuntimeConfig.isAnyTrafficExportEnabled()
                || !RuntimeConfig.isTrafficToolTypeEnabled(TOOL_TYPE_KEY)) {
            Logger.logDebug("[RepeaterTabs] pushSnapshotNow skipped: running=" + RuntimeConfig.isExportRunning()
                    + ", anyTraffic=" + RuntimeConfig.isAnyTrafficExportEnabled()
                    + ", repeaterTabsEnabled=" + RuntimeConfig.isTrafficToolTypeEnabled(TOOL_TYPE_KEY)
                    + ", trafficToolTypes=" + describeRuntimeTrafficToolTypes());
            return;
        }
        if (SwingUtilities.isEventDispatchThread()) {
            requestPreparation();
            return;
        }
        ExportRunToken token = ExportRunContext.captureToken();
        CaptureState state = runState;
        ExportRunContext.run(token, () -> {
            List<CapturedRepeaterItem> refused = new ArrayList<>();
            state.captured.values().stream()
                    .sorted(Comparator.comparingLong(item -> item.firstSeenAtMs))
                    .forEach(item -> {
                        if (queueForRun(item, token, state, false)) refused.add(item);
                    });
            refused.forEach(item -> queueForRun(item, token, state, true));
            flushPreparationFailures(state, token);
        });
    }


    /**
     * Cancels the owned Swing walk, requests selection restoration on the EDT, and clears all
     * Repeater state owned by the current export run.
     *
     * <p>May run on any thread. Retirement does not wait for Burp accessors or persistent-copy
     * creation; delayed callbacks cannot publish into the replacement run's caches.</p>
     */
    public static void clearRunState() {
        RUN_GENERATION.incrementAndGet();
        CaptureState retired;
        synchronized (PREPARATION_LOCK) {
            preparationPass = null;
            retired = runState;
            runState = new CaptureState();
        }
        retired.clear();
        STARTUP_TAB_WALKER.cancelAndRestore();
        CAPTURE_WINDOW_GENERATION.set(-1);
        setCurrentStartupSelectionMetadata(null);
        currentStartupSessionId = RepeaterMetadataTraceLabels.NONE;
        startupExportStatsSnapshot = StartupExportStatsSnapshot.empty();
    }

    /** Clears all cached Repeater-tab session state. */
    public static void clearSessionState() {
        clearRunState();
    }

    /**
     * Captures a Repeater tab binding observed through an extension-provided editor.
     *
     * <p>Only Repeater-origin editor contexts are accepted. Other Burp tool editors are ignored so
     * this helper does not mislabel unrelated traffic as historic Repeater content. Disabled
     * sources do not read payloads. Accessor failures are summarized without escaping into Burp's
     * editor callback or preventing an independent historic capture.</p>
     */
    static void captureFromEditorContext(
            EditorCreationContext creationContext,
            HttpRequestResponse requestResponse,
            String capturePath,
            Component uiAnchor) {
        CaptureState state = runState;
        ExportRunToken token = ExportRunContext.captureToken();
        if (!isRepeaterToolSource(creationContext == null ? null : creationContext.toolSource())) {
            return;
        }
        boolean exportRunning = RuntimeConfig.isExportRunning();
        if (!exportRunning) {
            return;
        }
        boolean liveEnabled = RuntimeConfig.isTrafficToolTypeEnabled("repeater");
        boolean historicEnabled = RuntimeConfig.isTrafficToolTypeEnabled(TOOL_TYPE_KEY);
        if (!liveEnabled && !historicEnabled) return;
        ExportRunContext.run(token, () -> captureEditorBinding(
                state, requestResponse, capturePath, uiAnchor, liveEnabled, historicEnabled));
    }

    // Keep editor acquisition and persistent capture on the source callback. Only exporter-owned
    // document materialization is deferred; a later selection must not change the captured tab.
    private static void captureEditorBinding(CaptureState state, HttpRequestResponse requestResponse, String capturePath,
            Component uiAnchor, boolean liveEnabled, boolean historicEnabled) {
        try {
            if (!isCurrentState(state)) return;
            RepeaterTabMetadata metadata = currentRepeaterTabMetadata(uiAnchor);
            if (!isCurrentState(state)) return;
            // An unsent/request-only tab is still an observed editor, not a failed capture.
            // Keep only slot receipts; callback payloads remain owned by the existing capture path.
            if (requestResponse != null && isStartupCaptureWindowOpen()
                    && metadata.slotIdentityKey() != null) {
                state.startupObservedSlots.add(metadata.slotIdentityKey());
            }
            if (liveEnabled) {
                try {
                    RepeaterLiveMetadataTracker.observe(requestResponse, metadata.asSharedMetadata());
                } catch (RuntimeException failure) {
                    recordEditorFailure(state, "live_metadata", failure);
                }
            }
            // Historic Repeater Tabs capture only while that source is enabled for the run.
            if (!historicEnabled) return;
            capture(state, requestResponse, capturePath, metadata);
        } catch (RuntimeException failure) {
            recordEditorFailure(state, "historic_capture", failure);
        }
    }

    private static void recordEditorFailure(CaptureState state, String stage, RuntimeException failure) {
        if (!isCurrentState(state)) return;
        state.editorFailures.record(stage, 1, () -> "stage=" + stage
                + "; error=" + failure.getClass().getName()
                + "; Repeater editor remains available; some tab metadata or capture was unavailable.");
    }

    private static ExportPressureLogThrottler newEditorFailureLog() {
        return new ExportPressureLogThrottler("RepeaterTabs",
                ExportPressureLogThrottler.DEFAULT_INTERVAL_MS, System::currentTimeMillis,
                Logger::logWarnPanelOnly, "Capture availability summary");
    }

    /**
     * Captures the current Repeater tab from a Repeater-scoped context-menu invocation.
     *
     * <p>This is a manual fallback for cases where Burp has not rebound the current tab through the
     * extension-provided editor hooks yet.</p>
     *
     * @return {@code true} when a request/response pair was available to capture
     */
    static boolean captureCurrentRepeaterTab(ContextMenuEvent event) {
        CaptureState state = runState;
        ExportRunToken token = ExportRunContext.captureToken();
        if (!isRepeaterContextMenuEvent(event)) {
            return false;
        }
        return ExportRunContext.call(token, () -> {
            try {
                if (!isCurrentState(state)) return false;
                Optional<MessageEditorHttpRequestResponse> current = event.messageEditorRequestResponse();
                if (current.isPresent()) {
                    return capture(state, current.get().requestResponse(), "context_menu", currentRepeaterTabMetadata(null));
                }
                List<HttpRequestResponse> selected = event.selectedRequestResponses();
                if (selected == null || selected.isEmpty()) return false;
                return capture(state, selected.getFirst(), "context_menu", currentRepeaterTabMetadata(null));
            } catch (RuntimeException failure) {
                recordEditorFailure(state, "manual_capture", failure);
                return false;
            }
        });
    }

    static int capturedItemCount() {
        return runState.captured.size();
    }

    static boolean markStartupSlotForCurrentRun(String slotKey, String fingerprint) {
        return rememberStartupSlotFingerprint(slotKey, fingerprint) == null;
    }

    private static String rememberStartupSlotFingerprint(String slotKey, String fingerprint) {
        if (slotKey == null) {
            return null;
        }
        // During startup we only want one historic capture per logical tab slot.
        // Burp can rebind the same slot through nested editors with a different
        // fingerprint, which should not produce a second export document.
        String storedFingerprint = RepeaterTabsCapturePolicy.safeLogValue(fingerprint);
        return runState.startupSlotFingerprints.putIfAbsent(slotKey, storedFingerprint);
    }

    private static String replaceStartupSlotFingerprint(CaptureState state, String slotKey, String fingerprint) {
        if (slotKey == null) {
            return null;
        }
        return state.startupSlotFingerprints.put(slotKey, RepeaterTabsCapturePolicy.safeLogValue(fingerprint));
    }

    /** Opens the startup-only Repeater-tab capture window for the current run generation. */
    static void openCaptureWindowForCurrentRun() {
        int generation = RUN_GENERATION.get();
        runState.startupObservedSlots.clear();
        CAPTURE_WINDOW_GENERATION.set(generation);
        startupExportStatsSnapshot = StartupExportStatsSnapshot.capture(runState.captured.size());
        currentStartupSessionId = RepeaterMetadataTraceLabels.startupSessionId(
                generation,
                STARTUP_SESSION_SEQUENCE.incrementAndGet());
    }

    /** Closes the startup-only Repeater-tab capture window for the current run. */
    static void closeCaptureWindowForCurrentRun() {
        CAPTURE_WINDOW_GENERATION.set(-1);
        currentStartupSessionId = RepeaterMetadataTraceLabels.NONE;
    }

    /**
     * Schedules one unsupported Swing walk, with a bounded retry for unobserved tabs or failures.
     *
     * <p>This method is thread-safe to call from either the EDT or a background thread. The actual
     * tab walking is always deferred onto the EDT because Swing tab selection must happen there.</p>
     */
    public static void scheduleStartupTabWalk() {
        boolean exportRunning = RuntimeConfig.isExportRunning();
        boolean anyTrafficEnabled = RuntimeConfig.isAnyTrafficExportEnabled();
        boolean repeaterTabsEnabled = RuntimeConfig.isTrafficToolTypeEnabled(TOOL_TYPE_KEY);
        if (!exportRunning || !anyTrafficEnabled || !repeaterTabsEnabled) {
            Logger.logDebug("[RepeaterTabs] Startup tab walk skipped: running=" + exportRunning
                    + ", anyTraffic=" + anyTrafficEnabled
                    + ", repeaterTabsEnabled=" + repeaterTabsEnabled
                    + ", trafficToolTypes=" + describeRuntimeTrafficToolTypes());
            return;
        }
        int generation = RUN_GENERATION.get();
        ExportRunToken token = RuntimeConfig.currentExportRunToken();
        openCaptureWindowForCurrentRun();
        Logger.logInfoPanelOnly("[StartupExport] Repeater Tabs: export starting startupSession="
                + currentStartupSessionId() + ".");
        Logger.logDebug("[RepeaterTabs] Scheduling startup tab walk for generation "
                + generation
                + " startupSession=" + currentStartupSessionId()
                + " with trafficToolTypes=" + describeRuntimeTrafficToolTypes() + ".");
        Runnable scheduleWalk = () -> {
            if (!isStartupWalkStillValid(generation) || !RuntimeConfig.isExportRunActive(token)) return;
            STARTUP_TAB_WALK_DELEGATE.beginCapture(token);
            STARTUP_TAB_WALKER.schedule(generation);
        };
        if (SwingUtilities.isEventDispatchThread()) scheduleWalk.run();
        else SwingUtilities.invokeLater(scheduleWalk);
    }

    /**
     * Performs one synchronous Repeater startup tab walk over the provided Swing roots.
     *
     * <p>Caller must invoke on the EDT. This helper temporarily selects Burp's Repeater tool tab,
     * visits only the shallowest eligible request-tab pane in each subtree branch, and restores the
     * original selections before returning. Descendant request/response editor panes are never
     * cycled.</p>
     *
     * @param roots top-level Swing roots to search
     * @return summary of whether Repeater was found and how many selections changed
     */
    static StartupTabWalkResult performStartupTabWalk(Iterable<? extends Component> roots) {
        RepeaterSwingTabWalker.SynchronousWalkResult result =
                RepeaterSwingTabWalker.performSynchronously(
                        roots,
                        REPEATER_TOOL_TITLE,
                        runState.captured::size,
                        RepeaterTabsIndexReporter::topLevelRepeaterTabMetadata,
                        RepeaterTabsIndexReporter::setCurrentStartupSelectionMetadata);
        if (result.failure() != null) {
            logStartupTabWalkFailure(0, 0, result.failure());
        }
        return new StartupTabWalkResult(
                result.locatedRepeaterToolTab(),
                result.tabbedPaneCount(),
                result.selectionChangeCount(),
                result.captureCountBefore(),
                result.captureCountAfter());
    }

    private static boolean isCurrentState(CaptureState state) {
        return state == runState && !ExportRunContext.isStale();
    }

    private static boolean capture(
            CaptureState state,
            HttpRequestResponse requestResponse,
            String capturePath,
            RepeaterTabMetadata repeaterTabMetadata) {
        if (!isCurrentState(state)
                || requestResponse == null || !shouldCaptureForCurrentRun(capturePath)) {
            return false;
        }
        if (requestResponse.response() == null) {
            return false;
        }
        if (!isCurrentState(state)) return false;
        String fingerprint = fingerprintFor(requestResponse);
        if (!isCurrentState(state)) return false;
        boolean startupCaptureWindowOpen = isStartupCaptureWindowOpen();
        RepeaterTabsCapturePolicy.CaptureDecision captureDecision =
                RepeaterTabsCapturePolicy.decide(fingerprint, repeaterTabMetadata, startupCaptureWindowOpen);
        String previousStartupSlotFingerprint = startupCaptureWindowOpen
                ? replaceStartupSlotFingerprint(state, captureDecision.startupSlotKey(), fingerprint)
                : null;
        boolean repeatedStartupFingerprint = previousStartupSlotFingerprint != null
                && previousStartupSlotFingerprint.equals(fingerprint);
        boolean replacedStartupBinding = previousStartupSlotFingerprint != null
                && !previousStartupSlotFingerprint.equals(fingerprint);
        if (captureDecision.startupSlotKey() != null && repeatedStartupFingerprint) {
            state.startupMetadataSummary.recordDuplicateSlotSuppression(
                    capturePath,
                    captureDecision.startupSlotKey());
            int duplicateTraceCount = incrementDuplicateSlotTraceCount(
                    state,
                    captureDecision.startupSlotKey(),
                    capturePath);
            if (duplicateTraceCount <= STARTUP_DUPLICATE_SLOT_TRACE_LIMIT) {
                Logger.logTrace("[RepeaterTabs] Skipped additional startup editor observation for logical slot already captured "
                        + "startupSession=" + currentStartupSessionId()
                        + " metadataSource=" + RepeaterMetadataTraceLabels.STARTUP_SLOT
                        + " capturePath=" + safeLogValue(capturePath)
                        + " captureKey=" + safeLogValue(captureDecision.captureKey())
                        + " fingerprint=" + safeLogValue(fingerprint)
                        + " existingFingerprint=" + previousStartupSlotFingerprint
                        + " slot=" + safeLogValue(captureDecision.startupSlotKey())
                        + " duplicateSlotObservation=" + duplicateTraceCount
                        + " metadata={" + RepeaterTabsCapturePolicy.describeMetadata(repeaterTabMetadata) + "}");
            } else if (duplicateTraceCount == STARTUP_DUPLICATE_SLOT_TRACE_LIMIT + 1) {
                Logger.logTrace("[RepeaterTabs] Further duplicate startup editor observations for this logical slot "
                        + "will be summarized instead of logged individually "
                        + "startupSession=" + currentStartupSessionId()
                        + " metadataSource=" + RepeaterMetadataTraceLabels.STARTUP_SLOT
                        + " capturePath=" + safeLogValue(capturePath)
                        + " captureKey=" + safeLogValue(captureDecision.captureKey())
                        + " existingFingerprint=" + previousStartupSlotFingerprint
                        + " slot=" + safeLogValue(captureDecision.startupSlotKey())
                        + " duplicateSlotObservation=" + duplicateTraceCount);
            }
            return false;
        }
        recordStartupMetadataObservation(
                state,
                capturePath,
                captureDecision.captureKey(),
                fingerprint,
                repeaterTabMetadata);
        if (captureDecision.ignoreAnonymousStartupBinding()) {
            state.startupMetadataSummary.recordIgnoredAnonymousBinding(capturePath);
            Logger.logTrace("[RepeaterTabs] Skipped startup editor observation because no logical tab identity was available "
                    + "startupSession=" + currentStartupSessionId()
                    + " metadataSource=" + RepeaterMetadataTraceLabels.NONE
                    + " capturePath=" + safeLogValue(capturePath)
                    + " captureKey=" + safeLogValue(captureDecision.captureKey())
                    + " fingerprint=" + safeLogValue(fingerprint)
                    + " metadata={" + RepeaterTabsCapturePolicy.describeMetadata(repeaterTabMetadata) + "}");
            return false;
        }
        if (captureDecision.ignoreAuxiliaryTabNameBinding()) {
            Logger.logTrace("[RepeaterTabs] Skipped Repeater Tabs capture because tab name refers to a right-rail message view "
                    + "startupSession=" + currentStartupSessionId()
                    + " metadataSource=" + RepeaterMetadataTraceLabels.NONE
                    + " capturePath=" + safeLogValue(capturePath)
                    + " captureKey=" + safeLogValue(captureDecision.captureKey())
                    + " fingerprint=" + safeLogValue(fingerprint)
                    + " metadata={" + RepeaterTabsCapturePolicy.describeMetadata(repeaterTabMetadata) + "}");
            return false;
        }
        long now = System.currentTimeMillis();
        boolean[] newCapture = { false };
        boolean[] metadataUpgraded = { false };
        boolean[] existingCaptureReused = { false };
        RepeaterTabMetadata[] previousMetadata = { null };
        String captureKey = captureDecision.captureKey();
        CapturedRepeaterItem prior = state.captured.get(captureKey);
        boolean refreshReleasedCapture = "context_menu".equals(capturePath) && prior != null
                && prior.payload.exchange.get() == null && !state.queued.contains(captureKey);
        // Captures are not removed within a run. Acquire persistent bytes before map mutation
        // so neither another binding of this slot nor lifecycle cleanup waits on Burp accessors.
        HttpRequestResponse retained = replacedStartupBinding || refreshReleasedCapture || prior == null
                ? persistentCopy(requestResponse) : null;
        if (!isCurrentState(state)) return false;
        state.captured.compute(captureKey, (ignored, existing) -> {
            if (existing != null) {
                previousMetadata[0] = existing.asMetadata();
                if (refreshReleasedCapture && !state.queued.contains(captureKey)) {
                    newCapture[0] = true;
                    return new CapturedRepeaterItem(captureKey, fingerprint, retained,
                            existing.firstSeenAtMs, repeaterTabMetadata.tabName(), repeaterTabMetadata.groupName());
                }
                if (replacedStartupBinding) {
                    return new CapturedRepeaterItem(
                            existing.captureKey,
                            fingerprint,
                            retained,
                            existing.firstSeenAtMs,
                            repeaterTabMetadata.tabName(),
                            repeaterTabMetadata.groupName());
                }
                if (existing.hasEquivalentOrBetterMetadataThan(repeaterTabMetadata)) {
                    existingCaptureReused[0] = true;
                    return existing;
                }
                metadataUpgraded[0] = true;
                return new CapturedRepeaterItem(existing,
                        repeaterTabMetadata.tabName(), repeaterTabMetadata.groupName());
            }
            newCapture[0] = true;
            return new CapturedRepeaterItem(
                    captureKey,
                    fingerprint,
                    retained,
                    now,
                    repeaterTabMetadata.tabName(),
                    repeaterTabMetadata.groupName());
        });
        if (!isCurrentState(state)) return false;
        if (metadataUpgraded[0]) {
            state.startupMetadataSummary.recordMetadataUpgrade(capturePath);
            Logger.logTrace("[RepeaterTabs] Enriched captured Repeater metadata with a more descriptive observation "
                    + "startupSession=" + currentStartupSessionId()
                    + " metadataSource=" + historyMetadataSource(captureKey)
                    + " capturePath=" + safeLogValue(capturePath)
                    + " captureKey=" + safeLogValue(captureKey)
                    + " fingerprint=" + safeLogValue(fingerprint)
                    + " previous={" + RepeaterTabsCapturePolicy.describeMetadata(previousMetadata[0]) + "}"
                    + " incoming={" + RepeaterTabsCapturePolicy.describeMetadata(repeaterTabMetadata) + "}");
        } else if (existingCaptureReused[0]) {
            Logger.logTrace("[RepeaterTabs] Kept existing captured Repeater metadata because the new observation added no extra detail "
                    + "startupSession=" + currentStartupSessionId()
                    + " metadataSource=" + historyMetadataSource(captureKey)
                    + " capturePath=" + safeLogValue(capturePath)
                    + " captureKey=" + safeLogValue(captureKey)
                    + " fingerprint=" + safeLogValue(fingerprint)
                    + " existing={" + RepeaterTabsCapturePolicy.describeMetadata(previousMetadata[0]) + "}"
                    + " incoming={" + RepeaterTabsCapturePolicy.describeMetadata(repeaterTabMetadata) + "}");
        } else if (replacedStartupBinding) {
            Logger.logTrace("[RepeaterTabs] Replaced a stale startup slot candidate with the latest complete editor binding "
                    + "startupSession=" + currentStartupSessionId()
                    + " capturePath=" + safeLogValue(capturePath)
                    + " captureKey=" + safeLogValue(captureKey)
                    + " previousFingerprint=" + safeLogValue(previousStartupSlotFingerprint)
                    + " fingerprint=" + safeLogValue(fingerprint)
                    + " metadata={" + RepeaterTabsCapturePolicy.describeMetadata(repeaterTabMetadata) + "}");
        }
        if (newCapture[0] && !isStartupCaptureWindowOpen()) {
            Logger.logDebug("[RepeaterTabs] Captured Repeater tab via " + capturePath + ".");
        }
        if (!startupCaptureWindowOpen
                && (newCapture[0] || metadataUpgraded[0] || replacedStartupBinding)) {
            queueForCurrentRun(state, state.captured.get(captureKey));
        }
        return true;
    }

    private static RepeaterTabMetadata currentRepeaterTabMetadata(Component uiAnchor) {
        if (!SwingUtilities.isEventDispatchThread()) {
            return RepeaterTabMetadata.empty(null);
        }
        if (isStartupCaptureWindowOpen()) {
            RepeaterTabMetadata startupMetadata = currentStartupSelectionMetadata;
            return startupMetadata == null
                    ? RepeaterTabMetadata.empty(uiAnchor == null ? null : uiAnchor.getClass().getName())
                    : startupMetadata;
        }
        RepeaterTabMetadata anchored = inferRepeaterTabMetadataFromAnchor(uiAnchor);
        if (anchored != null) {
            return anchored;
        }
        RepeaterSwingTabWalker.ToolTabLocation repeaterLocation =
                RepeaterSwingTabWalker.findToolTabLocation(
                        List.of(Frame.getFrames()), REPEATER_TOOL_TITLE);
        if (repeaterLocation == null) {
            return RepeaterTabMetadata.empty(null);
        }
        Component repeaterRoot = repeaterLocation.tabbedPane().getComponentAt(repeaterLocation.index());
        return currentTopLevelRepeaterTabMetadata(repeaterRoot);
    }

    /**
     * Returns best-effort live Repeater metadata when tracker correlation has no match.
     *
     * <p>If the startup capture window is still open, the current startup-selection metadata wins
     * because it reflects the tab the startup walker is actively binding. Otherwise the current
     * Repeater UI selection is inferred on the EDT. This helper never throws; failures return
     * {@link RepeaterMetadataFields.Metadata#empty()} so live export prefers a missing label over a
     * guessed one.</p>
     */
    static RepeaterMetadataFields.Metadata currentRepeaterSharedMetadataForLiveFallback() {
        RepeaterTabMetadata startupMetadata = currentStartupSelectionMetadata;
        if (isStartupCaptureWindowOpen() && startupMetadata != null) {
            return startupMetadata.asSharedMetadata();
        }
        if (SwingUtilities.isEventDispatchThread()) {
            return currentRepeaterTabMetadata(null).asSharedMetadata();
        }
        AtomicReference<RepeaterMetadataFields.Metadata> metadataRef =
                new AtomicReference<>(RepeaterMetadataFields.Metadata.empty());
        try {
            SwingUtilities.invokeAndWait(() ->
                    metadataRef.set(currentRepeaterTabMetadata(null).asSharedMetadata()));
        } catch (InterruptedException interruptedException) {
            Thread.currentThread().interrupt();
            return RepeaterMetadataFields.Metadata.empty();
        } catch (InvocationTargetException ignored) {
            return RepeaterMetadataFields.Metadata.empty();
        }
        return metadataRef.get();
    }

    private static RepeaterTabMetadata inferRepeaterTabMetadataFromAnchor(Component uiAnchor) {
        RepeaterTabMetadata topLevelMetadata = topLevelRepeaterTabMetadataFromAnchor(uiAnchor);
        if (topLevelMetadata != null) {
            return topLevelMetadata;
        }
        List<SelectedTabSnapshot> selectedTabs =
                RepeaterTabMetadataHeuristics.collectSelectedTabSnapshotsFromAnchor(uiAnchor);
        if (selectedTabs.isEmpty()) {
            return null;
        }
        return inferRepeaterTabMetadata(
                selectedTabs,
                uiAnchor == null ? null : uiAnchor.getClass().getName());
    }

    private static RepeaterTabMetadata topLevelRepeaterTabMetadataFromAnchor(Component uiAnchor) {
        if (uiAnchor == null) {
            return null;
        }
        RepeaterSwingTabWalker.ToolTabLocation repeaterLocation =
                RepeaterSwingTabWalker.findAncestorToolTabLocation(uiAnchor, REPEATER_TOOL_TITLE);
        if (repeaterLocation == null) {
            return null;
        }
        Component repeaterRoot = repeaterLocation.tabbedPane().getComponentAt(repeaterLocation.index());
        List<JTabbedPane> topLevelPanes =
                RepeaterSwingTabWalker.collectTopLevelRepeaterTabPanes(repeaterRoot);
        for (int paneOrdinal = 0; paneOrdinal < topLevelPanes.size(); paneOrdinal++) {
            JTabbedPane pane = topLevelPanes.get(paneOrdinal);
            int selectedIndex = RepeaterSwingTabWalker.indexContainingDescendant(pane, uiAnchor);
            if (selectedIndex >= 0) {
                return topLevelRepeaterTabMetadata(pane, selectedIndex, paneOrdinal);
            }
        }
        return null;
    }

    private static RepeaterTabMetadata currentTopLevelRepeaterTabMetadata(Component repeaterRoot) {
        List<JTabbedPane> topLevelPanes =
                RepeaterSwingTabWalker.collectTopLevelRepeaterTabPanes(repeaterRoot);
        for (int paneOrdinal = 0; paneOrdinal < topLevelPanes.size(); paneOrdinal++) {
            JTabbedPane pane = topLevelPanes.get(paneOrdinal);
            int selectedIndex = pane.getSelectedIndex();
            if (selectedIndex >= 0) {
                return topLevelRepeaterTabMetadata(pane, selectedIndex, paneOrdinal);
            }
        }
        return RepeaterTabMetadata.empty(repeaterRoot == null ? null : repeaterRoot.getClass().getName());
    }

    static RepeaterTabMetadata topLevelRepeaterTabMetadata(
            JTabbedPane pane,
            int selectedIndex,
            int paneOrdinal) {
        SelectedTabSnapshot snapshot = RepeaterTabMetadataHeuristics.selectedTabSnapshot(pane, selectedIndex);
        InferenceResult inferred = RepeaterTabMetadataHeuristics.infer(List.of(snapshot));
        String paneClass = pane == null ? null : pane.getClass().getName();
        return new RepeaterTabMetadata(
                inferred.tabName(),
                inferred.groupName(),
                paneClass,
                RepeaterTabsCapturePolicy.topLevelSlotIdentity(paneOrdinal, paneClass, selectedIndex));
    }

    static String inferRepeaterTabName(Component root) {
        return inferRepeaterTabMetadata(root).tabName();
    }

    static String inferRepeaterGroupName(Component root) {
        return inferRepeaterTabMetadata(root).groupName();
    }

    private static RepeaterTabMetadata inferRepeaterTabMetadata(Component root) {
        List<SelectedTabSnapshot> selectedTabs =
                RepeaterTabMetadataHeuristics.collectSelectedTabSnapshots(root);
        if (selectedTabs.isEmpty()) {
            return RepeaterTabMetadata.empty(root == null ? null : root.getClass().getName());
        }
        return inferRepeaterTabMetadata(selectedTabs, root == null ? null : root.getClass().getName());
    }

    private static RepeaterTabMetadata inferRepeaterTabMetadata(
            List<SelectedTabSnapshot> selectedTabs,
            String rootComponentClass) {
        InferenceResult inferred = RepeaterTabMetadataHeuristics.infer(selectedTabs);
        return new RepeaterTabMetadata(
                inferred.tabName(),
                inferred.groupName(),
                rootComponentClass,
                RepeaterTabMetadataHeuristics.buildSlotIdentityKey(selectedTabs));
    }

    private static String normalizeBlank(String value) {
        return value == null || value.isBlank() ? null : value.trim();
    }

    private static void recordStartupMetadataObservation(
            CaptureState state,
            String capturePath,
            String captureKey,
            String fingerprint,
            RepeaterTabMetadata metadata) {
        if (!isCurrentState(state) || !isStartupCaptureWindowOpen() || metadata == null) {
            return;
        }
        state.startupMetadataSummary.recordObservation(capturePath, metadata);
        String logKey = currentStartupSessionId()
                + "|" + RepeaterTabsCapturePolicy.safeLogValue(fingerprint)
                + "|" + RepeaterTabsCapturePolicy.safeLogValue(capturePath);
        if (!state.startupTraceLogged.add(logKey)) {
            return;
        }
        Logger.logTrace("[RepeaterTabs] Startup metadata via " + capturePath
                + " startupSession=" + currentStartupSessionId()
                + " metadataSource=" + historyMetadataSource(captureKey)
                + " captureKey=" + safeLogValue(captureKey)
                + " fingerprint=" + safeLogValue(fingerprint)
                + " " + RepeaterTabsCapturePolicy.describeMetadata(metadata));
    }

    static String describeStartupMetadataSummary() {
        return runState.startupMetadataSummary.describe();
    }

    private static int incrementDuplicateSlotTraceCount(CaptureState state, String startupSlotKey, String capturePath) {
        String counterKey = RepeaterTabsCapturePolicy.safeLogValue(startupSlotKey)
                + "|" + RepeaterTabsCapturePolicy.safeLogValue(capturePath);
        return state.duplicateSlotTraceCounts
                .computeIfAbsent(counterKey, ignored -> new AtomicInteger(0))
                .incrementAndGet();
    }

    private static boolean isStartupCaptureWindowOpen() {
        return RuntimeConfig.isExportRunning()
                && CAPTURE_WINDOW_GENERATION.get() == RUN_GENERATION.get();
    }

    private static String safeLogValue(String value) {
        return DiagnosticText.value(RepeaterTabsCapturePolicy.safeLogValue(value));
    }

    private static String currentStartupSessionId() {
        return RepeaterMetadataTraceLabels.safeValue(currentStartupSessionId);
    }

    private static String historyMetadataSource(String captureKey) {
        return RepeaterMetadataTraceLabels.historyMetadataSource(captureKey);
    }

    private static void logStartupExportCompletionSummary(String startupSession, boolean deliveryComplete) {
        StartupExportStatsSnapshot snapshot = startupExportStatsSnapshot;
        int newCaptures = Math.max(0, runState.captured.size() - snapshot.captureCountBefore());
        String body = SnapshotSummary.formatCompletionBody(snapshot.baseline(), true, true);
        SnapshotSummary.CompletionDeltas deltas = SnapshotSummary.completionDeltas(snapshot.baseline());
        long pending = startupDeliveryPending(newCaptures, deltas);
        Logger.logInfoPanelOnly("[StartupExport] Repeater Tabs: "
                + (deliveryComplete ? "export complete" : "capture complete")
                + " startupSession="
                + RepeaterMetadataTraceLabels.safeValue(startupSession)
                + " captured " + newCaptures + " tab(s)"
                + (body.isEmpty() ? "" : "; " + body)
                + (deliveryComplete ? "" : "; delivery_pending=" + pending)
                + "; " + describeStartupMetadataSummary() + ".");
        TrafficStartupBacklogSummary.complete(
                TrafficStartupBacklogSummary.Component.REPEATER_TABS,
                newCaptures,
                snapshot.baseline());
    }

    private static void scheduleStartupExportCompletionSummary() {
        pushSnapshotNow();
        int generation = RUN_GENERATION.get();
        String startupSession = currentStartupSessionId();
        ExportRunToken token = ExportRunContext.captureToken();
        Thread summaryThread = new Thread(() -> {
            // Preparation is now coordinator-owned, so queue idleness alone is not completion.
            StartupSnapshotCoordinator.awaitIdle(token, STARTUP_EXPORT_SUMMARY_WAIT_MS);
            boolean idle = TrafficExportQueue.awaitIdle(STARTUP_EXPORT_SUMMARY_WAIT_MS);
            if (generation != RUN_GENERATION.get() || !RuntimeConfig.isExportRunActive(token)) {
                return;
            }
            boolean deliveryComplete = startupExportCountersComplete();
            if (!idle && !deliveryComplete) {
                Logger.logDebug("[RepeaterTabs] Startup export summary proceeding before traffic queue idle "
                        + "startupSession=" + startupSession
                        + " timeoutMs=" + STARTUP_EXPORT_SUMMARY_WAIT_MS);
            }
            logStartupExportCompletionSummary(startupSession, deliveryComplete);
        }, "burp-exporter-repeater-startup-summary");
        summaryThread.setDaemon(true);
        summaryThread.start();
    }

    private static boolean startupExportCountersComplete() {
        StartupExportStatsSnapshot snapshot = startupExportStatsSnapshot;
        int newCaptures = Math.max(0, runState.captured.size() - snapshot.captureCountBefore());
        if (newCaptures <= 0) {
            return true;
        }
        SnapshotSummary.CompletionDeltas deltas = SnapshotSummary.completionDeltas(snapshot.baseline());
        boolean fileComplete = !RuntimeConfig.isAnyFileExportEnabled()
                || deltas.fileSuccess() + deltas.fileFailure() >= newCaptures;
        boolean openSearchComplete = !RuntimeConfig.isSearchActive()
                || deltas.openSearchSuccess() + deltas.openSearchFailure() >= newCaptures;
        return fileComplete && openSearchComplete;
    }

    private static long startupDeliveryPending(
            int captured,
            SnapshotSummary.CompletionDeltas deltas) {
        long filePending = RuntimeConfig.isAnyFileExportEnabled()
                ? Math.max(0L, captured - deltas.fileSuccess() - deltas.fileFailure())
                : 0L;
        long openSearchPending = RuntimeConfig.isSearchActive()
                ? Math.max(0L, captured - deltas.openSearchSuccess() - deltas.openSearchFailure())
                : 0L;
        return Math.max(filePending, openSearchPending);
    }

    private static record StartupExportStatsSnapshot(
            int captureCountBefore,
            SnapshotSummary.Baseline baseline) {

        private static StartupExportStatsSnapshot empty() {
            return new StartupExportStatsSnapshot(0, null);
        }

        private static StartupExportStatsSnapshot capture(int captureCountBefore) {
            SnapshotSummary.Baseline baseline = SnapshotSummary.forRoute(
                    new TrafficRouteBucket.Route(TrafficRouteBucket.Kind.TOOL_TYPE, TOOL_TYPE));
            return new StartupExportStatsSnapshot(captureCountBefore, baseline);
        }
    }

    private static void logStartupTabWalkResult(
            int passNumber,
            int delayMs,
            RepeaterSwingTabWalker.PassResult result) {
        int newCaptures = result.captureCountAfter() - result.captureCountBefore();
        String metadataSummary = describeStartupMetadataSummary();
        if (newCaptures > 0) {
            Logger.logInfoPanelOnly("[StartupExport] Repeater Tabs: startup tab walk pass "
                    + passNumber + " startupSession=" + currentStartupSessionId()
                    + " captured " + newCaptures + " tab(s); "
                    + metadataSummary + ".");
        }
        Logger.logDebug("[RepeaterTabs] Startup tab walk pass " + passNumber
                + " startupSession=" + currentStartupSessionId()
                + " (" + delayMs + " ms) visited "
                + result.tabbedPaneCount() + " Repeater tab container(s) across "
                + result.selectionChangeCount() + " selection change(s). "
                + "Capture count before=" + result.captureCountBefore()
                + ", after=" + result.captureCountAfter()
                + ", newly captured=" + newCaptures
                + ", unobserved slots=" + result.unobservedSlotCount()
                + ", startup metadata summary=" + metadataSummary
                + ".");
        if (passNumber == 2 && result.unobservedSlotCount() > 0) {
            Logger.logWarnPanelOnly("[RepeaterTabs] Editor bindings remained unavailable for "
                    + result.unobservedSlotCount() + " tab slot(s) after one retry; available captures will be exported.");
        }
    }

    private static void logStartupTabWalkFailure(
            int passNumber,
            int delayMs,
            RepeaterSwingTabWalker.WalkFailure failure) {
        String restoration = failure.restorationFailureCount() <= 0
                ? ""
                : "; restorationFailures=" + failure.restorationFailureCount()
                        + ", firstRestorationFailure="
                        + summarizeThrowable(failure.firstRestorationFailure());
        Logger.logErrorPanelOnly("[RepeaterTabs] Startup tab walk pass " + passNumber
                + " startupSession=" + currentStartupSessionId()
                + " (" + delayMs + " ms) stopped safely during " + failure.phase()
                + ": " + summarizeThrowable(failure.primaryFailure())
                + restoration + ".");
    }

    /** Queues one capture without acquiring or revisiting a Repeater UI selection. */
    private static void queueForCurrentRun(CaptureState state, CapturedRepeaterItem item) {
        if (!isCurrentState(state)) return;
        if (SwingUtilities.isEventDispatchThread()) {
            requestPreparation(state);
            return;
        }
        ExportRunToken token = ExportRunContext.captureToken();
        ExportRunContext.run(token, () -> {
            if (queueForRun(item, token, state, false)) queueForRun(item, token, state, true);
            flushPreparationFailures(state, token);
        });
    }

    /** Publishes terminal counts once the immediate retry pass has finished, without a UI visit. */
    private static void flushPreparationFailures(CaptureState state, ExportRunToken token) {
        if (isCurrentState(state) && RuntimeConfig.isExportRunActive(token)) {
            state.editorFailures.flush(() -> "historic preparation pass complete; terminal payloads released");
        }
    }

    /** Separates definitive refusal from an attempt whose admission outcome is uncertain. */
    private enum AdmissionOutcome { SKIPPED, REFUSED, ACCEPTED, UNCERTAIN }

    /** Returns whether a definite preparation/admission failure qualifies for one post-pass retry. */
    private static boolean queueForRun(CapturedRepeaterItem item, ExportRunToken token,
            CaptureState state, boolean retry) {
        if (item == null || item.captureKey == null || !isCurrentState(state)
                || !RuntimeConfig.isExportRunActive(token)
                || !RuntimeConfig.isAnyTrafficExportEnabled()
                || !RuntimeConfig.isTrafficToolTypeEnabled(TOOL_TYPE_KEY)
                || !state.queued.add(item.captureKey)) return false;
        AdmissionOutcome outcome = AdmissionOutcome.SKIPPED;
        try {
            if (item.payload.attempts.get() != (retry ? 1 : 0)) return false;
            HttpRequestResponse exchange = item.payload.exchange.get();
            if (exchange == null) return false;
            try (var reservation = SnapshotMemoryBudget.shared().acquire(
                    SnapshotMemoryEstimate.conservative(() -> SnapshotMemoryEstimate.exchange(exchange)),
                    () -> RuntimeConfig.isExportRunActive(token) && isCurrentState(state))) {
                if (reservation == null) return false;
                // Capacity cancellation is not a preparation attempt. Count before construction
                // or serialization can fail, using the same budget as admission refusals.
                item.payload.attempts.incrementAndGet();
                outcome = queuePreparedForRun(item, exchange, token, state, reservation);
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        } catch (RuntimeException failure) {
            outcome = AdmissionOutcome.REFUSED;
            if (isCurrentState(state) && RuntimeConfig.isExportRunActive(token)) {
                state.editorFailures.record(retry ? "preparation_exhausted" : "preparation_failed", 1,
                        () -> "attempt=" + item.payload.attempts.get()
                                + "; " + (retry ? "capture could not be prepared after one retry"
                                        : "capture will receive one post-pass retry")
                                + "; error=" + summarizeThrowable(failure));
            }
        } finally {
            if (outcome == AdmissionOutcome.ACCEPTED || outcome == AdmissionOutcome.UNCERTAIN
                    || item.payload.attempts.get() >= 2 || !isCurrentState(state)
                    || !RuntimeConfig.isExportRunActive(token)) {
                item.payload.exchange.set(null);
            }
            if (outcome != AdmissionOutcome.ACCEPTED && outcome != AdmissionOutcome.UNCERTAIN) {
                state.queued.remove(item.captureKey);
            }
        }
        return outcome == AdmissionOutcome.REFUSED && !retry && isCurrentState(state)
                && RuntimeConfig.isExportRunActive(token);
    }

    private static AdmissionOutcome queuePreparedForRun(CapturedRepeaterItem item,
            HttpRequestResponse exchange, ExportRunToken token, CaptureState state,
            SnapshotMemoryBudget.Reservation reservation) {
        Map<String, Object> document = buildDocument(
                exchange, item.repeaterTabName, item.repeaterGroupName);
        if (!RuntimeConfig.isExportRunActive(token) || !isCurrentState(state)) {
            return AdmissionOutcome.SKIPPED;
        }
        if (document == null) {
            recordScopeSkipIfFiltered(state, item);
            item.payload.exchange.set(null);
            return AdmissionOutcome.SKIPPED;
        }
        String indexName = TrafficRouteBucket.trafficIndexName();
        String route = TrafficRouteBucket.fromDocument(document).key();
        String operationId = item.payload.operationId;
        PreparedExportDocument prepared = operationId == null
                ? ExportDocumentIdentity.prepareWithTrafficRoute(
                        indexName, TrafficRouteBucket.INDEX_KEY, document, route)
                : ExportDocumentIdentity.preparePreservingOperationId(
                        operationId, indexName, TrafficRouteBucket.INDEX_KEY, document, route);
        item.payload.operationId = prepared.operationId();
        long bytes = prepared.resolvedBulkBytes();
        reservation.accountPreparedBytes(bytes > Long.MAX_VALUE / 2L ? Long.MAX_VALUE : bytes * 2L);
        if (!RuntimeConfig.isExportRunActive(token) || !isCurrentState(state)) {
            return AdmissionOutcome.SKIPPED;
        }
        boolean accepted;
        try {
            accepted = TrafficExportQueue.offerPreparedForRun(prepared, token);
        } catch (RuntimeException failure) {
            // Admission may have completed before a later operation threw; never speculate a replay.
            state.editorFailures.record("admission_uncertain", 1,
                    () -> "capture admission outcome is uncertain; automatic retry suppressed: "
                            + summarizeThrowable(failure));
            return AdmissionOutcome.UNCERTAIN;
        }
        if (!accepted) {
            if (item.payload.attempts.get() >= 2 && RuntimeConfig.isExportRunActive(token)) {
                state.editorFailures.record("admission_refused", 1,
                        () -> "capture was not queued after two attempts; check traffic queue/spill pressure.");
            }
            return AdmissionOutcome.REFUSED;
        }
        Logger.logTrace("[RepeaterTabs] Queued captured tab for export captureKey="
                + safeLogValue(item.captureKey)
                + " metadataSource=" + historyMetadataSource(item.captureKey)
                + " fingerprint=" + safeLogValue(item.fingerprint)
                + " tab=" + safeLogValue(item.repeaterTabName)
                + " group=" + safeLogValue(item.repeaterGroupName));
        return AdmissionOutcome.ACCEPTED;
    }

    /** Coalesces UI triggers without a task or payload queue per editor observation. */
    private static void requestPreparation() {
        requestPreparation(runState);
    }

    private static void requestPreparation(CaptureState state) {
        synchronized (PREPARATION_LOCK) {
            ExportRunToken token = ExportRunContext.captureToken();
            if (!isCurrentState(state) || !RuntimeConfig.isExportRunActive(token)) return;
            if (preparationPass != null && preparationPass.token.equals(token)) {
                preparationPass.repeat = true;
                return;
            }
            PreparationPass pass = new PreparationPass(token, state);
            preparationPass = pass;
            submitPreparationSlice(pass);
        }
    }

    private static void submitPreparationSlice(PreparationPass pass) {
        StartupSnapshotCoordinator.submit(StartupSnapshotCoordinator.Lane.REPEATER_TABS,
                pass.token, "RepeaterTabs", () -> ExportRunContext.run(pass.token,
                        () -> prepareSlice(pass)));
    }

    private static void prepareSlice(PreparationPass pass) {
        boolean initialize;
        synchronized (PREPARATION_LOCK) {
            if (preparationPass != pass || !RuntimeConfig.isExportRunActive(pass.token)) return;
            initialize = pass.items == null;
            if (initialize) pass.repeat = false;
        }
        if (initialize) {
            // Sorting retained references must not hold the monitor used by UI submissions/Stop.
            pass.items = pass.state.captured.values().stream()
                    .sorted(Comparator.comparingLong(item -> item.firstSeenAtMs)).toList().iterator();
        }
        int target = StartupSnapshotCoordinator.nextSliceItemCount(
                StartupSnapshotCoordinator.Lane.REPEATER_TABS);
        var budget = StartupSnapshotCoordinator.startSlice();
        for (int count = 0; count < target && pass.items.hasNext(); count++) {
            if (!budget.allowsNext(count)) break;
            if (!RuntimeConfig.isExportRunActive(pass.token) || pass.state != runState) return;
            CapturedRepeaterItem item = pass.items.next();
            if (queueForRun(item, pass.token, pass.state, pass.retrying)) pass.refused.add(item);
        }
        boolean complete = false;
        synchronized (PREPARATION_LOCK) {
            if (preparationPass != pass || !RuntimeConfig.isExportRunActive(pass.token)) return;
            if (!pass.items.hasNext() && !pass.repeat && !pass.retrying && !pass.refused.isEmpty()) {
                pass.items = pass.refused.iterator();
                pass.retrying = true;
            }
            if (pass.items.hasNext() || pass.repeat) {
                if (!pass.items.hasNext()) {
                    pass.items = null;
                    if (pass.retrying) {
                        pass.retrying = false;
                        pass.refused.clear();
                    }
                }
                submitPreparationSlice(pass);
            } else {
                preparationPass = null;
                complete = true;
            }
        }
        if (complete) flushPreparationFailures(pass.state, pass.token);
    }

    /** One run-scoped pass over persistent captures; only its coordinator thread advances items. */
    private static final class PreparationPass {
        private final ExportRunToken token;
        private final CaptureState state;
        private Iterator<CapturedRepeaterItem> items;
        private boolean repeat;
        private boolean retrying;
        private final List<CapturedRepeaterItem> refused = new ArrayList<>();

        private PreparationPass(ExportRunToken token, CaptureState state) {
            this.token = token;
            this.state = state;
        }
    }

    private static boolean shouldCaptureForCurrentRun(String capturePath) {
        if (!RuntimeConfig.isExportRunning()
                || !RuntimeConfig.isTrafficToolTypeEnabled(TOOL_TYPE_KEY)) {
            return false;
        }
        return CAPTURE_WINDOW_GENERATION.get() == RUN_GENERATION.get()
                || "context_menu".equals(capturePath);
    }

    private static String describeRuntimeTrafficToolTypes() {
        var current = RuntimeConfig.getState();
        return current == null || current.trafficToolTypes() == null
                ? "[]"
                : current.trafficToolTypes().toString();
    }

    private static String summarizeThrowable(Throwable throwable) {
        if (throwable == null) {
            return "<null>";
        }
        StringBuilder out = new StringBuilder(DiagnosticText.exceptionMessage(throwable));
        StackTraceElement[] stack = throwable.getStackTrace();
        int frames = Math.min(stack.length, 5);
        if (frames > 0) {
            out.append(" @ ");
            for (int i = 0; i < frames; i++) {
                if (i > 0) {
                    out.append(" <- ");
                }
                StackTraceElement frame = stack[i];
                out.append(frame.getClassName())
                        .append('.')
                        .append(frame.getMethodName())
                        .append(':')
                        .append(frame.getLineNumber());
            }
        }
        Throwable cause = throwable.getCause();
        if (cause != null && cause != throwable) {
            out.append(" | cause=").append(DiagnosticText.exceptionMessage(cause));
        }
        return DiagnosticText.preview(out.toString(), DiagnosticText.EXCEPTION_BYTES);
    }

    /**
     * Creates a temp-file-backed copy when Montoya offers one for longer-lived caching.
     *
     * <p>When temp-file materialization fails, this method falls back to the original
     * {@link HttpRequestResponse} so capture still succeeds for the current Burp session.</p>
     */
    private static HttpRequestResponse persistentCopy(HttpRequestResponse requestResponse) {
        try {
            HttpRequestResponse tempFileCopy = requestResponse.copyToTempFile();
            return tempFileCopy != null ? tempFileCopy : requestResponse;
        } catch (RuntimeException e) {
            Logger.logDebug("[RepeaterTabs] Failed to create temp-file copy: " + DiagnosticText.exceptionMessage(e));
            return requestResponse;
        }
    }

    /**
     * Computes the stable request/response fingerprint used for Repeater-tab correlation.
     *
     * <p>The digest includes request bytes, response bytes when present, and Burp annotations so
     * edited or annotated tabs do not collapse onto unrelated request/response pairs. Startup
     * capture may layer a slot-specific key on top of this fingerprint when distinct
     * Repeater tabs share identical traffic.</p>
     */
    private static String fingerprintFor(HttpRequestResponse requestResponse) {
        return SnapshotExportFingerprints.sitemapEntryFingerprint(requestResponse);
    }

    private static boolean isRepeaterToolSource(ToolSource toolSource) {
        return toolSource != null && toolSource.toolType() == ToolType.REPEATER;
    }

    private static boolean isRepeaterContextMenuEvent(ContextMenuEvent event) {
        if (event == null || event.toolType() != ToolType.REPEATER) {
            return false;
        }
        InvocationType invocationType = event.invocationType();
        return invocationType == InvocationType.MESSAGE_EDITOR_REQUEST
                || invocationType == InvocationType.MESSAGE_EDITOR_RESPONSE
                || invocationType == InvocationType.MESSAGE_VIEWER_REQUEST
                || invocationType == InvocationType.MESSAGE_VIEWER_RESPONSE;
    }

    private static Map<String, Object> buildDocument(
            HttpRequestResponse requestResponse,
            String repeaterTabName,
            String repeaterGroupName) {
        if (requestResponse == null) {
            return null;
        }
        HttpRequest request = requestResponse.request();
        if (request == null) {
            return null;
        }
        HttpResponse response = requestResponse.response();
        HttpService service = requestResponse.httpService();
        Map<String, Object> requestDoc = RequestResponseDocBuilder.buildTrafficRequestDoc(request);
        String url = RequestResponseDocBuilder.buildBestEffortUrl(
                request,
                service,
                requestDoc,
                "RepeaterTabs");
        boolean burpInScope = isInScope(url);
        if (!ScopeFilter.shouldExport(RuntimeConfig.getState(), url, burpInScope)) {
            return null;
        }
        requestDoc.put("url", HttpMessageDocSupport.urlObject(url, service));
        requestDoc.put("protocol", TrafficProtocolFields.requestProtocol(
                RequestResponseDocBuilder.safeRequestHttpVersion(request)));

        Map<String, Object> document = new LinkedHashMap<>();
        Map<String, Object> burp = new LinkedHashMap<>();
        burp.put("reporting_tool", TOOL_LABEL);
        burp.put("is_in_scope", burpInScope);
        burp.put("message_id", null);
        burp.put("timing", BurpTimingFields.from(requestResponse));
        BurpAnnotationFields.put(burp, requestResponse.annotations());
        burp.put("proxy", BurpProxyFields.withoutProxyHistoryEditMetadata(null));
        document.put("burp", burp);
        RepeaterMetadataFields.put(document, repeaterTabName, repeaterGroupName);
        document.put("request", requestDoc);

        if (response != null) {
            document.put("response", RequestResponseDocBuilder.buildTrafficResponseDoc(response));
        } else {
            document.put("response", RequestResponseDocBuilder.emptyTrafficResponseDoc());
        }
        document.put("websocket", WebSocketTrafficDocumentBuilder.notWebSocket());

        document.put("meta", ExportMetaFields.meta("1"));

        return document;
    }

    private static void recordScopeSkipIfFiltered(CaptureState state, CapturedRepeaterItem item) {
        if (item == null || item.captureKey == null || item.payload.exchange.get() == null) {
            return;
        }
        HttpRequestResponse exchange = item.payload.exchange.get();
        if (exchange == null) return;
        HttpRequest request = exchange.request();
        if (request == null) {
            return;
        }
        HttpService service = exchange.httpService();
        Map<String, Object> requestDoc = RequestResponseDocBuilder.buildTrafficRequestDoc(request);
        String url = RequestResponseDocBuilder.buildBestEffortUrl(
                request,
                service,
                requestDoc,
                "RepeaterTabs");
        boolean burpInScope = isInScope(url);
        if (!ScopeFilter.shouldExport(RuntimeConfig.getState(), url, burpInScope)
                && isCurrentState(state)
                && state.scopeFiltered.add(item.captureKey)) {
            ExportStats.recordSkipReason(ExportStats.SKIP_REASON_SCOPE, 1);
        }
    }

    private static boolean isInScope(String url) {
        if (url == null || url.isBlank()) {
            return false;
        }
        MontoyaApi api = MontoyaApiProvider.get();
        if (api == null || api.scope() == null) {
            return false;
        }
        try {
            return api.scope().isInScope(url);
        } catch (RuntimeException e) {
            Logger.logDebug("[RepeaterTabs] Scope lookup failed: " + DiagnosticText.exceptionMessage(e));
            return false;
        }
    }

    /** Shared by metadata refinements so none can retain a completed capture's payload. */
    private static final class CapturePayload {
        private final AtomicReference<HttpRequestResponse> exchange;
        private final AtomicInteger attempts = new AtomicInteger();
        private String operationId;

        private CapturePayload(HttpRequestResponse exchange) {
            this.exchange = new AtomicReference<>(exchange);
        }
    }

    private static final class CapturedRepeaterItem {
        private final String captureKey;
        private final String fingerprint;
        private final CapturePayload payload;
        private final long firstSeenAtMs;
        private final String repeaterTabName;
        private final String repeaterGroupName;

        private CapturedRepeaterItem(
                String captureKey,
                String fingerprint,
                HttpRequestResponse requestResponse,
                long firstSeenAtMs,
                String repeaterTabName,
                String repeaterGroupName) {
            this.captureKey = captureKey;
            this.fingerprint = fingerprint;
            this.payload = new CapturePayload(requestResponse);
            this.firstSeenAtMs = firstSeenAtMs;
            this.repeaterTabName = normalizeBlank(repeaterTabName);
            this.repeaterGroupName = normalizeBlank(repeaterGroupName);
        }

        private CapturedRepeaterItem(CapturedRepeaterItem original, String tabName, String groupName) {
            this.captureKey = original.captureKey;
            this.fingerprint = original.fingerprint;
            this.payload = original.payload;
            this.firstSeenAtMs = original.firstSeenAtMs;
            this.repeaterTabName = normalizeBlank(tabName);
            this.repeaterGroupName = normalizeBlank(groupName);
        }

        private boolean hasEquivalentOrBetterMetadataThan(RepeaterTabMetadata metadata) {
            if (metadata == null) {
                return true;
            }
            boolean tabNameCovered = repeaterTabName != null || metadata.tabName() == null;
            boolean groupNameCovered = repeaterGroupName != null || metadata.groupName() == null;
            return tabNameCovered && groupNameCovered;
        }

        private RepeaterTabMetadata asMetadata() {
            return new RepeaterTabMetadata(repeaterTabName, repeaterGroupName, null, null);
        }
    }

    static record RepeaterTabMetadata(
            String tabName,
            String groupName,
            String rootComponentClass,
            String slotIdentityKey) {
        RepeaterTabMetadata {
            tabName = normalizeBlank(tabName);
            groupName = normalizeBlank(groupName);
            rootComponentClass = normalizeBlank(rootComponentClass);
            slotIdentityKey = normalizeBlank(slotIdentityKey);
        }

        private static RepeaterTabMetadata empty(String rootComponentClass) {
            return new RepeaterTabMetadata(null, null, rootComponentClass, null);
        }

        private RepeaterMetadataFields.Metadata asSharedMetadata() {
            return new RepeaterMetadataFields.Metadata(tabName, groupName);
        }

    }

    /** Hidden editor hook that observes bound pairs without exposing an editable UI. */
    private static abstract class AbstractCaptureEditor {
        private final EditorCreationContext creationContext;
        private final JPanel hiddenComponent = new JPanel();
        private HttpRequestResponse requestResponse;

        private AbstractCaptureEditor(EditorCreationContext creationContext) {
            this.creationContext = creationContext;
        }

        /** Returns the caption required by the extension-editor contract. */
        public String caption() {
            return CAPTION;
        }

        /** Returns the placeholder component used to identify this hidden editor hook. */
        public Component uiComponent() {
            return hiddenComponent;
        }

        /** Returns no user selection because this hook has no visible editor. */
        public Selection selectedData() {
            return null;
        }

        /** Returns {@code false}; capture never changes the bound messages. */
        public boolean isModified() {
            return false;
        }

        /**
         * Retains the bound pair and offers it to the Repeater capture path.
         *
         * @param requestResponse pair supplied by Burp; may be {@code null}
         */
        public void setRequestResponse(HttpRequestResponse requestResponse) {
            this.requestResponse = requestResponse;
            captureFromEditorContext(creationContext, requestResponse, capturePath(), hiddenComponent);
        }

        /**
         * Observes the pair while keeping this placeholder editor disabled.
         *
         * @param requestResponse pair supplied by Burp for editor availability checking
         * @return {@code false}, so the hook adds no visible editor tab
         */
        public boolean isEnabledFor(HttpRequestResponse requestResponse) {
            captureFromEditorContext(creationContext, requestResponse, capturePath(), hiddenComponent);
            return false;
        }

        /** Returns the last bound pair, or {@code null} before one has been supplied. */
        protected HttpRequestResponse currentRequestResponse() {
            return requestResponse;
        }

        /** Returns the stable request- or response-editor attribution label. */
        protected abstract String capturePath();
    }

    private static final class CaptureRequestEditor extends AbstractCaptureEditor implements ExtensionProvidedHttpRequestEditor {
        private CaptureRequestEditor(EditorCreationContext creationContext) {
            super(creationContext);
        }

        @Override
        public HttpRequest getRequest() {
            HttpRequestResponse current = currentRequestResponse();
            return current == null ? null : current.request();
        }

        @Override
        protected String capturePath() {
            return "request_editor";
        }
    }

    private static final class CaptureResponseEditor extends AbstractCaptureEditor implements ExtensionProvidedHttpResponseEditor {
        private CaptureResponseEditor(EditorCreationContext creationContext) {
            super(creationContext);
        }

        @Override
        public HttpResponse getResponse() {
            HttpRequestResponse current = currentRequestResponse();
            return current == null ? null : current.response();
        }

        @Override
        protected String capturePath() {
            return "response_editor";
        }
    }

    private static final class RepeaterTabsContextMenuItemsProvider implements ContextMenuItemsProvider {
        @Override
        public List<Component> provideMenuItems(ContextMenuEvent event) {
            if (!isRepeaterContextMenuEvent(event)) {
                return List.of();
            }
            JMenuItem item = new JMenuItem("Capture current Repeater tab for history export");
            item.addActionListener(ignored -> {
                boolean captured = captureCurrentRepeaterTab(event);
                if (captured) {
                    Logger.logInfoPanelOnly("[RepeaterTabs] Captured current tab for export.");
                } else {
                    Logger.logWarnPanelOnly("[RepeaterTabs] Unable to capture current tab from context menu.");
                }
            });
            return List.of(item);
        }
    }

    static record StartupTabWalkResult(
            boolean locatedRepeaterToolTab,
            int tabbedPaneCount,
            int selectionChangeCount,
            int captureCountBefore,
            int captureCountAfter) { }

    private static final class StartupTabWalkDelegate
            implements RepeaterSwingTabWalker.Delegate<RepeaterTabMetadata> {

        // EDT-owned telemetry follows the same serialized lifecycle as the walk callbacks.
        private ExportRunToken token;
        private boolean lastPassSucceeded;

        private void beginCapture(ExportRunToken runToken) {
            token = runToken;
            lastPassSucceeded = false;
            StartupSnapshotCoordinator.recordRepeaterCapture(token, true, false);
        }

        @Override
        public boolean isWalkValid(int generation) {
            return isStartupWalkStillValid(generation);
        }

        @Override
        public int captureCount() {
            return runState.captured.size();
        }

        @Override
        public RepeaterTabMetadata metadataFor(
                JTabbedPane pane,
                int selectedIndex,
                int paneOrdinal) {
            return topLevelRepeaterTabMetadata(pane, selectedIndex, paneOrdinal);
        }

        @Override
        public void setActiveMetadata(RepeaterTabMetadata metadata) {
            setCurrentStartupSelectionMetadata(metadata);
        }

        @Override
        public boolean hasObservedBinding(RepeaterTabMetadata metadata) {
            return metadata != null && metadata.slotIdentityKey() != null
                    && runState.startupObservedSlots.contains(metadata.slotIdentityKey());
        }

        @Override
        public void onPassUnavailable(int passNumber, int delayMs) {
            lastPassSucceeded = false;
            Logger.logDebug("[RepeaterTabs] Startup tab walk pass " + passNumber
                    + " startupSession=" + currentStartupSessionId()
                    + " (" + delayMs + " ms) could not locate Burp's Repeater tool tab.");
        }

        @Override
        public void onPassCompleted(
                int passNumber,
                int delayMs,
                RepeaterSwingTabWalker.PassResult result) {
            lastPassSucceeded = result.unobservedSlotCount() == 0;
            logStartupTabWalkResult(passNumber, delayMs, result);
        }

        @Override
        public void onPassFailed(
                int passNumber,
                int delayMs,
                RepeaterSwingTabWalker.WalkFailure failure) {
            lastPassSucceeded = false;
            logStartupTabWalkFailure(passNumber, delayMs, failure);
        }

        @Override
        public void onWalkCompleted() {
            scheduleStartupExportCompletionSummary();
            closeCaptureWindowForCurrentRun();
            StartupSnapshotCoordinator.recordRepeaterCapture(token, false, !lastPassSucceeded);
        }
    }

    private static boolean isStartupWalkStillValid(int generation) {
        return generation == RUN_GENERATION.get()
                && RuntimeConfig.isExportRunning()
                && RuntimeConfig.isAnyTrafficExportEnabled()
                && RuntimeConfig.isTrafficToolTypeEnabled(TOOL_TYPE_KEY);
    }
}
