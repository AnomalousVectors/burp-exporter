package ai.anomalousvectors.tools.burp.utils.config;

import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import ai.anomalousvectors.tools.burp.utils.IndexNaming;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.Logger;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.ToolType;

/**
 * Holds the current runtime configuration used by live export pipelines.
 *
 * <p>UI actions update this state, and runtime exporters read it from worker threads. The core
 * state and run-suppression flags use volatile fields, atomic holders, and synchronized lifecycle
 * transitions so readers can consume current snapshots without external locking. Listener
 * callbacks execute synchronously on the thread that registers or updates state; callback
 * exceptions propagate to that caller.</p>
 *
 * <p>The export-running flag gates whether traffic and reporter pipelines may send documents to
 * sinks. Start and Stop update that runtime gate without mutating the persisted config snapshot.</p>
 *
 * <p>Methods are safe to call from worker threads unless their Javadoc requires the EDT.
 * Multi-method lifecycle sequences still require the caller to preserve the documented order.</p>
 */
public final class RuntimeConfig {
    /** Serializes transitions that replace the active export-run generation and related flags. */
    private static final Object EXPORT_RUN_TRANSITION_LOCK = new Object();
    private static volatile ConfigState.State state = defaultState();
    private static volatile boolean exportRunning = false;
    private static volatile boolean exportStarting = false;
    private static volatile boolean exportStopping = false;
    private static volatile boolean fileExportDisabledForCurrentRun = false;
    private static volatile boolean databaseDisabledForCurrentRun = false;
    private static final AtomicLong exportRunGeneration = new AtomicLong();
    private static final AtomicReference<ExportRunToken> activeExportRun =
            new AtomicReference<>(ExportRunToken.invalid());
    private static final AtomicReference<ExportRunToken> lastInvalidatedExportRun =
            new AtomicReference<>(ExportRunToken.invalid());
    /**
     * Keeps Database Counts / OpenSearch charts visible after a mid-run destination disable until
     * the next Start, even when {@link #databaseDisabledForCurrentRun} is cleared on Stop.
     */
    private static volatile boolean retainSearchStatsVisibility = false;
    private static final AtomicBoolean exportStopForceAbort = new AtomicBoolean(false);
    private static final AtomicReference<Thread> exportStopWorker = new AtomicReference<>();
    /**
     * Wall-clock budget for cooperative Stop UX. Operators must never wait longer than this for
     * Stop to finish (remaining undrained work is discarded as Permanent Drops).
     */
    public static final long EXPORT_STOP_UX_WALL_CLOCK_MS = 20_000L;
    /** Absolute nanos deadline for the in-progress Stop worker; {@code 0} when not stopping. */
    private static final AtomicLong exportStopDeadlineNanos = new AtomicLong(0L);
    private static volatile Map<String, String> resolvedIndexNamesForCurrentRun = Map.of();
    private static volatile Instant resolvedIndexNamesAt = Instant.EPOCH;
    private static volatile TrafficExportGate trafficExportGate = new TrafficExportGate(false, false, 0);
    private static final CopyOnWriteArrayList<StateListener> listeners = new CopyOnWriteArrayList<>();
    private static final CopyOnWriteArrayList<Runnable> trafficGateListeners = new CopyOnWriteArrayList<>();

    /**
     * Cached hot-path view of the current traffic export gate.
     *
     * <p>Live HTTP and WebSocket callbacks can fire at high volume. This record lets those paths
     * perform one volatile read and one set lookup instead of repeatedly walking the full runtime
     * config, normalizing strings, and checking edition state.</p>
     *
     * @param exportReady whether startup has committed and runtime export may emit documents
     * @param anyTrafficExportEnabled whether traffic has a configured destination and tool source
     * @param enabledToolMask bit mask of normalized enabled traffic tool types
     */
    public record TrafficExportGate(
            boolean exportReady,
            boolean anyTrafficExportEnabled,
            int enabledToolMask) {

        /**
         * Returns whether this gate currently permits the normalized tool type.
         *
         * @param normalizedToolType lowercase runtime tool key; {@code null} is rejected
         * @return {@code true} when export is ready, traffic is enabled, and the tool is selected
         */
        public boolean allowsToolType(String normalizedToolType) {
            return exportReady
                    && anyTrafficExportEnabled
                    && normalizedToolType != null
                    && includesToolType(normalizedToolType);
        }

        /**
         * Returns whether the normalized tool type is present in the cached selection mask.
         *
         * @param normalizedToolType lowercase runtime tool key; {@code null} is rejected
         * @return {@code true} when the corresponding mask bit is set
         */
        public boolean includesToolType(String normalizedToolType) {
            return normalizedToolType != null
                    && (enabledToolMask & trafficToolTypeMask(normalizedToolType)) != 0;
        }
    }

    /**
     * Identifies one committed export run.
     *
     * <p>Tokens are immutable and may be captured by asynchronous work. A token remains live only
     * while it is the active token in {@link RuntimeConfig}; Stop and failed Start invalidate it
     * immediately, so callbacks from an older run cannot mutate a later run.</p>
     *
     * @param generation positive monotonically increasing run generation; {@code 0} is invalid
     */
    public record ExportRunToken(long generation) {
        private static ExportRunToken invalid() {
            return new ExportRunToken(0L);
        }

        /** Returns whether this token represents a committed export run. */
        public boolean isValid() {
            return generation > 0L;
        }
    }

    /** Listener notified when the normalized runtime state changes. */
    @FunctionalInterface
    public interface StateListener {
        /**
         * Receives the latest normalized runtime state on the thread performing the update.
         *
         * @param newState non-null normalized state snapshot
         */
        void onStateChanged(ConfigState.State newState);
    }

    private RuntimeConfig() { }

    static {
        refreshTrafficExportGate();
    }

    /** Returns the current runtime config state. */
    public static ConfigState.State getState() {
        return state;
    }

    /**
     * Returns whether export is currently running (Start pressed).
     *
     * <p>When {@code false}, traffic and other exporters do not send data to sinks.</p>
     *
     * @return {@code true} if export has been started and not stopped
     */
    public static boolean isExportRunning() {
        return exportRunning;
    }

    /**
     * Returns the token for the active export run.
     *
     * @return active run token, or an invalid token while stopped
     */
    public static ExportRunToken currentExportRunToken() {
        return activeExportRun.get();
    }

    /**
     * Returns whether {@code token} still owns the active export run.
     *
     * @param token token captured when asynchronous work was created
     * @return {@code true} only while the same run remains active and export is running
     */
    public static boolean isExportRunActive(ExportRunToken token) {
        return token != null
                && token.isValid()
                && exportRunning
                && token.equals(activeExportRun.get());
    }

    /**
     * Invalidates the active run token before cooperative Stop work begins.
     *
     * <p>Safe to call repeatedly. This method deliberately does not clear destination state or
     * Stop UX state; {@link #setExportRunning(boolean)} performs those lifecycle transitions.</p>
     *
     * @return the token that was active before invalidation
     */
    public static ExportRunToken invalidateExportRun() {
        ExportRunToken invalidated = activeExportRun.getAndSet(ExportRunToken.invalid());
        if (invalidated.isValid()) {
            lastInvalidatedExportRun.set(invalidated);
            notifyTrafficGateListeners();
        }
        return invalidated;
    }

    /**
     * Returns the most recently invalidated run token for bounded Stop coordination.
     *
     * @return last invalidated token, or an invalid token before the first run
     */
    public static ExportRunToken lastInvalidatedExportRunToken() {
        return lastInvalidatedExportRun.get();
    }

    /** Returns whether the active Burp instance is Community Edition. */
    public static boolean isCommunityEdition() {
        try {
            var api = MontoyaApiProvider.get();
            if (api == null || api.burpSuite() == null) {
                return false;
            }
            var version = api.burpSuite().version();
            return version != null && version.edition() == BurpSuiteEdition.COMMUNITY_EDITION;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * Returns whether export is fully active and allowed to emit runtime documents.
     *
     * <p>This stays {@code false} during Start/bootstrap work so background listeners do not
     * begin pushing traffic or exporter-log documents before OpenSearch preflight and index
     * bootstrap have succeeded.</p>
     */
    public static boolean isExportReady() {
        return exportRunning && !exportStarting;
    }

    /** Returns whether export startup/bootstrap is still in progress. */
    public static boolean isExportStarting() {
        return exportStarting;
    }

    /** Returns whether the UI is showing the Stop-in-progress state. */
    public static boolean isExportStopping() {
        return exportStopping;
    }

    /**
     * Returns whether destination configuration is reserved by startup, export or shutdown.
     * @return true until the current lifecycle has completely released its destinations
     */
    public static boolean areDestinationsLocked() {
        return exportRunning || exportStarting || exportStopping;
    }

    /**
     * Sets whether export shutdown is in progress (Stop clicked, workers still draining).
     *
     * <p>While {@code true}, {@link ai.anomalousvectors.tools.burp.ui.ConfigPanel} ignores
     * background control-status posts so phased stop lines are not overwritten.</p>
     */
    public static void setExportStopping(boolean stopping) {
        SecureCredentialStore.withSnapshot(() -> {
            exportStopping = stopping;
            return null;
        });
        notifyTrafficGateListeners();
    }

    /**
     * Sets the export-running flag.
     *
     * <p>A stopped-to-running transition creates a new run token and clears run-scoped destination
     * suppression, retained search visibility, and force-abort state. Setting
     * {@code false} invalidates the active token and clears run-scoped destination state; Stop
     * worker cleanup retains the frozen index-name snapshot until shutdown completes.</p>
     *
     * <p>This method serializes lifecycle transitions internally and refreshes the cached traffic
     * gate before returning.</p>
     *
     * @param running new running state
     */
    public static void setExportRunning(boolean running) {
        synchronized (EXPORT_RUN_TRANSITION_LOCK) {
            if (!running) invalidateExportRun();
            SecureCredentialStore.withSnapshot(() -> {
                boolean wasRunning = exportRunning;
                if (!running) {
                    exportRunning = false;
                    exportStarting = false;
                    fileExportDisabledForCurrentRun = false;
                    databaseDisabledForCurrentRun = false;
                    if (!exportStopping) {
                        clearExportStopForceAbort();
                        clearResolvedIndexNamesForCurrentRun();
                    }
                } else if (!wasRunning) {
                    activeExportRun.set(new ExportRunToken(exportRunGeneration.incrementAndGet()));
                    exportRunning = true;
                    fileExportDisabledForCurrentRun = false;
                    databaseDisabledForCurrentRun = false;
                    retainSearchStatsVisibility = false;
                    clearExportStopForceAbort();
                } else {
                    exportRunning = true;
                }
                return null;
            });
            refreshTrafficExportGate();
        }
    }

    /**
     * Resets export-run generation state for deterministic tests.
     *
     * <p>Production lifecycle code must use {@link #setExportRunning(boolean)} and
     * {@link #invalidateExportRun()} instead.</p>
     */
    public static void resetExportRunForTests() {
        synchronized (EXPORT_RUN_TRANSITION_LOCK) {
            exportRunning = false;
            exportStarting = false;
            exportStopping = false;
            activeExportRun.set(ExportRunToken.invalid());
            lastInvalidatedExportRun.set(ExportRunToken.invalid());
            exportRunGeneration.set(0L);
            exportStopForceAbort.set(false);
            exportStopWorker.set(null);
            exportStopDeadlineNanos.set(0L);
            clearResolvedIndexNamesForCurrentRun();
            refreshTrafficExportGate();
        }
    }

    /**
     * Sets whether export startup/bootstrap is still in progress.
     *
     * <p>When {@code true}, the UI may show a starting state while runtime exporters remain
     * gated until startup succeeds, and phased start lines are not overwritten by
     * {@link ai.anomalousvectors.tools.burp.utils.ControlStatusBridge}.</p>
     */
    public static void setExportStarting(boolean starting) {
        exportStarting = exportRunning && starting;
        refreshTrafficExportGate();
    }

    /**
     * Updates runtime config with a normalized, non-null snapshot.
     *
     * <p>A {@code null} input resets to defaults. Active run-level destination suppression is
     * reapplied, the traffic gate is refreshed, and listeners are invoked synchronously on the
     * calling thread. Destination settings and index naming remain unchanged while
     * {@link #areDestinationsLocked()} is true. Listener exceptions propagate after publication.</p>
     *
     * @param newState state to normalize, or {@code null} to restore runtime defaults
     */
    public static void updateState(ConfigState.State newState) {
        updateState(newState, () -> { });
    }

    /**
     * Publishes configuration and its associated session credentials as one in-memory change.
     *
     * <p>The credential action must only update session values; no I/O or worker waits are
     * permitted. While destinations are locked, their existing settings and index naming are
     * preserved and the credential action is not invoked. Source, scope and field changes still
     * apply. State listeners execute after the publication monitor has been released.</p>
     *
     * @param newState configuration to normalize; null restores defaults
     * @param publishCredentials bounded session-credential publication
     * @throws NullPointerException if {@code publishCredentials} is null
     */
    public static void updateState(ConfigState.State newState, Runnable publishCredentials) {
        ConfigState.State normalized = normalize(newState);
        java.util.Objects.requireNonNull(publishCredentials, "publishCredentials");
        SecureCredentialStore.withSnapshot(() -> {
            boolean locked = areDestinationsLocked();
            ConfigState.State applied = locked ? withCurrentDestinations(normalized) : normalized;
            if (!locked) publishCredentials.run();
            state = applyCurrentRunDestinationSuppression(applied);
            return null;
        });
        refreshTrafficExportGate();
        notifyListeners(state);
    }

    /** Preserves destination identity without freezing live source, scope or field selection. */
    private static ConfigState.State withCurrentDestinations(ConfigState.State incoming) {
        return new ConfigState.State(incoming.dataSources(), incoming.scopeType(), incoming.customEntries(),
                state.sinks(), incoming.settingsSub(), incoming.trafficToolTypes(), incoming.findingsSeverities(),
                incoming.exporterSubOptions(), incoming.exporterStatsIntervalSeconds(), state.indexNameBaseTemplate(),
                incoming.enabledExportFieldsByIndex(), incoming.uiPreferences());
    }

    /** Returns a cached traffic export gate for high-volume listener paths. */
    public static TrafficExportGate trafficExportGate() {
        return trafficExportGate;
    }

    /**
     * Registers a synchronous observer of traffic selection and export-run transitions.
     *
     * <p>Observers read the latest gate and run token rather than retaining a notification snapshot.
     * They must not change runtime configuration or wait for destination work. Exceptions propagate
     * to the transition caller. Repeated registration of the same observer is ignored.</p>
     *
     * @param listener non-null transition observer
     */
    public static void registerTrafficGateListener(Runnable listener) {
        trafficGateListeners.addIfAbsent(java.util.Objects.requireNonNull(listener));
    }

    /**
     * Removes an export-transition observer; an already-started notification may still finish.
     *
     * @param listener observer previously registered with {@link #registerTrafficGateListener}
     */
    public static void unregisterTrafficGateListener(Runnable listener) {
        trafficGateListeners.remove(listener);
    }

    /**
     * Opens a new run with capture gated until startup completes.
     *
     * <p>The starting flag is installed before notifying run observers, avoiding a temporary ready
     * state between the Start click and destination preflight. Safe to call from any thread.</p>
     */
    public static void beginExportStart() {
        synchronized (EXPORT_RUN_TRANSITION_LOCK) {
            SecureCredentialStore.withSnapshot(() -> {
                exportStarting = true;
                return null;
            });
            setExportRunning(true);
        }
    }

    /** Returns the lowercase {@link ToolType#name()} key used by traffic export gating. */
    public static String normalizedToolTypeKey(ToolType toolType) {
        return toolType == null ? null : toolType.name().toLowerCase(Locale.ROOT);
    }

    /**
     * Disables only the search database destination in the current runtime state.
     *
     * <p>This is used for runtime shutdown of a failing destination while allowing any configured
     * file export destination to continue. The disable remains sticky for the active export run so
     * later UI refreshes do not silently re-enable the database destination until export is
     * stopped. State listeners are notified synchronously when a disable occurs.</p>
     *
     * @return {@code true} when the database destination was enabled and is now disabled;
     *         {@code false} otherwise
     */
    public static boolean disableDatabaseDestination() {
        ConfigState.State current = normalize(state);
        ConfigState.Sinks sinks = current.sinks();
        if (sinks == null || !sinks.databaseEnabled()) {
            return false;
        }
        if (exportRunning || exportStarting) {
            databaseDisabledForCurrentRun = true;
            retainSearchStatsVisibility = true;
        }
        updateState(withDatabaseEnabled(current, false));
        return true;
    }

    /** Disables only the search database destination in the current runtime state. */
    public static boolean disableOpenSearchDestination() {
        return disableDatabaseDestination();
    }

    /**
     * Disables only the file destination in the current runtime state.
     *
     * <p>This is used for runtime shutdown of a failing file destination while allowing any
     * configured OpenSearch destination to continue. The disable remains sticky for the active
     * export run so later UI refreshes do not silently re-enable Files until export is stopped.
     * State listeners are notified synchronously when a disable occurs.</p>
     *
     * @return {@code true} when Files were enabled and are now disabled; {@code false} otherwise
     */
    public static boolean disableFileDestination() {
        ConfigState.State current = normalize(state);
        ConfigState.Sinks sinks = current.sinks();
        if (sinks == null || !sinks.filesEnabled()) {
            return false;
        }
        if (exportRunning || exportStarting) {
            fileExportDisabledForCurrentRun = true;
        }
        updateState(withFilesEnabled(current, false));
        return true;
    }

    /** True when Files export has been suppressed for the active export run. */
    public static boolean isFileExportDisabledForCurrentRun() {
        return fileExportDisabledForCurrentRun;
    }

    /** True when the search database destination has been suppressed for the active export run. */
    public static boolean isDatabaseDisabledForCurrentRun() {
        return databaseDisabledForCurrentRun;
    }

    /** True when the search database destination has been suppressed for the active export run. */
    public static boolean isOpenSearchDisabledForCurrentRun() {
        return isDatabaseDisabledForCurrentRun();
    }

    /**
     * Returns whether Stats should keep Database Counts / OpenSearch charts visible after a mid-run
     * database destination disable.
     *
     * <p>Sticky until the next Start so operators can still review the just-finished run after Stop
     * or a forced destination disable. Cleared when export transitions to running.</p>
     *
     * @return {@code true} when search Stats sections should remain visible
     */
    public static boolean shouldRetainSearchStatsVisibility() {
        return retainSearchStatsVisibility;
    }

    /**
     * Starts the shared Stop wall-clock budget at the first Stop click.
     *
     * <p>The Stop button calls on the EDT; unload may call from its lifecycle thread. Invoke before
     * scheduling shutdown work. This preserves a force request made before worker registration and
     * ensures executor delay consumes the same absolute
     * budget as the remaining Stop phases.</p>
     */
    public static void beginExportStop() {
        exportStopForceAbort.set(false);
        exportStopDeadlineNanos.set(
                System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(EXPORT_STOP_UX_WALL_CLOCK_MS));
    }

    /**
     * Registers the cooperative Stop worker thread so a second Stop click can interrupt long waits.
     *
     * <p>Registration does not reset the deadline or force flag established by
     * {@link #beginExportStop()}. If force-abort was requested before registration, the worker is
     * interrupted immediately. Pair with {@link #endExportStopWorker(Thread)}.</p>
     *
     * @param worker Stop worker thread; ignored when {@code null}
     */
    public static void beginExportStopWorker(Thread worker) {
        if (worker == null) {
            return;
        }
        exportStopWorker.set(worker);
        if (exportStopForceAbort.get()) {
            worker.interrupt();
        }
    }

    /**
     * Completes Stop after final pushes, counts, and connection close have finished.
     *
     * <p>Only the registered owner may clear the worker/deadline. This prevents a stale Stop
     * worker from clearing a newer owner if lifecycle work is replaced during teardown.</p>
     *
     * @param worker registered Stop worker completing its lifecycle
     */
    public static void endExportStopWorker(Thread worker) {
        if (worker != null && exportStopWorker.compareAndSet(worker, null)) {
            exportStopDeadlineNanos.set(0L);
            clearResolvedIndexNamesForCurrentRun();
        }
    }

    /**
     * Waits a bounded time for the currently registered Stop owner to terminate.
     *
     * <p>The caller may await graceful shutdown before requesting force-abort. The exact owner is
     * captured once so a later replacement can never be mistaken for the thread being joined. Interruption
     * is preserved. This method must not be called by the Stop worker itself.</p>
     *
     * @param timeoutMs maximum wait in milliseconds; values at or below zero only inspect state
     * @return {@code true} when no owner exists or the captured owner terminated in time
     */
    public static boolean awaitExportStopWorker(long timeoutMs) {
        Thread worker = exportStopWorker.get();
        if (worker == null) {
            return true;
        }
        if (worker == Thread.currentThread()) {
            return false;
        }
        if (timeoutMs > 0L) {
            try {
                worker.join(timeoutMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return !worker.isAlive();
    }

    /**
     * Returns milliseconds remaining in the cooperative Stop UX wall-clock budget.
     *
     * <p>Returns {@code 0} when the deadline has passed or Stop is not active. Callers should skip
     * or shorten remaining Stop phases when this reaches {@code 0}.</p>
     *
     * @return remaining Stop budget in milliseconds; never negative
     */
    public static long remainingExportStopBudgetMs() {
        long deadline = exportStopDeadlineNanos.get();
        if (deadline <= 0L) {
            return 0L;
        }
        long remainingNanos = deadline - System.nanoTime();
        if (remainingNanos <= 0L) {
            return 0L;
        }
        return TimeUnit.NANOSECONDS.toMillis(remainingNanos);
    }

    /**
     * Caps a worker's termination allowance at the active Stop deadline.
     *
     * <p>Call immediately before a bounded wait so sequential owners consume the same deadline.
     * Outside a Stop lifecycle, the caller's nonnegative allowance is unchanged. An exhausted
     * deadline returns zero; callers must treat zero as cancellation without waiting, never as
     * an indefinite join. This method is thread-safe and does not wait or change lifecycle state.</p>
     *
     * @param timeoutMs caller's maximum wait in milliseconds; negative values are treated as zero
     * @return nonnegative allowance, capped by the remaining Stop time when a deadline exists
     */
    public static long limitToExportStopBudgetMs(long timeoutMs) {
        long allowance = Math.max(0L, timeoutMs);
        return exportStopDeadlineNanos.get() == 0L
                ? allowance
                : Math.min(allowance, remainingExportStopBudgetMs());
    }

    /**
     * Returns whether the cooperative Stop UX wall-clock budget has expired.
     *
     * @return {@code true} when Stop should finish immediately and discard remaining work
     */
    public static boolean isExportStopBudgetExpired() {
        long deadline = exportStopDeadlineNanos.get();
        return deadline > 0L && System.nanoTime() >= deadline;
    }

    /**
     * Requests force-abort of an in-progress cooperative Stop.
     *
     * <p>Sets the abort flag and interrupts the registered Stop worker so long joins (retry drain,
     * final counts, connection reclaim) can exit early. Safe to call more than once; only the first
     * request returns {@code true}.</p>
     *
     * @return {@code true} when this call newly requested force-abort
     */
    public static boolean requestExportStopForceAbort() {
        boolean first = exportStopForceAbort.compareAndSet(false, true);
        Thread worker = exportStopWorker.get();
        if (worker != null) {
            worker.interrupt();
        }
        return first;
    }

    /**
     * Returns whether the operator requested force-abort of the current Stop.
     *
     * @return {@code true} when force-stop was requested
     */
    public static boolean isExportStopForceAbortRequested() {
        return exportStopForceAbort.get();
    }

    /**
     * Clears the force-abort flag after Stop UI returns to Stopped / Start.
     */
    public static void clearExportStopForceAbort() {
        exportStopForceAbort.set(false);
    }

    /**
     * Registers a listener and immediately replays the current state.
     *
     * <p>The replay and later notifications run synchronously on the registering or updating
     * thread. The listener is added at most once. Listener exceptions propagate to the caller.</p>
     *
     * @param listener listener to register; {@code null} is ignored
     */
    public static void registerStateListener(StateListener listener) {
        if (listener == null) {
            return;
        }
        listeners.addIfAbsent(listener);
        listener.onStateChanged(state);
    }

    /**
     * Removes a previously registered runtime-state listener.
     *
     * @param listener listener to remove; {@code null} is ignored
     */
    public static void unregisterStateListener(StateListener listener) {
        if (listener != null) {
            listeners.remove(listener);
        }
    }

    /** True when the selected wired database export destination has a non-blank runtime URL. */
    public static boolean isOpenSearchExportEnabled() {
        return isSearchExportEnabled();
    }

    /** True when the selected database destination is enabled and has a non-blank runtime URL. */
    public static boolean isSearchExportEnabled() {
        ConfigState.State current = state;
        return current != null
                && current.sinks() != null
                && current.sinks().databaseEnabled()
                && isSearchDestinationExportWired(current.sinks().searchDestinationKind())
                && !safe(current.sinks().selectedSearchUrl()).isBlank();
    }

    /** True when wired database export is enabled for traffic and at least one tool type is selected. */
    public static boolean isOpenSearchTrafficEnabled() {
        return isSearchTrafficEnabled();
    }

    /** True when database export is enabled for the traffic source and at least one tool type is selected. */
    public static boolean isSearchTrafficEnabled() {
        ConfigState.State current = state;
        return current != null
                && isSearchExportEnabled()
                && isDataSourceEnabled(ConfigKeys.SRC_TRAFFIC)
                && current.trafficToolTypes() != null
                && !current.trafficToolTypes().isEmpty();
    }

    /** True when any export sink is enabled and sufficiently configured to accept documents. */
    public static boolean isAnySinkEnabled() {
        ConfigState.State current = state;
        if (current == null || current.sinks() == null) {
            return false;
        }
        return isAnyFileExportEnabled() || isSearchExportEnabled();
    }

    /**
     * Returns a human-readable summary of the currently enabled export destinations.
     *
     * <p>The result is intended for UI and log messages such as start/stop status updates. It
     * reflects the current runtime sink selection and returns {@code "no destinations"} when
     * neither Files nor a database destination is enabled.</p>
     *
     * @return destination summary suitable for operator-facing status text
     */
    public static String activeSinkSummary() {
        boolean files = isAnyFileExportEnabled();
        boolean search = isSearchExportEnabled();
        if (files && search) {
            return "Files and " + searchDestinationDisplayName();
        }
        if (files) {
            return "Files";
        }
        if (search) {
            return searchDestinationDisplayName();
        }
        return "no destinations";
    }

    /** True when traffic export has at least one destination sink enabled. */
    public static boolean isAnyTrafficExportEnabled() {
        ConfigState.State current = state;
        return current != null
                && isDataSourceEnabled(ConfigKeys.SRC_TRAFFIC)
                && current.trafficToolTypes() != null
                && !current.trafficToolTypes().isEmpty()
                && (isSearchTrafficEnabled() || isAnyFileExportEnabled());
    }

    /** Returns whether the exporter source is enabled with at least one sub-option selected. */
    public static boolean isAnyExporterExportEnabled() {
        ConfigState.State current = state;
        return current != null
                && isDataSourceEnabled(ConfigKeys.SRC_EXPORTER)
                && current.exporterSubOptions() != null
                && !current.exporterSubOptions().isEmpty()
                && (isSearchExportEnabled() || isAnyFileExportEnabled());
    }

    /** Returns whether the named data source is currently enabled after edition normalization. */
    public static boolean isDataSourceEnabled(String source) {
        if (source == null || source.isBlank()) {
            return false;
        }
        String normalizedSource = source.trim().toLowerCase(Locale.ROOT);
        if (!DataSourceCapabilityPolicy.isAvailableInEdition(normalizedSource, isCommunityEdition())) {
            return false;
        }
        ConfigState.State current = state;
        return current != null
                && current.dataSources() != null
                && current.dataSources().contains(normalizedSource);
    }

    /** Returns whether the given traffic tool type is currently enabled after edition normalization. */
    public static boolean isTrafficToolTypeEnabled(String toolType) {
        if (toolType == null || toolType.isBlank()) {
            return false;
        }
        String normalizedToolType = toolType.trim().toLowerCase(Locale.ROOT);
        if (!TrafficToolCatalog.isAvailableInEdition(normalizedToolType, isCommunityEdition())) {
            return false;
        }
        ConfigState.State current = state;
        return current != null
                && current.trafficToolTypes() != null
                && current.trafficToolTypes().contains(normalizedToolType);
    }

    /** Returns whether the named exporter sub-option is currently enabled. */
    public static boolean isExporterSubOptionEnabled(String option) {
        if (option == null || option.isBlank() || !isDataSourceEnabled(ConfigKeys.SRC_EXPORTER)) {
            return false;
        }
        String normalizedOption = option.trim().toLowerCase(Locale.ROOT);
        ConfigState.State current = state;
        return current != null
                && current.exporterSubOptions() != null
                && current.exporterSubOptions().contains(normalizedOption);
    }

    /** Returns whether any exporter log level is currently enabled. */
    public static boolean isAnyExporterLogLevelEnabled() {
        return isExporterSubOptionEnabled(ConfigKeys.SRC_EXPORTER_TRACE)
                || isExporterSubOptionEnabled(ConfigKeys.SRC_EXPORTER_DEBUG)
                || isExporterSubOptionEnabled(ConfigKeys.SRC_EXPORTER_INFO)
                || isExporterSubOptionEnabled(ConfigKeys.SRC_EXPORTER_WARN)
                || isExporterSubOptionEnabled(ConfigKeys.SRC_EXPORTER_ERROR);
    }

    /** Returns whether the given exporter log level is enabled. */
    public static boolean isExporterLogLevelEnabled(String level) {
        if (level == null || level.isBlank()) {
            return false;
        }
        return isExporterSubOptionEnabled(level);
    }

    /** Returns whether exporter stats snapshots are enabled. */
    public static boolean isExporterStatsEnabled() {
        return isExporterSubOptionEnabled(ConfigKeys.SRC_EXPORTER_STATS);
    }

    /** Returns whether exporter config snapshots are enabled. */
    public static boolean isExporterConfigEnabled() {
        return isExporterSubOptionEnabled(ConfigKeys.SRC_EXPORTER_CONFIG);
    }

    /** Returns the configured exporter stats interval in seconds. */
    public static int exporterStatsIntervalSeconds() {
        ConfigState.State current = state;
        return current == null
                ? ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS
                : ConfigState.normalizeExporterStatsIntervalSeconds(current.exporterStatsIntervalSeconds());
    }

    /**
     * Resolves and stores the index names that should remain stable for the active export run.
     *
     * <p>Call this exactly once during Start after the latest UI state has been pushed into runtime
     * config. When validation fails, the previous run snapshot remains unchanged.</p>
     */
    public static IndexNaming.ResolutionResult prepareIndexNamesForCurrentRun() {
        ConfigState.State current = normalize(state);
        IndexNaming.ResolutionResult resolution = IndexNaming.resolveAllConfiguredNames(current, Instant.now());
        if (resolution.valid()) {
            resolvedIndexNamesForCurrentRun = resolution.namesByKey();
            resolvedIndexNamesAt = resolution.resolvedAt();
        }
        return resolution;
    }

    /** Returns the effective concrete index name for the provided logical key. */
    public static String indexNameForKey(String indexKey) {
        String normalizedKey = indexKey == null ? "exporter" : indexKey.trim().toLowerCase(Locale.ROOT);
        Map<String, String> resolvedForRun = resolvedIndexNamesForCurrentRun;
        if ((exportRunning || exportStarting || exportStopping)
                && resolvedForRun.containsKey(normalizedKey)) {
            return resolvedForRun.get(normalizedKey);
        }
        return IndexNaming.resolveConfiguredIndexName(state, normalizedKey, Instant.now());
    }

    /** Returns all effective concrete index names for the current state or run snapshot. */
    public static Map<String, String> allIndexNames() {
        Map<String, String> resolvedForRun = resolvedIndexNamesForCurrentRun;
        if ((exportRunning || exportStarting || exportStopping) && !resolvedForRun.isEmpty()) {
            return resolvedForRun;
        }
        return IndexNaming.resolveAllConfiguredNames(state, Instant.now()).namesByKey();
    }

    /** Returns the instant used when the current run's index names were resolved. */
    public static Instant resolvedIndexNamesAt() {
        return resolvedIndexNamesAt;
    }

    /** Current selected database URL for runtime exports; blank when database export is disabled. */
    public static String openSearchUrl() {
        return searchBaseUrl();
    }

    /** Current selected database URL for runtime exports; blank when database export is disabled. */
    public static String searchBaseUrl() {
        if (!isSearchExportEnabled()) {
            return "";
        }
        ConfigState.State current = state;
        return current == null || current.sinks() == null ? "" : safe(current.sinks().selectedSearchUrl());
    }

    /**
     * Returns {@code true} when selected database export is enabled and resolved to a non-blank base URL.
     */
    public static boolean isOpenSearchActive() {
        return isSearchActive();
    }

    /**
     * Returns whether selected database writes should be attempted now.
     *
     * @return {@code true} when a configured database destination has a non-blank URL
     */
    public static boolean isSearchActive() {
        String baseUrl = searchBaseUrl();
        return baseUrl != null && !baseUrl.isBlank();
    }

    /** Returns the currently selected database destination. */
    public static ConfigState.SearchDestination searchDestinationKind() {
        ConfigState.State current = state;
        return current == null || current.sinks() == null
                ? ConfigState.SearchDestination.OPEN_SEARCH
                : current.sinks().searchDestinationKind();
    }

    /**
     * Returns the configured deployment type for the selected database destination.
     *
     * @return normalized deployment type, or {@link ConfigState#DEPLOYMENT_AUTO} for generic
     *         OpenSearch and unavailable state
     */
    public static String searchDeploymentType() {
        ConfigState.State current = state;
        if (current == null || current.sinks() == null) {
            return ConfigState.DEPLOYMENT_AUTO;
        }
        ConfigState.Sinks sinks = current.sinks();
        return switch (sinks.searchDestinationKind()) {
            case OPEN_SEARCH -> ConfigState.DEPLOYMENT_AUTO;
            case OPEN_SEARCH_AMAZON -> sinks.openSearchAmazonOptions().deploymentType();
            case ELASTICSEARCH -> sinks.elasticSearchOptions().deploymentType();
        };
    }

    /** Returns the operator-facing name of the selected database destination. */
    public static String searchDestinationDisplayName() {
        return searchDestinationKind().displayName();
    }

    /** Returns the log prefix for messages emitted by the selected database destination. */
    public static String searchDestinationLogPrefix() {
        return "[" + searchDestinationDisplayName() + "]";
    }

    /** Returns whether Start/export is currently implemented for the selected database destination. */
    public static boolean isSearchDestinationExportWired(ConfigState.SearchDestination destination) {
        ConfigState.SearchDestination normalized = destination == null
                ? ConfigState.SearchDestination.OPEN_SEARCH
                : destination;
        return normalized == ConfigState.SearchDestination.OPEN_SEARCH
                || normalized == ConfigState.SearchDestination.OPEN_SEARCH_AMAZON
                || normalized == ConfigState.SearchDestination.ELASTICSEARCH;
    }

    /** Optional OpenSearch username for basic auth (empty = no auth). */
    public static String openSearchUser() {
        ConfigState.State current = state;
        return current == null ? "" : credentialValue(current.sinks().openSearchUser());
    }

    /** Optional OpenSearch password for basic auth (empty = no auth). */
    public static String openSearchPassword() {
        ConfigState.State current = state;
        return current == null ? "" : credentialValue(current.sinks().openSearchPassword());
    }

    /** Current OpenSearch TLS mode. */
    public static String openSearchTlsMode() {
        ConfigState.State current = state;
        return current == null || current.sinks() == null
                ? ConfigState.OPEN_SEARCH_TLS_VERIFY
                : ConfigState.normalizeOpenSearchTlsMode(current.sinks().openSearchTlsMode());
    }

    /** Current selected database TLS mode. */
    public static String searchTlsMode() {
        ConfigState.State current = state;
        return current == null || current.sinks() == null
                ? ConfigState.OPEN_SEARCH_TLS_VERIFY
                : ConfigState.normalizeOpenSearchTlsMode(current.sinks().selectedSearchTlsMode());
    }

    /** Returns the persisted UI preferences currently attached to runtime config. */
    public static ConfigState.UiPreferences uiPreferences() {
        ConfigState.State current = state;
        return current == null || current.uiPreferences() == null
                ? ConfigState.defaultUiPreferences()
                : current.uiPreferences();
    }

    /** Returns the configured StatsPanel chart style in the range 1-3. */
    public static int statsChartStyle() {
        return uiPreferences().statsChartStyle();
    }

    /** Returns the configured LogPanel preferences. */
    public static ConfigState.LogPanelPreferences logPanelPreferences() {
        return uiPreferences().logPanel();
    }

    /** Updates only the persisted StatsPanel chart style while preserving all other runtime config. */
    public static void updateStatsChartStyle(int chartStyle) {
        updateUiPreferences(new ConfigState.UiPreferences(
                chartStyle,
                logPanelPreferences()));
    }

    /** Updates only the persisted LogPanel preferences while preserving all other runtime config. */
    public static void updateLogPanelPreferences(ConfigState.LogPanelPreferences logPanelPreferences) {
        updateUiPreferences(new ConfigState.UiPreferences(
                statsChartStyle(),
                logPanelPreferences));
    }

    private static void updateUiPreferences(ConfigState.UiPreferences uiPreferences) {
        ConfigState.State current = normalize(state);
        updateState(new ConfigState.State(
                current.dataSources(),
                current.scopeType(),
                current.customEntries(),
                current.sinks(),
                current.settingsSub(),
                current.trafficToolTypes(),
                current.findingsSeverities(),
                current.exporterSubOptions(),
                current.exporterStatsIntervalSeconds(),
                current.indexNameBaseTemplate(),
                current.enabledExportFieldsByIndex(),
                uiPreferences));
    }

    private static ConfigState.State normalize(ConfigState.State incoming) {
        if (incoming == null) {
            return defaultState();
        }

        List<String> sources = incoming.dataSources() == null
                ? List.of()
                : List.copyOf(incoming.dataSources());
        List<String> normalizedSources = normalizeSourcesForEdition(sources);
        List<ConfigState.ScopeEntry> custom = incoming.customEntries() == null
                ? List.of()
                : List.copyOf(incoming.customEntries());

        ConfigState.Sinks sinks = incoming.sinks();
        ConfigState.Sinks normalizedSinks = sinks == null
                ? new ConfigState.Sinks(false, "", false, false,
                        true, ConfigState.DEFAULT_FILE_TOTAL_CAP_GB,
                        true, ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT,
                        false, "", "", "", ConfigState.OPEN_SEARCH_TLS_VERIFY)
                : new ConfigState.Sinks(
                        sinks.filesEnabled(),
                        safe(sinks.filesPath()),
                        sinks.fileJsonlEnabled(),
                        sinks.fileBulkNdjsonEnabled(),
                        sinks.fileTotalCapEnabled(),
                        sinks.fileTotalCapGb(),
                        sinks.fileDiskUsagePercentEnabled(),
                        sinks.fileDiskUsagePercent(),
                        sinks.databaseEnabled(),
                        safe(sinks.openSearchUrl()),
                        credentialValue(sinks.openSearchUser()),
                        credentialValue(sinks.openSearchPassword()),
                        sinks.openSearchTlsMode(),
                        sinks.openSearchOptions(),
                        sinks.searchDestination(),
                        safe(sinks.openSearchAmazonUrl()),
                        sinks.openSearchAmazonOptions(),
                        safe(sinks.elasticSearchUrl()),
                        sinks.elasticSearchOptions()
                );

        String scopeType = ConfigState.normalizeScopeType(incoming.scopeType());

        List<String> settingsSub = incoming.settingsSub() != null && !incoming.settingsSub().isEmpty()
                ? ConfigState.normalizeSettingsSub(incoming.settingsSub())
                : ConfigState.DEFAULT_SETTINGS_SUB;
        List<String> trafficToolTypes = incoming.trafficToolTypes() != null
                ? ConfigState.normalizeTrafficToolTypes(incoming.trafficToolTypes())
                : ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES;
        List<String> normalizedTrafficToolTypes = normalizeTrafficToolTypesForEdition(trafficToolTypes);
        List<String> findingsSeverities = incoming.findingsSeverities() != null && !incoming.findingsSeverities().isEmpty()
                ? ConfigState.normalizeFindingsSeverities(incoming.findingsSeverities())
                : ConfigState.DEFAULT_FINDINGS_SEVERITIES;
        List<String> exporterSubOptions = incoming.exporterSubOptions() != null && !incoming.exporterSubOptions().isEmpty()
                ? ConfigState.normalizeExporterSubOptions(incoming.exporterSubOptions())
                : ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS;
        int exporterStatsIntervalSeconds = ConfigState.normalizeExporterStatsIntervalSeconds(
                incoming.exporterStatsIntervalSeconds());

        logCommunityNormalizationIfNeeded(sources, normalizedSources, trafficToolTypes, normalizedTrafficToolTypes);

        Map<String, java.util.Set<String>> enabledFields = incoming.enabledExportFieldsByIndex();
        return new ConfigState.State(normalizedSources, scopeType, custom, normalizedSinks,
                settingsSub, normalizedTrafficToolTypes, findingsSeverities,
                exporterSubOptions, exporterStatsIntervalSeconds,
                incoming.indexNameBaseTemplate(), enabledFields,
                incoming.uiPreferences());
    }

    private static List<String> normalizeSourcesForEdition(List<String> sources) {
        if (!isCommunityEdition() || sources == null || sources.isEmpty()) {
            return sources == null ? List.of() : sources;
        }
        return sources.stream()
                .map(source -> source == null ? "" : source.trim().toLowerCase(Locale.ROOT))
                .filter(source -> !source.isBlank())
                .filter(source -> DataSourceCapabilityPolicy.isAvailableInEdition(source, true))
                .toList();
    }

    private static List<String> normalizeTrafficToolTypesForEdition(List<String> trafficToolTypes) {
        if (!isCommunityEdition() || trafficToolTypes == null || trafficToolTypes.isEmpty()) {
            return trafficToolTypes == null ? List.of() : trafficToolTypes;
        }
        return trafficToolTypes.stream()
                .map(toolType -> toolType == null ? "" : toolType.trim().toLowerCase(Locale.ROOT))
                .filter(toolType -> !toolType.isBlank())
                .filter(toolType -> TrafficToolCatalog.isAvailableInEdition(toolType, true))
                .toList();
    }

    private static String safe(String value) {
        return value == null ? "" : value.trim();
    }

    private static String credentialValue(String value) {
        return value == null ? "" : value;
    }

    private static ConfigState.State defaultState() {
        return new ConfigState.State(
                List.of(ConfigKeys.SRC_EXPORTER),
                ConfigKeys.SCOPE_ALL,
                List.of(),
                new ConfigState.Sinks(false, "", false, false,
                        true, ConfigState.DEFAULT_FILE_TOTAL_CAP_GB,
                        true, ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT,
                        false, "", "", "", ConfigState.OPEN_SEARCH_TLS_VERIFY),
                ConfigState.DEFAULT_SETTINGS_SUB,
                normalizeTrafficToolTypesForEdition(ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES),
                ConfigState.DEFAULT_FINDINGS_SEVERITIES,
                ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                ConfigState.DEFAULT_INDEX_NAME_BASE_TEMPLATE,
                null,  // all export fields enabled
                ConfigState.defaultUiPreferences()
        );
    }

    private static void logCommunityNormalizationIfNeeded(
            List<String> originalSources,
            List<String> normalizedSources,
            List<String> originalTrafficToolTypes,
            List<String> normalizedTrafficToolTypes) {
        if (!isCommunityEdition()) {
            return;
        }
        Set<String> removedSources = new LinkedHashSet<>(originalSources != null ? originalSources : List.of());
        removedSources.removeAll(normalizedSources != null ? normalizedSources : List.of());
        Set<String> removedTrafficToolTypes = new LinkedHashSet<>(originalTrafficToolTypes != null ? originalTrafficToolTypes : List.of());
        removedTrafficToolTypes.removeAll(normalizedTrafficToolTypes != null ? normalizedTrafficToolTypes : List.of());
        if (removedSources.isEmpty() && removedTrafficToolTypes.isEmpty()) {
            return;
        }
        StringBuilder msg = new StringBuilder("[Community] Stripped unsupported selections from runtime config:");
        if (!removedSources.isEmpty()) {
            msg.append(" sources=").append(removedSources);
        }
        if (!removedTrafficToolTypes.isEmpty()) {
            msg.append(" traffic=").append(removedTrafficToolTypes);
        }
        Logger.logDebug(msg.toString());
    }

    private static ConfigState.State applyCurrentRunDestinationSuppression(ConfigState.State candidate) {
        if (candidate == null) {
            return candidate;
        }
        ConfigState.State suppressed = candidate;
        if (fileExportDisabledForCurrentRun) {
            ConfigState.Sinks sinks = suppressed.sinks();
            if (sinks != null && sinks.filesEnabled()) {
                suppressed = withFilesEnabled(suppressed, false);
            }
        }
        if (databaseDisabledForCurrentRun) {
            ConfigState.Sinks sinks = suppressed.sinks();
            if (sinks != null && sinks.databaseEnabled()) {
                suppressed = withDatabaseEnabled(suppressed, false);
            }
        }
        return suppressed;
    }

    private static void refreshTrafficExportGate() {
        trafficExportGate = buildTrafficExportGate(state, isExportReady());
        notifyTrafficGateListeners();
    }

    private static void notifyTrafficGateListeners() {
        for (Runnable listener : trafficGateListeners) {
            listener.run();
        }
    }

    private static TrafficExportGate buildTrafficExportGate(ConfigState.State current, boolean ready) {
        if (current == null || current.trafficToolTypes() == null) {
            return new TrafficExportGate(ready, false, 0);
        }
        return new TrafficExportGate(
                ready,
                isTrafficExportEnabledForState(current),
                trafficToolTypeMask(current.trafficToolTypes()));
    }

    private static int trafficToolTypeMask(List<String> trafficToolTypes) {
        if (trafficToolTypes == null || trafficToolTypes.isEmpty()) {
            return 0;
        }
        int mask = 0;
        for (String toolType : trafficToolTypes) {
            mask |= trafficToolTypeMask(toolType);
        }
        return mask;
    }

    private static int trafficToolTypeMask(String normalizedToolType) {
        if (normalizedToolType == null) {
            return 0;
        }
        return TrafficToolCatalog.runtimeMask(normalizedToolType);
    }

    private static boolean isTrafficExportEnabledForState(ConfigState.State current) {
        return current != null
                && current.dataSources() != null
                && current.dataSources().contains(ConfigKeys.SRC_TRAFFIC)
                && current.trafficToolTypes() != null
                && !current.trafficToolTypes().isEmpty()
                && (isSearchTrafficEnabledForState(current) || isAnyFileExportEnabledForState(current));
    }

    private static boolean isSearchTrafficEnabledForState(ConfigState.State current) {
        return current != null
                && current.dataSources() != null
                && current.dataSources().contains(ConfigKeys.SRC_TRAFFIC)
                && current.trafficToolTypes() != null
                && !current.trafficToolTypes().isEmpty()
                && isSearchExportEnabledForState(current);
    }

    private static boolean isSearchExportEnabledForState(ConfigState.State current) {
        return current != null
                && current.sinks() != null
                && current.sinks().databaseEnabled()
                && !safe(current.sinks().selectedSearchUrl()).isBlank();
    }

    private static boolean isAnyFileExportEnabledForState(ConfigState.State current) {
        if (current == null || current.sinks() == null) {
            return false;
        }
        ConfigState.Sinks sinks = current.sinks();
        return sinks.filesEnabled()
                && !safe(sinks.filesPath()).isBlank()
                && (sinks.fileJsonlEnabled() || sinks.fileBulkNdjsonEnabled());
    }

    private static ConfigState.State withDatabaseEnabled(ConfigState.State current, boolean enabled) {
        ConfigState.Sinks sinks = current.sinks();
        if (sinks == null) {
            return current;
        }
        return new ConfigState.State(
                current.dataSources(),
                current.scopeType(),
                current.customEntries(),
                new ConfigState.Sinks(
                        sinks.filesEnabled(),
                        sinks.filesPath(),
                        sinks.fileJsonlEnabled(),
                        sinks.fileBulkNdjsonEnabled(),
                        sinks.fileTotalCapEnabled(),
                        sinks.fileTotalCapGb(),
                        sinks.fileDiskUsagePercentEnabled(),
                        sinks.fileDiskUsagePercent(),
                        enabled,
                        sinks.openSearchUrl(),
                        sinks.openSearchUser(),
                        sinks.openSearchPassword(),
                        sinks.openSearchTlsMode(),
                        sinks.openSearchOptions(),
                        sinks.searchDestination(),
                        sinks.openSearchAmazonUrl(),
                        sinks.openSearchAmazonOptions(),
                        sinks.elasticSearchUrl(),
                        sinks.elasticSearchOptions()),
                current.settingsSub(),
                current.trafficToolTypes(),
                current.findingsSeverities(),
                current.exporterSubOptions(),
                current.exporterStatsIntervalSeconds(),
                current.indexNameBaseTemplate(),
                current.enabledExportFieldsByIndex(),
                current.uiPreferences());
    }

    private static ConfigState.State withFilesEnabled(ConfigState.State current, boolean enabled) {
        ConfigState.Sinks sinks = current.sinks();
        if (sinks == null) {
            return current;
        }
        return new ConfigState.State(
                current.dataSources(),
                current.scopeType(),
                current.customEntries(),
                new ConfigState.Sinks(
                        enabled,
                        sinks.filesPath(),
                        sinks.fileJsonlEnabled(),
                        sinks.fileBulkNdjsonEnabled(),
                        sinks.fileTotalCapEnabled(),
                        sinks.fileTotalCapGb(),
                        sinks.fileDiskUsagePercentEnabled(),
                        sinks.fileDiskUsagePercent(),
                        sinks.databaseEnabled(),
                        sinks.openSearchUrl(),
                        sinks.openSearchUser(),
                        sinks.openSearchPassword(),
                        sinks.openSearchTlsMode(),
                        sinks.openSearchOptions(),
                        sinks.searchDestination(),
                        sinks.openSearchAmazonUrl(),
                        sinks.openSearchAmazonOptions(),
                        sinks.elasticSearchUrl(),
                        sinks.elasticSearchOptions()),
                current.settingsSub(),
                current.trafficToolTypes(),
                current.findingsSeverities(),
                current.exporterSubOptions(),
                current.exporterStatsIntervalSeconds(),
                current.indexNameBaseTemplate(),
                current.enabledExportFieldsByIndex(),
                current.uiPreferences());
    }

    private static void clearResolvedIndexNamesForCurrentRun() {
        resolvedIndexNamesForCurrentRun = Map.of();
        resolvedIndexNamesAt = Instant.EPOCH;
    }

    private static void notifyListeners(ConfigState.State currentState) {
        for (StateListener listener : listeners) {
            listener.onStateChanged(currentState);
        }
    }

    /**
     * Returns the dotted field paths and required container keys allowed for the given index.
     * Used for document filtering (which fields to include in pushed documents). When no
     * field selection is saved, returns required + all toggleable fields.
     */
    public static java.util.Set<String> getAllowedExportKeys(String indexShortName) {
        ConfigState.State current = state;
        java.util.Set<String> enabled = current != null && current.enabledExportFieldsByIndex() != null
                ? current.enabledExportFieldsByIndex().get(indexShortName)
                : null;
        return ExportFieldRegistry.getAllowedKeys(indexShortName, enabled);
    }

    /** Returns whether any runtime file export format is enabled and a root path is set. */
    public static boolean isAnyFileExportEnabled() {
        ConfigState.State current = state;
        if (current == null || current.sinks() == null) {
            return false;
        }
        ConfigState.Sinks sinks = current.sinks();
        return sinks.filesEnabled()
                && !safe(sinks.filesPath()).isBlank()
                && (sinks.fileJsonlEnabled() || sinks.fileBulkNdjsonEnabled());
    }

    /** Returns whether document-only JSONL export is enabled. */
    public static boolean isFileJsonlEnabled() {
        ConfigState.State current = state;
        return current != null && current.sinks() != null
                && current.sinks().filesEnabled()
                && current.sinks().fileJsonlEnabled()
                && !safe(current.sinks().filesPath()).isBlank();
    }

    /** Returns whether bulk-compatible NDJSON export is enabled. */
    public static boolean isFileBulkNdjsonEnabled() {
        ConfigState.State current = state;
        return current != null && current.sinks() != null
                && current.sinks().filesEnabled()
                && current.sinks().fileBulkNdjsonEnabled()
                && !safe(current.sinks().filesPath()).isBlank();
    }

    /** Returns the configured file export root, or blank when unset. */
    public static String fileExportRoot() {
        ConfigState.State current = state;
        return current == null || current.sinks() == null ? "" : safe(current.sinks().filesPath());
    }

    /** True when the total exporter-file cap is enabled. */
    public static boolean isFileTotalCapEnabled() {
        ConfigState.State current = state;
        return current != null && current.sinks() != null && current.sinks().fileTotalCapEnabled();
    }

    /** Configured total cap across exporter files under the selected root. */
    public static long fileTotalCapBytes() {
        ConfigState.State current = state;
        return current == null || current.sinks() == null
                ? ConfigState.gbToBytes(ConfigState.DEFAULT_FILE_TOTAL_CAP_GB)
                : current.sinks().fileTotalCapBytes();
    }

    /** True when the optional destination-volume used-percent threshold is enabled. */
    public static boolean isFileDiskUsagePercentEnabled() {
        ConfigState.State current = state;
        return current != null && current.sinks() != null && current.sinks().fileDiskUsagePercentEnabled();
    }

    /** Configured destination-volume used-percent threshold for file export. */
    public static int fileDiskUsagePercent() {
        ConfigState.State current = state;
        return current == null || current.sinks() == null
                ? ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT
                : current.sinks().fileDiskUsagePercent();
    }
}
