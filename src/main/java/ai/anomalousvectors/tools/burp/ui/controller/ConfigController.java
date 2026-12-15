package ai.anomalousvectors.tools.burp.ui.controller;

import java.nio.file.Path;
import java.util.Objects;
import java.util.EnumMap;
import java.util.Optional;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.function.Consumer;
import java.util.function.LongConsumer;

import javax.swing.SwingUtilities;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.DiskSpaceGuard;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.WholeFileSave;
import ai.anomalousvectors.tools.burp.utils.config.ConfigImportPolicy;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigParseResult;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;
import ai.anomalousvectors.tools.burp.utils.search.SearchTlsSupport;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnectionStatus;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnectionSettings;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnectionTester;

/**
 * Coordinates owned background operations for the Config UI.
 *
 * <p>Configuration, certificate, and connection work runs on a controller-owned daemon executor.
 * Imports and Test Connection use latest-request-wins cancellation and generation fencing.
 * Connection-setting changes also fence pending test results. Certificate imports are fenced
 * independently per destination; only the selected destination may publish their status. Export
 * operations may finish independently, but only the newest control operation may update control status.
 * Start fences pending imports and probes; no destination-changing operation is accepted until
 * shutdown completes. {@link #close()} unregisters its lifecycle observer, cancels owned work and
 * prevents later UI or log callbacks.</p>
 */
public final class ConfigController implements AutoCloseable {

    /** UI callback surface implemented by ConfigPanel. */
    public interface Ui {
        /** Displays file-destination status on the EDT. */
        void onFileStatus(String message);

        /** Displays database-destination status on the EDT. */
        void onDatabaseStatus(String message);

        /** Displays import/export/control status on the EDT. */
        void onControlStatus(String message);

        /**
         * Opens a nonblocking chooser for a multi-certificate pin import on the EDT.
         *
         * <p>Caller must invoke on the EDT. Implementations must not wait for user input.</p>
         *
         * @param destination destination whose trust is being configured
         * @param candidates fully parsed certificates and worker-prepared identification text
         * @param selected EDT callback receiving the selected pin, or {@code null} on Cancel
         * @return EDT action that dismisses the chooser without selecting a certificate
         */
        default Runnable choosePinnedCertificate(ConfigState.SearchDestination destination,
                List<SearchTlsSupport.CertificateCandidate> candidates,
                Consumer<SecureCredentialStore.PinnedTlsCertificate> selected) {
            selected.accept(null);
            return () -> { };
        }

        /**
         * Applies the newest successfully imported state on the EDT.
         *
         * @param state imported configuration
         */
        default void onImportResult(ConfigState.State state) {
            // Most test and alternate UI implementations do not consume imported state.
        }
    }

    @FunctionalInterface
    interface ConfigImporter {
        /**
         * Reads and parses one file on an import worker.
         *
         * @param path selected configuration file
         * @return parsed state and non-fatal warnings
         * @throws Exception when reading or parsing fails
         */
        ConfigParseResult importConfig(Path path) throws Exception;
    }

    @FunctionalInterface
    interface ConfigExporter {
        /**
         * Writes one complete configuration file on an export worker.
         *
         * @param path normalized output path
         * @param json serialized configuration
         * @param replacement confirmed overwrite policy
         * @throws Exception when the transactional save fails
         */
        void exportConfig(Path path, String json, WholeFileSave.Replacement replacement) throws Exception;
    }

    /** Worker-side target inspection, separate from EDT consent and transactional writing. */
    @FunctionalInterface
    interface ExportTargetInspector {
        /**
         * Reads target metadata without changing the target.
         *
         * @param path normalized output path
         * @return advisory classification for UI consent
         * @throws Exception when metadata cannot be inspected
         */
        WholeFileSave.TargetKind inspect(Path path) throws Exception;
    }

    @FunctionalInterface
    interface ConnectionProbe {
        /**
         * Probes a destination on a connection-test worker.
         *
         * @param settings connection settings captured before worker submission
         * @return connection, authentication, and trust result
         * @throws Exception when the probe cannot produce a result
         */
        SearchConnectionStatus test(SearchConnectionSettings settings) throws Exception;
    }

    @FunctionalInterface
    interface CertificateImporter {
        /**
         * Reads certificate material on a worker without changing the session's current pin.
         *
         * @param path user-selected certificate file
         * @return immutable, nonempty parsed candidates and their source metadata
         * @throws Exception when reading or certificate validation fails
         */
        List<SearchTlsSupport.CertificateCandidate> importCertificate(Path path) throws Exception;
    }

    private static final int WORKER_COUNT = 3;

    private final Ui ui;
    private final ExecutorService executor;
    private final ConfigImporter importer;
    private final ConfigExporter exporter;
    private final ExportTargetInspector exportTargetInspector;
    private final ConnectionProbe connectionProbe;
    private final CertificateImporter certificateImporter;
    private final EnumMap<ConfigState.SearchDestination, Long> certificateGenerations =
            new EnumMap<>(ConfigState.SearchDestination.class);
    private final EnumMap<ConfigState.SearchDestination, Future<?>> activeCertificates =
            new EnumMap<>(ConfigState.SearchDestination.class);
    private final EnumMap<ConfigState.SearchDestination, Runnable> activeCertificateSelections =
            new EnumMap<>(ConfigState.SearchDestination.class);
    private final Object lifecycleLock = new Object();
    private long connectionGeneration;
    private long controlGeneration;
    private boolean closed;
    private boolean hasDatabaseStatus;
    private ConfigState.SearchDestination selectedConnectionDestination;
    private Future<?> activeConnection;
    private Future<?> activeImport;
    private final Runnable destinationLifecycleListener = this::destinationLifecycleChanged;
    private boolean destinationsLocked;
    private boolean destinationLifecycleRegistered;

    /**
     * Creates a controller with an owned daemon executor and production I/O operations.
     *
     * @param ui destination for EDT callbacks
     */
    public ConfigController(Ui ui) {
        this(
                ui,
                newExecutor(),
                path -> ConfigJsonMapper.parse(ConfigImportPolicy.readUtf8(path)),
                WholeFileSave::writeUtf8,
                SearchConnectionTester::safeTestConnection);
    }

    ConfigController(
            Ui ui,
            ExecutorService executor,
            ConfigImporter importer,
            ConfigExporter exporter,
            ConnectionProbe connectionProbe) {
        this(ui, executor, importer, exporter, connectionProbe, SearchTlsSupport::importPinnedCertificates);
    }

    ConfigController(Ui ui, ExecutorService executor, ConfigImporter importer,
            ConfigExporter exporter, ConnectionProbe connectionProbe, CertificateImporter certificateImporter) {
        this(ui, executor, importer, exporter, connectionProbe, certificateImporter, WholeFileSave::inspectTarget);
    }

    ConfigController(Ui ui, ExecutorService executor, ConfigImporter importer,
            ConfigExporter exporter, ConnectionProbe connectionProbe, CertificateImporter certificateImporter,
            ExportTargetInspector exportTargetInspector) {
        this.ui = Objects.requireNonNull(ui, "ui");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.importer = Objects.requireNonNull(importer, "importer");
        this.exporter = Objects.requireNonNull(exporter, "exporter");
        this.exportTargetInspector = Objects.requireNonNull(exportTargetInspector, "exportTargetInspector");
        this.connectionProbe = Objects.requireNonNull(connectionProbe, "connectionProbe");
        this.certificateImporter = Objects.requireNonNull(certificateImporter, "certificateImporter");
    }

    /** Requires lifecycleLock; idle controllers need not retain their UI through a static observer. */
    private void observeDestinationLifecycle() {
        if (!destinationLifecycleRegistered) {
            destinationsLocked = RuntimeConfig.areDestinationsLocked();
            RuntimeConfig.registerTrafficGateListener(destinationLifecycleListener);
            destinationLifecycleRegistered = true;
        }
    }

    /** Fences pre-Start work even if its I/O completes after a subsequent Stop. */
    private void destinationLifecycleChanged() {
        synchronized (lifecycleLock) {
            boolean locked = RuntimeConfig.areDestinationsLocked();
            if (!closed && locked && !destinationsLocked) {
                cancelCertificateImports();
                invalidateConnection();
                controlGeneration++;
                if (activeImport != null) {
                    activeImport.cancel(true);
                    activeImport = null;
                }
            }
            destinationsLocked = locked;
        }
    }

    /**
     * Parses a destination's certificate file off the EDT and requests explicit bundle selection.
     *
     * <p>Only the newest import for that destination may save session material. Status is published
     * only for the selected destination; applying a new pin invalidates tests of its previous trust.
     * Safe to call from any thread; accepted results and modeless bundle selection run on the EDT.
     * A single certificate imports directly. Cancel and failure preserve the existing pin; failures
     * are logged without replacing a newer test result. Closing the controller dismisses pending
     * choosers and fences completion even when file I/O ignores interruption. Submissions after close
     * or while destinations are locked are ignored.</p>
     *
     * @param destination destination whose pin is replaced; must not be {@code null}
     * @param path certificate file selected by the user
     * @throws NullPointerException when either argument is {@code null}
     */
    public void importPinnedCertificateAsync(ConfigState.SearchDestination destination, Path path) {
        Objects.requireNonNull(destination, "destination");
        Objects.requireNonNull(path, "path");
        synchronized (lifecycleLock) {
            if (closed || RuntimeConfig.areDestinationsLocked()) {
                return;
            }
            observeDestinationLifecycle();
            if (RuntimeConfig.areDestinationsLocked()) return;
            long generation = nextCertificateGeneration(destination);
            dismissCertificateSelection(destination);
            long statusGeneration = connectionGeneration;
            Future<?> previous = activeCertificates.remove(destination);
            if (previous != null) {
                previous.cancel(true);
            }
            activeCertificates.put(destination,
                    executor.submit(() -> runCertificateImport(destination, path, generation, statusGeneration)));
        }
    }

    private void runCertificateImport(
            ConfigState.SearchDestination destination, Path path, long generation, long statusGeneration) {
        try {
            List<SearchTlsSupport.CertificateCandidate> candidates =
                    List.copyOf(certificateImporter.importCertificate(path));
            if (candidates.isEmpty()) throw new IllegalArgumentException("Certificate file contains no certificate.");
            if (candidates.size() == 1) {
                postCertificateResult(destination, generation,
                        () -> publishCertificate(destination, candidates.getFirst().pin()));
            } else {
                SwingUtilities.invokeLater(() -> beginCertificateSelection(destination, generation, candidates));
            }
        } catch (Exception e) {
            String detail = userFacingMessage(e);
            postCertificateResult(destination, generation, () -> {
                Logger.logErrorPanelOnly("[ConfigPanel] " + destination.displayName()
                        + " pinned TLS certificate import failed for " + DiagnosticText.value(path.toString()) + ": " + detail);
                if (isSelectedConnectionDestination(destination) && statusGeneration == connectionGeneration) {
                    hasDatabaseStatus = true;
                    ui.onDatabaseStatus("Pinned TLS certificate import failed\nDetails: " + detail);
                }
            });
        }
    }

    /** Never holds the lifecycle lock while asking the UI to open its chooser. */
    private void beginCertificateSelection(ConfigState.SearchDestination destination, long generation,
            List<SearchTlsSupport.CertificateCandidate> candidates) {
        synchronized (lifecycleLock) {
            if (!isCurrentCertificateImport(destination, generation)) return;
            activeCertificates.remove(destination);
        }
        Runnable dismissal = ui.choosePinnedCertificate(destination, candidates, selected ->
                postCertificateResult(destination, generation, () -> {
                    if (!activeCertificateSelections.containsKey(destination)) return;
                    dismissCertificateSelection(destination);
                    if (selected == null) {
                        Logger.logDebug("[ConfigPanel] " + destination.displayName()
                                + " pinned TLS certificate selection canceled.");
                    } else if (candidates.stream().anyMatch(candidate -> candidate.pin() == selected)) {
                        publishCertificate(destination, selected);
                    }
                }));
        synchronized (lifecycleLock) {
            if (isCurrentCertificateImport(destination, generation)) {
                activeCertificateSelections.put(destination, Objects.requireNonNull(dismissal, "dismissal"));
            } else {
                dismissal.run();
            }
        }
    }

    /** Requires the lifecycle lock and a current import generation. */
    private void publishCertificate(ConfigState.SearchDestination destination,
            SecureCredentialStore.PinnedTlsCertificate certificate) {
        boolean published = SecureCredentialStore.withSnapshot(() -> {
            if (RuntimeConfig.areDestinationsLocked()) return false;
            SecureCredentialStore.savePinnedTlsCertificate(destination.configKey(), certificate);
            return true;
        });
        if (!published) return;
        Logger.logInfoPanelOnly("[ConfigPanel] Imported " + destination.displayName()
                + " pinned TLS certificate: fingerprint=" + certificate.fingerprintSha256()
                + ", source=" + DiagnosticText.value(certificate.sourcePath()));
        if (isSelectedConnectionDestination(destination)) {
            invalidateConnection();
            hasDatabaseStatus = true;
            ui.onDatabaseStatus("Pinned TLS certificate imported\nTrust: " + certificate.fingerprintSha256()
                    + "\nSource: " + DiagnosticText.value(certificate.sourcePath()));
        }
    }

    private boolean isCurrentCertificateImport(ConfigState.SearchDestination destination, long generation) {
        return !closed && !RuntimeConfig.areDestinationsLocked()
                && certificateGenerations.getOrDefault(destination, 0L) == generation;
    }

    private void dismissCertificateSelection(ConfigState.SearchDestination destination) {
        Runnable dismissal = activeCertificateSelections.remove(destination);
        if (dismissal != null) runOnEdt(dismissal);
    }

    private void postCertificateResult(ConfigState.SearchDestination destination, long generation, Runnable result) {
        SwingUtilities.invokeLater(() -> {
            synchronized (lifecycleLock) {
                if (isCurrentCertificateImport(destination, generation)) {
                    activeCertificates.remove(destination);
                    result.run();
                }
            }
        });
    }

    /**
     * Cancels and fences certificate imports before another configuration replaces pin material.
     * Safe on any thread; cancellation never waits for file I/O.
     */
    public void cancelCertificateImports() {
        synchronized (lifecycleLock) {
            for (ConfigState.SearchDestination destination : ConfigState.SearchDestination.values()) {
                nextCertificateGeneration(destination);
                dismissCertificateSelection(destination);
            }
            activeCertificates.values().forEach(future -> future.cancel(true));
            activeCertificates.clear();
        }
    }

    private long nextCertificateGeneration(ConfigState.SearchDestination destination) {
        Long previous = certificateGenerations.get(destination);
        long next = previous == null ? 1L : previous.longValue() + 1L;
        certificateGenerations.put(destination, next);
        return next;
    }

    /**
     * Invalidates connection status after the selected destination's connection settings change.
     *
     * <p>Caller must invoke on the EDT before publishing changed settings. Pending tests are
     * cancelled without waiting and their late completions are fenced. An existing test/import
     * status becomes a retest hint; an untouched status area stays empty. Certificate imports
     * remain owned by their destination and may still save their selected pin.</p>
     *
     * @param destination currently selected database product; must not be {@code null}
     * @throws NullPointerException when {@code destination} is {@code null}
     */
    public void connectionSettingsChanged(ConfigState.SearchDestination destination) {
        Objects.requireNonNull(destination, "destination");
        synchronized (lifecycleLock) {
            if (closed) return;
            selectedConnectionDestination = destination;
            invalidateConnection();
            if (hasDatabaseStatus) {
                ui.onDatabaseStatus("Settings changed; test again.");
            }
        }
    }

    /** Requires lifecycleLock; never waits for a transport that ignores cancellation. */
    private void invalidateConnection() {
        connectionGeneration++;
        if (activeConnection != null) {
            activeConnection.cancel(true);
            activeConnection = null;
        }
    }

    private boolean isSelectedConnectionDestination(ConfigState.SearchDestination destination) {
        return selectedConnectionDestination == null || selectedConnectionDestination == destination;
    }

    private static ExecutorService newExecutor() {
        AtomicInteger sequence = new AtomicInteger();
        return Executors.newFixedThreadPool(WORKER_COUNT, runnable -> {
            Thread thread = new Thread(
                    runnable,
                    "burp-exporter-config-" + sequence.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        });
    }

    /**
     * Writes the provided config JSON transactionally on an owned background thread.
     *
     * <p>Every completed export may log its result. Only the newest import/export action may
     * update control status, and no callback is published after {@link #close()}.</p>
     *
     * @param out destination path after extension normalization and overwrite confirmation
     * @param json serialized configuration payload
     * @param replacement confirmed replacement policy
     */
    public void exportConfigAsync(Path out, String json, WholeFileSave.Replacement replacement) {
        Objects.requireNonNull(out, "out");
        Objects.requireNonNull(replacement, "replacement");
        submitExport(out, generation -> runExport(generation, out, json, replacement));
    }

    /**
     * Inspects a save target off the EDT, obtains EDT consent, then writes transactionally.
     *
     * <p>Safe to call from any thread. The confirmation callback runs only on the EDT and must
     * not perform filesystem I/O. Empty consent cancels the save. A newer control action or
     * {@link #close()} fences pending prompts and saves not yet confirmed. Confirmed saves retain
     * the independent completion policy of {@link #exportConfigAsync(Path, String,
     * WholeFileSave.Replacement)}. No worker waits for the dialog, and save-time checks still
     * enforce the returned replacement policy.</p>
     *
     * @param out destination path after filename normalization
     * @param json serialized configuration captured for this export
     * @param confirmation UI callback resolving consent from the advisory target classification
     * @throws NullPointerException when {@code out} or {@code confirmation} is {@code null}
     */
    public void exportConfigAsync(Path out, String json,
            Function<WholeFileSave.TargetKind, Optional<WholeFileSave.Replacement>> confirmation) {
        Objects.requireNonNull(out, "out");
        Objects.requireNonNull(confirmation, "confirmation");
        submitExport(out, generation -> inspectExportTarget(generation, out, json, confirmation));
    }

    /** Publishes one export request and submits its first phase under the existing lifecycle. */
    private void submitExport(Path out, LongConsumer worker) {
        synchronized (lifecycleLock) {
            if (closed) {
                return;
            }
            long generation = ++controlGeneration;
            postIfCurrentControl(generation, () -> ui.onControlStatus("Exporting configuration ..."));
            executor.execute(() -> worker.accept(generation));
        }
        Logger.logDebug("[Config] Export requested: " + DiagnosticText.value(out.toString()));
        Logger.logInfoPanelOnly("[Config] Exporting configuration to " + DiagnosticText.value(out.toString()) + ".");
    }

    private void inspectExportTarget(long generation, Path out, String json,
            Function<WholeFileSave.TargetKind, Optional<WholeFileSave.Replacement>> confirmation) {
        synchronized (lifecycleLock) {
            if (closed || generation != controlGeneration) return;
        }
        try {
            WholeFileSave.TargetKind kind = exportTargetInspector.inspect(out);
            postIfCurrentControl(generation, () -> confirmExport(generation, out, json, kind, confirmation));
        } catch (Exception e) {
            completeExport(generation, "Export failed: " + userFacingMessage(e), false);
        }
    }

    /** Dialogs can run a nested event loop; recheck ownership after consent before submission. */
    private void confirmExport(long generation, Path out, String json, WholeFileSave.TargetKind kind,
            Function<WholeFileSave.TargetKind, Optional<WholeFileSave.Replacement>> confirmation) {
        try {
            Optional<WholeFileSave.Replacement> replacement = confirmation.apply(kind);
            synchronized (lifecycleLock) {
                if (closed || generation != controlGeneration) return;
                if (replacement.isEmpty()) {
                    ui.onControlStatus("Export cancelled.");
                    return;
                }
                executor.execute(() -> runExport(generation, out, json, replacement.get()));
            }
        } catch (RuntimeException e) {
            completeExport(generation, "Export failed: " + userFacingMessage(e), false);
        }
    }

    private void runExport(
            long generation,
            Path out,
            String json,
            WholeFileSave.Replacement replacement) {
        String status;
        boolean success;
        try {
            exporter.exportConfig(out, json, replacement);
            status = "Exported configuration to: " + DiagnosticText.value(out.toString());
            success = true;
        } catch (Exception e) {
            status = "Export failed: " + userFacingMessage(e);
            success = false;
        }
        completeExport(generation, status, success);
    }

    private void completeExport(long generation, String status, boolean success) {
        postExportCompletion(generation, () -> {
            if (success) {
                Logger.logInfoPanelOnly("[Config] " + status);
            } else {
                Logger.logErrorPanelOnly("[Config] " + status);
            }
        }, () -> ui.onControlStatus(status));
    }

    /**
     * Reads and parses a configuration file on an owned background thread.
     *
     * <p>A newer import cancels and fences the prior import. Only the newest successful result may
     * apply state or publish status/log output. Start cancels pending imports; submissions while
     * destinations are locked are ignored.</p>
     *
     * @param in config file to load
     */
    public void importConfigAsync(Path in) {
        Objects.requireNonNull(in, "in");
        long generation;
        synchronized (lifecycleLock) {
            if (closed || RuntimeConfig.areDestinationsLocked()) {
                return;
            }
            observeDestinationLifecycle();
            if (RuntimeConfig.areDestinationsLocked()) return;
            generation = ++controlGeneration;
            if (activeImport != null) {
                activeImport.cancel(true);
            }
            postIfCurrentControl(generation, () -> ui.onControlStatus("Importing configuration ..."));
            activeImport = executor.submit(() -> runImport(generation, in));
        }
        Logger.logDebug("[Config] Import requested: " + DiagnosticText.value(in.toString()));
    }

    private void runImport(long generation, Path in) {
        try {
            Logger.logInfoPanelOnly("[Config] Importing configuration from " + DiagnosticText.value(in.toString()) + ".");
            ConfigParseResult result = importer.importConfig(in);
            postIfCurrentControl(generation, () -> publishImportResult(in, result));
        } catch (Exception e) {
            String status = formatImportFailureStatus(e);
            postIfCurrentControl(generation, () -> {
                ui.onControlStatus(status);
                Logger.logErrorPanelOnly("[Config] " + status);
            });
        }
    }

    private void publishImportResult(Path in, ConfigParseResult result) {
        if (RuntimeConfig.areDestinationsLocked()) return;
        ConfigState.State state = result.state();
        try {
            ui.onImportResult(state);
        } catch (RuntimeException e) {
            String failure = formatImportFailureStatus(e);
            ui.onControlStatus(failure);
            Logger.logErrorPanelOnly("[Config] " + failure);
            return;
        }
        String status = result.report().formatControlStatusSummary(in);
        ui.onControlStatus(status);
        for (String line : result.report().formatLogLines(20)) {
            Logger.logInfoPanelOnly(line);
        }
        if (result.report().isEmpty()) {
            Logger.logInfoPanelOnly("[Config] Imported configuration from " + DiagnosticText.value(in.toString()) + ".");
        }
    }

    /**
     * Tests connectivity to an OpenSearch cluster asynchronously.
     *
     * @param url base URL of the OpenSearch cluster
     */
    public void testConnectionAsync(String url) {
        testConnectionAsync(ConfigState.SearchDestination.OPEN_SEARCH, url);
    }

    /**
     * Tests connectivity to the selected database destination on an owned background thread.
     *
     * <p>A newer request cancels and fences the prior request. The probe has its own bounded
     * transport timeout; a transport that ignores interruption may finish, but its stale result is
     * discarded. Connection settings are captured before submission so a queued worker cannot
     * combine its original endpoint with later credentials or trust settings. Start cancels
     * pending tests; submissions while destinations are locked are ignored.</p>
     *
     * @param destination selected database destination; {@code null} selects OpenSearch
     * @param url base URL of the selected destination
     */
    public void testConnectionAsync(ConfigState.SearchDestination destination, String url) {
        ConfigState.SearchDestination selected = destination == null
                ? ConfigState.SearchDestination.OPEN_SEARCH
                : destination;
        long generation;
        synchronized (lifecycleLock) {
            if (closed || RuntimeConfig.areDestinationsLocked()) {
                return;
            }
            observeDestinationLifecycle();
            if (RuntimeConfig.areDestinationsLocked()) return;
            generation = ++connectionGeneration;
            selectedConnectionDestination = selected;
            hasDatabaseStatus = true;
            if (activeConnection != null) {
                activeConnection.cancel(true);
            }
            SearchConnectionSettings settings = SearchConnectionSettings.capture(selected, url);
            activeConnection = executor.submit(() -> runConnectionTest(generation, settings));
        }
        Logger.logDebug("[Config] " + selected.displayName() + " test connection requested.");
    }

    private void runConnectionTest(
            long generation,
            SearchConnectionSettings settings) {
        ConfigState.SearchDestination destination = settings.destination();
        synchronized (lifecycleLock) {
            if (closed || generation != connectionGeneration) return;
        }
        String status;
        try {
            SearchConnectionStatus result = connectionProbe.test(settings);
            status = result.formattedStatus();
        } catch (Exception e) {
            status = failedConnectionStatus(destination, rootMessage(e));
        }
        String completedStatus = status;
        postIfCurrentConnection(generation, () -> {
            ui.onDatabaseStatus(completedStatus);
            // Keep the Config presentation multiline, but emit one searchable result log entry.
            String logMessage = "[" + destination.displayName() + "] Test connection result: "
                    + completedStatus.replaceAll("\\R", "; ");
            if (completedStatus.startsWith("Connection: Success")) {
                Logger.logInfoPanelOnly(logMessage);
            } else {
                Logger.logWarnPanelOnly(logMessage);
            }
        });
    }

    private static String failedConnectionStatus(
            ConfigState.SearchDestination destination,
            String detail) {
        return "Connection: Failed\nAuthentication: Not tested\nTrust: Not tested\n"
                + destination.displayName() + " version: unknown\nDetails: " + detail;
    }

    private void postExportCompletion(long generation, Runnable logCallback, Runnable statusCallback) {
        SwingUtilities.invokeLater(() -> {
            boolean publishStatus;
            synchronized (lifecycleLock) {
                if (closed) {
                    return;
                }
                publishStatus = generation == controlGeneration;
            }
            logCallback.run();
            if (publishStatus) {
                statusCallback.run();
            }
        });
    }

    private void postIfCurrentControl(long generation, Runnable callback) {
        runOnEdt(() -> {
            synchronized (lifecycleLock) {
                if (closed || generation != controlGeneration) {
                    return;
                }
            }
            callback.run();
        });
    }

    private void postIfCurrentConnection(long generation, Runnable callback) {
        runOnEdt(() -> {
            synchronized (lifecycleLock) {
                if (closed || RuntimeConfig.areDestinationsLocked() || generation != connectionGeneration) {
                    return;
                }
            }
            callback.run();
        });
    }

    private static void runOnEdt(Runnable action) {
        if (SwingUtilities.isEventDispatchThread()) {
            action.run();
        } else {
            SwingUtilities.invokeLater(action);
        }
    }

    /**
     * Cancels owned work and permanently fences this controller's callbacks.
     *
     * <p>Thread-safe and idempotent. The executor uses daemon threads and is interrupted without
     * waiting so panel removal and extension unload do not block the EDT.</p>
     */
    @Override
    public void close() {
        synchronized (lifecycleLock) {
            if (closed) {
                return;
            }
            closed = true;
            RuntimeConfig.unregisterTrafficGateListener(destinationLifecycleListener);
            cancelCertificateImports();
            connectionGeneration++;
            controlGeneration++;
            if (activeConnection != null) {
                activeConnection.cancel(true);
                activeConnection = null;
            }
            if (activeImport != null) {
                activeImport.cancel(true);
                activeImport = null;
            }
            executor.shutdownNow();
        }
    }

    private static String rootMessage(Throwable throwable) {
        Throwable current = throwable;
        while (current.getCause() != null && current.getCause() != current) {
            current = current.getCause();
        }
        return DiagnosticText.exceptionMessage(current);
    }

    private static String userFacingMessage(Throwable throwable) {
        Throwable current = throwable;
        while (current.getCause() != null && current.getCause() != current) {
            current = current.getCause();
        }
        if (current instanceof DiskSpaceGuard.LowDiskSpaceException lowDisk) {
            return lowDisk.userMessage();
        }
        return DiagnosticText.exceptionMessage(current);
    }

    private static String formatImportFailureStatus(Throwable throwable) {
        return "Import failed: " + userFacingMessage(throwable);
    }
}
