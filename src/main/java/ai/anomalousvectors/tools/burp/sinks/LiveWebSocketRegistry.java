package ai.anomalousvectors.tools.burp.sinks;

import java.lang.ref.WeakReference;
import java.lang.ref.Reference;
import java.lang.ref.ReferenceQueue;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;

import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig.ExportRunToken;
import burp.api.montoya.core.Registration;

/**
 * Owns reversible, run-bound message registrations without retaining stopped sockets strongly.
 *
 * <p>Creation notifications remain registered while export is stopped. Message handlers exist only
 * for selected, ready traffic sources. Runtime transitions serialize registration calls; close
 * callbacks retire entries without acquiring that transition monitor, including when Burp invokes
 * a close callback synchronously during registration. No socket is closed by this owner.</p>
 */
final class LiveWebSocketRegistry<S, H> {
    private final Map<Reference<? extends S>, Entry> entries = new ConcurrentHashMap<>();
    private final ReferenceQueue<S> expired = new ReferenceQueue<>();
    private final Runnable gateListener = this::refresh;
    private final BiFunction<S, H, Registration> register;
    private final Consumer<H> clear;
    private RuntimeConfig.TrafficExportGate lastGate;
    private ExportRunToken lastRun;
    private boolean lastStopping;
    private boolean listening;

    LiveWebSocketRegistry(BiFunction<S, H, Registration> register, Consumer<H> clear) {
        this.register = register;
        this.clear = clear;
    }

    /** Tracks a connection for subsequent Start/Stop transitions without attaching while stopped. */
    synchronized void track(S socket, String toolKey, Function<Binding, H> factory) {
        if (!listening) {
            RuntimeConfig.registerTrafficGateListener(gateListener);
            listening = true;
        }
        retireExpiredEntries();
        Entry entry = new Entry(socket, toolKey, factory);
        entries.put(entry, entry);
        refreshEntry(entry);
    }

    private void retireExpiredEntries() {
        Reference<? extends S> reference;
        while ((reference = expired.poll()) != null) {
            Entry entry = entries.get(reference);
            if (entry != null) {
                // A collected facade does not prove its message registration was removed by Burp.
                refreshEntry(entry);
            }
        }
    }

    private synchronized void refresh() {
        retireExpiredEntries();
        var gate = RuntimeConfig.trafficExportGate();
        var run = RuntimeConfig.currentExportRunToken();
        boolean stopping = RuntimeConfig.isExportStopping();
        if (gate.equals(lastGate) && run.equals(lastRun) && stopping == lastStopping) {
            return;
        }
        lastGate = gate;
        lastRun = run;
        lastStopping = stopping;
        for (Entry entry : entries.values()) {
            refreshEntry(entry);
        }
    }

    private void refreshEntry(Entry entry) {
        S socket = entry.get();
        var run = RuntimeConfig.currentExportRunToken();
        boolean enabled = socket != null && !entry.closed
                && !RuntimeConfig.isExportStopping()
                && RuntimeConfig.isExportRunActive(run)
                && RuntimeConfig.trafficExportGate().allowsToolType(entry.toolKey);
        Attachment current = entry.current.get();
        if (current != null && (!enabled || !current.binding.run.equals(run))) {
            if (!detach(entry, current)) {
                lastGate = null;
                return;
            }
            current = null;
        }
        if (socket == null || entry.closed) {
            entries.remove(entry);
        } else if (enabled && current == null) {
            attach(entry, socket, run);
        }
    }

    private void attach(Entry entry, S socket, ExportRunToken run) {
        Binding binding = new Binding(run, entry.toolKey);
        H handler = entry.factory.apply(binding);
        Attachment attachment = new Attachment(binding, handler);
        binding.onClose = () -> {
            binding.active = false;
            if (entry.current.compareAndSet(attachment, null)) {
                entry.closed = true;
                entries.remove(entry);
                clear.accept(handler);
            }
        };
        entry.current.set(attachment);
        try {
            attachment.registration = register.apply(socket, handler);
            if (attachment.registration == null) {
                throw new IllegalStateException("Missing message-handler registration");
            }
            // A synchronous close may retire this attachment before registration returns.
            if (entry.closed || entry.current.get() != attachment || !binding.isActive()) {
                detach(entry, attachment);
            }
        } catch (RuntimeException error) {
            binding.active = false;
            entry.current.compareAndSet(attachment, null);
            clear.accept(handler);
            Logger.logWarnPanelOnly("[WebSocketCapture] Message-handler attachment failed: error="
                    + error.getClass().getSimpleName() + "; live capture may be incomplete.");
            lastGate = null;
        }
    }

    private boolean detach(Entry entry, Attachment attachment) {
        attachment.binding.active = false;
        clear.accept(attachment.handler);
        try {
            if (attachment.registration != null) {
                attachment.registration.deregister();
            }
            entry.current.compareAndSet(attachment, null);
            return true;
        } catch (RuntimeException error) {
            Logger.logWarnPanelOnly("[WebSocketCapture] Message-handler detachment failed: error="
                    + error.getClass().getSimpleName()
                    + "; forwarding callbacks may remain attached until the connection closes.");
            return false;
        }
    }

    /** Discards all remembered connections on unload or test teardown, without closing sockets. */
    synchronized void clearSession() {
        for (Entry entry : entries.values()) {
            entry.closed = true;
            Attachment attachment = entry.current.get();
            if (attachment != null) {
                detach(entry, attachment);
            }
        }
        entries.clear();
        RuntimeConfig.unregisterTrafficGateListener(gateListener);
        listening = false;
        lastGate = null;
        lastRun = null;
    }

    /** Clears comparisons without changing the ownership of an active registration. */
    void clearPayloads() {
        for (Entry entry : entries.values()) {
            Attachment attachment = entry.current.get();
            if (attachment != null) {
                clear.accept(attachment.handler);
            }
        }
    }

    /** Identifies one attachment generation; detached callbacks cannot publish into a later run. */
    static final class Binding {
        private final ExportRunToken run;
        private final String toolKey;
        private volatile boolean active = true;
        private Runnable onClose = () -> {};

        private Binding(ExportRunToken run, String toolKey) {
            this.run = run;
            this.toolKey = toolKey;
        }

        boolean isActive() {
            return active && RuntimeConfig.isExportRunActive(run)
                    && !RuntimeConfig.isExportStopping()
                    && RuntimeConfig.trafficExportGate().allowsToolType(toolKey);
        }

        ExportRunToken run() {
            return run;
        }

        void observe(Runnable work) {
            if (!isActive()) {
                return;
            }
            try {
                ExportRunContext.run(run, work);
            } catch (RuntimeException error) {
                Logger.logError("[WebSocketCapture] Frame observation failed safely: error="
                        + error.getClass().getSimpleName() + "; live export may be incomplete.");
            }
        }

        void close() {
            onClose.run();
        }
    }

    private final class Entry extends WeakReference<S> {
        private final String toolKey;
        private final Function<Binding, H> factory;
        private final AtomicReference<Attachment> current = new AtomicReference<>();
        private volatile boolean closed;

        private Entry(S socket, String toolKey, Function<Binding, H> factory) {
            super(socket, expired);
            this.toolKey = toolKey;
            this.factory = factory;
        }
    }

    private final class Attachment {
        private final Binding binding;
        private final H handler;
        private volatile Registration registration;

        private Attachment(Binding binding, H handler) {
            this.binding = binding;
            this.handler = handler;
        }
    }
}
