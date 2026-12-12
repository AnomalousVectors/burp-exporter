package ai.anomalousvectors.tools.burp.ui;

import java.awt.Toolkit;
import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.StringSelection;
import java.awt.datatransfer.Transferable;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

import javax.swing.AbstractAction;
import javax.swing.Action;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.TransferHandler;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.concurrent.Workers;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/**
 * Owns one nonblocking clipboard delivery lane shared by the extension's Log and Stats views.
 *
 * <p>Scopes and actions are created and invoked on the EDT. At most one request is accepted until
 * its completion is handled on the EDT; repeated actions do not queue more payloads. Detachment
 * invalidates pending delivery and callbacks. A native write already in progress may still finish;
 * it keeps the lane busy so a newer write cannot overtake it.</p>
 */
final class ClipboardCopy {
    private final Consumer<Transferable> writer;
    private final List<Scope> scopes = new ArrayList<>();
    private volatile boolean closed;
    private ExecutorService executor;
    private Request pending;

    ClipboardCopy() {
        this(contents -> Toolkit.getDefaultToolkit().getSystemClipboard().setContents(contents, null));
    }

    ClipboardCopy(Consumer<Transferable> writer) {
        this.writer = writer;
    }

    /** Creates a view lifetime whose actions share this owner's admission and delivery. */
    Scope scope() {
        Scope scope = new Scope();
        scopes.add(scope);
        return scope;
    }

    /** Fences future work immediately; never waits for native clipboard I/O on the calling thread. */
    void close() {
        ExecutorService detached;
        synchronized (this) {
            closed = true;
            detached = executor;
        }
        Workers.awaitExecutorShutdown(detached, 0);
        Runnable retire = () -> {
            pending = null;
            for (Scope scope : scopes) {
                for (Binding binding : scope.bindings) binding.action().putValue(Action.NAME, binding.label());
            }
            refreshActions();
        };
        if (SwingUtilities.isEventDispatchThread()) retire.run();
        else SwingUtilities.invokeLater(retire);
    }

    private synchronized ExecutorService executor() {
        if (closed) throw new IllegalStateException("Clipboard owner is closed");
        if (executor == null) {
            // Admission above the executor retains only one request, including its EDT completion.
            executor = new ThreadPoolExecutor(0, 1, 1, TimeUnit.SECONDS,
                    new LinkedBlockingQueue<>(1), task -> {
                        Thread thread = new Thread(task, "burp-exporter-clipboard");
                        thread.setDaemon(true);
                        return thread;
                    });
        }
        return executor;
    }

    /** One view generation; detachment never permits an older request to become current again. */
    final class Scope {
        private final List<Binding> bindings = new ArrayList<>();
        private final AtomicLong generation = new AtomicLong();
        private volatile boolean attached = true;

        Action action(String label, String tooltip, boolean backgroundText, Callable<String> text,
                Consumer<Result> completion) {
            return payloadAction(label, tooltip, backgroundText, () -> {
                String value = text.call();
                return value == null ? null : new Payload(new StringSelection(value), value.length());
            }, completion);
        }

        /** Preserves Swing's selected-cell formats while deferring only native clipboard access. */
        Action tableAction(JTable table) {
            return payloadAction("Copy", "Copy the selected table cells", false, () -> {
                Clipboard detached = new Clipboard("table-copy-snapshot");
                table.getTransferHandler().exportToClipboard(table, detached, TransferHandler.COPY);
                Transferable contents = detached.getContents(null);
                return contents == null ? null : new Payload(contents, 0);
            }, result -> {});
        }

        private Action payloadAction(String label, String tooltip, boolean backgroundText, Callable<Payload> text,
                Consumer<Result> completion) {
            Action action = new AbstractAction(label) {
                /** Submits this action on the EDT without waiting for native clipboard delivery. */
                @Override public void actionPerformed(java.awt.event.ActionEvent event) {
                    begin(Scope.this, this, backgroundText, text, completion);
                }
            };
            action.putValue(Action.SHORT_DESCRIPTION, tooltip);
            bindings.add(new Binding(action, label, tooltip));
            refreshActions();
            return action;
        }

        void attach() {
            attached = true;
            refreshActions();
        }

        void detach() {
            attached = false;
            generation.incrementAndGet();
            for (Binding binding : bindings) binding.action().putValue(Action.NAME, binding.label());
            refreshActions();
        }
    }

    private void begin(Scope scope, Action action, boolean backgroundText, Callable<Payload> text,
            Consumer<Result> completion) {
        if (closed || !scope.attached) return;
        if (pending != null) {
            action.putValue(Action.SHORT_DESCRIPTION, "Clipboard busy; try again after the current copy finishes.");
            return;
        }
        Request request = new Request(scope, scope.generation.get(), action, completion,
                RuntimeConfig.currentExportRunToken());
        pending = request;
        action.putValue(Action.NAME, "Copying...");
        refreshActions();
        try {
            // Swing-backed text is detached before worker submission; Stats has no Swing reads.
            Payload captured = backgroundText ? null : text.call();
            if (!backgroundText && captured == null) {
                finish(request, null);
                return;
            }
            executor().execute(() -> deliver(request, backgroundText ? text : () -> captured));
        } catch (Exception failure) {
            finish(request, new Result(0, failure, request.runToken()));
        }
    }

    private void deliver(Request request, Callable<Payload> text) {
        Result result = new Result(0, new IllegalStateException("Copy did not complete"), request.runToken());
        try {
            if (!current(request)) return;
            Payload payload = text.call();
            if (payload == null || !current(request)) return;
            writer.accept(payload.contents());
            result = new Result(payload.characters(), null, request.runToken());
        } catch (Exception failure) {
            result = new Result(0, failure, request.runToken());
        } finally {
            Result completed = result;
            SwingUtilities.invokeLater(() -> finish(request, completed));
        }
    }

    private boolean current(Request request) {
        return !closed && request.scope().attached && request.scope().generation.get() == request.generation();
    }

    private void finish(Request request, Result result) {
        if (pending != request) return;
        pending = null;
        for (Binding binding : request.scope().bindings) {
            if (binding.action() == request.action()) {
                binding.action().putValue(Action.NAME, binding.label());
            }
        }
        refreshActions();
        if (result == null || !current(request)) return;
        if (result.failure() != null) {
            request.action().putValue(Action.NAME, "Copy failed");
            request.action().putValue(Action.SHORT_DESCRIPTION,
                    "Copy failed; try again. " + DiagnosticText.exceptionMessage(result.failure()));
        }
        request.completion().accept(result);
    }

    private void refreshActions() {
        for (Scope scope : scopes) {
            for (Binding binding : scope.bindings) {
                binding.action().setEnabled(!closed && scope.attached && pending == null);
                binding.action().putValue(Action.SHORT_DESCRIPTION, pending == null ? binding.tooltip()
                        : "Clipboard busy; wait for the current copy to finish.");
            }
        }
    }

    record Result(int characters, Exception failure, RuntimeConfig.ExportRunToken runToken) {}

    private record Binding(Action action, String label, String tooltip) {}

    private record Payload(Transferable contents, int characters) {}

    private record Request(Scope scope, long generation, Action action, Consumer<Result> completion,
                           RuntimeConfig.ExportRunToken runToken) {}
}
