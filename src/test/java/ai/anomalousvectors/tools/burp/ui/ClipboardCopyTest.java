package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.onEdt;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.waitFor;
import static org.assertj.core.api.Assertions.assertThat;

import java.awt.datatransfer.Clipboard;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.Transferable;
import java.awt.event.ActionEvent;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.Action;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.TransferHandler;
import javax.swing.table.DefaultTableModel;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** Exercises admission, thread ownership and retirement without accessing the system clipboard. */
class ClipboardCopyTest {
    private final List<ClipboardCopy> owners = new ArrayList<>();

    @AfterEach
    void closeOwners() {
        for (ClipboardCopy owner : owners) {
            owner.close();
        }
        onEdt(() -> {});
    }

    @Test
    void swingCaptureAndCompletionStayOnEdtWhileBlockedWriterDoesNotHoldIt() {
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicBoolean capturedOnEdt = new AtomicBoolean();
        AtomicBoolean completedOnEdt = new AtomicBoolean();
        AtomicBoolean writerOnEdt = new AtomicBoolean(true);
        LinkedBlockingQueue<String> written = new LinkedBlockingQueue<>();
        ClipboardCopy owner = owner(contents -> {
            writerOnEdt.set(SwingUtilities.isEventDispatchThread());
            writing.countDown();
            await(release);
            written.add(text(contents));
        });
        Action action = onEdt(() -> owner.scope().action("Copy", "tip", false, () -> {
            capturedOnEdt.set(SwingUtilities.isEventDispatchThread());
            return "original\n\tπ";
        }, result -> completedOnEdt.set(SwingUtilities.isEventDispatchThread())));
        try {
            onEdt(() -> fire(action));
            await(writing);
            onEdt(() -> assertThat(action.isEnabled()).isFalse());
            assertThat(capturedOnEdt).isTrue();
            assertThat(writerOnEdt).isFalse();
        } finally {
            release.countDown();
        }
        assertThat(poll(written)).isEqualTo("original\n\tπ");
        assertThat(waitFor(() -> completedOnEdt.get(), 5_000)).isTrue();
        onEdt(() -> assertThat(action.isEnabled()).isTrue());
    }

    @Test
    void allScopesShareAdmissionAndBusyAttemptsDoNotBuildMorePayloads() {
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger extraCaptures = new AtomicInteger();
        ClipboardCopy owner = owner(contents -> {
            writing.countDown();
            await(release);
        });
        Action first = onEdt(() -> owner.scope().action("Copy", "tip", false, () -> "one", result -> {}));
        Action second = onEdt(() -> owner.scope().action("Copy other", "other tip", false, () -> {
            extraCaptures.incrementAndGet();
            return "two";
        }, result -> {}));
        try {
            onEdt(() -> fire(first));
            await(writing);
            onEdt(() -> {
                assertThat(second.isEnabled()).isFalse();
                fire(second); // Programmatic/keyboard callers must obey the same bound as buttons.
                assertThat(second.getValue(Action.SHORT_DESCRIPTION)).asString().contains("Clipboard busy");
            });
            assertThat(extraCaptures).hasValue(0);
        } finally {
            release.countDown();
        }
        assertThat(waitFor(() -> onEdt(second::isEnabled), 5_000)).isTrue();
        onEdt(() -> assertThat(second.getValue(Action.SHORT_DESCRIPTION)).isEqualTo("other tip"));
    }

    @Test
    void detachAndReattachDuringBackgroundCapturePreventsOldDeliveryButAllowsLaterCopy() {
        CountDownLatch collecting = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger writes = new AtomicInteger();
        AtomicInteger completions = new AtomicInteger();
        AtomicBoolean supplierOnEdt = new AtomicBoolean(true);
        ClipboardCopy owner = owner(contents -> writes.incrementAndGet());
        ClipboardCopy.Scope scope = onEdt(owner::scope);
        AtomicInteger calls = new AtomicInteger();
        Action action = onEdt(() -> scope.action("Copy", "tip", true, () -> {
            supplierOnEdt.set(SwingUtilities.isEventDispatchThread());
            if (calls.getAndIncrement() == 0) {
                collecting.countDown();
                await(release);
            }
            return "stats";
        }, result -> completions.incrementAndGet()));
        try {
            onEdt(() -> fire(action));
            await(collecting);
            onEdt(() -> {
                scope.detach();
                scope.attach();
                assertThat(action.isEnabled()).isFalse();
            });
        } finally {
            release.countDown();
        }
        assertThat(waitFor(() -> onEdt(action::isEnabled), 5_000)).isTrue();
        assertThat(supplierOnEdt).isFalse();
        assertThat(writes).hasValue(0);
        assertThat(completions).hasValue(0);
        onEdt(() -> fire(action));
        assertThat(waitFor(() -> completions.get() == 1, 5_000)).isTrue();
        assertThat(writes).hasValue(1);
    }

    @Test
    void completedNativeWriteCannotPublishAnOldCallbackAfterReattachment() {
        CountDownLatch written = new CountDownLatch(1);
        AtomicInteger completions = new AtomicInteger();
        ClipboardCopy owner = owner(contents -> written.countDown());
        ClipboardCopy.Scope scope = onEdt(owner::scope);
        Action action = onEdt(() -> scope.action("Copy", "tip", false, () -> "text",
                result -> completions.incrementAndGet()));
        onEdt(() -> {
            fire(action);
            await(written);
            scope.detach();
            scope.attach();
        });
        assertThat(waitFor(() -> onEdt(action::isEnabled), 5_000)).isTrue();
        assertThat(completions).hasValue(0);
        onEdt(() -> assertThat(action.getValue(Action.NAME)).isEqualTo("Copy"));
    }

    @Test
    void closingDuringNoncooperativeCaptureReturnsPromptlyAndPreventsDelivery() throws InterruptedException {
        CountDownLatch collecting = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger writes = new AtomicInteger();
        AtomicInteger completions = new AtomicInteger();
        AtomicReference<Thread> worker = new AtomicReference<>();
        ClipboardCopy owner = owner(contents -> writes.incrementAndGet());
        ClipboardCopy.Scope scope = onEdt(owner::scope);
        Action action = onEdt(() -> scope.action("Copy", "tip", true, () -> {
            worker.set(Thread.currentThread());
            collecting.countDown();
            awaitIgnoringInterrupt(release);
            return "retired";
        }, result -> completions.incrementAndGet()));
        try {
            onEdt(() -> fire(action));
            await(collecting);
            // This EDT call returns while collection is still held, without waiting for its exit.
            onEdt(owner::close);
            onEdt(() -> {
                scope.attach();
                fire(action);
                assertThat(action.isEnabled()).isFalse();
            });
        } finally {
            release.countDown();
        }
        worker.get().join(5_000);
        assertThat(worker.get().isAlive()).isFalse();
        onEdt(() -> {});
        assertThat(writes).hasValue(0);
        assertThat(completions).hasValue(0);
    }

    @Test
    void failureIsVisibleAndReleasesAdmissionForRetry() {
        AtomicBoolean fail = new AtomicBoolean(true);
        LinkedBlockingQueue<ClipboardCopy.Result> results = new LinkedBlockingQueue<>();
        ClipboardCopy owner = owner(contents -> {
            if (fail.getAndSet(false)) throw new IllegalStateException("clipboard unavailable");
        });
        Action action = onEdt(() -> owner.scope().action("Copy", "tip", false, () -> "text", results::add));
        onEdt(() -> fire(action));
        assertThat(poll(results).failure()).isInstanceOf(IllegalStateException.class);
        onEdt(() -> {
            assertThat(action.isEnabled()).isTrue();
            assertThat(action.getValue(Action.NAME)).isEqualTo("Copy failed");
            assertThat(action.getValue(Action.SHORT_DESCRIPTION)).asString().contains("clipboard unavailable");
            fire(action);
        });
        assertThat(poll(results).failure()).isNull();
        onEdt(() -> assertThat(action.getValue(Action.NAME)).isEqualTo("Copy"));
    }

    @Test
    void captureFailureAndNoSelectionDoNotTouchTheClipboard() {
        AtomicInteger writes = new AtomicInteger();
        LinkedBlockingQueue<ClipboardCopy.Result> results = new LinkedBlockingQueue<>();
        ClipboardCopy owner = owner(contents -> writes.incrementAndGet());
        ClipboardCopy.Scope scope = onEdt(owner::scope);
        Action failed = onEdt(() -> scope.action("Copy", "tip", false,
                () -> { throw new IllegalArgumentException("capture failed"); }, results::add));
        Action empty = onEdt(() -> scope.action("Copy", "tip", false, () -> null, results::add));
        onEdt(() -> {
            fire(failed);
            fire(empty);
            assertThat(empty.isEnabled()).isTrue();
        });
        assertThat(poll(results).failure()).isInstanceOf(IllegalArgumentException.class);
        assertThat(results).isEmpty();
        assertThat(writes).hasValue(0);
    }

    @Test
    void tableCopyPreservesNativeTextAndHtmlFormatsFromTheSelectedView() throws Exception {
        LinkedBlockingQueue<Transferable> writes = new LinkedBlockingQueue<>();
        ClipboardCopy owner = owner(writes::add);
        JTable table = onEdt(() -> {
            JTable value = new JTable(new DefaultTableModel(
                    new Object[][] {{"b", 2}, {"a", 1}}, new Object[] {"Name", "Count"}));
            value.setAutoCreateRowSorter(true);
            value.getRowSorter().toggleSortOrder(0);
            value.setRowSelectionInterval(0, 0);
            return value;
        });
        Clipboard expected = new Clipboard("expected-table-snapshot");
        Action action = onEdt(() -> {
            table.getTransferHandler().exportToClipboard(table, expected, TransferHandler.COPY);
            return owner.scope().tableAction(table);
        });
        onEdt(() -> {
            fire(action);
            table.setValueAt("changed", 0, 0);
        });
        Transferable actual = poll(writes);
        Transferable baseline = expected.getContents(null);
        assertThat(actual.getTransferDataFlavors()).containsExactly(baseline.getTransferDataFlavors());
        for (DataFlavor flavor : actual.getTransferDataFlavors()) {
            if (flavor.getRepresentationClass() == String.class) {
                assertThat(actual.getTransferData(flavor)).isEqualTo(baseline.getTransferData(flavor));
            }
        }
        assertThat(text(actual)).isEqualTo(text(baseline)).contains("a\t1").doesNotContain("changed");
        assertThat(Arrays.stream(actual.getTransferDataFlavors()).anyMatch(
                flavor -> flavor.isMimeTypeEqual("text/html"))).isTrue();
    }

    private ClipboardCopy owner(java.util.function.Consumer<Transferable> writer) {
        ClipboardCopy owner = new ClipboardCopy(writer);
        owners.add(owner);
        return owner;
    }

    private static void fire(Action action) {
        action.actionPerformed(new ActionEvent(action, ActionEvent.ACTION_PERFORMED, "copy"));
    }

    private static void await(CountDownLatch latch) {
        try {
            assertThat(latch.await(5, TimeUnit.SECONDS)).isTrue();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }

    private static void awaitIgnoringInterrupt(CountDownLatch latch) {
        boolean interrupted = false;
        try {
            while (true) {
                try {
                    assertThat(latch.await(5, TimeUnit.SECONDS)).isTrue();
                    return;
                } catch (InterruptedException e) {
                    interrupted = true;
                }
            }
        } finally {
            if (interrupted) Thread.currentThread().interrupt();
        }
    }

    private static <T> T poll(LinkedBlockingQueue<T> values) {
        try {
            T value = values.poll(5, TimeUnit.SECONDS);
            assertThat(value).isNotNull();
            return value;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }

    private static String text(Transferable contents) {
        try {
            return (String) contents.getTransferData(DataFlavor.stringFlavor);
        } catch (Exception failure) {
            throw new AssertionError(failure);
        }
    }
}
