package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.onEdt;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.waitFor;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mockStatic;

import java.awt.Component;
import java.awt.Container;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.Transferable;
import java.awt.event.ActionEvent;
import java.io.Serial;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import javax.swing.Action;
import javax.swing.JButton;
import javax.swing.JTextArea;
import javax.swing.JTable;
import javax.swing.text.BadLocationException;
import javax.swing.text.DefaultEditorKit;
import javax.swing.text.PlainDocument;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;

/** Verifies the production UI bindings without reading or replacing the workstation clipboard. */
class CopyActionsTest {
    private static final String LOG = "first\nsecond π\nthird\n";

    @ParameterizedTest
    @MethodSource("logActions")
    void logCopyVariantsPreserveTheirText(String variant, int start, int end, String expected) throws Exception {
        LinkedBlockingQueue<String> copied = new LinkedBlockingQueue<>();
        ClipboardCopy clipboard = new ClipboardCopy(contents -> copied.add(text(contents)));
        LogPanel panel = onEdt(() -> LogPanel.withClipboard(clipboard));
        try {
            Action action = onEdt(() -> {
                JTextArea area = LogPanelTestHarness.textPane(panel);
                area.setText(LOG);
                area.select(start, end);
                return switch (variant) {
                    case "toolbar" -> LogPanelTestHarness.button(panel, "log.copy").getAction();
                    case "keyboard" -> area.getActionMap().get(DefaultEditorKit.copyAction);
                    default -> ((javax.swing.JMenuItem) LogPanelTestHarness.buildContextMenuViaReflection(panel)
                            .getComponent(Integer.parseInt(variant))).getAction();
                };
            });
            onEdt(() -> action.actionPerformed(new ActionEvent(panel, 0, "copy")));
            assertThat(copied.poll(5, TimeUnit.SECONDS)).isEqualTo(expected);
            assertThat(waitFor(() -> onEdt(action::isEnabled), 5_000)).isTrue();
        } finally {
            clipboard.close();
            onEdt(panel::removeNotify);
        }
    }

    private static Stream<Arguments> logActions() {
        return Stream.of(
                Arguments.of("toolbar", 0, 0, LOG),
                Arguments.of("toolbar", 6, 14, "second π"),
                Arguments.of("0", 6, 14, "second π"),
                Arguments.of("1", 0, 0, "first"),
                Arguments.of("1", 9, 9, "second π"),
                Arguments.of("1", 14, 14, "second π"),
                Arguments.of("1", LOG.length(), LOG.length(), ""),
                Arguments.of("2", 6, 14, LOG),
                Arguments.of("keyboard", 6, 14, "second π"));
    }

    @Test
    void keyboardAndSelectionMenuDoNothingWithoutSelection() {
        LinkedBlockingQueue<String> copied = new LinkedBlockingQueue<>();
        ClipboardCopy clipboard = new ClipboardCopy(contents -> copied.add(text(contents)));
        LogPanel panel = onEdt(() -> LogPanel.withClipboard(clipboard));
        try {
            onEdt(() -> {
                JTextArea area = LogPanelTestHarness.textPane(panel);
                area.setText(LOG);
                area.setCaretPosition(0);
                area.getActionMap().get(DefaultEditorKit.copyAction).actionPerformed(new ActionEvent(area, 0, "copy"));
                ((javax.swing.JMenuItem) LogPanelTestHarness.buildContextMenuViaReflection(panel).getComponent(0))
                        .getAction().actionPerformed(new ActionEvent(area, 0, "copy"));
            });
            assertThat(copied).isEmpty();
        } finally {
            clipboard.close();
            onEdt(panel::removeNotify);
        }
    }

    @Test
    void currentLineReadsOnlyItsDocumentRange() throws Exception {
        LinkedBlockingQueue<String> copied = new LinkedBlockingQueue<>();
        ClipboardCopy clipboard = new ClipboardCopy(contents -> copied.add(text(contents)));
        LogPanel panel = onEdt(() -> LogPanel.withClipboard(clipboard));
        try {
            onEdt(() -> {
                JTextArea area = LogPanelTestHarness.textPane(panel);
                RangeCheckedDocument document = new RangeCheckedDocument();
                area.setDocument(document);
                area.setText("prefix ".repeat(2_000) + "\nline\nsuffix");
                area.setCaretPosition(14_002);
                document.checkRange = true;
                ((javax.swing.JMenuItem) LogPanelTestHarness.buildContextMenuViaReflection(panel).getComponent(1))
                        .getAction().actionPerformed(new ActionEvent(area, 0, "copy"));
                document.checkRange = false;
            });
            assertThat(copied.poll(5, TimeUnit.SECONDS)).isEqualTo("line");
        } finally {
            clipboard.close();
            onEdt(panel::removeNotify);
        }
    }

    @Test
    void statsToolbarCollectsTheActualSnapshotOffEdt() throws Exception {
        LinkedBlockingQueue<String> copied = new LinkedBlockingQueue<>();
        ClipboardCopy clipboard = new ClipboardCopy(contents -> copied.add(text(contents)));
        StatsPanel panel = onEdt(() -> StatsPanel.withClipboard(clipboard));
        try {
            onEdt(() -> {
                // The static guard is EDT-local: the worker executes the real snapshot method.
                try (var guard = mockStatic(StatsClipboardSnapshot.class)) {
                    guard.when(StatsClipboardSnapshot::buildClipboardText)
                            .thenThrow(new AssertionError("Stats snapshot ran on the EDT"));
                    ((JButton) findNamed(panel, "copy.All Stats")).doClick(0);
                }
            });
            assertThat(copied.poll(5, TimeUnit.SECONDS)).contains("Misc Stats", "\nProcess\n", "Heap Used / Max:");
        } finally {
            clipboard.close();
            onEdt(panel::removeNotify);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"byIndexTable", "fileByIndexTable"})
    void bothStatsTablesCopyRefreshedValuesForTheSelectedRow(String field) throws Exception {
        LinkedBlockingQueue<String> copied = new LinkedBlockingQueue<>();
        ClipboardCopy clipboard = new ClipboardCopy(contents -> copied.add(text(contents)));
        ExportStats.resetForTests();
        StatsPanel panel = onEdt(() -> StatsPanel.withClipboard(clipboard));
        try {
            onEdt(() -> {
                JTable table = Reflect.get(panel, field, JTable.class);
                int total = table.getRowCount() - 1;
                table.setRowSelectionInterval(total, total);
                ExportStats.recordExported("traffic", 7);
                FileExportStats.recordSuccess("traffic", 11);
                Reflect.call(panel, "refreshDashboard");
                table.getActionMap().get("copy").actionPerformed(new ActionEvent(table, 0, "copy"));
            });
            String expected = field.equals("byIndexTable") ? "Total\t7\t" : "Total\t11\t";
            assertThat(copied.poll(5, TimeUnit.SECONDS)).startsWith(expected).doesNotContain("\n");
        } finally {
            clipboard.close();
            onEdt(panel::removeNotify);
            ExportStats.resetForTests();
        }
    }

    private static Component findNamed(Component root, String name) {
        if (name.equals(root.getName())) return root;
        if (root instanceof Container container) {
            for (Component child : container.getComponents()) {
                Component found = findNamed(child, name);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static String text(Transferable contents) {
        try {
            return (String) contents.getTransferData(DataFlavor.stringFlavor);
        } catch (Exception failure) {
            throw new AssertionError(failure);
        }
    }

    /** Records the Copy request's range without changing the document's normal rendering access. */
    private static final class RangeCheckedDocument extends PlainDocument {
        @Serial private static final long serialVersionUID = 1L;
        private boolean checkRange;

        /** Rejects a whole-document Copy read after the test has positioned the caret. */
        @Override public String getText(int offset, int length) throws BadLocationException {
            if (checkRange) assertThat(length).isLessThanOrEqualTo(5);
            return super.getText(offset, length);
        }
    }
}
