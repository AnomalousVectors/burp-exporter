package ai.anomalousvectors.tools.burp.ui;

import java.awt.Component;
import java.nio.file.Path;
import java.util.Optional;

import javax.swing.JOptionPane;

import ai.anomalousvectors.tools.burp.utils.WholeFileSave;

/** Overwrite confirmation for explicit Config whole-file exports. */
final class WholeFileSaveDialogs {

    private WholeFileSaveDialogs() { }

    /**
     * Resolves replacement consent from a target inspection performed by the save worker.
     *
     * <p>Caller must invoke on the EDT. This method performs no filesystem I/O. A missing target
     * needs no prompt. Existing non-regular targets are rejected, and declining replacement
     * returns an empty result. The writer retains responsibility for save-time validation.</p>
     *
     * @param parent parent component for dialogs
     * @param target resolved final target, including any required extension
     * @param kind advisory classification obtained off the EDT
     * @return replacement policy, or empty when saving should not proceed
     */
    static Optional<WholeFileSave.Replacement> confirmReplacement(
            Component parent, Path target, WholeFileSave.TargetKind kind) {
        if (kind == WholeFileSave.TargetKind.MISSING) {
            return Optional.of(WholeFileSave.Replacement.CREATE_NEW);
        }
        if (kind == WholeFileSave.TargetKind.NON_REGULAR) {
            JOptionPane.showMessageDialog(
                    parent,
                    "The selected target is not a regular file:\n" + target,
                    "Cannot Save",
                    JOptionPane.ERROR_MESSAGE);
            return Optional.empty();
        }
        int choice = JOptionPane.showConfirmDialog(
                parent,
                "Replace the existing file?\n" + target,
                "Confirm Replace",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE);
        return choice == JOptionPane.YES_OPTION
                ? Optional.of(WholeFileSave.Replacement.REPLACE_EXISTING)
                : Optional.empty();
    }
}
