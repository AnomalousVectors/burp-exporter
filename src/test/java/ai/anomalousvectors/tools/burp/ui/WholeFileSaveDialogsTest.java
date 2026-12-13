package ai.anomalousvectors.tools.burp.ui;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mockStatic;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;

import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.WholeFileSave;

class WholeFileSaveDialogsTest {
    @ParameterizedTest
    @ValueSource(ints = {JOptionPane.YES_OPTION, JOptionPane.NO_OPTION, JOptionPane.CLOSED_OPTION})
    void existingFileRequiresExplicitParentalConfirmation(int choice) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            JPanel parent = new JPanel();
            Path target = Path.of("config.json");
            try (var dialogs = mockStatic(JOptionPane.class)) {
                dialogs.when(() -> JOptionPane.showConfirmDialog(parent,
                        "Replace the existing file?\n" + target, "Confirm Replace",
                        JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE)).thenReturn(choice);
                assertThat(WholeFileSaveDialogs.confirmReplacement(parent, target, WholeFileSave.TargetKind.REGULAR_FILE))
                        .isEqualTo(choice == JOptionPane.YES_OPTION
                                ? Optional.of(WholeFileSave.Replacement.REPLACE_EXISTING) : Optional.empty());
                dialogs.verify(() -> JOptionPane.showConfirmDialog(parent,
                        "Replace the existing file?\n" + target, "Confirm Replace",
                        JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE));
                dialogs.verifyNoMoreInteractions();
            }
        });
    }

    @Test
    void nonRegularTargetShowsParentedErrorAndDoesNotAllowSaving() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            JPanel parent = new JPanel();
            Path target = Path.of("directory.json");
            try (var dialogs = mockStatic(JOptionPane.class)) {
                assertThat(WholeFileSaveDialogs.confirmReplacement(parent, target, WholeFileSave.TargetKind.NON_REGULAR))
                        .isEmpty();
                dialogs.verify(() -> JOptionPane.showMessageDialog(parent,
                        "The selected target is not a regular file:\n" + target, "Cannot Save", JOptionPane.ERROR_MESSAGE));
                dialogs.verifyNoMoreInteractions();
            }
        });
    }

    @Test
    void missingInspectionDoesNotReinspectAFileThatAppearedBeforeTheEdtCallback() throws Exception {
        Path target = TestPathSupport.createDirectory("save-dialog-race").resolve("config.json");
        Files.writeString(target, "appeared-after-inspection");
        SwingUtilities.invokeAndWait(() -> {
            try (var dialogs = mockStatic(JOptionPane.class)) {
                assertThat(WholeFileSaveDialogs.confirmReplacement(null, target, WholeFileSave.TargetKind.MISSING))
                        .contains(WholeFileSave.Replacement.CREATE_NEW);
                dialogs.verifyNoInteractions();
            }
        });
        assertThat(Files.readString(target)).isEqualTo("appeared-after-inspection");
    }
}
