package ai.anomalousvectors.tools.burp.ui;

import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dialog;
import java.awt.Dimension;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.WindowConstants;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;
import ai.anomalousvectors.tools.burp.utils.search.SearchTlsSupport.CertificateCandidate;

/** Certificate identification and explicit pin selection for multi-certificate imports. */
final class CertificateSelectionDialogs {
    private CertificateSelectionDialogs() { }

    /** Opens a modeless owned dialog on the EDT; the returned EDT action cancels it silently. */
    static Runnable show(Component parent, ConfigState.SearchDestination destination,
            List<CertificateCandidate> candidates,
            Consumer<SecureCredentialStore.PinnedTlsCertificate> selected) {
        JDialog dialog = new JDialog(SwingUtilities.getWindowAncestor(parent),
                "Select " + destination.displayName() + " TLS Certificate", Dialog.ModalityType.MODELESS);
        AtomicBoolean completed = new AtomicBoolean();
        Consumer<SecureCredentialStore.PinnedTlsCertificate> finish = pin -> {
            if (completed.compareAndSet(false, true)) {
                dialog.dispose();
                selected.accept(pin);
            }
        };
        dialog.setDefaultCloseOperation(WindowConstants.DO_NOTHING_ON_CLOSE);
        dialog.addWindowListener(new WindowAdapter() {
            /** {@inheritDoc} */
            @Override
            public void windowClosing(WindowEvent event) {
                finish.accept(null);
            }
        });
        dialog.setContentPane(selectionPanel(candidates, finish));
        dialog.getRootPane().registerKeyboardAction(event -> finish.accept(null),
                KeyStroke.getKeyStroke("ESCAPE"), JComponent.WHEN_IN_FOCUSED_WINDOW);
        dialog.pack();
        dialog.setLocationRelativeTo(parent);
        dialog.setVisible(true);
        return () -> {
            completed.set(true);
            dialog.dispose();
        };
    }

    /** Builds EDT-only controls without opening a native window or reading certificate files. */
    static JPanel selectionPanel(List<CertificateCandidate> candidates,
            Consumer<SecureCredentialStore.PinnedTlsCertificate> selected) {
        List<CertificateCandidate> choices = List.copyOf(candidates);
        JPanel panel = new JPanel(new BorderLayout(0, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        panel.add(new JLabel("Select the server certificate to pin."), BorderLayout.NORTH);
        DefaultListModel<String> model = new DefaultListModel<>();
        for (int index = 0; index < choices.size(); index++) {
            model.addElement((index + 1) + ". " + DiagnosticText.singleLine(choices.get(index).subject(), 512));
        }
        JList<String> list = new JList<>(model);
        list.setName("certificate.choice");
        list.getAccessibleContext().setAccessibleName("Certificates in bundle");
        list.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        list.clearSelection();
        JScrollPane listScroll = new JScrollPane(list);
        listScroll.setPreferredSize(new Dimension(640, 120));
        JTextArea details = new JTextArea("Select a certificate to inspect its identity.");
        details.setName("certificate.details");
        details.setEditable(false);
        details.setLineWrap(false);
        JScrollPane detailsScroll = new JScrollPane(details);
        detailsScroll.setPreferredSize(new Dimension(640, 140));
        JPanel identity = new JPanel(new BorderLayout(0, 8));
        identity.add(listScroll, BorderLayout.CENTER);
        identity.add(detailsScroll, BorderLayout.SOUTH);
        panel.add(identity, BorderLayout.CENTER);
        JButton pin = new JButton("Pin Certificate");
        pin.setName("certificate.pin");
        pin.setEnabled(false);
        pin.addActionListener(event -> {
            int index = list.getSelectedIndex();
            if (index >= 0) selected.accept(choices.get(index).pin());
        });
        list.addListSelectionListener(event -> {
            int index = list.getSelectedIndex();
            pin.setEnabled(index >= 0);
            if (index >= 0) {
                CertificateCandidate candidate = choices.get(index);
                details.setText("Subject: " + candidate.subject() + "\nIssuer: " + candidate.issuer()
                        + "\nSHA-256: " + candidate.pin().fingerprintSha256());
                details.setCaretPosition(0);
            }
        });
        JButton cancel = new JButton("Cancel");
        cancel.setName("certificate.cancel");
        cancel.addActionListener(event -> selected.accept(null));
        JPanel buttons = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.RIGHT, 8, 0));
        buttons.add(pin);
        buttons.add(cancel);
        panel.add(buttons, BorderLayout.SOUTH);
        return panel;
    }
}
