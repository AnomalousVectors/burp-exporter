package ai.anomalousvectors.tools.burp.ui;

import static org.assertj.core.api.Assertions.assertThat;

import java.awt.Component;
import java.awt.Container;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.JButton;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore.PinnedTlsCertificate;
import ai.anomalousvectors.tools.burp.utils.search.SearchTlsSupport.CertificateCandidate;
import ai.anomalousvectors.tools.burp.utils.search.TlsPinTestSupport;

/** Verifies explicit bundle choice and plain-text certificate identification without a native window. */
class CertificateSelectionDialogsTest {
    @Test
    void noDefaultChoiceAndSecondCertificateIsIdentifiedBeforePinning() throws Exception {
        var first = new CertificateCandidate(TlsPinTestSupport.certificate("first"), "CN=First", "CN=Issuer 1");
        var second = new CertificateCandidate(TlsPinTestSupport.certificate("second"), "CN=Second", "CN=Issuer 2");
        AtomicReference<PinnedTlsCertificate> chosen = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            JPanel panel = CertificateSelectionDialogs.selectionPanel(List.of(first, second), chosen::set);
            JList<?> list = find(panel, "certificate.choice", JList.class);
            JButton pin = find(panel, "certificate.pin", JButton.class);
            JTextArea details = find(panel, "certificate.details", JTextArea.class);
            assertThat(list.getSelectedIndex()).isEqualTo(-1);
            assertThat(pin.isEnabled()).isFalse();
            assertThat(chosen.get()).isNull();

            list.setSelectedIndex(1);

            assertThat(pin.isEnabled()).isTrue();
            assertThat(details.getText()).contains("Subject: CN=Second", "Issuer: CN=Issuer 2",
                    "SHA-256: " + second.pin().fingerprintSha256());
            assertThat(details.isEditable()).isFalse();
            pin.doClick();
            assertThat(chosen.get()).isSameAs(second.pin());
        });
    }

    @Test
    void cancelNeverReturnsTheHighlightedCertificate() throws Exception {
        var candidate = new CertificateCandidate(TlsPinTestSupport.certificate("first"), "CN=First", "CN=Issuer");
        AtomicBoolean canceled = new AtomicBoolean();
        SwingUtilities.invokeAndWait(() -> {
            JPanel panel = CertificateSelectionDialogs.selectionPanel(List.of(candidate, candidate), pin -> {
                assertThat(pin).isNull();
                canceled.set(true);
            });
            find(panel, "certificate.choice", JList.class).setSelectedIndex(1);
            find(panel, "certificate.cancel", JButton.class).doClick();
            assertThat(canceled.get()).isTrue();
        });
    }

    private static <T extends Component> T find(Container parent, String name, Class<T> type) {
        for (Component child : parent.getComponents()) {
            if (name.equals(child.getName())) return type.cast(child);
            if (child instanceof Container nested) {
                T found = find(nested, name, type);
                if (found != null) return found;
            }
        }
        return null;
    }
}
