package ai.anomalousvectors.tools.burp.ui.controller;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Stream;

import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore.PinnedTlsCertificate;
import ai.anomalousvectors.tools.burp.utils.search.SearchTlsSupport;
import ai.anomalousvectors.tools.burp.utils.search.SearchTlsSupport.CertificateCandidate;
import ai.anomalousvectors.tools.burp.utils.search.TlsPinTestSupport;

/** Exercises actual bundle parsing, explicit EDT consent and cancellation across all destinations. */
class ConfigControllerCertificateSelectionTest {
    @TempDir
    private Path directory;
    private final SelectionUi ui = new SelectionUi();
    private ExecutorService executor;
    private ConfigController controller;
    private ConfigState.State previousState;

    @BeforeEach
    void prepare() {
        previousState = RuntimeConfig.getState();
        RuntimeConfig.resetExportRunForTests();
        SecureCredentialStore.clearAll();
        executor = Executors.newSingleThreadExecutor();
        controller = new ConfigController(ui, executor, path -> null,
                (path, json, replacement) -> { }, settings -> null);
    }

    @AfterEach
    void restore() throws Exception {
        controller.close();
        assertThat(executor.awaitTermination(2, TimeUnit.SECONDS)).isTrue();
        SwingUtilities.invokeAndWait(() -> { });
        SecureCredentialStore.clearAll();
        RuntimeConfig.resetExportRunForTests();
        RuntimeConfig.updateState(previousState);
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void bundleRequiresChoiceAndSavesOnlyTheChosenCertificate(ConfigState.SearchDestination destination)
            throws Exception {
        Path bundle = bundle();
        PinnedTlsCertificate previous = savePrevious(destination);
        controller.importPinnedCertificateAsync(destination, bundle);
        assertThat(ui.opened.await(2, TimeUnit.SECONDS)).isTrue();
        assertThat(current(destination)).isSameAs(previous);
        assertThat(ui.candidates).hasSize(2);
        PinnedTlsCertificate chosen = ui.candidates.get(1).pin();

        SwingUtilities.invokeAndWait(() -> ui.selected.accept(chosen));
        settle();

        assertThat(current(destination)).isSameAs(chosen);
        assertThat(current(destination).fingerprintSha256()).isNotEqualTo(ui.candidates.getFirst().pin().fingerprintSha256());
        for (var other : ConfigState.SearchDestination.values()) {
            if (other != destination) assertThat(current(other).encodedBytes()).isEmpty();
        }
        assertThat(ui.dismissed.get()).isEqualTo(1);
        SwingUtilities.invokeAndWait(() -> ui.selected.accept(ui.candidates.getFirst().pin()));
        settle();
        assertThat(current(destination)).isSameAs(chosen);
        assertThat(ui.dismissed.get()).isEqualTo(1);
        assertThat(Files.readAllBytes(bundle)).isEqualTo(resource("client-chain.pem"));
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void cancelPreservesPreviousPin(ConfigState.SearchDestination destination) throws Exception {
        PinnedTlsCertificate previous = savePrevious(destination);
        controller.importPinnedCertificateAsync(destination, bundle());
        assertThat(ui.opened.await(2, TimeUnit.SECONDS)).isTrue();

        SwingUtilities.invokeAndWait(() -> ui.selected.accept(null));
        settle();

        assertThat(current(destination)).isSameAs(previous);
        assertThat(ui.dismissed.get()).isEqualTo(1);
    }

    static Stream<Arguments> retirementCases() {
        return Stream.of(ConfigState.SearchDestination.values()).flatMap(destination ->
                Stream.of("close", "config-replacement", "start-stop", "newer-import")
                        .map(action -> Arguments.of(destination, action)));
    }

    @ParameterizedTest
    @MethodSource("retirementCases")
    void retiredChoiceCannotReplaceTheCurrentPin(ConfigState.SearchDestination destination, String action)
            throws Exception {
        PinnedTlsCertificate previous = savePrevious(destination);
        controller.importPinnedCertificateAsync(destination, bundle());
        assertThat(ui.opened.await(2, TimeUnit.SECONDS)).isTrue();
        Consumer<PinnedTlsCertificate> stale = ui.selected;
        PinnedTlsCertificate stalePin = ui.candidates.get(1).pin();
        PinnedTlsCertificate expected = previous;
        switch (action) {
            case "close" -> controller.close();
            case "config-replacement" -> controller.cancelCertificateImports();
            case "start-stop" -> {
                RuntimeConfig.beginExportStart();
                RuntimeConfig.resetExportRunForTests();
            }
            case "newer-import" -> {
                Path single = directory.resolve("newer.der");
                Files.write(single, ui.candidates.getFirst().pin().encodedBytes());
                controller.importPinnedCertificateAsync(destination, single);
                settle();
                expected = current(destination);
                assertThat(expected.sourcePath()).isEqualTo(single.toAbsolutePath().toString());
            }
            default -> throw new IllegalArgumentException(action);
        }
        SwingUtilities.invokeAndWait(() -> stale.accept(stalePin));
        if (!executor.isShutdown()) settle();
        else SwingUtilities.invokeAndWait(() -> { });
        assertThat(current(destination)).isSameAs(expected);
        assertThat(ui.dismissed.get()).isEqualTo(1);
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void malformedBundleNeverOpensChooserOrReplacesPin(ConfigState.SearchDestination destination)
            throws Exception {
        Path bundle = bundle();
        PinnedTlsCertificate previous = savePrevious(destination);
        Files.writeString(bundle, "malformed trailing certificate", java.nio.file.StandardOpenOption.APPEND);

        controller.importPinnedCertificateAsync(destination, bundle);
        settle();

        assertThat(ui.opened.getCount()).isEqualTo(1);
        assertThat(current(destination)).isSameAs(previous);
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void singleCertificateImportsWithoutChooser(ConfigState.SearchDestination destination) throws Exception {
        Path single = directory.resolve("single.der");
        var pin = SearchTlsSupport.importPinnedCertificates(bundle()).getFirst().pin();
        Files.write(single, pin.encodedBytes());

        controller.importPinnedCertificateAsync(destination, single);
        settle();

        assertThat(ui.opened.getCount()).isEqualTo(1);
        assertThat(current(destination).encodedBytes()).isEqualTo(pin.encodedBytes());
    }

    private void settle() throws Exception {
        executor.submit(() -> { }).get(2, TimeUnit.SECONDS);
        SwingUtilities.invokeAndWait(() -> { });
        SwingUtilities.invokeAndWait(() -> { });
    }

    private Path bundle() throws Exception {
        return Files.write(directory.resolve("bundle.pem"), resource("client-chain.pem"));
    }

    private static byte[] resource(String name) throws Exception {
        try (var input = ConfigControllerCertificateSelectionTest.class.getResourceAsStream("/tls/" + name)) {
            if (input == null) throw new IllegalStateException("Missing public certificate fixture: " + name);
            return input.readAllBytes();
        }
    }

    private static PinnedTlsCertificate savePrevious(ConfigState.SearchDestination destination) {
        PinnedTlsCertificate pin = TlsPinTestSupport.certificate("previous");
        SecureCredentialStore.savePinnedTlsCertificate(destination.configKey(), pin);
        return pin;
    }

    private static PinnedTlsCertificate current(ConfigState.SearchDestination destination) {
        return SecureCredentialStore.loadPinnedTlsCertificate(destination.configKey());
    }

    private static final class SelectionUi implements ConfigController.Ui {
        private final CountDownLatch opened = new CountDownLatch(1);
        private final AtomicInteger dismissed = new AtomicInteger();
        private List<CertificateCandidate> candidates;
        private Consumer<PinnedTlsCertificate> selected;

        /** {@inheritDoc} */
        @Override public void onFileStatus(String message) { }
        /** {@inheritDoc} */
        @Override public void onDatabaseStatus(String message) { }
        /** {@inheritDoc} */
        @Override public void onControlStatus(String message) { }

        /** {@inheritDoc} */
        @Override
        public Runnable choosePinnedCertificate(ConfigState.SearchDestination destination,
                List<CertificateCandidate> choices, Consumer<PinnedTlsCertificate> callback) {
            assertThat(SwingUtilities.isEventDispatchThread()).isTrue();
            candidates = choices;
            selected = callback;
            opened.countDown();
            return () -> {
                assertThat(SwingUtilities.isEventDispatchThread()).isTrue();
                dismissed.incrementAndGet();
            };
        }
    }
}
