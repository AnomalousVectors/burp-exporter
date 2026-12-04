package ai.anomalousvectors.tools.burp.ui.controller;

import static org.assertj.core.api.Assertions.assertThat;

import java.lang.reflect.Field;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import javax.swing.AbstractButton;
import javax.swing.JComboBox;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import ai.anomalousvectors.tools.burp.ui.ConfigPanel;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnectionStatus;

/** Verifies selected-connection ownership through actual Config controls and controller workers. */
class ConfigConnectionSettingsTest {
    private static final String RETEST = "Settings changed; test again.";

    @ParameterizedTest
    @MethodSource("connectionEdits")
    void completedResultIsInvalidatedByEverySelectedConnectionInput(
            ConfigState.SearchDestination destination, String field) throws Exception {
        try (Harness fixture = new Harness(destination, (selected, url) -> success())) {
            fixture.testAndAwait();
            SwingUtilities.invokeAndWait(() -> fixture.edit(field));
            assertThat(fixture.status()).isEqualTo(RETEST);
        }
    }

    private static Stream<Arguments> connectionEdits() {
        return Stream.of(ConfigState.SearchDestination.values()).flatMap(destination -> {
            String prefix = prefix(destination);
            List<String> names = switch (destination) {
                case OPEN_SEARCH -> List.of("UrlField", "UserField", "PasswordField", "ApiKeyTokenField",
                        "JwtTokenField", "CertPathField", "CertKeyPathField", "CertPassphraseField",
                        "AuthTypeCombo", "TlsModeCombo");
                case OPEN_SEARCH_AMAZON -> List.of("UrlField", "UserField", "PasswordField", "RegionField",
                        "ProfileField", "CredentialsFileField", "ConfigFileField", "AccessKeyIdField",
                        "SecretAccessKeyField", "SessionTokenField", "AuthTypeCombo", "TlsModeCombo",
                        "DeploymentTypeCombo");
                case ELASTICSEARCH -> List.of("UrlField", "UserField", "PasswordField", "ApiKeyTokenField",
                        "BearerTokenField", "CertPathField", "CertKeyPathField", "CertPassphraseField",
                        "AuthTypeCombo", "TlsModeCombo");
            };
            return names.stream().map(name -> Arguments.of(destination, prefix + name));
        });
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void unrelatedAndUnchangedControlsPreserveResult(ConfigState.SearchDestination destination) throws Exception {
        try (Harness fixture = new Harness(destination, (selected, url) -> success())) {
            fixture.testAndAwait();
            SwingUtilities.invokeAndWait(() -> {
                fixture.button("settingsCheckbox").doClick();
                fixture.text("filePathField").setText("/path/to/directory/unrelated");
                fixture.text("exporterStatsIntervalField").setText("42");
                JComboBox<?> auth = fixture.combo(prefix(destination) + "AuthTypeCombo");
                auth.setSelectedItem(auth.getSelectedItem());
                String selectedButton = switch (destination) {
                    case OPEN_SEARCH -> "openSearchSinkCheckbox";
                    case OPEN_SEARCH_AMAZON -> "openSearchAmazonDestinationRadio";
                    case ELASTICSEARCH -> "elasticSearchDestinationRadio";
                };
                fixture.button(selectedButton).doClick();
                String other = destination == ConfigState.SearchDestination.OPEN_SEARCH
                        ? "elasticSearchUrlField" : "openSearchUrlField";
                fixture.text(other).setText("https://unselected.example");
            });
            assertThat(fixture.status()).contains("Connection: Success");
        }
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void destinationSelectionInvalidatesPreviousProductResult(ConfigState.SearchDestination destination)
            throws Exception {
        try (Harness fixture = new Harness(destination, (selected, url) -> success())) {
            fixture.testAndAwait();
            SwingUtilities.invokeAndWait(() -> fixture.select(destination == ConfigState.SearchDestination.ELASTICSEARCH
                    ? ConfigState.SearchDestination.OPEN_SEARCH : ConfigState.SearchDestination.ELASTICSEARCH));
            assertThat(fixture.status()).isEqualTo(RETEST);
        }
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void importedConnectionChangeInvalidatesButUnrelatedImportPreservesResult(
            ConfigState.SearchDestination destination) throws Exception {
        try (Harness fixture = new Harness(destination, (selected, url) -> success())) {
            fixture.testAndAwait();
            SwingUtilities.invokeAndWait(() -> {
                ConfigState.State state = parsedState(ConfigJsonMapper.build(RuntimeConfig.getState()));
                fixture.panel().onImportResult(state);
            });
            assertThat(fixture.status()).contains("Connection: Success");
            SwingUtilities.invokeAndWait(() -> {
                String json = ConfigJsonMapper.build(RuntimeConfig.getState());
                fixture.panel().onImportResult(parsedState(
                        json.replace("https://original.example", "https://imported.example")));
            });
            assertThat(fixture.status()).isEqualTo(RETEST);
        }
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void lateTransportCannotPublishOrLogAfterSelectedSettingsChange(ConfigState.SearchDestination destination)
            throws Exception {
        CountDownLatch started = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        List<String> resultLogs = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if (message.contains("Test connection result")) resultLogs.add(message);
        };
        Logger.registerListener(listener);
        try (Harness fixture = new Harness(destination, (selected, url) -> {
            started.countDown();
            awaitIgnoringInterrupt(release);
            return success();
        })) {
            try {
                fixture.controller.testConnectionAsync(destination, "https://original.example");
                assertThat(started.await(2, TimeUnit.SECONDS)).isTrue();
                SwingUtilities.invokeAndWait(() -> fixture.edit(prefix(destination) + "UrlField"));
                release.countDown();
                fixture.awaitWorker();
                assertThat(fixture.status()).isEqualTo(RETEST);
                assertThat(resultLogs).isEmpty();
                fixture.testAndAwait();
                assertThat(fixture.status()).contains("Connection: Success");
            } finally {
                release.countDown();
            }
        } finally {
            Logger.unregisterListener(listener);
        }
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void queuedTestNeverReadsChangedCredentials(ConfigState.SearchDestination destination) throws Exception {
        AtomicInteger probes = new AtomicInteger();
        CountDownLatch release = new CountDownLatch(1);
        try (Harness fixture = new Harness(destination, (selected, url) -> {
            probes.incrementAndGet();
            return success();
        })) {
            fixture.executor.submit(() -> awaitIgnoringInterrupt(release));
            try {
                fixture.controller.testConnectionAsync(destination, "https://original.example");
                SwingUtilities.invokeAndWait(() -> fixture.edit(prefix(destination) + "PasswordField"));
                release.countDown();
                fixture.awaitWorker();
                assertThat(probes.get()).isZero();
                assertThat(fixture.status()).isEqualTo(RETEST);
            } finally {
                release.countDown();
            }
        }
    }

    @ParameterizedTest
    @EnumSource(ConfigState.SearchDestination.class)
    void queuedEdtCompletionCannotReplaceRetestHint(ConfigState.SearchDestination destination) throws Exception {
        try (Harness fixture = new Harness(destination, (selected, url) -> success())) {
            SwingUtilities.invokeAndWait(() -> {
                fixture.controller.testConnectionAsync(destination, "https://original.example");
                fixture.awaitWorkerWithoutEdt();
                fixture.edit(prefix(destination) + "UrlField");
            });
            SwingUtilities.invokeAndWait(() -> {});
            assertThat(fixture.status()).isEqualTo(RETEST);
        }
    }

    private static SearchConnectionStatus success() {
        return new SearchConnectionStatus("Fixture", true, "", "1", "original-settings",
                "Success", "Successful", "Verified");
    }

    private static ConfigState.State parsedState(String json) {
        try {
            return ConfigJsonMapper.parseState(json);
        } catch (java.io.IOException exception) {
            throw new AssertionError("Invalid test configuration", exception);
        }
    }

    private static String prefix(ConfigState.SearchDestination destination) {
        return switch (destination) {
            case OPEN_SEARCH -> "openSearch";
            case OPEN_SEARCH_AMAZON -> "openSearchAmazon";
            case ELASTICSEARCH -> "elasticSearch";
        };
    }

    private static void awaitIgnoringInterrupt(CountDownLatch release) {
        boolean complete = false;
        while (!complete) {
            try {
                complete = release.await(2, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                // Model a transport that can finish after Future cancellation.
            }
        }
    }

    private static final class Harness implements AutoCloseable {
        private final ExecutorService executor = Executors.newSingleThreadExecutor();
        private final AtomicReference<ConfigPanel> panel = new AtomicReference<>();
        private final ConfigController controller;
        private final ConfigState.SearchDestination destination;

        private Harness(ConfigState.SearchDestination destination, ConfigController.ConnectionProbe probe)
                throws Exception {
            this.destination = destination;
            SecureCredentialStore.clearAll();
            controller = new ConfigController(new ConfigController.Ui() {
                @Override public void onFileStatus(String message) { }
                @Override public void onControlStatus(String message) { }
                @Override public void onDatabaseStatus(String message) { panel().onDatabaseStatus(message); }
            }, executor, path -> null, (path, json, replacement) -> {}, probe);
            SwingUtilities.invokeAndWait(() -> {
                panel.set(new ConfigPanel(controller));
                select(destination);
                combo(prefix(destination) + "AuthTypeCombo").setSelectedItem("None");
                text(prefix(destination) + "UrlField").setText("https://original.example");
            });
        }

        private ConfigPanel panel() { return panel.get(); }

        private void select(ConfigState.SearchDestination selected) {
            if (!button("databaseSinkCheckbox").isSelected()) button("databaseSinkCheckbox").doClick();
            String name = switch (selected) {
                case OPEN_SEARCH -> "openSearchSinkCheckbox";
                case OPEN_SEARCH_AMAZON -> "openSearchAmazonDestinationRadio";
                case ELASTICSEARCH -> "elasticSearchDestinationRadio";
            };
            if (!button(name).isSelected()) button(name).doClick();
        }

        private void testAndAwait() throws Exception {
            controller.testConnectionAsync(destination, "https://original.example");
            awaitWorker();
            assertThat(status()).contains("Connection: Success");
        }

        private void awaitWorker() throws Exception {
            awaitWorkerWithoutEdt();
            SwingUtilities.invokeAndWait(() -> {});
        }

        private void awaitWorkerWithoutEdt() {
            try {
                executor.submit(() -> {}).get(2, TimeUnit.SECONDS);
            } catch (Exception exception) {
                throw new AssertionError("Controller worker did not finish", exception);
            }
        }

        private String status() throws Exception {
            AtomicReference<String> status = new AtomicReference<>();
            SwingUtilities.invokeAndWait(() -> status.set(((JTextArea) field("databaseStatus")).getText()));
            return status.get();
        }

        private void edit(String name) {
            Object input = field(name);
            if (input instanceof JTextField text) text.setText("changed-fixture");
            else if (input instanceof JComboBox<?> combo) {
                combo.setSelectedIndex((combo.getSelectedIndex() + 1) % combo.getItemCount());
            } else throw new AssertionError("Unsupported input " + name);
        }

        private Object field(String name) {
            try {
                Field field = ConfigPanel.class.getDeclaredField(name);
                field.setAccessible(true);
                return field.get(panel());
            } catch (ReflectiveOperationException exception) {
                throw new AssertionError(exception);
            }
        }

        private AbstractButton button(String name) { return (AbstractButton) field(name); }
        private JTextField text(String name) { return (JTextField) field(name); }
        private JComboBox<?> combo(String name) { return (JComboBox<?>) field(name); }

        /** Closes the panel on the EDT, waits for its worker and clears fixture credentials. */
        @Override
        public void close() {
            try {
                SwingUtilities.invokeAndWait(panel()::closeForUnload);
                assertThat(executor.awaitTermination(2, TimeUnit.SECONDS)).isTrue();
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                throw new AssertionError("Interrupted during fixture cleanup", exception);
            } catch (java.lang.reflect.InvocationTargetException exception) {
                throw new AssertionError("Fixture cleanup failed", exception);
            } finally {
                SecureCredentialStore.clearAll();
            }
        }
    }
}
