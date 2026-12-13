package ai.anomalousvectors.tools.burp.ui.controller;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.swing.SwingUtilities;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.WholeFileSave;
import ai.anomalousvectors.tools.burp.utils.config.ConfigImportReport;
import ai.anomalousvectors.tools.burp.utils.config.ConfigParseResult;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

class ConfigControllerExportTest {
    @ParameterizedTest
    @EnumSource(WholeFileSave.TargetKind.class)
    void preflightLeavesEdtResponsiveAndObtainsConsentBeforeBackgroundWrite(
            WholeFileSave.TargetKind kind) throws Exception {
        CountDownLatch inspecting = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicReference<WholeFileSave.Replacement> writtenPolicy = new AtomicReference<>();
        AtomicInteger confirmations = new AtomicInteger();
        try (var fixture = new Fixture(path -> {
            assertThat(SwingUtilities.isEventDispatchThread()).isFalse();
            inspecting.countDown();
            awaitIgnoringInterrupt(release);
            return kind;
        }, (path, json, replacement) -> {
            assertThat(SwingUtilities.isEventDispatchThread()).isFalse();
            assertThat(path).isEqualTo(Path.of("selected.json"));
            assertThat(json).isEqualTo("captured-json");
            writtenPolicy.set(replacement);
        })) {
            try {
                SwingUtilities.invokeAndWait(() -> fixture.controller.exportConfigAsync(
                        Path.of("selected.json"), "captured-json", observed -> {
                            assertThat(SwingUtilities.isEventDispatchThread()).isTrue();
                            assertThat(observed).isEqualTo(kind);
                            confirmations.incrementAndGet();
                            return consent(observed);
                        }));
                assertThat(inspecting.await(2, TimeUnit.SECONDS)).isTrue();
                SwingUtilities.invokeAndWait(() -> assertThat(confirmations).hasValue(0));
                assertThat(writtenPolicy.get()).isNull();
                release.countDown();
                fixture.awaitResult();
                assertThat(confirmations).hasValue(1);
                assertThat(writtenPolicy.get()).isEqualTo(consent(kind).orElse(null));
                assertThat(fixture.ui.statuses.getLast()).startsWith(
                        kind == WholeFileSave.TargetKind.NON_REGULAR ? "Export cancelled." : "Exported configuration to:");
            } finally {
                release.countDown();
            }
        }
    }

    @Test
    void declinedReplacementDoesNotInvokeWriter() throws Exception {
        AtomicInteger writes = new AtomicInteger();
        try (var fixture = new Fixture(path -> WholeFileSave.TargetKind.REGULAR_FILE,
                (path, json, replacement) -> writes.incrementAndGet())) {
            fixture.controller.exportConfigAsync(Path.of("declined.json"), "{}", kind -> Optional.empty());
            fixture.awaitResult();
            assertThat(writes).hasValue(0);
            assertThat(fixture.ui.statuses.getLast()).isEqualTo("Export cancelled.");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"inspection", "confirmation", "write"})
    void failureAtEachPhaseReportsFailureWithoutSuccess(String phase) throws Exception {
        AtomicInteger writes = new AtomicInteger();
        try (var fixture = new Fixture(path -> {
            if (phase.equals("inspection")) throw new IOException("fixture inspection failure");
            return WholeFileSave.TargetKind.REGULAR_FILE;
        }, (path, json, replacement) -> {
            writes.incrementAndGet();
            throw new IOException("fixture write failure");
        })) {
            fixture.controller.exportConfigAsync(Path.of("failure.json"), "{}", kind -> {
                if (phase.equals("confirmation")) throw new IllegalStateException("fixture confirmation failure");
                return consent(kind);
            });
            fixture.awaitResult();
            assertThat(writes).hasValue(phase.equals("write") ? 1 : 0);
            assertThat(fixture.ui.statuses.getLast()).startsWith("Export failed:")
                    .contains("fixture " + phase + " failure");
            assertThat(fixture.ui.statuses).noneMatch(status -> status.startsWith("Exported configuration"));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"import", "export", "close"})
    void supersededOrClosedInspectionCannotShowALatePromptOrWrite(String action) throws Exception {
        CountDownLatch inspecting = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger confirmations = new AtomicInteger();
        List<Path> writes = new CopyOnWriteArrayList<>();
        try (var fixture = new Fixture(path -> {
            inspecting.countDown();
            awaitIgnoringInterrupt(release);
            return WholeFileSave.TargetKind.REGULAR_FILE;
        }, (path, json, replacement) -> writes.add(path))) {
            try {
                fixture.controller.exportConfigAsync(Path.of("stale.json"), "{}", kind -> {
                    confirmations.incrementAndGet();
                    return consent(kind);
                });
                assertThat(inspecting.await(2, TimeUnit.SECONDS)).isTrue();
                switch (action) {
                    case "import" -> fixture.controller.importConfigAsync(Path.of("newer.json"));
                    case "export" -> fixture.controller.exportConfigAsync(
                            Path.of("newer.json"), "{}", WholeFileSave.Replacement.CREATE_NEW);
                    case "close" -> fixture.controller.close();
                    default -> throw new IllegalArgumentException(action);
                }
                release.countDown();
                fixture.drainWorkers();
                assertThat(confirmations).hasValue(0);
                assertThat(writes).doesNotContain(Path.of("stale.json"));
                if (action.equals("export")) assertThat(writes).containsExactly(Path.of("newer.json"));
            } finally {
                release.countDown();
            }
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void consentRechecksOwnershipAfterANestedUiAction(boolean close) throws Exception {
        AtomicInteger writes = new AtomicInteger();
        CountDownLatch confirmed = new CountDownLatch(1);
        try (var fixture = new Fixture(path -> WholeFileSave.TargetKind.REGULAR_FILE,
                (path, json, replacement) -> writes.incrementAndGet())) {
            fixture.controller.exportConfigAsync(Path.of("nested.json"), "{}", kind -> {
                if (close) fixture.controller.close();
                else fixture.controller.importConfigAsync(Path.of("newer.json"));
                confirmed.countDown();
                return consent(kind);
            });
            assertThat(confirmed.await(2, TimeUnit.SECONDS)).isTrue();
            SwingUtilities.invokeAndWait(() -> { });
            fixture.drainWorkers();
            assertThat(writes).hasValue(0);
        }
    }

    @Test
    void confirmedSaveStillFinishesWhenANewerImportOwnsStatus() throws Exception {
        CountDownLatch writing = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        AtomicInteger writes = new AtomicInteger();
        try (var fixture = new Fixture(path -> WholeFileSave.TargetKind.REGULAR_FILE,
                (path, json, replacement) -> {
                    writing.countDown();
                    awaitIgnoringInterrupt(release);
                    writes.incrementAndGet();
                })) {
            try {
                fixture.controller.exportConfigAsync(Path.of("confirmed.json"), "{}", ConfigControllerExportTest::consent);
                assertThat(writing.await(2, TimeUnit.SECONDS)).isTrue();
                fixture.controller.importConfigAsync(Path.of("newer.json"));
                release.countDown();
                fixture.drainWorkers();
                assertThat(writes).hasValue(1);
                assertThat(fixture.ui.statuses.getLast()).contains("newer.json");
                assertThat(fixture.ui.statuses).noneMatch(status -> status.startsWith("Exported configuration"));
            } finally {
                release.countDown();
            }
        }
    }

    @Test
    void fileAppearingAfterMissingInspectionIsNotOverwritten() throws Exception {
        Path directory = TestPathSupport.createDirectory("config-preflight-race");
        Path target = directory.resolve("config.json");
        try (var fixture = new Fixture(WholeFileSave::inspectTarget, (path, json, replacement) -> {
            Files.writeString(path, "appeared-after-inspection");
            WholeFileSave.writeUtf8(path, json, replacement);
        })) {
            fixture.controller.exportConfigAsync(target, "replacement", kind -> {
                assertThat(kind).isEqualTo(WholeFileSave.TargetKind.MISSING);
                return consent(kind);
            });
            fixture.awaitResult();
            assertThat(fixture.ui.statuses.getLast()).startsWith("Export failed:");
            assertThat(Files.readString(target)).isEqualTo("appeared-after-inspection");
            try (var files = Files.list(directory)) {
                assertThat(files.toList()).containsExactly(target);
            }
        }
    }

    private static Optional<WholeFileSave.Replacement> consent(WholeFileSave.TargetKind kind) {
        return switch (kind) {
            case MISSING -> Optional.of(WholeFileSave.Replacement.CREATE_NEW);
            case REGULAR_FILE -> Optional.of(WholeFileSave.Replacement.REPLACE_EXISTING);
            case NON_REGULAR -> Optional.empty();
        };
    }

    /** Models metadata I/O that ignores cancellation until the test releases it. */
    private static void awaitIgnoringInterrupt(CountDownLatch latch) {
        boolean complete = false;
        while (!complete) {
            try {
                complete = latch.await(2, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                // Deliberately exercises the controller's late-completion fence.
            }
        }
    }

    private static final class Fixture implements AutoCloseable {
        private final ExecutorService executor = Executors.newFixedThreadPool(3);
        private final TestUi ui = new TestUi();
        private final ConfigController controller;

        private Fixture(ConfigController.ExportTargetInspector inspector, ConfigController.ConfigExporter exporter) {
            controller = new ConfigController(ui, executor,
                    path -> new ConfigParseResult(RuntimeConfig.getState(), new ConfigImportReport()),
                    exporter, settings -> { throw new AssertionError("No connection probe expected"); },
                    path -> { throw new AssertionError("No certificate import expected"); }, inspector);
        }

        private void awaitResult() throws Exception {
            assertThat(ui.completed.await(2, TimeUnit.SECONDS)).isTrue();
            SwingUtilities.invokeAndWait(() -> { });
        }

        /** Use only after consent/write completion, or when the remaining prompt is fenced. */
        private void drainWorkers() throws Exception {
            executor.shutdown();
            assertThat(executor.awaitTermination(2, TimeUnit.SECONDS)).isTrue();
            SwingUtilities.invokeAndWait(() -> { });
        }

        @Override
        public void close() {
            controller.close();
            try {
                assertThat(executor.awaitTermination(2, TimeUnit.SECONDS)).isTrue();
                SwingUtilities.invokeAndWait(() -> { });
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new AssertionError("Interrupted while retiring the test controller", e);
            } catch (java.lang.reflect.InvocationTargetException e) {
                throw new AssertionError("EDT failed while retiring the test controller", e.getCause());
            }
        }
    }

    private static final class TestUi implements ConfigController.Ui {
        private final List<String> statuses = new CopyOnWriteArrayList<>();
        private final CountDownLatch completed = new CountDownLatch(1);

        @Override
        public void onFileStatus(String message) {
            throw new AssertionError("No file-destination status expected");
        }

        @Override
        public void onDatabaseStatus(String message) {
            throw new AssertionError("No database status expected");
        }

        @Override
        public void onControlStatus(String message) {
            assertThat(SwingUtilities.isEventDispatchThread()).isTrue();
            statuses.add(message);
            if (message.startsWith("Exported") || message.startsWith("Export failed")
                    || message.equals("Export cancelled.")) completed.countDown();
        }
    }
}
