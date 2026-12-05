package ai.anomalousvectors.tools.burp.utils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.testutils.TestPathSupport;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Tests low-disk refusal and forced-stop control synchronization. */
class DiskSpaceGuardTest {

    @Test
    void delayedLowDiskNotificationCannotStopAReplacementRun() throws Exception {
        Path root = TestPathSupport.createDirectory("low-disk-stale-notification");
        AtomicReference<String> status = new AtomicReference<>();
        AtomicInteger forcedStops = new AtomicInteger();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Logger.LogListener held = (level, message) -> {
            if (!message.startsWith("Low disk space:")) return;
            entered.countDown();
            try {
                if (!release.await(10L, TimeUnit.SECONDS)) throw new AssertionError("Fixture timed out");
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                throw new IllegalStateException(interrupted);
            }
        };
        configureFilesOnlyRun(root);
        ControlStatusBridge.register(status::set);
        ExportControlBridge.registerForcedStopped(forcedStops::incrementAndGet);
        DiskSpaceGuard.setUsableSpaceOverride(ignored -> DiskSpaceGuard.MIN_FREE_BYTES - 1L);
        Logger.registerListener(held);
        try (var worker = Executors.newSingleThreadExecutor()) {
            var notification = worker.submit(() -> assertThrows(DiskSpaceGuard.LowDiskSpaceException.class,
                    () -> DiskSpaceGuard.ensureWritable(root, 1L, "fixture")));
            try {
                assertThat(entered.await(5L, TimeUnit.SECONDS)).isTrue();
                RuntimeConfig.setExportRunning(false);
                RuntimeConfig.setExportRunning(true);
            } finally {
                release.countDown();
                notification.get(5L, TimeUnit.SECONDS);
            }
            assertThat(RuntimeConfig.isExportRunning()).isTrue();
            assertThat(status.get()).isNull();
            assertThat(forcedStops).hasValue(0);
        } finally {
            release.countDown();
            Logger.unregisterListener(held);
            DiskSpaceGuard.resetForTests();
            ControlStatusBridge.clear();
            ExportControlBridge.clear();
            ExportReporterLifecycle.resetForTests();
            java.nio.file.Files.deleteIfExists(root);
        }
    }

    @Test
    void ensureWritable_filesOnlyRunForcesStopAndNotifiesControls() throws Exception {
        Path root = TestPathSupport.createDirectory("low-disk-forced-stop");
        AtomicReference<String> status = new AtomicReference<>();
        AtomicInteger forcedStops = new AtomicInteger();
        try {
            configureFilesOnlyRun(root);
            ControlStatusBridge.register(status::set);
            ExportControlBridge.registerForcedStopped(forcedStops::incrementAndGet);
            DiskSpaceGuard.setUsableSpaceOverride(
                    ignored -> DiskSpaceGuard.MIN_FREE_BYTES - 1L);

            DiskSpaceGuard.LowDiskSpaceException refusal = assertThrows(
                    DiskSpaceGuard.LowDiskSpaceException.class,
                    () -> DiskSpaceGuard.checkWritable(root.resolve("tool-burp-traffic.ndjson"), 1L, "test"));
            assertThat(refusal.userMessage()).isEqualTo("Stopped due to low disk space");
            assertThat(RuntimeConfig.isExportRunning()).isTrue();
            assertThat(status.get()).isNull();
            assertThat(forcedStops).hasValue(0);

            assertThatThrownBy(() ->
                    DiskSpaceGuard.ensureWritable(root.resolve("tool-burp-traffic.ndjson"), 1L, "test"))
                    .isInstanceOf(DiskSpaceGuard.LowDiskSpaceException.class)
                    .hasMessageContaining("Low disk space");

            assertThat(RuntimeConfig.isExportRunning()).isFalse();
            assertThat(status.get()).isEqualTo("Stopped due to low disk space");
            assertThat(forcedStops).hasValue(1);
        } finally {
            DiskSpaceGuard.resetForTests();
            ControlStatusBridge.clear();
            ExportControlBridge.clear();
            ExportReporterLifecycle.resetForTests();
            java.nio.file.Files.deleteIfExists(root);
        }
    }

    private static void configureFilesOnlyRun(Path root) {
        RuntimeConfig.updateState(new ConfigState.State(
                List.of(ConfigKeys.SRC_TRAFFIC), ConfigKeys.SCOPE_ALL, List.of(),
                new ConfigState.Sinks(true, root.toString(), true, false, false, "", "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, List.of("proxy"),
                ConfigState.DEFAULT_FINDINGS_SEVERITIES, null));
        RuntimeConfig.setExportRunning(true);
    }
}
