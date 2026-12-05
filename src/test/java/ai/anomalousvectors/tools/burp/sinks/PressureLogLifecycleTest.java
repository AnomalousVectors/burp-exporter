package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import javax.swing.SwingUtilities;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.ExportPressureLogThrottler;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;

/** Verifies pressure summary ownership at shared Stop, failed-Start and unload boundaries. */
class PressureLogLifecycleTest {
    private final List<String> logs = new CopyOnWriteArrayList<>();
    private final Logger.LogListener listener = (level, message) -> {
        if (message.contains("fixture_pressure=") || message.contains("websocket_comparison_unavailable=")
                || message.contains("spill_full_reject_new=")) logs.add(level + " " + message);
    };

    @BeforeEach
    void start() {
        ExportReporterLifecycle.resetForTests();
        RuntimeConfig.setExportRunning(true);
        Logger.registerListener(listener);
    }

    @AfterEach
    void stop() {
        Logger.unregisterListener(listener);
        ExportReporterLifecycle.resetForTests();
    }

    @ParameterizedTest
    @CsvSource({
            "queue,discard", "retry,discard", "spill,discard", "preparation,discard", "errors,discard",
            "queue,abort", "retry,abort", "spill,abort", "preparation,abort", "errors,abort",
            "queue,unload", "retry,unload", "spill,unload", "preparation,unload", "errors,unload"
    })
    void sharedCleanupFlushesEachOwnerOnceAndRestartGetsAnImmediateNotice(String component, String cleanup) {
        var summaries = owner(component);
        var old = RuntimeConfig.currentExportRunToken();
        summaries.record("fixture_pressure", 1, null);
        summaries.record("fixture_pressure", 2, null);
        assertThat(events()).hasSize(1);
        switch (cleanup) {
            case "abort" -> ExportReporterLifecycle.stopAndClearPendingExportWork();
            case "unload" -> ExportReporterLifecycle.stopAndClearSessionState();
            default -> {
                RuntimeConfig.setExportRunning(false);
                ExportReporterLifecycle.discardPendingRunState(0L);
            }
        }
        assertThat(events()).hasSize(2);
        assertThat(logs.getLast()).contains("fixture_pressure=3", "run=" + old.generation());
        String level = component.equals("spill") || component.equals("errors") ? "ERROR " : "WARN ";
        assertThat(events()).allMatch(line -> line.startsWith(level));
        assertThat(Reflect.get(summaries, "owner")).isNull();
        ExportReporterLifecycle.discardPendingRunState(0L);
        assertThat(events()).hasSize(2);

        RuntimeConfig.setExportRunning(true);
        summaries.record("fixture_pressure", 1, null);
        ExportRunContext.call(old, () -> {
            summaries.record("fixture_pressure", 99, null);
            summaries.finish(old);
            return null;
        });
        assertThat(events()).hasSize(3);
        assertThat(logs.getLast()).contains("fixture_pressure=1");
        RuntimeConfig.setExportRunning(false);
        ExportReporterLifecycle.discardPendingRunState(0L);
        assertThat(events()).hasSize(3);
        assertThat(Reflect.get(summaries, "owner")).isNull();
    }

    @Test
    void realQueueRejectionKeepsExactStatsAndPublishesTheFinalRemainder() {
        for (int i = 0; i < 3; i++) {
            TrafficExportQueue.recordSpillRejection(TrafficSpillFileQueue.OfferResult.REJECTED_LIMIT, false);
        }
        assertThat(ExportStats.getTrafficDropReasonCount("spill_full_reject_new")).isEqualTo(3);
        assertThat(events()).hasSize(1);
        RuntimeConfig.setExportRunning(false);
        ExportReporterLifecycle.discardPendingRunState(0L);
        assertThat(events()).hasSize(2);
        assertThat(logs.getLast()).contains("spill_full_reject_new=3");
        assertThat(ExportStats.getTrafficDropReasonCount("spill_full_reject_new")).isEqualTo(3);
    }

    @Test
    void realLivePreparationComparisonKeepsExactStatsAndItsFinalWarning() {
        var token = RuntimeConfig.currentExportRunToken();
        for (int i = 0; i < 3; i++) LiveTrafficPreparation.comparisonUnavailable(token, null);
        assertThat(ExportStats.getSkipReasonCount("websocket_comparison_unavailable")).isEqualTo(3);
        assertThat(events()).hasSize(1);
        RuntimeConfig.setExportRunning(false);
        ExportReporterLifecycle.discardPendingRunState(0L);
        assertThat(events()).hasSize(2);
        assertThat(logs.getLast()).contains("websocket_comparison_unavailable=3");
    }

    private List<String> events() {
        try {
            SwingUtilities.invokeAndWait(() -> { });
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        } catch (java.lang.reflect.InvocationTargetException e) {
            throw new IllegalStateException(e.getCause());
        }
        return List.copyOf(logs);
    }

    private static ExportPressureLogThrottler.RunScoped owner(String component) {
        return switch (component) {
            case "retry" -> Reflect.getStatic(IndexingRetryCoordinator.class,
                    "RETRY_PRESSURE_LOGS", ExportPressureLogThrottler.RunScoped.class);
            case "spill" -> Reflect.get(Reflect.getStatic(TrafficExportQueue.class,
                    "spillQueue", TrafficSpillFileQueue.class), "failures", ExportPressureLogThrottler.RunScoped.class);
            case "preparation", "errors" -> Reflect.getStatic(LiveTrafficPreparation.class,
                    component.equals("errors") ? "ERROR_LOGS" : "PRESSURE_LOGS",
                    ExportPressureLogThrottler.RunScoped.class);
            default -> Reflect.getStatic(TrafficExportQueue.class,
                    "OVERFLOW_LOGS", ExportPressureLogThrottler.RunScoped.class);
        };
    }
}
