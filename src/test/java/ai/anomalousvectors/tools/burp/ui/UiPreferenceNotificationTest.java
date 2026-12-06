package ai.anomalousvectors.tools.burp.ui;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.prefs.Preferences;

import javax.swing.SwingUtilities;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Exercises actual panel subscribers when runtime notifications cross EDT and hierarchy changes. */
@Timeout(20)
class UiPreferenceNotificationTest {
    private final ConfigState.State previousState = RuntimeConfig.getState();
    private final Preferences savedLog = Preferences.userRoot().node("ai.anomalousvectors.tools.burp.ui.LogPanel");
    private final Map<String, String> previousPreferences = new LinkedHashMap<>();
    private LogPanel log;
    private StatsPanel stats;

    @BeforeEach
    void setUp() throws Exception {
        for (String key : savedLog.keys()) previousPreferences.put(key, savedLog.get(key, ""));
        SwingUtilities.invokeAndWait(() -> {
            log = new LogPanel();
            LogPanelTestHarness.resetPanelState(log);
            stats = new StatsPanel();
            log.addNotify();
            stats.addNotify();
            applyPreferences(1, preferences("initial", false));
        });
    }

    @AfterEach
    void cleanup() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            if (log != null && log.isDisplayable()) log.removeNotify();
            if (stats != null && stats.isDisplayable()) stats.removeNotify();
            RuntimeConfig.updateState(previousState);
        });
        savedLog.clear();
        previousPreferences.forEach(savedLog::put);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void queuedOlderNotificationCannotReplaceNewerPreferences(boolean newerOnEdt) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            publishInBackground(() -> RuntimeConfig.updateState(RuntimeConfig.getState()));
            Runnable newer = () -> applyPreferences(3, preferences("newer", true));
            if (newerOnEdt) newer.run();
            else publishInBackground(newer);
        });
        assertPreferences(3, preferences("newer", true));
    }

    @Test
    void removedPanelsIgnorePendingNotificationsAndReattachWithCurrentPreferences() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            publishInBackground(() -> applyPreferences(2, preferences("queued", true)));
            log.removeNotify();
            stats.removeNotify();
            applyPreferences(3, preferences("detached", false));
        });
        SwingUtilities.invokeAndWait(() -> {
            assertThat(displayedLog()).isEqualTo(preferences("initial", false));
            assertThat(displayedStyle()).isEqualTo(1);
            log.addNotify();
            stats.addNotify();
        });
        assertPreferences(3, preferences("detached", false));
    }

    @Test
    void pendingNotificationAcrossImmediateReattachUsesCurrentPreferences() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            publishInBackground(() -> applyPreferences(2, preferences("queued", true)));
            log.removeNotify();
            stats.removeNotify();
            applyPreferences(3, preferences("reattached", false));
            log.addNotify();
            stats.addNotify();
        });
        assertPreferences(3, preferences("reattached", false));
    }

    private void assertPreferences(int style, ConfigState.LogPanelPreferences preferences) throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            assertThat(RuntimeConfig.logPanelPreferences()).isEqualTo(preferences);
            assertThat(displayedLog()).isEqualTo(preferences);
            assertThat(RuntimeConfig.statsChartStyle()).isEqualTo(style);
            assertThat(displayedStyle()).isEqualTo(style);
            assertThat(savedLog.get("filterText", "")).isEqualTo(preferences.filterText());
            assertThat(savedLog.get("lastSearch", "")).isEqualTo(preferences.searchText());
            assertThat(savedLog.get("minLevel", "")).isEqualTo(preferences.minLevel());
            assertThat(savedLog.getBoolean("filterNegative", false)).isEqualTo(preferences.filterNegative());
            assertThat(savedLog.getBoolean("pauseAutoscroll", false)).isEqualTo(preferences.pauseAutoscroll());
        });
    }

    private ConfigState.LogPanelPreferences displayedLog() {
        return (ConfigState.LogPanelPreferences) Reflect.call(log, "currentUiPreferences");
    }

    private int displayedStyle() {
        return Reflect.get(stats, "chartStyleIndex", Integer.class) + 1;
    }

    private static ConfigState.LogPanelPreferences preferences(String text, boolean options) {
        return new ConfigState.LogPanelPreferences(options ? "warn" : "info", options, text,
                options, options, options, text + "-search", options, options);
    }

    private static void applyPreferences(int style, ConfigState.LogPanelPreferences preferences) {
        RuntimeConfig.updateStatsChartStyle(style);
        RuntimeConfig.updateLogPanelPreferences(preferences);
    }

    /** Waits only for publication; queued EDT work cannot execute until the current action returns. */
    private static void publishInBackground(Runnable publication) {
        var worker = Executors.newSingleThreadExecutor();
        try {
            worker.submit(publication).get(5, TimeUnit.SECONDS);
        } catch (InterruptedException failure) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(failure);
        } catch (java.util.concurrent.ExecutionException | java.util.concurrent.TimeoutException failure) {
            throw new IllegalStateException(failure);
        } finally {
            worker.shutdownNow();
        }
    }
}
