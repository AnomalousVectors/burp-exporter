package ai.anomalousvectors.tools.burp.ui;

import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.allText;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.field;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.onEdt;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.searchCountText;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.setText;
import static ai.anomalousvectors.tools.burp.ui.LogPanelTestHarness.textPane;
import static org.assertj.core.api.Assertions.assertThat;

import java.awt.Point;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.prefs.Preferences;

import javax.swing.SwingUtilities;
import javax.swing.text.DefaultCaret;
import javax.swing.text.Highlighter;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.ui.text.IndentedWrappedPlainView;
import ai.anomalousvectors.tools.burp.ui.text.IndentedWrappedTextAreaUI;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;

/** Verifies that appearance refresh preserves the log's wrapping, data and interaction state. */
class LogPanelUiRefreshHeadlessTest {
    private final ConfigState.State previousState = RuntimeConfig.getState();
    private final Preferences preferences = Preferences.userRoot().node("ai.anomalousvectors.tools.burp.ui.LogPanel");
    private final Map<String, String> previousPreferences = new LinkedHashMap<>();
    private LogPanel panel;

    @BeforeEach
    void setUp() throws Exception {
        for (String key : preferences.keys()) previousPreferences.put(key, preferences.get(key, ""));
        panel = LogPanelTestHarness.newPanel();
        LogPanelTestHarness.resetPanelState(panel);
        LogPanelTestHarness.realize(panel);
        LogPanelTestHarness.setPaused(panel, true);
        onEdt(() -> {
            for (int i = 0; i < 30; i++) panel.onLog("INFO", "needle " + i + " long content ".repeat(25));
        });
    }

    @AfterEach
    void restore() throws Exception {
        onEdt(() -> RuntimeConfig.updateState(previousState));
        preferences.clear();
        previousPreferences.forEach(preferences::put);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void repeatedRefreshPreservesWrappingDocumentSelectionHighlightsAndViewport(boolean refreshWholePanel) {
        setText(field(panel, "log.search.field"), "needle");
        onEdt(() -> {
            var area = textPane(panel);
            var document = area.getDocument();
            var highlighter = area.getHighlighter();
            var caret = area.getCaret();
            String text = allText(panel);
            String matchCount = searchCountText(panel);
            area.setCaretPosition(35);
            area.moveCaretPosition(5);
            int dot = area.getCaret().getDot();
            int mark = area.getCaret().getMark();
            LogPanelTestHarness.setViewportY(panel, 40);
            Point viewPosition = LogPanelTestHarness.viewportPosition(panel);
            Highlighter.Highlight[] highlights = highlighter.getHighlights();
            assertThat(highlights).isNotEmpty();

            for (int i = 0; i < 4; i++) {
                if (refreshWholePanel) SwingUtilities.updateComponentTreeUI(panel);
                else area.updateUI();
                assertThat(area.getUI()).isInstanceOf(IndentedWrappedTextAreaUI.class);
                assertThat(area.getUI().getRootView(area).getView(0)).isInstanceOf(IndentedWrappedPlainView.class);
                assertThat(area.getDocument()).isSameAs(document);
                assertThat(allText(panel)).isEqualTo(text);
                assertThat(area.getHighlighter()).isSameAs(highlighter);
                assertThat(area.getCaret()).isSameAs(caret);
                assertThat(((DefaultCaret) caret).getUpdatePolicy()).isEqualTo(DefaultCaret.NEVER_UPDATE);
                assertThat(highlighter.getHighlights()).containsExactly(highlights);
                assertThat(area.getCaret().getDot()).isEqualTo(dot);
                assertThat(area.getCaret().getMark()).isEqualTo(mark);
                assertThat(LogPanelTestHarness.viewportPosition(panel)).isEqualTo(viewPosition);
                assertThat(searchCountText(panel)).isEqualTo(matchCount);
                assertThat(area.getLineWrap()).isTrue();
                assertThat(area.getWrapStyleWord()).isTrue();
                assertThat(area.isEditable()).isFalse();
            }
        });
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void refreshedLogStillFiltersSearchesAndAggregatesWithoutChangingPause(boolean refreshWholePanel) {
        setText(field(panel, "log.filter.text"), "needle");
        setText(field(panel, "log.search.field"), "needle");
        onEdt(() -> {
            if (refreshWholePanel) SwingUtilities.updateComponentTreeUI(panel);
            else textPane(panel).updateUI();
            panel.onLog("INFO", "excluded by filter");
            panel.onLog("INFO", "needle repeated");
            panel.onLog("INFO", "needle repeated");
        });
        assertThat(LogPanelTestHarness.waitFor(() -> allText(panel).contains("needle repeated  (x2)"), 2_000)).isTrue();
        assertThat(allText(panel)).doesNotContain("excluded by filter");
        assertThat(field(panel, "log.filter.text").getText()).isEqualTo("needle");
        assertThat(field(panel, "log.search.field").getText()).isEqualTo("needle");
        assertThat(LogPanelTestHarness.button(panel, "log.pause").getText()).isEqualTo("Unpause");
        assertThat(LogPanelTestHarness.waitFor(() -> searchCountText(panel).endsWith("/31"), 2_000)).isTrue();
        setText(field(panel, "log.filter.text"), "");
        assertThat(allText(panel)).contains("excluded by filter");
    }
}
