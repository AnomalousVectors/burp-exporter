package ai.anomalousvectors.tools.burp.sinks;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;

/**
 * Shared capture-policy helpers for startup Repeater-tab observations.
 *
 * <p>This collaborator centralizes the logic that decides whether a startup editor callback maps to
 * a logical historic Repeater tab, what capture key that observation should use, and how metadata
 * should be described in trace logs.</p>
 */
final class RepeaterTabsCapturePolicy {

    private static final String TOP_LEVEL_SLOT_PREFIX = "top-level:";

    private RepeaterTabsCapturePolicy() {}

    /**
     * Builds the capture decision for one observed Repeater-tab binding.
     *
     * <p>Startup captures require logical slot keys so distinct tabs with identical traffic still
     * export separately. Startup callbacks without an approved walker slot are treated as editor
     * noise and ignored, even when a descendant extension pane exposes a readable label. Bindings
     * whose inferred {@code tab_name} is an auxiliary message-view label (Inspector, Notes,
     * Explanations, Raw, …) are suppressed.</p>
     */
    static CaptureDecision decide(
            String fingerprint,
            RepeaterTabsIndexReporter.RepeaterTabMetadata metadata) {
        String startupSlotKey = startupSlotKey(metadata);
        String captureKey = startupSlotKey == null ? fingerprint : "slot:" + startupSlotKey;
        boolean ignoreAuxiliaryTabNameBinding = metadata != null
                && RepeaterTabMetadataHeuristics.isAuxiliaryRepeaterTabLabel(metadata.tabName());
        return new CaptureDecision(
                captureKey,
                startupSlotKey,
                startupSlotKey == null,
                ignoreAuxiliaryTabNameBinding);
    }

    static String startupSlotKey(RepeaterTabsIndexReporter.RepeaterTabMetadata metadata) {
        if (metadata == null || metadata.slotIdentityKey() == null) {
            return null;
        }
        return metadata.slotIdentityKey();
    }

    static String topLevelSlotIdentity(int paneOrdinal, String paneClass, int selectedIndex) {
        if (paneOrdinal < 0 || selectedIndex < 0) {
            return null;
        }
        return TOP_LEVEL_SLOT_PREFIX
                + paneOrdinal
                + ":"
                + safeLogValue(paneClass)
                + "#"
                + selectedIndex;
    }

    static String describeMetadata(RepeaterTabsIndexReporter.RepeaterTabMetadata metadata) {
        if (metadata == null) {
            return "tab=<null> group=<null> slot=<null> root=<null>";
        }
        return "tab=" + DiagnosticText.value(safeLogValue(metadata.tabName()))
                + " group=" + DiagnosticText.value(safeLogValue(metadata.groupName()))
                + " slot=" + DiagnosticText.value(safeLogValue(metadata.slotIdentityKey()))
                + " root=" + DiagnosticText.value(safeLogValue(metadata.rootComponentClass()));
    }

    static String safeLogValue(String value) {
        return value == null ? "<null>" : value;
    }

    /**
     * Capture-policy outcome for one observed Repeater-tab binding.
     *
     * @param captureKey capture key for this observation
     * @param startupSlotKey logical startup slot key when available
     * @param ignoreAnonymousStartupBinding whether this startup-only binding should be suppressed
     * @param ignoreAuxiliaryTabNameBinding whether the inferred tab name is a right-rail view label
     */
    static record CaptureDecision(
            String captureKey,
            String startupSlotKey,
            boolean ignoreAnonymousStartupBinding,
            boolean ignoreAuxiliaryTabNameBinding) { }
}
