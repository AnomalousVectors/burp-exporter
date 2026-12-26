package ai.anomalousvectors.tools.burp.ui;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.concurrent.BulkHttpTiming;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotExportEngine;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.TrafficToolCatalog.Tool;
import ai.anomalousvectors.tools.burp.utils.search.BulkByteBudget;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;

import java.text.DecimalFormat;
import java.text.DecimalFormatSymbols;
import java.text.FieldPosition;
import java.text.NumberFormat;
import java.text.ParsePosition;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.LongFunction;
import java.util.function.ToLongFunction;

/**
 * Display formatters and chart-scale helpers for {@link StatsPanel}.
 *
 * <p>Metric formatters read from {@link ExportStats} without Swing state. Chart helpers
 * operate on their supplied numeric values.</p>
 *
 * <p>The methods are stateless and safe to call from the EDT or a Stop worker.</p>
 */
final class StatsPanelFormatters {

    /** Y-axis tick labels stay at or below this value by rolling KiB → MiB → GiB (or MiB → GiB). */
    static final double AXIS_TICK_LABEL_MAX = 999.0;

    /** Readable tick steps above the small whole-unit range. */
    private static final double[] NICE_TICK_STEPS = { 1.0, 2.5, 5.0, 10.0 };

    private StatsPanelFormatters() {}

    /** Keeps panel, clipboard and Stop values together on a single session snapshot. */
    static Map<String, String> databaseBulk() {
        var timing = BulkHttpTiming.snapshot();
        Map<String, String> rows = new LinkedHashMap<>();
        rows.put("Bulk Response Protocols", timing.protocols());
        rows.put("Bulk Attempts / Payload", formatWhole(timing.requests()) + " / "
                + formatBytesHuman(timing.requestBytes()));
        rows.put("Bulk Permit Wait (ms)", formatWhole(timing.permitWaitMs()));
        rows.put("Bulk HTTP Time (ms)", formatWhole(timing.httpMs()));
        return rows;
    }

    /** Formats source-processing counts independently of destination delivery queues. */
    static String startupBacklogs(Map<StartupSnapshotCoordinator.Lane, StartupSnapshotCoordinator.Status> states) {
        if (states.isEmpty()) return "-";
        List<String> parts = new ArrayList<>();
        for (StartupSnapshotCoordinator.Status status : StartupSnapshotCoordinator.Status.values()) {
            long count = states.values().stream().filter(value -> value == status).count();
            if (count > 0) parts.add(statusLabel(status) + " " + count);
        }
        return String.join(" / ", parts);
    }

    /** Formats stable per-source details for the tooltip and clipboard snapshot. */
    static String startupBacklogDetails(
            Map<StartupSnapshotCoordinator.Lane, StartupSnapshotCoordinator.Status> states) {
        List<String> parts = new ArrayList<>();
        for (StartupSnapshotCoordinator.Lane lane : StartupSnapshotCoordinator.Lane.values()) {
            StartupSnapshotCoordinator.Status status = states.get(lane);
            if (status == null) continue;
            String source = switch (lane) {
                case FINDINGS -> "Findings";
                case SITEMAP -> "Sitemap";
                case PROXY_HISTORY -> Tool.PROXY_HISTORY.displayLabel() + " (HTTP)";
                case PROXY_WEBSOCKET -> Tool.PROXY_HISTORY.displayLabel() + " (WebSocket)";
                case REPEATER_TABS -> Tool.REPEATER_TABS.displayLabel();
            };
            parts.add(source + ": " + statusLabel(status));
        }
        return parts.isEmpty() ? "-" : String.join("; ", parts);
    }

    private static String statusLabel(StartupSnapshotCoordinator.Status status) {
        return switch (status) {
            case WAITING -> "Waiting";
            case ACTIVE -> "Active";
            case FINISHED -> "Finished";
            case FAILED -> "Failed";
            case CANCELED -> "Canceled";
        };
    }

    /** Formats rejected new documents, rejected requeues and expiry using shared reason totals. */
    static String trafficSpillDropReasons() {
        long rejected = ExportStats.getTrafficDropReasonCount("spill_full_reject_new")
                + ExportStats.getTrafficDropReasonCount("spill_low_disk_reject_new")
                + ExportStats.getTrafficDropReasonCount("spill_failure_reject_new")
                + ExportStats.getTrafficDropReasonCount("spill_rejected_drop_oldest")
                + ExportStats.getTrafficDropReasonCount("spill_low_disk_drop_oldest");
        long requeued = ExportStats.getTrafficDropReasonCount("spill_full_reject_requeue")
                + ExportStats.getTrafficDropReasonCount("spill_low_disk_reject_requeue")
                + ExportStats.getTrafficDropReasonCount("spill_failure_reject_requeue")
                + ExportStats.getTrafficDropReasonCount("spill_requeue_failed_drop")
                + ExportStats.getTrafficDropReasonCount("spill_requeue_low_disk_drop");
        return formatWhole(rejected) + " / " + formatWhole(requeued) + " / "
                + formatWhole(ExportStats.getTrafficSpillExpiredPruned());
    }

    /**
     * Y-axis label and tick scaling for throughput byte-rate charts (dataset values are KiB/s).
     *
     * @param maxKiBPerSec largest visible curve value in KiB/s, before headroom
     * @param headroomMultiplier applied to max when picking the display unit (matches chart range)
     */
    static ChartAxisScale chooseByteRateAxisScale(double maxKiBPerSec, double headroomMultiplier) {
        return chooseAxisScale(
                maxKiBPerSec, headroomMultiplier,
                new String[] { "KiB per second", "MiB per second", "GiB per second" },
                new double[] { 1.0, 1024.0, 1024.0 * 1024.0 });
    }

    /**
     * Y-axis label and tick scaling for the JVM heap chart (dataset values are MiB).
     */
    static ChartAxisScale chooseMemoryAxisScale(double maxMiB, double headroomMultiplier) {
        return chooseAxisScale(
                maxMiB, headroomMultiplier,
                new String[] { "MiB", "GiB" },
                new double[] { 1.0, 1024.0 });
    }

    private static ChartAxisScale chooseAxisScale(
            double maximumInBaseUnits,
            double headroomMultiplier,
            String[] labels,
            double[] divisorsFromBase) {
        for (int unitIndex = 0; unitIndex < labels.length; unitIndex++) {
            double displayUpper = rangeCeiling(
                    maximumInBaseUnits / divisorsFromBase[unitIndex], headroomMultiplier);
            boolean lastUnit = unitIndex == labels.length - 1;
            if (displayUpper <= AXIS_TICK_LABEL_MAX || lastUnit) {
                return new ChartAxisScale(labels[unitIndex], divisorsFromBase[unitIndex]);
            }
        }
        throw new AssertionError("unreachable");
    }

    /**
     * Range maximum in stored units after headroom and a readable tick ceiling in display units
     * (e.g. raw 3.9 GiB → 4 GiB → {@code 4 * 1024} MiB).
     */
    static double rangeUpperInBaseUnits(double maxInBaseUnits, double headroomMultiplier, ChartAxisScale scale) {
        double niceDisplayUpper = rangeCeiling(
                maxInBaseUnits / scale.displayDivisor(),
                headroomMultiplier);
        return niceDisplayUpper * scale.displayDivisor();
    }

    /**
     * Y-axis ceiling aligned to readable whole-unit ticks after adding visual headroom.
     *
     * @param maxValue largest visible curve value, including interpolation where enabled
     * @param headroomMultiplier multiplier applied before choosing tick spacing
     * @return positive axis upper bound
     */
    static double rangeCeiling(double maxValue, double headroomMultiplier) {
        if (maxValue <= 0.0) {
            return 1.0;
        }
        double headroom = headroomMultiplier > 0.0 ? headroomMultiplier : 1.0;
        double rawUpper = maxValue * headroom;
        double step = integerDisplayTickStep(rawUpper);
        return Math.max(2.0, Math.ceil(rawUpper / step)) * step;
    }

    /**
     * Tick step in display units (whole numbers only) targeting about four labels on the axis.
     */
    static double integerDisplayTickStep(double rangeUpper) {
        double target = rangeUpper / 4.0;
        if (target <= 1.0) {
            return 1.0;
        }
        if (target <= 5.0) {
            return 5.0;
        }
        double magnitude = Math.pow(10.0, Math.floor(Math.log10(target)));
        for (double candidate : NICE_TICK_STEPS) {
            double step = candidate * magnitude;
            if (step >= target) {
                return step;
            }
        }
        return 10.0 * magnitude;
    }

    /**
     * Formats range-axis ticks as whole display units ({@code divisor} converts stored values).
     */
    static NumberFormat axisTickNumberFormat(double divisor) {
        DecimalFormat pattern = new DecimalFormat("#,##0", DecimalFormatSymbols.getInstance(Locale.ROOT));
        return new NumberFormat() {
            @Override
            public StringBuffer format(double number, StringBuffer toAppendTo, FieldPosition pos) {
                return pattern.format(Math.round(number / divisor), toAppendTo, pos);
            }

            @Override
            public StringBuffer format(long number, StringBuffer toAppendTo, FieldPosition pos) {
                return format((double) number, toAppendTo, pos);
            }

            @Override
            public Number parse(String source, ParsePosition parsePosition) {
                return null;
            }
        };
    }

    /** Label and divisor from stored units to display units. */
    record ChartAxisScale(String label, double displayDivisor) {}

    /**
     * Formats an epoch-ms timestamp as a compact "Xs ago" label.
     *
     * <p>Returns {@code "never"} when the timestamp is non-positive (no success recorded yet),
     * and scales to seconds, minutes, hours, or days as age grows. Used for the OpenSearch
     * connection-health Last Success row.</p>
     */
    static String formatRelativeTime(long epochMs) {
        return formatRelativeTime(epochMs, System.currentTimeMillis());
    }

    /**
     * Testable variant that accepts a caller-supplied "now" so unit tests can exercise each
     * unit boundary (seconds, minutes, hours, days) without relying on real wall-clock time.
     */
    static String formatRelativeTime(long epochMs, long nowMs) {
        if (epochMs <= 0) {
            return "never";
        }
        long delta = nowMs - epochMs;
        if (delta < 0) {
            delta = 0;
        }
        long seconds = delta / 1000L;
        if (seconds < 60) {
            return seconds + "s ago";
        }
        long minutes = seconds / 60L;
        if (minutes < 60) {
            return minutes + "m ago";
        }
        long hours = minutes / 60L;
        if (hours < 24) {
            return hours + "h ago";
        }
        long days = hours / 24L;
        return days + "d ago";
    }

    /**
     * Formats spill backlog as {@code "N docs (X.X MiB)"}.
     */
    static String formatSpillQueue(long docs, long bytes) {
        double mib = bytes / (1024.0 * 1024.0);
        return formatWhole(docs) + " docs (" + formatOneDecimal(mib) + " MiB)";
    }

    /**
     * Summarizes database export totals on one line: docs, size, and failure count.
     */
    static String formatExportedSummary(long docs, String sizeHuman, long failures) {
        return formatWhole(docs) + " docs · " + sizeHuman + " · " + formatWhole(failures) + " failures";
    }

    /**
     * Lists per-index retry-queue depths, omitting indexes at zero. Returns {@code "—"} when
     * every queue is empty.
     */
    static String formatRetryQueueDepthSummary() {
        return formatPerIndexNonZero(
                indexKey -> (long) IndexingRetryCoordinator.getInstance()
                        .getQueueSize(RuntimeConfig.indexNameForKey(indexKey)),
                value -> formatWhole(value) + " queued");
    }

    /** Lists unique search-document prefix truncations by index, omitting indexes at zero. */
    static String formatBodyTruncationsByIndex() {
        return formatPerIndexNonZero(ExportStats::getSearchBodyPrefixTruncations, StatsPanelFormatters::formatWhole);
    }

    /** Formats current reserved snapshot build-ahead capacity and its fixed envelope. */
    static String formatSnapshotBuildAhead() {
        return formatBytesHuman(ExportStats.getSnapshotBuildAheadReservedBytes())
                + " / " + formatBytesHuman(SnapshotExportEngine.maxBuildAheadBytes())
                + " (" + formatWhole(ExportStats.getSnapshotBuildAheadReservedPermits())
                + " / " + formatWhole(SnapshotExportEngine.maxBuildAheadPermits()) + " permits)";
    }

    /** Formats the run peak of reserved snapshot build-ahead capacity. */
    static String formatPeakSnapshotBuildAhead() {
        long bytes = ExportStats.getPeakSnapshotBuildAheadReservedBytes();
        int permits = ExportStats.getPeakSnapshotBuildAheadReservedPermits();
        if (bytes <= 0L && permits <= 0) {
            return "—";
        }
        return formatBytesHuman(bytes) + " (" + formatWhole(permits) + " permits)";
    }

    /**
     * Returns the total retry-queue doc count across all exporter indexes.
     */
    static int totalRetryQueueDocs() {
        IndexingRetryCoordinator coordinator = IndexingRetryCoordinator.getInstance();
        int total = 0;
        for (String indexKey : ExportStats.getIndexKeys()) {
            total += coordinator.getQueueSize(RuntimeConfig.indexNameForKey(indexKey));
        }
        return total;
    }

    /**
     * Returns the total estimated retry-queue bytes across all exporter indexes.
     */
    static long totalRetryQueueBytes() {
        IndexingRetryCoordinator coordinator = IndexingRetryCoordinator.getInstance();
        long total = 0L;
        for (String indexKey : ExportStats.getIndexKeys()) {
            total += coordinator.getQueueBytesEstimate(RuntimeConfig.indexNameForKey(indexKey));
        }
        return total;
    }

    /**
     * Formats a run peak queue depth as {@code "N docs (X.X MiB)"}, or {@code "—"} when zero.
     */
    static String formatPeakQueueDepth(int docs, long bytes) {
        if (docs <= 0 && bytes <= 0) {
            return "—";
        }
        return formatSpillQueue(Math.max(0, docs), Math.max(0L, bytes));
    }

    /**
     * Lists per-index oldest queued ages, omitting empty queues. Returns {@code "—"} when none
     * are queued.
     */
    static String formatOldestQueuedAgeSummary() {
        return formatPerIndexNonZero(
                ExportStats::getOldestQueuedAgeMs,
                ageMs -> formatOneDecimal(ageMs / 1000.0) + "s");
    }

    private static String formatPerIndexNonZero(
            ToLongFunction<String> valueForKey,
            LongFunction<String> formatValue) {
        List<String> sortedKeys = new ArrayList<>(ExportStats.getIndexKeys());
        sortedKeys.sort((left, right) -> left.compareToIgnoreCase(right));
        List<String> parts = new ArrayList<>();
        for (String indexKey : sortedKeys) {
            long value = valueForKey.applyAsLong(indexKey);
            if (value > 0) {
                parts.add(indexKey + ": " + formatValue.apply(value));
            }
        }
        if (parts.isEmpty()) {
            return "—";
        }
        return String.join(", ", parts);
    }

    /**
     * Builds a compact "reason=N" summary from the skip-reason counters, showing {@code "-"}
     * when nothing has been skipped yet. Stable key order is guaranteed by
     * {@link ExportStats#getSkipReasonCounts()}.
     */
    static String formatSkipReasons() {
        return formatReasons(ExportStats.getSkipReasonCounts());
    }

    /**
     * Builds a compact stable summary of permanent-drop reason totals.
     *
     * @return space-separated {@code reason=count} values, or {@code "-"} when empty
     */
    static String formatPermanentDropReasons() {
        return formatReasons(ExportStats.getPermanentDropReasonCounts());
    }

    private static String formatReasons(Map<String, Long> reasons) {
        if (reasons.isEmpty()) {
            return "-";
        }
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (Map.Entry<String, Long> entry : reasons.entrySet()) {
            if (!first) {
                sb.append(' ');
            }
            sb.append(entry.getKey()).append('=').append(formatWhole(entry.getValue()));
            first = false;
        }
        return sb.toString();
    }

    static String formatWhole(long value) {
        return String.format(Locale.ROOT, "%,d", value);
    }

    /** Converts an internal underscore-separated metric key to its stable display label. */
    static String formatKeyLabel(String key) {
        if (key == null || key.isBlank()) {
            return "";
        }
        String[] parts = key.toLowerCase(Locale.ROOT).replace('_', ' ').split("\\s+");
        StringBuilder label = new StringBuilder();
        for (String part : parts) {
            if (part.isEmpty()) {
                continue;
            }
            if (!label.isEmpty()) {
                label.append(' ');
            }
            label.append(Character.toUpperCase(part.charAt(0))).append(part.substring(1));
        }
        return label.toString();
    }

    /** Formats one fractional digit with locale-independent punctuation. */
    static String formatOneDecimal(double value) {
        return String.format(Locale.ROOT, "%.1f", value);
    }

    /**
     * Formats bytes with the existing Stats display labels ({@code KB}, {@code MB}, {@code GB}).
     *
     * <p>The thresholds remain powers of 1024 for compatibility with the established UI. Use
     * {@link #formatBytesHuman(long)} for explicitly labeled IEC units.</p>
     */
    static String formatBytesKbMbGb(long bytes) {
        long safeBytes = Math.max(0L, bytes);
        double value = safeBytes;
        String unit = "B";
        if (safeBytes >= 1024L * 1024L * 1024L) {
            value = safeBytes / (1024.0 * 1024.0 * 1024.0);
            unit = "GB";
        } else if (safeBytes >= 1024L * 1024L) {
            value = safeBytes / (1024.0 * 1024.0);
            unit = "MB";
        } else if (safeBytes >= 1024L) {
            value = safeBytes / 1024.0;
            unit = "KB";
        }
        return "B".equals(unit)
                ? formatWhole(safeBytes) + " " + unit
                : formatOneDecimal(value) + " " + unit;
    }

    /** Formats a used/max byte pair with the established KB/MB/GB labels. */
    static String formatBytesPair(long used, long max) {
        String usedText = used >= 0L ? formatBytesKbMbGb(used) : "n/a";
        String maxText = max > 0L ? formatBytesKbMbGb(max) : "n/a";
        return usedText + " / " + maxText;
    }

    /** Formats a used/max byte pair and appends the percentage when both values are available. */
    static String formatBytesPairWithPercent(long used, long max) {
        String paired = formatBytesPair(used, max);
        if (used < 0L || max <= 0L) {
            return paired;
        }
        return paired + " (" + formatPercentOfMax(used, max) + ")";
    }

    /** Formats one byte value and its percentage of a maximum. */
    static String formatBytesWithPercentOf(long value, long max) {
        if (value < 0L) {
            return "n/a";
        }
        if (max <= 0L) {
            return formatBytesKbMbGb(value);
        }
        return formatBytesKbMbGb(value) + " (" + formatPercentOfMax(value, max) + ")";
    }

    /** Formats a pair of process counters, retaining unavailable sentinels. */
    static String formatIntPair(int first, int second) {
        String firstText = first >= 0 ? formatWhole(first) : "n/a";
        String secondText = second >= 0 ? formatWhole(second) : "n/a";
        return firstText + " / " + secondText;
    }

    /** Formats a non-negative duration compactly in milliseconds, seconds, or minutes. */
    static String formatDurationMsCompact(long millis) {
        long safe = Math.max(0L, millis);
        if (safe < 1_000L) {
            return formatWhole(safe) + " ms";
        }
        if (safe < 60_000L) {
            return formatOneDecimal(safe / 1_000.0) + " s";
        }
        return formatOneDecimal(safe / 60_000.0) + " m";
    }

    private static String formatPercentOfMax(long numerator, long denominator) {
        return formatOneDecimal((numerator * 100.0) / denominator) + "%";
    }

    /**
     * Formats a byte count for a Misc Stats row, choosing KiB / MiB / GiB scale automatically.
     * Returns {@code "-"} for negative inputs so callers can feed "missing" sentinels through
     * without guarding each call site.
     */
    static String formatBytesHuman(long bytes) {
        if (bytes < 0) {
            return "-";
        }
        if (bytes < 1024L) {
            return bytes + " B";
        }
        double kib = bytes / 1024.0;
        if (kib < 1024.0) {
            return formatOneDecimal(kib) + " KiB";
        }
        double mib = kib / 1024.0;
        if (mib < 1024.0) {
            return formatOneDecimal(mib) + " MiB";
        }
        double gib = mib / 1024.0;
        return formatOneDecimal(gib) + " GiB";
    }

    /**
     * Formats remaining shared capacity cooldown for Misc Stats.
     *
     * @param remainingMs milliseconds remaining; {@code <= 0} renders as an em dash
     * @return human-readable cooldown remainder
     */
    static String formatCooldownRemaining(long remainingMs) {
        if (remainingMs <= 0L) {
            return "—";
        }
        if (remainingMs < 1_000L) {
            return remainingMs + " ms";
        }
        return formatOneDecimal(remainingMs / 1_000.0) + " s";
    }

    /**
     * Returns the live bulk byte budget, or the last active value after Stop reset the controller.
     */
    static long displayedBulkByteBudget() {
        long lastActive = ExportStats.getLastActiveBulkByteBudget();
        return !RuntimeConfig.isExportRunning() && lastActive > 0L
                ? lastActive
                : BulkByteBudget.currentMaxBytes();
    }

    /**
     * Returns the live snapshot flush cap, or the last active value after Stop reset the controller.
     */
    static int displayedSnapshotFlushCap() {
        int lastActive = ExportStats.getLastActiveSnapshotFlushCap();
        return !RuntimeConfig.isExportRunning() && lastActive > 0
                ? lastActive
                : BulkByteBudget.maxInFlightFlushes();
    }

    /**
     * Formats the Yes/No Soft Outage gauge.
     *
     * @param active whether soft capacity outage mode is active
     * @return {@code Yes} or {@code No}
     */
    static String formatSoftOutage(boolean active) {
        return active ? "Yes" : "No";
    }

    /**
     * Formats the Overview {@code Authorization Failures} gauge.
     *
     * @return {@code No} when inactive, otherwise pause duration, retained backlog, and next probe
     */
    static String formatAuthorizationRecovery() {
        IndexingRetryCoordinator coordinator = IndexingRetryCoordinator.getInstance();
        if (!coordinator.isAuthorizationRecoveryPaused()) {
            return "No";
        }
        long now = System.currentTimeMillis();
        long pausedSeconds = Math.max(0L, (now - coordinator.getAuthorizationPausedAtMs()) / 1_000L);
        long nextProbeSeconds = Math.max(
                0L,
                (coordinator.getNextAuthorizationProbeAtMs() - now + 999L) / 1_000L);
        int retained = coordinator.getTotalQueueSize()
                + ai.anomalousvectors.tools.burp.sinks.TrafficExportQueue.getCurrentSize()
                + ai.anomalousvectors.tools.burp.sinks.TrafficExportQueue.getCurrentSpillSize();
        return "Paused " + formatDurationSeconds(pausedSeconds)
                + " · " + formatWhole(retained) + " retained"
                + " · probe " + nextProbeSeconds + "s";
    }

    private static String formatDurationSeconds(long seconds) {
        if (seconds < 60L) {
            return seconds + "s";
        }
        long minutes = seconds / 60L;
        if (minutes < 60L) {
            return minutes + "m";
        }
        return (minutes / 60L) + "h " + (minutes % 60L) + "m";
    }

    /**
     * Formats Overview Traffic Spill status.
     *
     * @param status spill status; {@code null} treated as Ready
     * @return {@code Ready}, {@code In use}, or {@code Full}
     */
    static String formatSpillStatus(ai.anomalousvectors.tools.burp.utils.ExportAdmissionController.SpillStatus status) {
        if (status == null) {
            return "Ready";
        }
        return switch (status) {
            case READY -> "Ready";
            case IN_USE -> "In use";
            case FULL -> "Full";
        };
    }

}
