package ai.anomalousvectors.tools.burp.utils.config;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import tools.jackson.databind.JsonNode;

/**
 * Canonical allowlists for configuration import: known object keys and enumerated values.
 *
 * <p>Centralizes import-time validation so {@link Json} parsing and UI messaging stay aligned with
 * {@link ConfigKeys}, {@link ConfigState} defaults, and {@link ExportFieldRegistry}.</p>
 */
public final class ConfigImportCatalog {

    public static final List<String> ROOT_KEYS = List.of(
            "version",
            "dataSources",
            "dataSourceOptions",
            "scope",
            "sinks",
            "indexNames",
            "ui",
            "exportFields");

    public static final List<String> DATA_SOURCE_OPTIONS_KEYS = List.of(
            "settings",
            "traffic",
            "sitemap",
            "issues",
            "findings",
            "exporter",
            "exporterStatsIntervalSeconds");

    public static final List<String> INDEX_NAMES_KEYS = List.of("baseTemplate");

    public static final List<String> UI_KEYS = List.of("stats", "log");

    public static final List<String> UI_STATS_KEYS = List.of("chartStyle");

    public static final List<String> UI_LOG_KEYS = List.of(
            "minLevel",
            "pauseAutoscroll",
            "filterText",
            "filterCase",
            "filterRegex",
            "filterNegative",
            "searchText",
            "searchCase",
            "searchRegex");

    public static final Set<String> KNOWN_DATA_SOURCES = Set.of(
            ConfigKeys.SRC_SETTINGS,
            ConfigKeys.SRC_SITEMAP,
            ConfigKeys.SRC_FINDINGS,
            ConfigKeys.SRC_TRAFFIC,
            ConfigKeys.SRC_EXPORTER);

    /** Stable export order for {@code dataSources} inclusion arrays. */
    public static final List<String> DATA_SOURCES_EXPORT_ORDER = List.of(
            ConfigKeys.SRC_SETTINGS,
            ConfigKeys.SRC_SITEMAP,
            ConfigKeys.SRC_FINDINGS,
            ConfigKeys.SRC_TRAFFIC,
            ConfigKeys.SRC_EXPORTER);

    public static final Set<String> KNOWN_EXPORT_INDEXES =
            Set.copyOf(ExportFieldRegistry.INDEX_ORDER);

    private ConfigImportCatalog() { }

    /**
     * Returns every data source available in the running Burp edition.
     *
     * @param communityEdition whether Community Edition capability limits apply
     * @return immutable source keys in export order
     */
    public static List<String> allDataSourcesForEdition(boolean communityEdition) {
        List<String> out = new ArrayList<>();
        for (String source : DATA_SOURCES_EXPORT_ORDER) {
            if (!DataSourceCapabilityPolicy.isAvailableInEdition(source, communityEdition)) {
                continue;
            }
            out.add(source);
        }
        return List.copyOf(out);
    }

    /**
     * Returns {@code null} to omit {@code dataSources} from exported JSON when every source for
     * this edition is selected; otherwise returns the selected sources in export order. An empty
     * list means explicit none.
     *
     * @param sources selected source keys; null or empty means explicit none
     * @param communityEdition whether Community Edition defaults apply
     * @return ordered selected keys, or {@code null} when the edition default can be omitted
     */
    public static List<String> compactDataSourcesForExport(
            List<String> sources,
            boolean communityEdition) {
        if (sources == null || sources.isEmpty()) {
            return List.of();
        }
        if (isAllDataSourcesSelected(sources, communityEdition)) {
            return null;
        }
        Set<String> selected = new LinkedHashSet<>();
        for (String source : sources) {
            if (source != null && !source.isBlank()) {
                selected.add(source.trim().toLowerCase(Locale.ROOT));
            }
        }
        return DATA_SOURCES_EXPORT_ORDER.stream()
                .filter(selected::contains)
                .toList();
    }

    /**
     * Slices of {@code dataSourceOptions} that differ from defaults. {@code null} fields are omitted
     * on export and mean "use the default for that branch" on import.
     *
     * @param settings non-null when {@code settingsSub} differs from {@link ConfigState#DEFAULT_SETTINGS_SUB}
     * @param traffic non-null when tool types differ from the edition default list
     * @param sitemap non-default Sitemap timings
     * @param issues non-default Issues timings
     * @param exporter non-null when sub-options differ from {@link ConfigState#DEFAULT_EXPORTER_SUB_OPTIONS}
     * @param exporterStatsIntervalSeconds non-null when not {@link ConfigState#DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS}
     */
    public record CompactDataSourceOptions(
            List<String> settings,
            List<String> traffic,
            List<String> sitemap,
            List<String> issues,
            List<String> exporter,
            Integer exporterStatsIntervalSeconds) {

        boolean isEntireSectionOmittable() {
            return settings == null
                    && traffic == null
                    && sitemap == null
                    && issues == null
                    && exporter == null
                    && exporterStatsIntervalSeconds == null;
        }
    }

    /**
     * Returns traffic tool types selected by default for the running Burp edition.
     *
     * @param communityEdition whether Community Edition capability limits apply
     * @return immutable default tool configuration IDs
     */
    public static List<String> defaultTrafficToolTypesForEdition(boolean communityEdition) {
        return TrafficToolCatalog.defaultConfigurationIdsForEdition(communityEdition);
    }

    /**
     * Returns non-default {@code dataSourceOptions} fields for export, or {@code null} when the
     * whole object can be omitted.
     *
     * @param settingsSub selected Settings branches
     * @param trafficToolTypes selected traffic tool IDs
     * @param snapshotOptions Sitemap and Issues timing selections
     * @param exporterSubOptions selected Exporter branches and log levels
     * @param exporterStatsIntervalSeconds configured stats interval
     * @param communityEdition whether Community Edition defaults apply
     * @return non-default selections, or {@code null} when all branches use their defaults
     */
    public static CompactDataSourceOptions compactDataSourceOptionsForExport(
            List<String> settingsSub,
            List<String> trafficToolTypes,
            ConfigState.SnapshotOptions snapshotOptions,
            List<String> exporterSubOptions,
            int exporterStatsIntervalSeconds,
            boolean communityEdition) {
        List<String> trafficDefaults = defaultTrafficToolTypesForEdition(communityEdition);

        List<String> settingsOut = matchesDefaults(settingsSub, ConfigState.DEFAULT_SETTINGS_SUB)
                ? null
                : orderedInclusion(settingsSub, ConfigState.DEFAULT_SETTINGS_SUB);
        List<String> trafficOut = matchesDefaults(trafficToolTypes, trafficDefaults)
                ? null
                : orderedInclusion(trafficToolTypes, ConfigState.ALL_TRAFFIC_TOOL_TYPES);
        var timing = snapshotOptions == null ? ConfigState.DEFAULT_SNAPSHOT_OPTIONS : snapshotOptions;
        List<String> sitemap = timing.sitemap().equals(ConfigState.SNAPSHOT_TIMINGS) ? null : timing.sitemap();
        List<String> issues = timing.issues().equals(ConfigState.SNAPSHOT_TIMINGS) ? null : timing.issues();
        List<String> exporterOut = matchesDefaults(exporterSubOptions, ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS)
                ? null
                : orderedInclusion(exporterSubOptions, ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS);
        Integer statsOut = exporterStatsIntervalSeconds == ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS
                ? null
                : exporterStatsIntervalSeconds;

        CompactDataSourceOptions compact = new CompactDataSourceOptions(
                settingsOut, trafficOut, sitemap, issues, exporterOut, statsOut);
        return compact.isEntireSectionOmittable() ? null : compact;
    }

    /**
     * Compares normalized source keys with the complete set available in this Burp edition.
     *
     * @param sources selected source keys; null or empty returns {@code false}
     * @param communityEdition whether Community Edition capability limits apply
     * @return {@code true} when the selected set exactly matches the edition's available sources
     */
    public static boolean isAllDataSourcesSelected(List<String> sources, boolean communityEdition) {
        if (sources == null || sources.isEmpty()) {
            return false;
        }
        Set<String> selected = new LinkedHashSet<>();
        for (String source : sources) {
            if (source != null && !source.isBlank()) {
                selected.add(source.trim().toLowerCase(Locale.ROOT));
            }
        }
        return selected.equals(Set.copyOf(allDataSourcesForEdition(communityEdition)));
    }

    /**
     * Adds warnings for unrecognized top-level configuration keys.
     *
     * @param root parsed root object; null or a non-object is ignored
     * @param report mutable warning destination; {@code null} is ignored
     */
    public static void collectUnknownRootKeys(JsonNode root, ConfigImportReport report) {
        if (root == null || !root.isObject() || report == null) {
            return;
        }
        collectUnknownObjectKeys(root, "", ROOT_KEYS, report);
    }

    /**
     * Adds warnings for object keys outside a branch's allowlist without changing the JSON tree.
     *
     * @param node object to inspect; null, missing, and non-object values are ignored
     * @param path dotted parent path; null or blank denotes the root
     * @param allowedKeys non-null allowed key names
     * @param report mutable warning destination; {@code null} is ignored
     */
    public static void collectUnknownObjectKeys(
            JsonNode node,
            String path,
            List<String> allowedKeys,
            ConfigImportReport report) {
        if (node == null || node.isMissingNode() || node.isNull() || !node.isObject() || report == null) {
            return;
        }
        String prefix = path == null || path.isBlank() ? "" : path + ".";
        for (var it = node.propertyNames().iterator(); it.hasNext(); ) {
            String field = it.next();
            if (!allowedKeys.contains(field)) {
                report.add(ConfigImportReport.Kind.UNKNOWN_KEY, prefix + field, field);
            }
        }
    }

    /**
     * Retains recognized, edition-supported data sources and records skipped values.
     *
     * @param raw non-null source list; null and blank entries are ignored
     * @param report non-null destination for unknown-value and edition warnings
     * @param communityEdition whether Community Edition capability limits apply
     * @return immutable normalized keys in input order, preserving repeated recognized values
     */
    public static List<String> filterKnownDataSources(
            List<String> raw,
            ConfigImportReport report,
            boolean communityEdition) {
        List<String> accepted = new ArrayList<>();
        for (String value : raw) {
            if (value == null || value.isBlank()) {
                continue;
            }
            String normalized = value.trim().toLowerCase(Locale.ROOT);
            if (!KNOWN_DATA_SOURCES.contains(normalized)) {
                report.add(ConfigImportReport.Kind.UNKNOWN_VALUE, "dataSources", value);
                continue;
            }
            if (!DataSourceCapabilityPolicy.isAvailableInEdition(normalized, communityEdition)) {
                report.add(ConfigImportReport.Kind.EDITION_STRIPPED, "dataSources", value);
                continue;
            }
            accepted.add(normalized);
        }
        return List.copyOf(accepted);
    }

    /**
     * Retains normalized list values in the supplied allowlist and records unrecognized values.
     *
     * @param raw non-null input list; null and blank entries are ignored
     * @param knownValues non-null allowed normalized values
     * @param jsonPath JSON path used in skipped-value warnings
     * @param report non-null warning destination
     * @return immutable normalized values in input order
     */
    public static List<String> filterKnownListValues(
            List<String> raw,
            Set<String> knownValues,
            String jsonPath,
            ConfigImportReport report) {
        List<String> accepted = new ArrayList<>();
        for (String value : raw) {
            if (value == null || value.isBlank()) {
                continue;
            }
            String normalized = value.trim().toLowerCase(Locale.ROOT);
            if (!knownValues.contains(normalized)) {
                report.add(ConfigImportReport.Kind.UNKNOWN_VALUE, jsonPath, value);
                continue;
            }
            accepted.add(normalized);
        }
        return List.copyOf(accepted);
    }

    /**
     * Retains recognized, edition-supported traffic tool IDs and records skipped values.
     *
     * @param raw non-null tool list; null and blank entries are ignored
     * @param report non-null destination for unknown-value and edition warnings
     * @param communityEdition whether Community Edition capability limits apply
     * @return immutable normalized IDs in input order
     */
    public static List<String> filterTrafficToolTypes(
            List<String> raw,
            ConfigImportReport report,
            boolean communityEdition) {
        List<String> accepted = new ArrayList<>();
        for (String value : raw) {
            if (value == null || value.isBlank()) {
                continue;
            }
            String normalized = value.trim().toLowerCase(Locale.ROOT);
            if (!TrafficToolCatalog.isKnownConfigurationId(normalized)) {
                report.add(ConfigImportReport.Kind.UNKNOWN_VALUE, "dataSourceOptions.traffic", value);
                continue;
            }
            if (!TrafficToolCatalog.isAvailableInEdition(normalized, communityEdition)) {
                report.add(ConfigImportReport.Kind.EDITION_STRIPPED, "dataSourceOptions.traffic", value);
                continue;
            }
            accepted.add(normalized);
        }
        return List.copyOf(accepted);
    }

    /**
     * Tests an index key against the export-field catalog after trimming and case normalization.
     *
     * @param indexName candidate logical index key; {@code null} is unrecognized
     * @return {@code true} when the key identifies a supported export index
     */
    public static boolean isKnownExportIndex(String indexName) {
        return indexName != null
                && KNOWN_EXPORT_INDEXES.contains(indexName.trim().toLowerCase(Locale.ROOT));
    }

    /**
     * Returns a toggleable export field key when recognized; otherwise records a warning and
     * returns {@code null}.
     *
     * @param indexName logical index key; {@code null} returns {@code null}
     * @param fieldKey candidate field path; null or blank returns {@code null}
     * @param report non-null warning destination when a non-blank field is unrecognized
     * @return trimmed toggleable field path, or {@code null} when not accepted
     */
    public static String normalizeExportFieldKey(
            String indexName,
            String fieldKey,
            ConfigImportReport report) {
        if (indexName == null || fieldKey == null || fieldKey.isBlank()) {
            return null;
        }
        String trimmed = fieldKey.trim();
        if (ExportFieldRegistry.getToggleableFields(indexName).contains(trimmed)) {
            return trimmed;
        }
        report.add(
                ConfigImportReport.Kind.UNKNOWN_VALUE,
                "exportFields." + indexName,
                trimmed);
        return null;
    }

    private static boolean matchesDefaults(List<String> actual, List<String> defaults) {
        return normalizeValueSet(actual).equals(normalizeValueSet(defaults));
    }

    private static List<String> orderedInclusion(List<String> selected, List<String> canonicalOrder) {
        Set<String> chosen = normalizeValueSet(selected);
        List<String> out = new ArrayList<>();
        for (String value : canonicalOrder) {
            if (chosen.contains(value)) {
                out.add(value);
            }
        }
        return List.copyOf(out);
    }

    private static Set<String> normalizeValueSet(List<String> values) {
        Set<String> out = new LinkedHashSet<>();
        if (values == null) {
            return out;
        }
        for (String value : values) {
            if (value != null && !value.isBlank()) {
                out.add(value.trim().toLowerCase(Locale.ROOT));
            }
        }
        return out;
    }
}
