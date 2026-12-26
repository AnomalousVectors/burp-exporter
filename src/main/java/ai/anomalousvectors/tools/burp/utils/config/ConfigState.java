package ai.anomalousvectors.tools.burp.utils.config;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

import ai.anomalousvectors.tools.burp.utils.IndexNaming;

/**
 * Defines the typed configuration model used by the UI and JSON import/export.
 *
 * <p>The nested records normalize nullable inputs and defensively copy collections so callers can
 * treat each instance as an immutable snapshot.</p>
 */
public final class ConfigState {

    /** Default settings sub-options (project, user). */
    public static final List<String> DEFAULT_SETTINGS_SUB =
            List.of(ConfigKeys.SRC_SETTINGS_PROJECT, ConfigKeys.SRC_SETTINGS_USER);

    /**
     * All known traffic tool types in canonical order.
     *
     * <p>Used as the import/normalize allowlist. Defaults may omit entries (for example
     * {@code repeater_tabs}).</p>
     */
    public static final List<String> ALL_TRAFFIC_TOOL_TYPES = TrafficToolCatalog.configurationIds();

    /**
     * Default traffic tool types: all known sources except {@code repeater_tabs}.
     *
     * <p>Repeater existing is opt-in because capturing open tabs temporarily controls Burp's UI.</p>
     */
    public static final List<String> DEFAULT_TRAFFIC_TOOL_TYPES = TrafficToolCatalog.defaultConfigurationIds();

    /** Canonical timing choices for each periodically refreshed source. */
    public static final List<String> SNAPSHOT_TIMINGS = List.of("existing", "new");

    /** Profiles without timing choices export the initial snapshot and poll for changes. */
    public static final SnapshotOptions DEFAULT_SNAPSHOT_OPTIONS =
            new SnapshotOptions(SNAPSHOT_TIMINGS, SNAPSHOT_TIMINGS);

    /**
     * Independent timing selections for the two sources that read Burp's site map.
     *
     * @param sitemap selected Site map timings
     * @param issues selected audit issue timings
     */
    public record SnapshotOptions(List<String> sitemap, List<String> issues) {
        /** Orders the enabled timings and treats a missing list as both timings. */
        public SnapshotOptions {
            sitemap = timings(sitemap);
            issues = timings(issues);
        }

        private static List<String> timings(List<String> values) {
            if (values == null) return SNAPSHOT_TIMINGS;
            List<String> selected = normalizeLowercaseList(values);
            return SNAPSHOT_TIMINGS.stream().filter(selected::contains).toList();
        }
    }

    /** Default exporter sub-options: all log levels plus stats and config snapshots. */
    public static final List<String> DEFAULT_EXPORTER_SUB_OPTIONS = List.of(
            ConfigKeys.SRC_EXPORTER_TRACE,
            ConfigKeys.SRC_EXPORTER_DEBUG,
            ConfigKeys.SRC_EXPORTER_INFO,
            ConfigKeys.SRC_EXPORTER_WARN,
            ConfigKeys.SRC_EXPORTER_ERROR,
            ConfigKeys.SRC_EXPORTER_STATS,
            ConfigKeys.SRC_EXPORTER_CONFIG);

    /** Default interval for exporter stats snapshots. */
    public static final int DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS = 30;
    /** Default base template used to derive default index names. */
    public static final String DEFAULT_INDEX_NAME_BASE_TEMPLATE = IndexNaming.DEFAULT_BASE_TEMPLATE;

    /** Default total cap across exporter files under the selected root, stored as human-friendly GB. */
    public static final double DEFAULT_FILE_TOTAL_CAP_GB = 5d;

    /** Smallest supported GiB cap: one byte. */
    public static final double MIN_FILE_TOTAL_CAP_GB = 1d / 1_073_741_824d;

    /** Shared validation feedback for imported and interactively entered file caps. */
    public static final String FILE_TOTAL_CAP_VALIDATION_MESSAGE =
            "Enter a finite positive GiB limit representing at least one byte.";

    /** Default advanced disk-used threshold for file export. */
    public static final int DEFAULT_FILE_MAX_DISK_USED_PERCENT = 95;
    /** Shared validation feedback for the file-export disk-used threshold. */
    public static final String FILE_DISK_USED_PERCENT_VALIDATION_MESSAGE =
            "Enter a whole-number percentage from 1 to 100.";
    /** Shared validation feedback for the Exporter Stats interval. */
    public static final String EXPORTER_STATS_INTERVAL_VALIDATION_MESSAGE =
            "Enter a whole number of seconds from 1 to 2147483647.";
    /** Default Stats panel chart style (2 = Smooth). */
    public static final int DEFAULT_STATS_CHART_STYLE = 2;
    /** Default minimum visible level in LogPanel. */
    public static final String DEFAULT_LOG_MIN_LEVEL = "info";

    /** Verify OpenSearch TLS certificates against the system trust store. */
    public static final String OPEN_SEARCH_TLS_VERIFY = "verify";
    /** Trust only the session-imported pinned OpenSearch certificate. */
    public static final String OPEN_SEARCH_TLS_PINNED = "pinned";
    /** Trust all OpenSearch TLS certificates without verification. */
    public static final String OPEN_SEARCH_TLS_INSECURE = "insecure";
    /** Default persisted OpenSearch auth type selection. */
    public static final String DEFAULT_OPEN_SEARCH_AUTH_TYPE = "Basic";
    /** Amazon OpenSearch Static IAM credentials auth type. */
    public static final String OPEN_SEARCH_AMAZON_AUTH_STATIC = "IAM SigV4 - Static credentials";
    /** Amazon OpenSearch shared-config Profile IAM auth type. */
    public static final String OPEN_SEARCH_AMAZON_AUTH_PROFILE = "IAM SigV4 - Profile";
    /**
     * Default persisted Amazon OpenSearch auth type selection.
     *
     * <p>Profile is the long-run recommendation because refreshable AWS SSO/role chains can renew
     * temporary credentials outside Burp; pasted Static session tokens cannot.</p>
     */
    public static final String DEFAULT_OPEN_SEARCH_AMAZON_AUTH_TYPE = OPEN_SEARCH_AMAZON_AUTH_PROFILE;
    /** Default database destination selected in the Config UI. */
    public static final String DEFAULT_SEARCH_DESTINATION = "openSearch";
    /** Auto-detect the deployment type from the endpoint when possible. */
    public static final String DEPLOYMENT_AUTO = "auto";
    /** Hosted/domain deployment type. */
    public static final String DEPLOYMENT_HOSTED = "hosted";
    /** Serverless/collection deployment type. */
    public static final String DEPLOYMENT_SERVERLESS = "serverless";
    /** Self-hosted deployment type. */
    public static final String DEPLOYMENT_SELF_HOSTED = "selfHosted";

    /** Scope matching kind for {@link ScopeEntry}. */
    public enum Kind {
        /** Treats the scope value as a regular expression. */
        REGEX,
        /** Treats the scope value as a literal string. */
        STRING
    }

    /** Supported database destinations. */
    public enum SearchDestination {
        /** Self-managed or upstream OpenSearch. */
        OPEN_SEARCH("openSearch", "OpenSearch"),
        /** Amazon OpenSearch Service. */
        OPEN_SEARCH_AMAZON("openSearchAmazon", "Amazon OpenSearch"),
        /** Elasticsearch. */
        ELASTICSEARCH("elasticsearch", "Elasticsearch");

        private final String configKey;
        private final String displayName;

        SearchDestination(String configKey, String displayName) {
            this.configKey = configKey;
            this.displayName = displayName;
        }

        /** Returns the stable JSON config key for this destination. */
        public String configKey() {
            return configKey;
        }

        /** Returns the UI/operator-facing destination name. */
        public String displayName() {
            return displayName;
        }
    }

    private static final BigDecimal GB_BYTES_DECIMAL = BigDecimal.valueOf(1024L * 1024L * 1024L);
    private static final BigDecimal LONG_MAX_DECIMAL = BigDecimal.valueOf(Long.MAX_VALUE);

    /**
     * Ordered custom-scope entry.
     *
     * @param value scope expression; {@code null} normalizes to empty
     * @param kind matching kind; {@code null} normalizes to {@link Kind#REGEX}
     */
    public record ScopeEntry(String value, Kind kind) {
        /** Normalizes an absent scope expression and matching kind. */
        public ScopeEntry {
            value = value == null ? "" : value;
            kind  = kind == null ? Kind.REGEX : kind;
        }
    }

    /**
     * Sinks selection and values.
     *
     * <p>File export can target document-only JSONL, bulk-compatible NDJSON, or both. Database
     * export can target upstream OpenSearch, Amazon OpenSearch, or Elasticsearch. Destination
     * auth secrets remain non-durable; TLS mode fields persist whether the destination uses the
     * system trust store, a session-imported pinned certificate, or trust-all TLS.</p>
     *
     * <p>The {@code osEnabled} component retains its historical name for config compatibility but
     * acts as the database-wide enable flag; prefer {@link #databaseEnabled()} in new code.</p>
     *
     * @param filesEnabled whether file export is selected
     * @param filesPath file-export root; {@code null} normalizes to empty
     * @param fileJsonlEnabled whether document-only JSONL is selected
     * @param fileBulkNdjsonEnabled whether bulk-compatible NDJSON is selected
     * @param fileTotalCapEnabled whether the total file-size cap is enabled
     * @param fileTotalCapGb positive total cap in GiB; invalid values normalize to the default
     * @param fileDiskUsagePercentEnabled whether the volume-used threshold is enabled
     * @param fileDiskUsagePercent volume-used threshold clamped to {@code 1..100}
     * @param osEnabled historical database-wide enable flag
     * @param openSearchUrl upstream OpenSearch URL; {@code null} normalizes to empty
     * @param openSearchUser non-durable upstream OpenSearch username
     * @param openSearchPassword non-durable upstream OpenSearch password
     * @param openSearchTlsMode upstream OpenSearch TLS mode
     * @param openSearchOptions persisted upstream OpenSearch options; {@code null} uses defaults
     * @param searchDestination selected database destination key
     * @param openSearchAmazonUrl Amazon OpenSearch URL; {@code null} normalizes to empty
     * @param openSearchAmazonOptions Amazon options; {@code null} uses defaults
     * @param elasticSearchUrl Elasticsearch URL; {@code null} normalizes to empty
     * @param elasticSearchOptions Elasticsearch options; {@code null} uses defaults
     */
    public record Sinks(boolean filesEnabled, String filesPath, boolean fileJsonlEnabled, boolean fileBulkNdjsonEnabled,
                        boolean fileTotalCapEnabled, double fileTotalCapGb,
                        boolean fileDiskUsagePercentEnabled, int fileDiskUsagePercent,
                        boolean osEnabled, String openSearchUrl, String openSearchUser, String openSearchPassword,
                        String openSearchTlsMode, OpenSearchOptions openSearchOptions,
                        String searchDestination,
                        String openSearchAmazonUrl,
                        OpenSearchAmazonOptions openSearchAmazonOptions,
                        String elasticSearchUrl,
                        ElasticsearchOptions elasticSearchOptions) {
        /** Normalizes destination values, file limits, TLS modes, and absent product options. */
        public Sinks {
            filesPath = filesPath != null ? filesPath : "";
            fileTotalCapGb = normalizeFileTotalCapGb(fileTotalCapGb);
            fileDiskUsagePercent = Math.clamp(fileDiskUsagePercent, 1, 100);
            openSearchUrl = openSearchUrl != null ? openSearchUrl : "";
            openSearchUser = openSearchUser != null ? openSearchUser : "";
            openSearchPassword = openSearchPassword != null ? openSearchPassword : "";
            openSearchTlsMode = normalizeOpenSearchTlsMode(openSearchTlsMode);
            openSearchOptions = openSearchOptions == null ? defaultOpenSearchOptions() : openSearchOptions;
            searchDestination = normalizeSearchDestination(searchDestination).configKey();
            openSearchAmazonUrl = openSearchAmazonUrl != null ? openSearchAmazonUrl : "";
            openSearchAmazonOptions = openSearchAmazonOptions == null
                    ? defaultOpenSearchAmazonOptions()
                    : openSearchAmazonOptions;
            elasticSearchUrl = elasticSearchUrl != null ? elasticSearchUrl : "";
            elasticSearchOptions = elasticSearchOptions == null
                    ? defaultElasticsearchOptions()
                    : elasticSearchOptions;
        }

        /** Returns the configured file cap converted to bytes for runtime enforcement. */
        public long fileTotalCapBytes() {
            return gbToBytes(fileTotalCapGb);
        }

        /**
         * Returns whether database export is enabled.
         *
         * @return historical {@link #osEnabled()} component value
         */
        public boolean databaseEnabled() {
            return osEnabled;
        }

        /** Returns the selected database destination. */
        public SearchDestination searchDestinationKind() {
            return normalizeSearchDestination(searchDestination);
        }

        /** Returns the configured URL for the selected database destination. */
        public String selectedSearchUrl() {
            return switch (searchDestinationKind()) {
                case OPEN_SEARCH -> openSearchUrl;
                case OPEN_SEARCH_AMAZON -> openSearchAmazonUrl;
                case ELASTICSEARCH -> elasticSearchUrl;
            };
        }

        /** Returns the configured TLS mode for the selected database destination. */
        public String selectedSearchTlsMode() {
            return switch (searchDestinationKind()) {
                case OPEN_SEARCH -> openSearchTlsMode;
                case OPEN_SEARCH_AMAZON -> openSearchAmazonOptions.tlsMode();
                case ELASTICSEARCH -> elasticSearchOptions.tlsMode();
            };
        }

        /** Creates upstream OpenSearch settings with explicit formats and default file safety limits. */
        public Sinks(boolean filesEnabled, String filesPath,
                     boolean fileJsonlEnabled, boolean fileBulkNdjsonEnabled,
                     boolean osEnabled, String openSearchUrl, String openSearchUser, String openSearchPassword,
                     String openSearchTlsMode) {
            this(filesEnabled, filesPath, fileJsonlEnabled, fileBulkNdjsonEnabled,
                    true, DEFAULT_FILE_TOTAL_CAP_GB,
                    true, DEFAULT_FILE_MAX_DISK_USED_PERCENT,
                    osEnabled, openSearchUrl, openSearchUser, openSearchPassword, openSearchTlsMode,
                    defaultOpenSearchOptions());
        }

        /** Creates upstream OpenSearch settings with explicit file limits and default authentication options. */
        public Sinks(boolean filesEnabled, String filesPath, boolean fileJsonlEnabled, boolean fileBulkNdjsonEnabled,
                     boolean fileTotalCapEnabled, double fileTotalCapGb,
                     boolean fileDiskUsagePercentEnabled, int fileDiskUsagePercent,
                     boolean osEnabled, String openSearchUrl, String openSearchUser, String openSearchPassword,
                     String openSearchTlsMode) {
            this(filesEnabled, filesPath, fileJsonlEnabled, fileBulkNdjsonEnabled,
                    fileTotalCapEnabled, fileTotalCapGb,
                    fileDiskUsagePercentEnabled, fileDiskUsagePercent,
                    osEnabled, openSearchUrl, openSearchUser, openSearchPassword,
                    openSearchTlsMode, defaultOpenSearchOptions());
        }

        /** Maps the boolean trust-all selection to a TLS mode while retaining explicit file limits. */
        public Sinks(boolean filesEnabled, String filesPath, boolean fileJsonlEnabled, boolean fileBulkNdjsonEnabled,
                     boolean fileTotalCapEnabled, double fileTotalCapGb,
                     boolean fileDiskUsagePercentEnabled, int fileDiskUsagePercent,
                     boolean osEnabled, String openSearchUrl, String openSearchUser, String openSearchPassword,
                     boolean openSearchInsecureSsl) {
            this(filesEnabled, filesPath, fileJsonlEnabled, fileBulkNdjsonEnabled,
                    fileTotalCapEnabled, fileTotalCapGb,
                    fileDiskUsagePercentEnabled, fileDiskUsagePercent,
                    osEnabled, openSearchUrl, openSearchUser, openSearchPassword,
                    openSearchInsecureSsl ? OPEN_SEARCH_TLS_INSECURE : OPEN_SEARCH_TLS_VERIFY,
                    defaultOpenSearchOptions());
        }

        /** Maps the boolean trust-all selection to a TLS mode and uses default file safety limits. */
        public Sinks(boolean filesEnabled, String filesPath,
                     boolean fileJsonlEnabled, boolean fileBulkNdjsonEnabled,
                     boolean osEnabled, String openSearchUrl, String openSearchUser, String openSearchPassword,
                     boolean openSearchInsecureSsl) {
            this(filesEnabled, filesPath, fileJsonlEnabled, fileBulkNdjsonEnabled,
                    osEnabled, openSearchUrl, openSearchUser, openSearchPassword,
                    openSearchInsecureSsl ? OPEN_SEARCH_TLS_INSECURE : OPEN_SEARCH_TLS_VERIFY);
        }

        /**
         * Convenience constructor for call sites that do not need to specify file formats.
         *
         * <p>When used, file export formats default to disabled until explicitly selected in the
         * UI or config.</p>
         */
        public Sinks(boolean filesEnabled, String filesPath,
                     boolean osEnabled, String openSearchUrl, String openSearchUser, String openSearchPassword,
                     String openSearchTlsMode) {
            this(filesEnabled, filesPath, false, false,
                    true, DEFAULT_FILE_TOTAL_CAP_GB,
                    true, DEFAULT_FILE_MAX_DISK_USED_PERCENT,
                    osEnabled, openSearchUrl, openSearchUser, openSearchPassword, openSearchTlsMode,
                    defaultOpenSearchOptions());
        }

        /** Creates upstream OpenSearch settings without file formats and with boolean TLS selection. */
        public Sinks(boolean filesEnabled, String filesPath,
                     boolean osEnabled, String openSearchUrl, String openSearchUser, String openSearchPassword,
                     boolean openSearchInsecureSsl) {
            this(filesEnabled, filesPath, osEnabled, openSearchUrl, openSearchUser, openSearchPassword,
                    openSearchInsecureSsl ? OPEN_SEARCH_TLS_INSECURE : OPEN_SEARCH_TLS_VERIFY);
        }

        /** Creates upstream OpenSearch settings while defaulting the other database destinations. */
        public Sinks(boolean filesEnabled, String filesPath, boolean fileJsonlEnabled, boolean fileBulkNdjsonEnabled,
                     boolean fileTotalCapEnabled, double fileTotalCapGb,
                     boolean fileDiskUsagePercentEnabled, int fileDiskUsagePercent,
                     boolean osEnabled, String openSearchUrl, String openSearchUser, String openSearchPassword,
                     String openSearchTlsMode, OpenSearchOptions openSearchOptions) {
            this(filesEnabled, filesPath, fileJsonlEnabled, fileBulkNdjsonEnabled,
                    fileTotalCapEnabled, fileTotalCapGb,
                    fileDiskUsagePercentEnabled, fileDiskUsagePercent,
                    osEnabled, openSearchUrl, openSearchUser, openSearchPassword,
                    openSearchTlsMode, openSearchOptions,
                    DEFAULT_SEARCH_DESTINATION,
                    "", defaultOpenSearchAmazonOptions(),
                    "", defaultElasticsearchOptions());
        }
    }

    /**
     * Persisted non-secret OpenSearch settings that survive config export/import.
     *
     * @param authType normalized authentication type
     * @param apiKeyId non-secret API key identifier
     * @param certPath client-certificate path
     * @param certKeyPath client private-key path
     * @param pinnedTlsCertificateSourcePath imported pin source path
     * @param pinnedTlsCertificateFingerprintSha256 imported pin fingerprint
     * @param pinnedTlsCertificateEncodedBase64 imported public certificate encoding
     */
    public record OpenSearchOptions(
            String authType,
            String apiKeyId,
            String certPath,
            String certKeyPath,
            String pinnedTlsCertificateSourcePath,
            String pinnedTlsCertificateFingerprintSha256,
            String pinnedTlsCertificateEncodedBase64) {
        /** Normalizes the authentication type and replaces absent non-secret strings with empty values. */
        public OpenSearchOptions {
            authType = normalizeSearchAuthType(authType);
            apiKeyId = apiKeyId == null ? "" : apiKeyId;
            certPath = certPath == null ? "" : certPath;
            certKeyPath = certKeyPath == null ? "" : certKeyPath;
            pinnedTlsCertificateSourcePath = pinnedTlsCertificateSourcePath == null ? "" : pinnedTlsCertificateSourcePath;
            pinnedTlsCertificateFingerprintSha256 = pinnedTlsCertificateFingerprintSha256 == null
                    ? "" : pinnedTlsCertificateFingerprintSha256;
            pinnedTlsCertificateEncodedBase64 = pinnedTlsCertificateEncodedBase64 == null
                    ? "" : pinnedTlsCertificateEncodedBase64;
        }
    }

    /**
     * Persisted non-secret Amazon OpenSearch Service settings.
     *
     * <p>Nullable strings normalize to empty values. The Basic username is preserved exactly;
     * paths and other non-credential values are trimmed. Authentication and deployment values
     * normalize to supported defaults.</p>
     *
     * @param authType authentication type
     * @param username username used only for Basic authentication
     * @param region AWS region, or empty for provider/endpoint resolution
     * @param profile shared-config profile name
     * @param credentialsFilePath optional shared credentials file path
     * @param configFilePath optional shared config file path
     * @param deploymentType hosted/serverless selection or auto-detection
     * @param tlsMode TLS trust mode
     * @param pinnedTlsCertificateSourcePath imported pin source path
     * @param pinnedTlsCertificateFingerprintSha256 imported pin fingerprint
     * @param pinnedTlsCertificateEncodedBase64 imported public certificate encoding
     */
    public record OpenSearchAmazonOptions(
            String authType,
            String username,
            String region,
            String profile,
            String credentialsFilePath,
            String configFilePath,
            String deploymentType,
            String tlsMode,
            String pinnedTlsCertificateSourcePath,
            String pinnedTlsCertificateFingerprintSha256,
            String pinnedTlsCertificateEncodedBase64) {
        /** Normalizes Amazon options while preserving the Basic username exactly as supplied. */
        public OpenSearchAmazonOptions {
            authType = normalizeOpenSearchAmazonAuthType(authType);
            username = username == null ? "" : username;
            region = region == null ? "" : region.trim();
            profile = profile == null ? "" : profile.trim();
            credentialsFilePath = credentialsFilePath == null ? "" : credentialsFilePath.trim();
            configFilePath = configFilePath == null ? "" : configFilePath.trim();
            deploymentType = normalizeDeploymentType(deploymentType);
            tlsMode = normalizeOpenSearchTlsMode(tlsMode);
            pinnedTlsCertificateSourcePath = pinnedTlsCertificateSourcePath == null ? "" : pinnedTlsCertificateSourcePath;
            pinnedTlsCertificateFingerprintSha256 = pinnedTlsCertificateFingerprintSha256 == null
                    ? "" : pinnedTlsCertificateFingerprintSha256;
            pinnedTlsCertificateEncodedBase64 = pinnedTlsCertificateEncodedBase64 == null
                    ? "" : pinnedTlsCertificateEncodedBase64;
        }
    }

    /**
     * Persisted non-secret Elasticsearch settings.
     *
     * <p>Nullable strings normalize to empty values. The Basic username is preserved exactly;
     * paths and other non-credential values are trimmed. Authentication, deployment, and TLS values
     * normalize to supported defaults.</p>
     *
     * @param authType authentication type
     * @param username username used only for Basic authentication
     * @param certPath client-certificate path
     * @param certKeyPath client private-key path
     * @param deploymentType hosted/serverless/self-hosted selection or auto-detection
     * @param tlsMode TLS trust mode
     * @param pinnedTlsCertificateSourcePath imported pin source path
     * @param pinnedTlsCertificateFingerprintSha256 imported pin fingerprint
     * @param pinnedTlsCertificateEncodedBase64 imported public certificate encoding
     */
    public record ElasticsearchOptions(
            String authType,
            String username,
            String certPath,
            String certKeyPath,
            String deploymentType,
            String tlsMode,
            String pinnedTlsCertificateSourcePath,
            String pinnedTlsCertificateFingerprintSha256,
            String pinnedTlsCertificateEncodedBase64) {
        /** Normalizes Elasticsearch options while preserving the Basic username exactly as supplied. */
        public ElasticsearchOptions {
            authType = normalizeElasticsearchAuthType(authType);
            username = username == null ? "" : username;
            certPath = certPath == null ? "" : certPath.trim();
            certKeyPath = certKeyPath == null ? "" : certKeyPath.trim();
            deploymentType = normalizeDeploymentType(deploymentType);
            tlsMode = normalizeOpenSearchTlsMode(tlsMode);
            pinnedTlsCertificateSourcePath = pinnedTlsCertificateSourcePath == null ? "" : pinnedTlsCertificateSourcePath;
            pinnedTlsCertificateFingerprintSha256 = pinnedTlsCertificateFingerprintSha256 == null
                    ? "" : pinnedTlsCertificateFingerprintSha256;
            pinnedTlsCertificateEncodedBase64 = pinnedTlsCertificateEncodedBase64 == null
                    ? "" : pinnedTlsCertificateEncodedBase64;
        }
    }

    /** Persisted preferences for the Log panel UI. */
    public record LogPanelPreferences(
            String minLevel,
            boolean pauseAutoscroll,
            String filterText,
            boolean filterCase,
            boolean filterRegex,
            boolean filterNegative,
            String searchText,
            boolean searchCase,
            boolean searchRegex) {
        /** Normalizes the visible log level and replaces absent filter and search text with empty strings. */
        public LogPanelPreferences {
            minLevel = normalizeLogMinLevel(minLevel);
            filterText = filterText == null ? "" : filterText;
            searchText = searchText == null ? "" : searchText;
        }
    }

    /** Persisted UI preferences that should survive save/export/import. */
    public record UiPreferences(int statsChartStyle, LogPanelPreferences logPanel) {
        /** Clamps the chart style and supplies default Log preferences when absent. */
        public UiPreferences {
            statsChartStyle = Math.clamp(statsChartStyle, 1, 3);
            logPanel = logPanel == null ? defaultLogPanelPreferences() : logPanel;
        }
    }

    /**
     * Captures the full persisted exporter configuration.
     *
     * <p>Collection components are normalized to immutable snapshots. The canonical constructor
     * normalizes null selection lists to empty selections. Convenience constructors supply defaults
     * for omitted Exporter, naming, and UI components.</p>
     *
     * @param dataSources selected top-level source keys such as {@code settings} or
     *                    {@code exporter}
     * @param scopeType scope mode: {@code all}, {@code burp}, or {@code custom}
     * @param customEntries ordered custom-scope entries used when {@code scopeType=custom}
     * @param sinks destination configuration for Files and Database
     * @param settingsSub selected Settings source sub-options
     * @param trafficToolTypes selected traffic-producing Burp tool types
     * @param snapshotOptions Sitemap and Issues timing selections
     * @param exporterSubOptions selected exporter log/config/stats sub-options
     * @param exporterStatsIntervalSeconds stats snapshot interval in seconds
     * @param indexNameBaseTemplate base template used to derive default index names
     * @param enabledExportFieldsByIndex enabled optional field keys by index; {@code null} means
     *                                   all optional fields are enabled
     * @param uiPreferences persisted UI-only preferences that should survive save/import cycles
     */
    public record State(List<String> dataSources,
                        String scopeType,               // "all" | "burp" | "custom"
                        List<ScopeEntry> customEntries, // ordered; used when scopeType=custom
                        Sinks sinks,
                        List<String> settingsSub,       // "project", "user"; default both
                        List<String> trafficToolTypes,  // normalized traffic tool configuration IDs
                        SnapshotOptions snapshotOptions, // Sitemap and Issues timings
                        List<String> exporterSubOptions, // trace/debug/info/warn/error/stats/config
                        int exporterStatsIntervalSeconds, // seconds; default 30
                        String indexNameBaseTemplate, // global base template used for default index names
                        Map<String, Set<String>> enabledExportFieldsByIndex, // index shortName -> enabled toggleable field keys; null = all enabled
                        UiPreferences uiPreferences) {

        /** Normalizes selection values and takes immutable snapshots of configuration collections. */
        public State {
            dataSources       = normalizeDataSources(dataSources);
            scopeType         = normalizeScopeType(scopeType);
            customEntries     = customEntries == null ? List.of() : List.copyOf(customEntries);
            settingsSub       = normalizeSettingsSub(settingsSub);
            trafficToolTypes  = normalizeTrafficToolTypes(trafficToolTypes);
            if (snapshotOptions == null) snapshotOptions = DEFAULT_SNAPSHOT_OPTIONS;
            if (snapshotOptions.sitemap().isEmpty()) {
                dataSources = dataSources.stream().filter(key -> !ConfigKeys.SRC_SITEMAP.equals(key)).toList();
            }
            if (snapshotOptions.issues().isEmpty()) {
                dataSources = dataSources.stream().filter(key -> !ConfigKeys.SRC_FINDINGS.equals(key)).toList();
            }
            exporterSubOptions = normalizeExporterSubOptions(exporterSubOptions);
            exporterStatsIntervalSeconds = normalizeExporterStatsIntervalSeconds(exporterStatsIntervalSeconds);
            indexNameBaseTemplate = normalizeIndexNameBaseTemplate(indexNameBaseTemplate);
            enabledExportFieldsByIndex = enabledExportFieldsByIndex == null ? null : copyMapOfSets(enabledExportFieldsByIndex);
            uiPreferences = uiPreferences == null ? defaultUiPreferences() : uiPreferences;
        }

        /** Creates configuration with explicit naming and field selection, using default UI preferences. */
        public State(List<String> dataSources,
                     String scopeType,
                     List<ScopeEntry> customEntries,
                     Sinks sinks,
                     List<String> settingsSub,
                     List<String> trafficToolTypes,
                     SnapshotOptions snapshotOptions,
                     List<String> exporterSubOptions,
                     int exporterStatsIntervalSeconds,
                     String indexNameBaseTemplate,
                     Map<String, Set<String>> enabledExportFieldsByIndex) {
            this(dataSources, scopeType, customEntries, sinks, settingsSub, trafficToolTypes,
                    snapshotOptions, exporterSubOptions, exporterStatsIntervalSeconds,
                    indexNameBaseTemplate, enabledExportFieldsByIndex,
                    defaultUiPreferences());
        }

        /** Creates configuration with explicit Exporter options, using default naming and UI preferences. */
        public State(List<String> dataSources,
                     String scopeType,
                     List<ScopeEntry> customEntries,
                     Sinks sinks,
                     List<String> settingsSub,
                     List<String> trafficToolTypes,
                     SnapshotOptions snapshotOptions,
                     List<String> exporterSubOptions,
                     int exporterStatsIntervalSeconds,
                     Map<String, Set<String>> enabledExportFieldsByIndex) {
            this(dataSources, scopeType, customEntries, sinks, settingsSub, trafficToolTypes,
                    snapshotOptions, exporterSubOptions, exporterStatsIntervalSeconds,
                    DEFAULT_INDEX_NAME_BASE_TEMPLATE, enabledExportFieldsByIndex,
                    defaultUiPreferences());
        }

        /** Creates configuration with explicit UI preferences and Exporter options, using default naming. */
        public State(List<String> dataSources,
                     String scopeType,
                     List<ScopeEntry> customEntries,
                     Sinks sinks,
                     List<String> settingsSub,
                     List<String> trafficToolTypes,
                     SnapshotOptions snapshotOptions,
                     List<String> exporterSubOptions,
                     int exporterStatsIntervalSeconds,
                     Map<String, Set<String>> enabledExportFieldsByIndex,
                     UiPreferences uiPreferences) {
            this(dataSources, scopeType, customEntries, sinks, settingsSub, trafficToolTypes,
                    snapshotOptions, exporterSubOptions, exporterStatsIntervalSeconds,
                    DEFAULT_INDEX_NAME_BASE_TEMPLATE, enabledExportFieldsByIndex, uiPreferences);
        }

        /** Creates configuration with explicit field and UI choices, using default Exporter and naming options. */
        public State(List<String> dataSources,
                     String scopeType,
                     List<ScopeEntry> customEntries,
                     Sinks sinks,
                     List<String> settingsSub,
                     List<String> trafficToolTypes,
                     SnapshotOptions snapshotOptions,
                     Map<String, Set<String>> enabledExportFieldsByIndex,
                     UiPreferences uiPreferences) {
            this(dataSources, scopeType, customEntries, sinks, settingsSub, trafficToolTypes,
                    snapshotOptions, DEFAULT_EXPORTER_SUB_OPTIONS, DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    DEFAULT_INDEX_NAME_BASE_TEMPLATE, enabledExportFieldsByIndex, uiPreferences);
        }

        /** Creates configuration with explicit field choices, using default Exporter, naming, and UI options. */
        public State(List<String> dataSources,
                     String scopeType,
                     List<ScopeEntry> customEntries,
                     Sinks sinks,
                     List<String> settingsSub,
                     List<String> trafficToolTypes,
                     SnapshotOptions snapshotOptions,
                     Map<String, Set<String>> enabledExportFieldsByIndex) {
            this(dataSources, scopeType, customEntries, sinks, settingsSub, trafficToolTypes,
                    snapshotOptions, DEFAULT_EXPORTER_SUB_OPTIONS, DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS,
                    DEFAULT_INDEX_NAME_BASE_TEMPLATE, enabledExportFieldsByIndex,
                    defaultUiPreferences());
        }

        private static Map<String, Set<String>> copyMapOfSets(Map<String, Set<String>> map) {
            Map<String, Set<String>> out = new java.util.LinkedHashMap<>();
            for (Map.Entry<String, Set<String>> e : map.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    out.put(e.getKey(), Collections.unmodifiableSet(new java.util.LinkedHashSet<>(e.getValue())));
                }
            }
            return Collections.unmodifiableMap(out);
        }
    }

    private ConfigState() { }

    /** Default persisted LogPanel preferences. */
    public static LogPanelPreferences defaultLogPanelPreferences() {
        return new LogPanelPreferences(DEFAULT_LOG_MIN_LEVEL, false, "", false, false, false, "", false, false);
    }

    /** Default persisted UI preferences. */
    public static UiPreferences defaultUiPreferences() {
        return new UiPreferences(DEFAULT_STATS_CHART_STYLE, defaultLogPanelPreferences());
    }

    /** Default persisted OpenSearch non-secret settings. */
    public static OpenSearchOptions defaultOpenSearchOptions() {
        return new OpenSearchOptions(DEFAULT_OPEN_SEARCH_AUTH_TYPE, "", "", "", "", "", "");
    }

    /**
     * Returns default persisted Amazon OpenSearch Service non-secret settings.
     *
     * @return normalized profile-authenticated, auto-detected defaults
     */
    public static OpenSearchAmazonOptions defaultOpenSearchAmazonOptions() {
        return new OpenSearchAmazonOptions(
                DEFAULT_OPEN_SEARCH_AMAZON_AUTH_TYPE,
                "",
                "",
                "",
                "",
                "",
                DEPLOYMENT_AUTO,
                OPEN_SEARCH_TLS_VERIFY,
                "",
                "",
                "");
    }

    /**
     * Returns default persisted Elasticsearch non-secret settings.
     *
     * @return normalized Basic-authenticated, auto-detected defaults
     */
    public static ElasticsearchOptions defaultElasticsearchOptions() {
        return new ElasticsearchOptions(DEFAULT_OPEN_SEARCH_AUTH_TYPE, "", "", "", DEPLOYMENT_AUTO,
                OPEN_SEARCH_TLS_VERIFY, "", "", "");
    }

    /**
     * Converts a GiB cap to runtime bytes using half-up rounding.
     *
     * @param gb cap in GiB; unusable values use the default cap
     * @return positive byte limit, saturated at {@link Long#MAX_VALUE} for larger finite caps
     */
    public static long gbToBytes(double gb) {
        BigDecimal normalized = BigDecimal.valueOf(normalizeFileTotalCapGb(gb));
        BigDecimal bytes = normalized.multiply(GB_BYTES_DECIMAL).setScale(0, RoundingMode.HALF_UP);
        if (bytes.compareTo(LONG_MAX_DECIMAL) > 0) {
            return Long.MAX_VALUE;
        }
        return bytes.longValueExact();
    }

    /**
     * Converts runtime bytes to GiB without truncating small caps to a fixed decimal scale.
     *
     * @param bytes positive byte limit; non-positive values use the default cap
     * @return corresponding GiB value for configuration state and export
     */
    public static double bytesToGb(long bytes) {
        if (bytes <= 0) {
            return DEFAULT_FILE_TOTAL_CAP_GB;
        }
        return BigDecimal.valueOf(bytes)
                .divide(GB_BYTES_DECIMAL)
                .doubleValue();
    }

    /** Returns a normalized persisted OpenSearch TLS mode, defaulting to {@link #OPEN_SEARCH_TLS_VERIFY}. */
    public static String normalizeOpenSearchTlsMode(String mode) {
        String recognized = recognizedSearchTlsMode(mode);
        return recognized == null ? OPEN_SEARCH_TLS_VERIFY : recognized;
    }

    /** Resolves supported TLS modes and display labels without hiding invalid imports behind a default. */
    static String recognizedSearchTlsMode(String mode) {
        if (mode == null) return null;
        return switch (mode.trim().toLowerCase(java.util.Locale.ROOT)) {
            case OPEN_SEARCH_TLS_VERIFY -> OPEN_SEARCH_TLS_VERIFY;
            case OPEN_SEARCH_TLS_PINNED, "trust pinned certificate", "trust-pinned-certificate" -> OPEN_SEARCH_TLS_PINNED;
            case OPEN_SEARCH_TLS_INSECURE, "trust all certificates", "trust-all-certificates" -> OPEN_SEARCH_TLS_INSECURE;
            default -> null;
        };
    }

    /** Returns a normalized persisted OpenSearch auth type, defaulting to {@link #DEFAULT_OPEN_SEARCH_AUTH_TYPE}. */
    public static String normalizeSearchAuthType(String authType) {
        if (authType == null || authType.isBlank()) {
            return DEFAULT_OPEN_SEARCH_AUTH_TYPE;
        }
        return switch (authType.trim().toLowerCase(Locale.ROOT)) {
            case "api key", "apikey" -> "API key";
            case "bearer token", "bearer", "jwt" -> "Bearer token";
            case "certificate", "cert" -> "Certificate";
            case "none" -> "None";
            default -> "Basic";
        };
    }

    /** Returns a normalized database destination, defaulting to upstream OpenSearch. */
    public static SearchDestination normalizeSearchDestination(String destination) {
        if (destination == null || destination.isBlank()) {
            return SearchDestination.OPEN_SEARCH;
        }
        return switch (destination.trim().toLowerCase(Locale.ROOT)) {
            case "opensearch", "open_search", "open-search", "open search" -> SearchDestination.OPEN_SEARCH;
            case "opensearchamazon", "open_search_amazon", "open-search-amazon", "open search amazon",
                    "amazonopensearch", "amazon_opensearch", "amazon-opensearch", "amazon opensearch",
                    "amazon open search", "openSearchAmazon" -> SearchDestination.OPEN_SEARCH_AMAZON;
            case "elasticsearch", "elastic_search", "elastic-search", "elastic search" -> SearchDestination.ELASTICSEARCH;
            default -> SearchDestination.OPEN_SEARCH;
        };
    }

    /**
     * Returns a normalized Amazon OpenSearch Service auth type.
     *
     * @param authType canonical label or legacy alias; null, blank or unknown selects the default
     * @return supported canonical authentication label
     */
    public static String normalizeOpenSearchAmazonAuthType(String authType) {
        String recognized = recognizedOpenSearchAmazonAuthType(authType);
        return recognized == null ? DEFAULT_OPEN_SEARCH_AMAZON_AUTH_TYPE : recognized;
    }

    /** Resolves known labels without hiding an invalid imported value behind a default. */
    static String recognizedOpenSearchAmazonAuthType(String authType) {
        if (authType == null) {
            return null;
        }
        return switch (authType.trim().toLowerCase(Locale.ROOT)) {
            case "iam sigv4 - static credentials", "iam sigv4 static credentials",
                    "iam (sigv4)", "iam", "sigv4", "aws sigv4", "aws_sigv4" ->
                    OPEN_SEARCH_AMAZON_AUTH_STATIC;
            case "iam sigv4 - profile", "iam sigv4 profile", "profile" -> OPEN_SEARCH_AMAZON_AUTH_PROFILE;
            case "basic" -> "Basic";
            case "none" -> "None";
            default -> null;
        };
    }

    /**
     * Returns a normalized deployment type.
     *
     * @param deploymentType persisted deployment label; null, blank, or unknown selects auto
     * @return one of the {@code DEPLOYMENT_*} constants
     */
    public static String normalizeDeploymentType(String deploymentType) {
        if (deploymentType == null || deploymentType.isBlank()) {
            return DEPLOYMENT_AUTO;
        }
        return switch (deploymentType.trim().toLowerCase(Locale.ROOT)) {
            case DEPLOYMENT_HOSTED, "domain" -> DEPLOYMENT_HOSTED;
            case DEPLOYMENT_SERVERLESS -> DEPLOYMENT_SERVERLESS;
            case "selfhosted", "self-hosted", "self hosted" -> DEPLOYMENT_SELF_HOSTED;
            default -> DEPLOYMENT_AUTO;
        };
    }

    /** Returns a normalized Elasticsearch auth type. */
    public static String normalizeElasticsearchAuthType(String authType) {
        return normalizeSearchAuthType(authType);
    }

    /** Returns one of trace/debug/info/warn/error, defaulting to {@link #DEFAULT_LOG_MIN_LEVEL}. */
    public static String normalizeLogMinLevel(String raw) {
        if (raw == null || raw.isBlank()) {
            return DEFAULT_LOG_MIN_LEVEL;
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "trace", "debug", "info", "warn", "error" -> raw.trim().toLowerCase(Locale.ROOT);
            default -> DEFAULT_LOG_MIN_LEVEL;
        };
    }

    /**
     * Parses a decimal GiB cap without reducing its precision for display.
     *
     * <p>Scientific notation is accepted. Conversion never rescales the supplied exponent, and
     * non-finite or sub-byte values are rejected before they reach runtime enforcement.</p>
     *
     * @param raw decimal input, optionally surrounded by whitespace
     * @return finite GiB limit representing at least one byte
     * @throws IllegalArgumentException when input is absent, malformed, non-finite or below one byte
     */
    public static double parseFileTotalCapGb(String raw) {
        double value;
        try {
            value = new BigDecimal(raw == null ? "" : raw.trim()).doubleValue();
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException(FILE_TOTAL_CAP_VALIDATION_MESSAGE, e);
        }
        if (!isValidFileTotalCapGb(value)) {
            throw new IllegalArgumentException(FILE_TOTAL_CAP_VALIDATION_MESSAGE);
        }
        return value;
    }

    /**
     * Parses an entered file-export disk-used threshold without clamping or defaulting.
     *
     * @param raw integer text; surrounding whitespace is ignored
     * @return percentage from 1 to 100
     * @throws IllegalArgumentException when text is missing, malformed or outside the range
     */
    public static int parseFileDiskUsagePercent(String raw) {
        return parseIntegerSetting(raw, 100, FILE_DISK_USED_PERCENT_VALIDATION_MESSAGE);
    }

    /**
     * Parses an entered Exporter Stats interval without defaulting invalid values.
     *
     * @param raw integer text; surrounding whitespace is ignored
     * @return positive interval in seconds, at most {@link Integer#MAX_VALUE}
     * @throws IllegalArgumentException when text is missing, malformed or outside the range
     */
    public static int parseExporterStatsIntervalSeconds(String raw) {
        return parseIntegerSetting(raw, Integer.MAX_VALUE, EXPORTER_STATS_INTERVAL_VALIDATION_MESSAGE);
    }

    private static int parseIntegerSetting(String raw, int maximum, String message) {
        try {
            int value = Integer.parseInt(raw == null ? "" : raw.strip());
            if (value >= 1 && value <= maximum) return value;
        } catch (NumberFormatException ignored) {
            // Invalid input receives fixed feedback without repeating the supplied text.
        }
        throw new IllegalArgumentException(message);
    }

    /**
     * Returns whether a GiB cap is finite and represents at least one byte.
     *
     * @param value candidate cap in GiB
     * @return whether byte conversion can enforce a positive limit
     */
    public static boolean isValidFileTotalCapGb(double value) {
        return Double.isFinite(value) && value >= MIN_FILE_TOTAL_CAP_GB;
    }

    /**
     * Normalizes stored caps defensively, retaining only finite values of at least one byte.
     *
     * <p>Import and UI boundaries validate before constructing state, so invalid external input
     * receives feedback rather than silently selecting this defensive fallback.</p>
     *
     * @param raw candidate cap in GiB
     * @return valid cap, or {@link #DEFAULT_FILE_TOTAL_CAP_GB} when unusable
     */
    public static double normalizeFileTotalCapGb(double raw) {
        return isValidFileTotalCapGb(raw) ? raw : DEFAULT_FILE_TOTAL_CAP_GB;
    }

    /** Normalizes config data-source ids to lowercase. */
    public static List<String> normalizeDataSources(List<String> values) {
        return normalizeLowercaseList(values);
    }

    /** Normalizes settings sub-option ids to lowercase. */
    public static List<String> normalizeSettingsSub(List<String> values) {
        return normalizeLowercaseList(values);
    }

    /** Normalizes traffic tool ids to lowercase against {@link #ALL_TRAFFIC_TOOL_TYPES}. */
    public static List<String> normalizeTrafficToolTypes(List<String> values) {
        return normalizeLowercaseList(values).stream()
                .filter(TrafficToolCatalog::isKnownConfigurationId)
                .toList();
    }

    /** Normalizes exporter sub-option ids to lowercase. */
    public static List<String> normalizeExporterSubOptions(List<String> values) {
        return normalizeLowercaseList(values);
    }

    /** Normalizes the stored global index base template. */
    public static String normalizeIndexNameBaseTemplate(String template) {
        return IndexNaming.normalizeBaseTemplate(template);
    }

    /** Normalizes the exporter stats interval to a positive number of seconds. */
    public static int normalizeExporterStatsIntervalSeconds(int value) {
        return value > 0 ? value : DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS;
    }

    /** Normalizes persisted scope type values to lowercase supported ids. */
    public static String normalizeScopeType(String raw) {
        if (raw == null || raw.isBlank()) {
            return "all";
        }
        return switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "burp", "custom" -> raw.trim().toLowerCase(Locale.ROOT);
            default -> "all";
        };
    }

    private static List<String> normalizeLowercaseList(List<String> values) {
        if (values == null || values.isEmpty()) {
            return List.of();
        }
        LinkedHashSet<String> normalized = new LinkedHashSet<>();
        for (String value : values) {
            if (value == null || value.isBlank()) {
                continue;
            }
            normalized.add(value.trim().toLowerCase(Locale.ROOT));
        }
        return List.copyOf(normalized);
    }
}
