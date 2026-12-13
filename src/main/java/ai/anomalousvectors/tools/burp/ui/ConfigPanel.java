package ai.anomalousvectors.tools.burp.ui;

import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.event.ActionEvent;
import java.awt.event.ActionListener;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.KeyEvent;
import java.io.File;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serial;
import java.lang.reflect.InvocationTargetException;
import java.math.BigDecimal;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.ButtonGroup;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JRadioButton;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.UIManager;
import javax.swing.border.Border;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;
import ai.anomalousvectors.tools.burp.sinks.BodyEnumerationSkippedLog;
import ai.anomalousvectors.tools.burp.sinks.BodyParameterTruncationLog;
import ai.anomalousvectors.tools.burp.sinks.CompressedWireBodyParamsLog;
import ai.anomalousvectors.tools.burp.sinks.ExportReporterLifecycle;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexConfigReporter;
import ai.anomalousvectors.tools.burp.sinks.ExporterIndexStatsReporter;
import ai.anomalousvectors.tools.burp.sinks.ExporterStatsPushOutcome;
import ai.anomalousvectors.tools.burp.sinks.FileExportService;
import ai.anomalousvectors.tools.burp.sinks.FindingsIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.SearchSink;
import ai.anomalousvectors.tools.burp.sinks.ParameterIntegritySessionLog;
import ai.anomalousvectors.tools.burp.sinks.ProxyHistoryIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.ProxyWebSocketIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.ProxyWebSocketLiveHandler;
import ai.anomalousvectors.tools.burp.sinks.RepeaterTabsIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.SettingsIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.SitemapIndexReporter;
import ai.anomalousvectors.tools.burp.sinks.TrafficExportQueue;
import ai.anomalousvectors.tools.burp.sinks.TrafficLiveAttributionSummary;
import ai.anomalousvectors.tools.burp.sinks.TrafficStartupBacklogSummary;
import ai.anomalousvectors.tools.burp.sinks.UrlParameterTruncationLog;
import ai.anomalousvectors.tools.burp.ui.controller.ConfigController;
import ai.anomalousvectors.tools.burp.ui.primitives.AutoSizingPasswordField;
import ai.anomalousvectors.tools.burp.ui.primitives.AutoSizingTextField;
import ai.anomalousvectors.tools.burp.ui.primitives.ButtonStyles;
import ai.anomalousvectors.tools.burp.ui.primitives.ScopeGrid;
import ai.anomalousvectors.tools.burp.ui.primitives.StatusViews;
import ai.anomalousvectors.tools.burp.ui.primitives.TextFieldUndo;
import ai.anomalousvectors.tools.burp.ui.primitives.ThickSeparator;
import ai.anomalousvectors.tools.burp.ui.primitives.TriStateCheckBox;
import ai.anomalousvectors.tools.burp.ui.text.Doc;
import ai.anomalousvectors.tools.burp.ui.text.Tooltips;
import ai.anomalousvectors.tools.burp.ui.text.ValidationIndicator;
import ai.anomalousvectors.tools.burp.utils.ControlStatusBridge;
import ai.anomalousvectors.tools.burp.utils.ExportControlBridge;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.FileUtil;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.concurrent.SnapshotFlushExecutor;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.concurrent.Workers;
import ai.anomalousvectors.tools.burp.utils.config.ConfigJsonMapper;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;
import ai.anomalousvectors.tools.burp.utils.config.TrafficToolCatalog;
import ai.anomalousvectors.tools.burp.utils.search.BulkRateLimitBackoff;
import ai.anomalousvectors.tools.burp.utils.search.IndexingRetryCoordinator;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;
import ai.anomalousvectors.tools.burp.utils.search.SearchAuth;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnectionSettings;
import ai.anomalousvectors.tools.burp.utils.search.SearchConnector;
import ai.anomalousvectors.tools.burp.utils.search.SearchTlsSupport;
import ai.anomalousvectors.tools.burp.utils.search.SearchDeployment;
import ai.anomalousvectors.tools.burp.utils.search.SearchEndpoint;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import net.miginfocom.swing.MigLayout;

/**
 * Main configuration panel for data sources, scope, destination, and control actions.
 *
 * <p><strong>Responsibilities:</strong> render the UI, compose/parse {@link ConfigState.State},
 * and delegate long-running work to {@link ConfigController}.</p>
 *
 * <p><strong>Threading:</strong> callers construct and interact with this panel on the EDT.
 * Transient action, lifecycle, and synchronization collaborators are rebuilt by Java
 * deserialization before the panel is reused.</p>
 */
public final class ConfigPanel extends JPanel implements ConfigController.Ui {

    @Serial private static final long serialVersionUID = 1L;

    private static final int INDENT = 30;
    private static final int ROW_GAP = 15;
    private static final String MIG_STATUS_INSETS = "insets 5, novisualpadding";
    private static final String MIG_PREF_COL = "[pref!]";
    private static final String MIG_FILL_WRAP = "growx, wrap";
    /** ActionMap key: Enter on the OpenSearch TLS mode combo runs Test Connection. */
    private static final String TLS_MODE_ENTER_TEST_CONNECTION = "os.tlsMode.enterTestConnection";
    private static final int STATUS_MIN_COLS = 20;
    private static final int STATUS_MAX_COLS = 200;
    /** Owns replacement of the extension-wide startup worker during unload and test teardown. */
    private static final Object STARTUP_EXECUTOR_LOCK = new Object();
    /** Background executor for Start-path OpenSearch bootstrap work. */
    private static volatile ExecutorService startupExecutor = newStartupExecutor();

    private static ExecutorService newStartupExecutor() {
        return Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "burp-exporter-startup");
            t.setDaemon(true);
            return t;
        });
    }

    /**
     * Cancels queued Start-path work, waits briefly for the executor to terminate, and installs
     * a fresh executor so subsequent Start actions in the same JVM still function.
     *
     * <p>Called from {@link ai.anomalousvectors.tools.burp.Exporter}'s unload cleanup so the
     * extension leaves no background worker alive after Burp deregisters it. Safe to call more
     * than once. Delegates termination to {@link Workers} so shutdown semantics match every
     * other extension-owned worker; if the executor does not terminate within
     * {@link Workers#DEFAULT_SHUTDOWN_TIMEOUT_MS} milliseconds, the current thread's interrupt
     * flag is restored and the replacement executor is still installed.</p>
     */
    public static void shutdownStartupExecutor() {
        synchronized (STARTUP_EXECUTOR_LOCK) {
            ExecutorService current = startupExecutor;
            Workers.awaitExecutorShutdown(current, Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS);
            startupExecutor = newStartupExecutor();
        }
    }

    private final TriStateCheckBox settingsCheckbox = new TriStateCheckBox("Settings", TriStateCheckBox.State.SELECTED);
    private final JCheckBox sitemapCheckbox  = new Tooltips.HtmlCheckBox("Sitemap",  true);
    private final TriStateCheckBox issuesCheckbox   = new TriStateCheckBox("Issues",   TriStateCheckBox.State.SELECTED);
    private final TriStateCheckBox trafficCheckbox  = new TriStateCheckBox("Traffic",  TriStateCheckBox.State.SELECTED);
    private final TriStateCheckBox exporterCheckbox = new TriStateCheckBox("Exporter", TriStateCheckBox.State.SELECTED);

    private final JCheckBox settingsProjectCheckbox = new Tooltips.HtmlCheckBox("Project", true);
    private final JCheckBox settingsUserCheckbox    = new Tooltips.HtmlCheckBox("User", true);

    private final JCheckBox trafficBurpAiCheckbox = newTrafficToolCheckbox(TrafficToolCatalog.Tool.BURP_AI);
    private final JCheckBox trafficExtensionsCheckbox = newTrafficToolCheckbox(TrafficToolCatalog.Tool.EXTENSIONS);
    private final JCheckBox trafficIntruderCheckbox = newTrafficToolCheckbox(TrafficToolCatalog.Tool.INTRUDER);
    private final JCheckBox trafficProxyCheckbox = newTrafficToolCheckbox(TrafficToolCatalog.Tool.PROXY);
    private final JCheckBox trafficProxyHistoryCheckbox = newTrafficToolCheckbox(TrafficToolCatalog.Tool.PROXY_HISTORY);
    private final JCheckBox trafficRepeaterCheckbox = newTrafficToolCheckbox(TrafficToolCatalog.Tool.REPEATER);
    private final JCheckBox trafficRepeaterTabsCheckbox = newTrafficToolCheckbox(TrafficToolCatalog.Tool.REPEATER_TABS);
    private final JCheckBox trafficScannerCheckbox = newTrafficToolCheckbox(TrafficToolCatalog.Tool.SCANNER);
    private final JCheckBox trafficSequencerCheckbox = newTrafficToolCheckbox(TrafficToolCatalog.Tool.SEQUENCER);

    private final JCheckBox issuesCriticalCheckbox      = new Tooltips.HtmlCheckBox("Critical", true);
    private final JCheckBox issuesHighCheckbox          = new Tooltips.HtmlCheckBox("High", true);
    private final JCheckBox issuesMediumCheckbox        = new Tooltips.HtmlCheckBox("Medium", true);
    private final JCheckBox issuesLowCheckbox           = new Tooltips.HtmlCheckBox("Low", true);
    private final JCheckBox issuesInformationalCheckbox = new Tooltips.HtmlCheckBox("Informational", true);

    private final JCheckBox exporterTraceCheckbox  = new Tooltips.HtmlCheckBox("Trace", true);
    private final JCheckBox exporterDebugCheckbox  = new Tooltips.HtmlCheckBox("Debug", true);
    private final JCheckBox exporterInfoCheckbox   = new Tooltips.HtmlCheckBox("Info", true);
    private final JCheckBox exporterWarnCheckbox   = new Tooltips.HtmlCheckBox("Warn", true);
    private final JCheckBox exporterErrorCheckbox  = new Tooltips.HtmlCheckBox("Error", true);
    private final JCheckBox exporterStatsCheckbox  = new Tooltips.HtmlCheckBox("Stats", true);
    private final JCheckBox exporterConfigCheckbox = new Tooltips.HtmlCheckBox("Config", true);
    private final JTextField exporterStatsIntervalField = new AutoSizingTextField(
            String.valueOf(ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS));
    private final JLabel exporterStatsIntervalValidationIndicator = new Tooltips.HtmlLabel("");
    private int lastValidExporterStatsIntervalSeconds = ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS;
    private final JTextField indexNameBaseTemplateField = new AutoSizingTextField(
            ConfigState.DEFAULT_INDEX_NAME_BASE_TEMPLATE);
    private final JLabel indexNameBaseValidationIndicator = new Tooltips.HtmlLabel("");

    private static final String EXPAND_COLLAPSED = "+";
    private static final String EXPAND_EXPANDED = "−";
    private final JButton settingsExpandButton = new Tooltips.HtmlButton(EXPAND_COLLAPSED);
    private final JButton issuesExpandButton   = new Tooltips.HtmlButton(EXPAND_COLLAPSED);
    private final JButton trafficExpandButton  = new Tooltips.HtmlButton(EXPAND_COLLAPSED);
    private final JButton exporterExpandButton = new Tooltips.HtmlButton(EXPAND_COLLAPSED);
    private final JPanel issuesCommunityIndicator = ConfigSourcesPanel.buildCommunityEditionIndicator(
            "src.issues.communityNotice",
            "src.issues.communityNotice.icon");
    private final JPanel trafficBurpAiCommunityIndicator = ConfigSourcesPanel.buildCommunityEditionIndicator(
            "src.traffic.burp_ai.communityNotice",
            "src.traffic.burp_ai.communityNotice.icon");
    private final JPanel trafficScannerCommunityIndicator = ConfigSourcesPanel.buildCommunityEditionIndicator(
            "src.traffic.scanner.communityNotice",
            "src.traffic.scanner.communityNotice.icon");
    private final JPanel trafficRepeaterTabsInfoIndicator = ConfigSourcesPanel.buildInfoNoticeIndicator(
            "src.traffic.repeater_tabs.infoNotice",
            "src.traffic.repeater_tabs.infoNotice.icon",
            repeaterTabsStartupInfoTooltip());

    private final JRadioButton allRadio       = new Tooltips.HtmlRadioButton("All");
    private final JRadioButton burpSuiteRadio = new Tooltips.HtmlRadioButton("Burp Suite's", true);
    private final JRadioButton customRadio    = new Tooltips.HtmlRadioButton("Custom");

    /** Pure grid of custom rows (field, regex toggle+indicator, add/delete). */
    private final ScopeGrid scopeGrid = new ScopeGrid(
            List.of(new ScopeGrid.ScopeEntryInit("^.*acme\\.com$", true))
    );

    private final JCheckBox fileSinkCheckbox = new Tooltips.HtmlCheckBox("Files", false);
    private final JTextField filePathField   = new AutoSizingTextField("/path/to/directory");
    private final JRadioButton fileJsonlCheckbox = new Tooltips.HtmlRadioButton("JSONL");
    private final JRadioButton fileBulkNdjsonCheckbox = new Tooltips.HtmlRadioButton("NDJSON", true);
    private final ButtonGroup fileFormatGroup = new ButtonGroup();
    private final JCheckBox fileTotalCapCheckbox = new Tooltips.HtmlCheckBox("", true);
    private final JTextField fileTotalCapField = new AutoSizingTextField("10");
    private final JLabel fileTotalCapValidationIndicator = new Tooltips.HtmlLabel("");
    /** Last valid UI cap, retained while incomplete or invalid edits remain visible. EDT-owned. */
    private double lastValidFileTotalCapGb = ConfigState.DEFAULT_FILE_TOTAL_CAP_GB;
    private final JCheckBox fileDiskUsagePercentCheckbox = new Tooltips.HtmlCheckBox("", true);
    private final JTextField fileDiskUsagePercentField = new AutoSizingTextField("95");
    private final JLabel fileDiskUsagePercentValidationIndicator = new Tooltips.HtmlLabel("");
    private int lastValidFileDiskUsagePercent = ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT;

    private static final String DESTINATION_OPENSEARCH = "OpenSearch";
    private static final String DESTINATION_OPENSEARCH_AMAZON = "Amazon OpenSearch";
    private static final String DESTINATION_ELASTICSEARCH = "Elasticsearch";
    private static final String OPENSEARCH_DEFAULT_URL = "https://opensearch.url:9200";
    private static final String OPENSEARCH_AMAZON_PLACEHOLDER_URL = "https://amazonopensearch.url";
    private static final String ELASTICSEARCH_DEFAULT_URL = "https://elasticsearch.url";
    private static final String[] OPENSEARCH_AMAZON_AUTH_TYPES = {
            ConfigState.OPEN_SEARCH_AMAZON_AUTH_PROFILE,
            ConfigState.OPEN_SEARCH_AMAZON_AUTH_STATIC,
            "Basic",
            "None" };
    private static final String[] AMAZON_DEPLOYMENT_TYPES = { "Hosted", "Serverless" };
    private static final String[] ELASTICSEARCH_AUTH_TYPES = {
            "API key", "Bearer token", "Certificate", "Basic", "None" };
    private static final String[] OPENSEARCH_TLS_MODES = {
            "Verify", "Trust pinned certificate", "Trust all certificates" };

    private static Map<String, String> openSearchAmazonAuthTooltips() {
        return Map.of(
                ConfigState.OPEN_SEARCH_AMAZON_AUTH_PROFILE, Tooltips.htmlRaw(
                        "<b>IAM SigV4 - Profile</b>",
                        "Recommended for long or unattended Amazon OpenSearch export runs.",
                        "Profile name and optional credentials/config file paths are non-secret; resolved credentials stay outside exported config.",
                        "",
                        "<b>Credential resolution</b>",
                        "During export, the AWS SDK reuses temporary profile credentials and refreshes them as needed.",
                        "Temporary credentials renew only when that profile is SSO, assume-role, or credential_process and the AWS SDK refresh succeeds.",
                        "A profile that stores a fixed session token does not renew.",
                        "",
                        "Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/managedomains-signing-service-requests.html"),
                ConfigState.OPEN_SEARCH_AMAZON_AUTH_STATIC, Tooltips.htmlRaw(
                        "<b>IAM SigV4 - Static credentials</b>",
                        "Use when you paste long-term AWS access keys for SigV4 signing.",
                        "Access key ID, secret access key, and optional session token stay in session memory only.",
                        "Leave Session Token blank for long-term keys. Prefer <b>IAM SigV4 - Profile</b> for SSO/role chains.",
                        "",
                        "<b>Session token</b>",
                        "If Session Token is filled, credentials expire and are not renewed by the exporter.",
                        "That raises mid-run authentication-failure risk on long exports.",
                        "",
                        "Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/managedomains-signing-service-requests.html"),
                "Basic", Tooltips.htmlRaw(
                        "<b>Basic</b>",
                        "Use a username and password when the Amazon OpenSearch Service domain uses fine-grained access control with the internal user database.",
                        "Common for direct OpenSearch API access with an internal master user or internal users.",
                        "Password is session-only; username can be exported as a non-secret.",
                        "",
                        "References:",
                        "https://docs.aws.amazon.com/opensearch-service/latest/developerguide/fgac.html",
                        "https://docs.aws.amazon.com/opensearch-service/latest/developerguide/dashboards.html"),
                "None", Tooltips.htmlRaw(
                        "<b>None</b>",
                        "Send unsigned requests without authentication headers.",
                        "Use only for domains that intentionally allow unsigned OpenSearch API requests, such as permissive lab domains, VPC-only domains with network-based trust, or deployments protected by an upstream proxy.",
                        "AWS service configuration API requests still require signing.",
                        "",
                        "Reference: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/managedomains-signing-service-requests.html"));
    }

    private static Map<String, String> elasticSearchAuthTooltips() {
        return Map.of(
                "API key", Tooltips.htmlRaw(
                        "<b>API key</b>",
                        "Recommended for programmatic Elasticsearch export/indexing.",
                        "Prefer a scoped key that can outlast the export run and be rotated independently of interactive users.",
                        "Stored only within in-process memory.",
                        "",
                        "Reference: https://www.elastic.co/docs/deploy-manage/api-keys/elasticsearch-api-keys"),
                "Bearer token", withTemporaryCredentialRisk(
                        "<b>Bearer token</b>",
                        "Use when Elasticsearch accepts token-based authentication (Elastic token services, OIDC/JWT, or another bearer workflow).",
                        "Many bearer tokens are short-lived. Prefer <b>API key</b> for multi-day or unattended export runs.",
                        "",
                        "Reference: https://www.elastic.co/docs/deploy-manage/users-roles/cluster-or-deployment-auth/token-based-authentication-services"),
                "Certificate", Tooltips.htmlRaw(
                        "<b>Certificate</b>",
                        "Use client certificate authentication when Elasticsearch requires mutual TLS or PKI-based identity.",
                        "Provide a client certificate, private key, and any required passphrase; the cluster must trust the issuing CA.",
                        "Strong, but usually more setup than API key or Basic.",
                        "",
                        "Reference: https://www.elastic.co/guide/en/elasticsearch/reference/current/pki-realm.html"),
                "Basic", Tooltips.htmlRaw(
                        "<b>Basic</b>",
                        "Use a username and password for Elasticsearch users.",
                        "Simple and common. API keys are usually better for service-style integrations because they can be scoped, rotated, and revoked independently.",
                        "Password is session-only; username can be exported as a non-secret.",
                        "",
                        "Reference: https://www.elastic.co/docs/deploy-manage/security/httprest-clients-security"),
                "None", Tooltips.htmlRaw(
                        "<b>None</b>",
                        "Send requests without authentication headers.",
                        "Use only for local testing, isolated self-managed clusters, or deployments where Elasticsearch security is disabled or access is enforced outside Elasticsearch."));
    }

    private static Map<String, String> openSearchTlsModeTooltips() {
        return Map.of(
                "Verify", Tooltips.htmlRaw(
                        "<b>Verify</b>",
                        "Use the JVM trust store to verify the server certificate.",
                        "Recommended for production clusters whose certificate chain is already trusted by the host."),
                "Trust pinned certificate", Tooltips.htmlRaw(
                        "<b>Trust pinned certificate</b>",
                        "Trust the imported server certificate for this Burp session; hostname verification remains enabled.",
                        "Use when the cluster presents a self-signed or private-CA certificate that is not in the system trust store.",
                        "Import a .cer/.crt/.der/.pem file; pinned bytes stay in session memory only."),
                "Trust all certificates", Tooltips.htmlRaw(
                        "<b>Trust all certificates</b>",
                        "Disable server-certificate and hostname verification.",
                        "Use only for temporary testing or isolated lab clusters.",
                        "This allows man-in-the-middle interception and is not appropriate for production."));
    }


    /** Creates a hidden inline warning label for temporary-credential guidance. */
    private static JLabel temporaryCredentialWarningLabel(String name) {
        JLabel label = new Tooltips.HtmlLabel("");
        label.setName(name);
        label.setVisible(false);
        return label;
    }

    /**
     * Shows or hides an inline temporary-credential warning label.
     *
     * <p>Caller must invoke on the EDT. Newlines in {@code text} become HTML line breaks. Color and
     * bold are embedded in the HTML so dark Burp themes cannot mute {@link JLabel#setForeground}.</p>
     */
    private static void updateTemporaryCredentialWarning(JLabel label, boolean show, String text) {
        if (label == null) {
            return;
        }
        if (!show || text == null || text.isBlank()) {
            label.setText("");
            label.setVisible(false);
            return;
        }
        String htmlBody = Tooltips.escapeHtml(text).replace("\n", "<br>");
        label.setText("<html><b><font color=\"#FF5555\">" + htmlBody + "</font></b></html>");
        label.setVisible(true);
    }

    /** Refreshes Amazon session-token and OpenSearch/Elasticsearch bearer inline warnings. */
    private void refreshTemporaryCredentialWarnings() {
        String amazonAuth = String.valueOf(openSearchAmazonAuthTypeCombo.getSelectedItem());
        updateTemporaryCredentialWarning(
                openSearchAmazonSessionTokenWarning,
                TemporaryCredentialAdvisory.forAmazonSessionToken(
                        amazonAuth, passwordText(openSearchAmazonSessionTokenField)).isPresent(),
                TemporaryCredentialAdvisory.SESSION_TOKEN_UI_WARNING);

        String openSearchAuth = openSearchAuthTypeCombo == null
                ? ""
                : String.valueOf(openSearchAuthTypeCombo.getSelectedItem());
        updateTemporaryCredentialWarning(
                openSearchBearerTokenWarning,
                TemporaryCredentialAdvisory.forBearerToken(
                        ConfigState.SearchDestination.OPEN_SEARCH.displayName(),
                        openSearchAuth,
                        openSearchJwtTokenField.getText()).isPresent(),
                TemporaryCredentialAdvisory.BEARER_UI_WARNING);

        String elasticAuth = String.valueOf(elasticSearchAuthTypeCombo.getSelectedItem());
        updateTemporaryCredentialWarning(
                elasticSearchBearerTokenWarning,
                TemporaryCredentialAdvisory.forBearerToken(
                        ConfigState.SearchDestination.ELASTICSEARCH.displayName(),
                        elasticAuth,
                        passwordText(elasticSearchBearerTokenField)).isPresent(),
                TemporaryCredentialAdvisory.BEARER_UI_WARNING);
    }

    /**
     * Emits a non-blocking WARN when the active destination uses a temporary pasted credential.
     *
     * <p>Also posts a short control-status note. Does not abort Start or Test Connection.</p>
     */
    private void emitTemporaryCredentialAdvisoryIfNeeded() {
        TemporaryCredentialAdvisory.forRuntimeSelection().ifPresent(advisory -> {
            Logger.logWarnPanelOnly(advisory.logMessage());
            onControlStatus(advisory.logMessage());
        });
    }
    /**
     * Builds an Index Base Name-style tooltip that appends temporary-credential risk and spill guidance.
     */
    static String withTemporaryCredentialRisk(String... prefixLines) {
        String spillPath = Tooltips.escapeHtml(
                ai.anomalousvectors.tools.burp.utils.ManagedDiskPaths.spillDirectory().toString());
        java.util.List<String> lines = new java.util.ArrayList<>(java.util.Arrays.asList(prefixLines));
        lines.add("");
        lines.add("<b>If credentials expire mid-run</b>");
        lines.add("Repeated authorization failures (HTTP 401/403) pause database sends while automatic recovery probes retain queued work.");
        lines.add("Files can continue independently.");
        lines.add("If live traffic fills the in-memory queue, the general backlog overflow path can spill to disk under:");
        lines.add("&nbsp;&nbsp;<code>" + spillPath + "</code>");
        return Tooltips.htmlRaw(lines.toArray(String[]::new));
    }

    private final JCheckBox databaseSinkCheckbox = new Tooltips.HtmlCheckBox("Database", true);
    private final JRadioButton openSearchSinkCheckbox = new Tooltips.HtmlRadioButton(DESTINATION_OPENSEARCH, true);
    private final ButtonGroup searchDestinationGroup = new ButtonGroup();
    private final JRadioButton openSearchAmazonDestinationRadio = new Tooltips.HtmlRadioButton(DESTINATION_OPENSEARCH_AMAZON);
    private final JRadioButton elasticSearchDestinationRadio = new Tooltips.HtmlRadioButton(DESTINATION_ELASTICSEARCH);
    private final JTextField openSearchUrlField     = new AutoSizingTextField(OPENSEARCH_DEFAULT_URL);
    private final JTextField openSearchAmazonUrlField  = new AutoSizingTextField(OPENSEARCH_AMAZON_PLACEHOLDER_URL);
    private final JTextField elasticSearchUrlField  = new AutoSizingTextField(ELASTICSEARCH_DEFAULT_URL);
    private final JTextField openSearchAmazonUserField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JPasswordField openSearchAmazonPasswordField =
            new AutoSizingPasswordField(AutoSizingPasswordField.CREDENTIAL_MIN_WIDTH);
    private final JTextField openSearchAmazonRegionField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JTextField openSearchAmazonProfileField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JTextField openSearchAmazonCredentialsFileField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JTextField openSearchAmazonConfigFileField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JTextField openSearchAmazonAccessKeyIdField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JPasswordField openSearchAmazonSecretAccessKeyField =
            new AutoSizingPasswordField(AutoSizingPasswordField.CREDENTIAL_MIN_WIDTH);
    private final JPasswordField openSearchAmazonSessionTokenField =
            new AutoSizingPasswordField(AutoSizingPasswordField.CREDENTIAL_MIN_WIDTH);
    private final JLabel openSearchAmazonSessionTokenWarning = temporaryCredentialWarningLabel("os.amazon.sessionToken.warning");
    private final JLabel openSearchBearerTokenWarning = temporaryCredentialWarningLabel("os.bearer.warning");
    private final JLabel elasticSearchBearerTokenWarning = temporaryCredentialWarningLabel("os.elasticsearch.bearer.warning");
    private final JTextField elasticSearchUserField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JPasswordField elasticSearchPasswordField =
            new AutoSizingPasswordField(AutoSizingPasswordField.CREDENTIAL_MIN_WIDTH);
    private final JPasswordField elasticSearchApiKeyTokenField =
            new AutoSizingPasswordField(AutoSizingPasswordField.CREDENTIAL_MIN_WIDTH);
    private final JPasswordField elasticSearchBearerTokenField =
            new AutoSizingPasswordField(AutoSizingPasswordField.CREDENTIAL_MIN_WIDTH);
    private final JTextField elasticSearchCertPathField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JTextField elasticSearchCertKeyPathField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JPasswordField elasticSearchCertPassphraseField =
            new AutoSizingPasswordField(AutoSizingPasswordField.CREDENTIAL_MIN_WIDTH);
    private final JComboBox<String> openSearchAmazonAuthTypeCombo =
            new Tooltips.ItemTooltipComboBox<>(OPENSEARCH_AMAZON_AUTH_TYPES, openSearchAmazonAuthTooltips());
    private final JComboBox<String> openSearchAmazonDeploymentTypeCombo =
            new Tooltips.ItemTooltipComboBox<>(AMAZON_DEPLOYMENT_TYPES, amazonDeploymentTypeTooltips());
    private final JLabel openSearchAmazonRegionLabel = new Tooltips.HtmlLabel("Region:");
    private final JPanel openSearchAmazonDeploymentTypePanel =
            new JPanel(new MigLayout("insets 0, wrap 2", ConfigDestinationPanel.FIELD_COLS, "[]"));
    private final JComboBox<String> elasticSearchAuthTypeCombo =
            new Tooltips.ItemTooltipComboBox<>(ELASTICSEARCH_AUTH_TYPES, elasticSearchAuthTooltips());
    private final JComboBox<String> openSearchTlsModeCombo =
            new Tooltips.ItemTooltipComboBox<>(OPENSEARCH_TLS_MODES, openSearchTlsModeTooltips());
    private final JComboBox<String> openSearchAmazonTlsModeCombo =
            new Tooltips.ItemTooltipComboBox<>(OPENSEARCH_TLS_MODES, openSearchTlsModeTooltips());
    private final JComboBox<String> elasticSearchTlsModeCombo =
            new Tooltips.ItemTooltipComboBox<>(OPENSEARCH_TLS_MODES, openSearchTlsModeTooltips());
    private final JButton    importPinnedCertificateButton = new Tooltips.HtmlButton("Import Certificate");
    private final JButton    importOpenSearchAmazonPinnedCertificateButton = new Tooltips.HtmlButton("Import Certificate");
    private final JButton    importElasticsearchPinnedCertificateButton = new Tooltips.HtmlButton("Import Certificate");
    private final JButton    testConnectionButton   = new Tooltips.HtmlButton("Test Connection");
    /** OpenSearch auth controls panel (inline on the OpenSearch row). Built in {@link #buildAuthFormPanel()}. */
    private JPanel           openSearchAuthFormPanel;
    /** TLS controls panel (inline on the OpenSearch row). Built in {@link #buildTlsPanel()}. */
    private JPanel           openSearchTlsPanel;
    /** Last TLS mode logged to avoid duplicate mode-change messages during no-op selections. */
    private String           lastLoggedTlsMode = ConfigState.OPEN_SEARCH_TLS_VERIFY;
    /** Auth type dropdown (used in buildCurrentState to clear creds when None). Set in buildAuthFormPanel. */
    private JComboBox<String> openSearchAuthTypeCombo;
    /** Basic auth fields (used in auth form and buildCurrentState). */
    private final JTextField openSearchUserField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JPasswordField openSearchPasswordField =
            new AutoSizingPasswordField(AutoSizingPasswordField.CREDENTIAL_MIN_WIDTH);
    /** API key auth field. */
    private final JPasswordField openSearchApiKeyTokenField =
            new AutoSizingPasswordField(AutoSizingPasswordField.CREDENTIAL_MIN_WIDTH);
    /** Bearer-token auth field. */
    private final JTextField openSearchJwtTokenField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    /** Certificate auth fields. */
    private final JTextField openSearchCertPathField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JTextField openSearchCertKeyPathField = new AutoSizingTextField(
            "", AutoSizingTextField.CREDENTIAL_MIN_WIDTH);
    private final JPasswordField openSearchCertPassphraseField =
            new AutoSizingPasswordField(AutoSizingPasswordField.CREDENTIAL_MIN_WIDTH);
    private final JTextArea  databaseStatus       = new JTextArea();
    private final JPanel     databaseStatusWrapper
            = new JPanel(new MigLayout(MIG_STATUS_INSETS, MIG_PREF_COL));

    private final JTextArea controlStatus = new JTextArea();
    private final JPanel    controlStatusWrapper
            = new JPanel(new MigLayout(MIG_STATUS_INSETS, MIG_PREF_COL));
    private transient boolean scopeGridListenerRegistered;
    private transient boolean buttonStylesNormalized;
    private transient boolean suppressAuthSync;
    /** Defers publication and credential synchronization while a complete import populates controls. */
    private transient int configurationApplicationDepth;
    /** Coalesces acknowledgments only; runtime changes themselves remain immediate. */
    private transient Timer configurationChangeLogTimer;
    private transient RuntimeConfig.ExportRunToken configurationChangedRun;
    private transient boolean amazonDeploymentTypePromptShown;
    private transient Border amazonDeploymentTypeDefaultBorder;

    private static Map<String, String> amazonDeploymentTypeTooltips() {
        return Map.of(
                "Hosted", Tooltips.htmlRaw(
                        "<b>Hosted</b>",
                        "Amazon OpenSearch Service managed domain.",
                        "SigV4 requests are signed with AWS service name <code>es</code>.",
                        "Usually auto-detected from <code>.es.amazonaws.com</code> endpoints."),
                "Serverless", Tooltips.htmlRaw(
                        "<b>Serverless</b>",
                        "Amazon OpenSearch Serverless collection.",
                        "SigV4 requests are signed with AWS service name <code>aoss</code>.",
                        "Usually auto-detected from <code>.aoss.amazonaws.com</code> endpoints."));
    }

    /** Action controller (transient; rebuilt on deserialization). */
    private transient ConfigController controller;
    /** Fences background and queued EDT callbacks once extension unload begins. */
    private transient AtomicBoolean closedForUnload = new AtomicBoolean();
    /** Serializes Stop-thread launch against extension unload without locking on an atomic value. */
    private transient Object unloadLock = new Object();

    /** Fields panel: index -> (fieldKey -> checkbox). Populated in constructor when building Fields section. */
    private java.util.HashMap<String, java.util.Map<String, JCheckBox>> fieldCheckboxesByIndex;
    /**
     * Required-field display labels per index, kept so {@link #refreshFieldsSectionsEnabled()}
     * can re-disable them after the per-section recursive enable/disable pass; they are visual
     * indicators of always-included fields and must remain non-interactive regardless of whether
     * the parent section is currently enabled.
     */
    private java.util.HashMap<String, java.util.List<JLabel>> requiredFieldLabelsByIndex;
    /** Fields panel: index -> expand button; used for enable/disable when Data Source is toggled. */
    private java.util.HashMap<String, JButton> fieldsExpandButtons;
    /** Fields panel: index -> sub-panel of checkboxes; used for enable/disable when Data Source is toggled. */
    private java.util.HashMap<String, JPanel> fieldsSubPanels;
    /** Fields panel: index -> header row panel (label + expand button); used for enable/disable when Data Source is toggled. */
    private java.util.HashMap<String, JPanel> fieldsSectionHeaderRows;
    private JPanel destinationPanel;
    private transient Runnable destinationLifecycleListener;
    private transient boolean destinationsLocked;
    /** Creates the panel with its default controller. Caller must invoke on the EDT. */
    public ConfigPanel() { this(null); }

    /**
     * Creates the panel with an optional injected controller.
     *
     * <p>Caller must invoke on the EDT. A null controller is created lazily when first needed.</p>
     *
     * @param injectedController controller to use, or {@code null} for the default controller
     */
    public ConfigPanel(ConfigController injectedController) {
        this.controller = injectedController;
        ControlStatusBridge.register(this::onControlStatus);

        setLayout(new MigLayout("fillx, insets 12", "[fill]"));

        assignToolTips();
        configureFileFormatButtons();
        configureSearchDestinationButtons();
        configureIndexNameBaseValidationUi();

        ButtonStyles.configureExpandButton(settingsExpandButton);
        ButtonStyles.configureExpandButton(issuesExpandButton);
        ButtonStyles.configureExpandButton(trafficExpandButton);
        ButtonStyles.configureExpandButton(exporterExpandButton);

        JPanel settingsSubPanel = buildSettingsSubPanel();
        JPanel issuesSubPanel = buildIssuesSubPanel();
        JPanel trafficSubPanel = buildTrafficSubPanel();
        JPanel exporterSubPanel = buildExporterSubPanel();
        settingsSubPanel.setOpaque(false);
        issuesSubPanel.setOpaque(false);
        trafficSubPanel.setOpaque(false);
        exporterSubPanel.setOpaque(false);
        settingsSubPanel.setVisible(false);
        issuesSubPanel.setVisible(false);
        trafficSubPanel.setVisible(false);
        exporterSubPanel.setVisible(false);
        wireSourcesExpandCollapse(settingsExpandButton, settingsSubPanel);
        wireSourcesExpandCollapse(issuesExpandButton, issuesSubPanel);
        wireSourcesExpandCollapse(trafficExpandButton, trafficSubPanel);
        wireSourcesExpandCollapse(exporterExpandButton, exporterSubPanel);

        FieldSectionSelectionWiring.wireTriStateParentChild(settingsCheckbox, java.util.List.of(settingsProjectCheckbox, settingsUserCheckbox));
        FieldSectionSelectionWiring.wireTriStateParentChild(issuesCheckbox, java.util.List.of(
                issuesCriticalCheckbox, issuesHighCheckbox, issuesMediumCheckbox, issuesLowCheckbox, issuesInformationalCheckbox));
        FieldSectionSelectionWiring.wireTriStateParentChild(trafficCheckbox, trafficToolCheckboxes());
        FieldSectionSelectionWiring.wireTriStateParentChild(exporterCheckbox, java.util.List.of(
                exporterTraceCheckbox, exporterDebugCheckbox, exporterInfoCheckbox, exporterWarnCheckbox,
                exporterErrorCheckbox, exporterStatsCheckbox, exporterConfigCheckbox));

        add(new ConfigSourcesPanel(settingsCheckbox, sitemapCheckbox, issuesCheckbox, trafficCheckbox, exporterCheckbox,
                settingsExpandButton, settingsSubPanel, issuesExpandButton, issuesSubPanel,
                trafficExpandButton, trafficSubPanel, exporterExpandButton, exporterSubPanel,
                issuesCommunityIndicator, INDENT).build(),
                "gaptop 5, gapbottom 5, wrap");
        add(panelSeparator(), MIG_FILL_WRAP);

        ActionListener fieldsRuntimeUpdater = e -> updateRuntimeConfig();
        ConfigFieldsSectionBuilder.FieldsSectionState fieldsSection =
                ConfigFieldsSectionBuilder.build(
                        INDENT,
                        ConfigPanel::checkboxTextStartInset,
                        this::wireSourcesExpandCollapse,
                        fieldsRuntimeUpdater);
        fieldCheckboxesByIndex = new java.util.HashMap<>(fieldsSection.fieldCheckboxesByIndex());
        requiredFieldLabelsByIndex = new java.util.HashMap<>(fieldsSection.requiredFieldLabelsByIndex());
        fieldsExpandButtons = new java.util.HashMap<>(fieldsSection.expandButtonsByIndex());
        fieldsSubPanels = new java.util.HashMap<>(fieldsSection.subPanelsByIndex());
        fieldsSectionHeaderRows = new java.util.HashMap<>(fieldsSection.sectionHeaderRows());
        JPanel fieldsPanel = new ConfigFieldsPanel(
                fieldsExpandButtons,
                fieldsSubPanels,
                buildGlobalIndexNamingPanel(),
                INDENT).build(fieldsSectionHeaderRows);

        add(new ConfigScopePanel(allRadio, burpSuiteRadio, customRadio, scopeGrid, INDENT).build(),
                "gaptop 10, gapbottom 5, wrap");
        add(panelSeparator(), MIG_FILL_WRAP);

        add(fieldsPanel, "growx, gaptop 10, gapbottom 5, wrap");
        refreshFieldsSectionsEnabled();
        add(panelSeparator(), MIG_FILL_WRAP);

        openSearchAuthFormPanel = buildAuthFormPanel();
        openSearchTlsPanel = buildTlsPanel();
        destinationPanel = new ConfigDestinationPanel(
                fileSinkCheckbox,
                filePathField,
                fileJsonlCheckbox,
                fileBulkNdjsonCheckbox,
                buildFileLimitsPanel(),
                databaseSinkCheckbox,
                openSearchSinkCheckbox,
                openSearchUrlField,
                openSearchAmazonDestinationRadio,
                openSearchAmazonUrlField,
                buildOpenSearchAmazonOptionsPanel(),
                buildDestinationTlsPanel(
                        openSearchAmazonTlsModeCombo,
                        importOpenSearchAmazonPinnedCertificateButton,
                        "os.amazon.tlsMode",
                        "os.amazon.tls.import",
                        ConfigState.SearchDestination.OPEN_SEARCH_AMAZON),
                elasticSearchDestinationRadio,
                elasticSearchUrlField,
                buildElasticsearchOptionsPanel(),
                buildDestinationTlsPanel(
                        elasticSearchTlsModeCombo,
                        importElasticsearchPinnedCertificateButton,
                        "os.elasticsearch.tlsMode",
                        "os.elasticsearch.tls.import",
                        ConfigState.SearchDestination.ELASTICSEARCH),
                openSearchTlsPanel,
                testConnectionButton,
                openSearchAuthFormPanel,
                databaseStatus,
                databaseStatusWrapper,
                INDENT,
                ROW_GAP,
                StatusViews::configureTextArea
        ).build();
        add(destinationPanel, "gaptop 10, gapbottom 5, wrap");

        wireButtonActions();
        add(panelSeparator(), MIG_FILL_WRAP);

        add(new ConfigControlPanel(
                new JTextArea(),
                new JPanel(new MigLayout(MIG_STATUS_INSETS, MIG_PREF_COL)),
                controlStatus,
                controlStatusWrapper,
                INDENT,
                ROW_GAP,
                StatusViews::configureTextArea,
                this::importConfig,
                this::exportConfig,
                this::startExportAsync,
                this::runExportStopAsync
        ).build(), MIG_FILL_WRAP);

        add(Box.createVerticalGlue(), "growy, wrap");

        assignToolTips();
        assignComponentNames();
        wireTextFieldEnhancements();
        loadSessionOpenSearchCredentials();
        refreshEnabledStates();
        applyEditionRestrictions();
        refreshIndexNameBaseValidationState();
        refreshNumericValidationState();
        refreshDestinationAvailability();
    }

    /**
     * Registers hierarchy-dependent listeners and normalizes button styling.
     *
     * <p>Caller must invoke on the EDT. Repeated notifications do not duplicate the scope-grid
     * listener or style pass.</p>
     */
    @Override
    public void addNotify() {
        super.addNotify();
        registerDestinationLifecycleListener();
        if (!scopeGridListenerRegistered) {
            scopeGrid.setOnContentChange(this::updateRuntimeConfig);
            scopeGridListenerRegistered = true;
        }
        if (!buttonStylesNormalized) {
            ButtonStyles.normalizeTree(this);
            buttonStylesNormalized = true;
        }
    }

    /** Loads in-memory auth values for the current Burp session. */
    private void loadSessionOpenSearchCredentials() {
        if (openSearchAuthTypeCombo == null) {
            return;
        }
        String selectedType = SecureCredentialStore.loadSelectedAuthType();
        if (selectedType == null || selectedType.isBlank() || "none".equalsIgnoreCase(selectedType)) {
            selectedType = "Basic";
        }
        suppressAuthSync = true;
        try {
            openSearchAuthTypeCombo.setSelectedItem(selectedType);
            openSearchAmazonAuthTypeCombo.setSelectedItem(loadDestinationAuthType(
                    ConfigState.SearchDestination.OPEN_SEARCH_AMAZON.configKey(),
                    ConfigState.DEFAULT_OPEN_SEARCH_AMAZON_AUTH_TYPE));
            elasticSearchAuthTypeCombo.setSelectedItem(loadDestinationAuthType(
                    ConfigState.SearchDestination.ELASTICSEARCH.configKey(), ConfigState.DEFAULT_OPEN_SEARCH_AUTH_TYPE));
            loadSessionAuthFields();
        } finally {
            suppressAuthSync = false;
        }
        syncSelectedAuthStateFromUi();
    }

    private static String loadDestinationAuthType(String destination, String defaultAuthType) {
        if (!SecureCredentialStore.hasSelectedAuthType(destination)) {
            return defaultAuthType;
        }
        String stored = SecureCredentialStore.loadSelectedAuthType(destination);
        return stored == null || stored.isBlank() ? defaultAuthType : stored;
    }

    /** Groups file-format radios and keeps one selection active for the UI/runtime state. */
    private void configureFileFormatButtons() {
        fileFormatGroup.add(fileJsonlCheckbox);
        fileFormatGroup.add(fileBulkNdjsonCheckbox);
        if (!fileJsonlCheckbox.isSelected() && !fileBulkNdjsonCheckbox.isSelected()) {
            fileBulkNdjsonCheckbox.setSelected(true);
        }
    }

    /** Groups search-destination radios so at most one search backend is selected. */
    private void configureSearchDestinationButtons() {
        searchDestinationGroup.add(openSearchSinkCheckbox);
        searchDestinationGroup.add(openSearchAmazonDestinationRadio);
        searchDestinationGroup.add(elasticSearchDestinationRadio);
        if (!openSearchSinkCheckbox.isSelected()
                && !openSearchAmazonDestinationRadio.isSelected()
                && !elasticSearchDestinationRadio.isSelected()) {
            openSearchSinkCheckbox.setSelected(true);
        }
    }

    private void loadSessionAuthFields() {
        SecureCredentialStore.BasicCredentials basic = SecureCredentialStore.loadOpenSearchCredentials();
        openSearchUserField.setText(basic.username());
        openSearchPasswordField.setText(basic.password());

        SecureCredentialStore.ApiKeyCredentials apiKey = SecureCredentialStore.loadApiKeyCredentials();
        openSearchApiKeyTokenField.setText(apiKey.token());

        SecureCredentialStore.JwtCredentials jwt = SecureCredentialStore.loadJwtCredentials();
        openSearchJwtTokenField.setText(jwt.token());

        SecureCredentialStore.CertificateCredentials cert = SecureCredentialStore.loadCertificateCredentials();
        openSearchCertPathField.setText(cert.certPath());
        openSearchCertKeyPathField.setText(cert.keyPath());
        openSearchCertPassphraseField.setText(cert.passphrase());

        SecureCredentialStore.BasicCredentials awsBasic =
                SecureCredentialStore.loadBasicCredentials(ConfigState.SearchDestination.OPEN_SEARCH_AMAZON.configKey());
        openSearchAmazonUserField.setText(awsBasic.username());
        openSearchAmazonPasswordField.setText(awsBasic.password());
        SecureCredentialStore.AwsStaticCredentials awsStatic =
                SecureCredentialStore.loadAwsStaticCredentials(ConfigState.SearchDestination.OPEN_SEARCH_AMAZON.configKey());
        openSearchAmazonAccessKeyIdField.setText(awsStatic.accessKeyId());
        openSearchAmazonSecretAccessKeyField.setText(awsStatic.secretAccessKey());
        openSearchAmazonSessionTokenField.setText(awsStatic.sessionToken());

        String elasticDestination = ConfigState.SearchDestination.ELASTICSEARCH.configKey();
        SecureCredentialStore.BasicCredentials elasticBasic = SecureCredentialStore.loadBasicCredentials(elasticDestination);
        elasticSearchUserField.setText(elasticBasic.username());
        elasticSearchPasswordField.setText(elasticBasic.password());
        elasticSearchApiKeyTokenField.setText(SecureCredentialStore.loadApiKeyCredentials(elasticDestination).token());
        elasticSearchBearerTokenField.setText(SecureCredentialStore.loadJwtCredentials(elasticDestination).token());
        SecureCredentialStore.CertificateCredentials elasticCert =
                SecureCredentialStore.loadCertificateCredentials(elasticDestination);
        elasticSearchCertPathField.setText(elasticCert.certPath());
        elasticSearchCertKeyPathField.setText(elasticCert.keyPath());
        elasticSearchCertPassphraseField.setText(elasticCert.passphrase());
    }

    /**
     * Runs cooperative export shutdown off the EDT and posts phased status to the control panel.
     *
     * @param callbacks stop UI hooks from {@link ConfigControlPanel}
     */
    private void runExportStopAsync(ConfigControlPanel.StopUiCallbacks callbacks) {
        ExportShutdownStatus.Snapshot snapshot = callbacks.snapshot();
        Thread stopThread = new Thread(() -> {
            boolean forceAborted = false;
            RuntimeConfig.ExportRunToken stoppedRun = RuntimeConfig.currentExportRunToken();
            if (!stoppedRun.isValid()) stoppedRun = RuntimeConfig.lastInvalidatedExportRunToken();
            try {
                postStopProgress(callbacks, ExportShutdownStatus.waitingForBatchMessage());
                ParameterIntegritySessionLog.flushStopDebugValidation();
                StartupSnapshotCoordinator.cancelRun(stoppedRun);
                ExportReporterLifecycle.stopBackgroundReporters();
                if (!isStopForceAbortRequested() && !RuntimeConfig.isExportStopBudgetExpired()) {
                    boolean startupIdle = StartupSnapshotCoordinator.awaitIdle(
                            stoppedRun,
                            RuntimeConfig.remainingExportStopBudgetMs());
                    if (!startupIdle) {
                        forceAborted = true;
                        RuntimeConfig.requestExportStopForceAbort();
                        Logger.logWarnPanelOnly(
                                    "[Export] Startup snapshot cancellation exceeded the Stop UX budget.");
                    }
                }
                boolean trafficDrained = isStopForceAbortRequested()
                        || TrafficExportQueue.awaitPendingWorkDrained(
                                RuntimeConfig.remainingExportStopBudgetMs());
                if (!trafficDrained) {
                    Logger.logWarnPanelOnly(
                            "[Export] Accepted traffic did not drain before the Stop deadline: "
                                    + "memoryQueue=" + TrafficExportQueue.getCurrentSize()
                                    + ", spillQueue=" + TrafficExportQueue.getCurrentSpillSize()
                                    + ", activeBatches=" + TrafficExportQueue.getActiveDrainBatches()
                                    + "; remaining traffic will be cleared.");
                }
                RuntimeConfig.setExportRunning(false);
                TrafficExportQueue.stopWorker(RuntimeConfig.remainingExportStopBudgetMs());
                long snapshotShutdownMs = Math.max(
                        Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS,
                        RuntimeConfig.remainingExportStopBudgetMs());
                if (!ExportReporterLifecycle.shutdownSnapshotWorkers(stoppedRun, snapshotShutdownMs)) {
                    forceAborted = true;
                    RuntimeConfig.requestExportStopForceAbort();
                    Logger.logWarnPanelOnly(
                            "[Export] Snapshot workers did not terminate within the shutdown budget.");
                }
                TrafficLiveAttributionSummary.logAndClearForCurrentRun();
                postStopProgress(callbacks, ExportShutdownStatus.clearingQueuedTrafficMessage(snapshot));
                ExportReporterLifecycle.clearRepeaterRunState();
                // Reporters and snapshot producers are retired; normal admission is closed.
                // Settle accepted singles before final Stats observes their acknowledgement counts.
                if (!isStopForceAbortRequested() && !RuntimeConfig.isExportStopBudgetExpired()
                        && !SearchClientWrapper.awaitPendingSingleDocuments(stoppedRun, 0L)) {
                    postStopProgress(callbacks, ExportShutdownStatus.waitingForSingleDocumentsMessage());
                    if (!SearchClientWrapper.awaitPendingSingleDocuments(
                            stoppedRun, RuntimeConfig.remainingExportStopBudgetMs())) {
                        forceAborted = true;
                        RuntimeConfig.requestExportStopForceAbort();
                        Logger.logWarnPanelOnly(
                                "[Export] In-flight single-document writes did not settle within the Stop "
                                        + "budget; skipping final exporter stats.");
                    }
                }
                IndexingRetryCoordinator retryCoordinator = IndexingRetryCoordinator.getInstance();
                // Entire Stop UX shares one wall-clock budget (EXPORT_STOP_UX_WALL_CLOCK_MS).
                if (RuntimeConfig.isSearchExportEnabled()
                        && !isStopForceAbortRequested()
                        && !RuntimeConfig.isExportStopBudgetExpired()) {
                    postStopProgress(callbacks, ExportShutdownStatus.waitingForInFlightRetryMessage());
                }
                boolean retryOwnerReleased = true;
                if (!isStopForceAbortRequested() && !RuntimeConfig.isExportStopBudgetExpired()) {
                    long joinMs = Math.min(
                            IndexingRetryCoordinator.STOP_DRAIN_THREAD_JOIN_MS,
                            RuntimeConfig.remainingExportStopBudgetMs());
                    retryOwnerReleased = retryCoordinator.stopDrainThread(Math.max(0L, joinMs));
                }
                if (!retryOwnerReleased) {
                    forceAborted = true;
                    RuntimeConfig.requestExportStopForceAbort();
                    Logger.logWarnPanelOnly(
                            "[Export] Retry drain worker did not stop within the Stop UX budget; "
                                    + "skipping the competing synchronous retry drain.");
                    retryCoordinator.clearPendingWork(stoppedRun);
                } else if (isStopForceAbortRequested()) {
                    forceAborted = true;
                    logForceAbortSkip("in-flight retry join / retry drain / final stats");
                    retryCoordinator.clearPendingWork(stoppedRun);
                } else if (RuntimeConfig.isExportStopBudgetExpired()) {
                    Logger.logWarnPanelOnly(
                            "[Export] Stop UX budget exhausted before retry drain; discarding remaining retries.");
                    retryCoordinator.clearPendingWork(stoppedRun);
                } else {
                    drainRetriesDuringStop(callbacks, retryCoordinator);
                    if (isStopForceAbortRequested()) {
                        forceAborted = true;
                        logForceAbortSkip("final exporter stats");
                        retryCoordinator.clearPendingWork(stoppedRun);
                    } else if (RuntimeConfig.remainingExportStopBudgetMs() >= 500L) {
                        retryCoordinator.clearPendingWork(stoppedRun);
                        postStopProgress(callbacks, ExportShutdownStatus.pushingFinalStatsMessage());
                        ExporterStatsPushOutcome finalPush = ExporterIndexStatsReporter.pushFinalSnapshotNow();
                        ParameterIntegritySessionLog.logFinalExporterStatsPush(finalPush);
                        // Brief second pass only if budget remains (no stacked 20s drains).
                        if (RuntimeConfig.remainingExportStopBudgetMs() >= 500L
                                && !isStopForceAbortRequested()) {
                            drainRetriesDuringStop(callbacks, retryCoordinator);
                        }
                        if (isStopForceAbortRequested()) {
                            forceAborted = true;
                            logForceAbortSkip("connection reclaim wait");
                            retryCoordinator.clearPendingWork(stoppedRun);
                        } else {
                            retryCoordinator.clearPendingWork(stoppedRun);
                        }
                    } else {
                        Logger.logWarnPanelOnly(
                                "[Export] Stop UX budget exhausted; skipping final exporter stats.");
                        retryCoordinator.clearPendingWork(stoppedRun);
                    }
                }
                retryCoordinator.clearPendingWork(stoppedRun);
                if (!ExportReporterLifecycle.discardPendingRunState(
                        RuntimeConfig.remainingExportStopBudgetMs())) {
                    forceAborted = true;
                    RuntimeConfig.requestExportStopForceAbort();
                    Logger.logWarnPanelOnly(
                            "[Export] Run-state discard exceeded the Stop budget or left "
                                    + "undeleted temporary artifacts.");
                }
                IndexingRetryCoordinator.warnIfOutstandingFailuresRemain();
                if (FileExportService.hasTrackedArtifacts()) {
                    postStopProgress(callbacks, ExportShutdownStatus.validatingFileArtifactsMessage());
                    FileExportService.validateRunArtifacts();
                }
                StatsClipboardSnapshot.logSessionStopSummary();
                FileExportService.resetForRuntime();
                postStopProgress(callbacks, ExportShutdownStatus.closingConnectionsMessage());
                ExportReporterLifecycle.releaseRunResourcesAsync();
                long reclaimMs = forceAborted || isStopForceAbortRequested()
                        ? Math.min(500L, RuntimeConfig.remainingExportStopBudgetMs())
                        : RuntimeConfig.remainingExportStopBudgetMs();
                boolean connectionsClosed = reclaimMs > 0L
                        && ExportReporterLifecycle.awaitStopReclaimComplete(reclaimMs);
                if (!connectionsClosed) {
                    forceAborted = true;
                    RuntimeConfig.requestExportStopForceAbort();
                    Logger.logWarnPanelOnly(
                            "[Export] Connection close exceeded the Stop UX budget; marking Stop forced.");
                }
                if (forceAborted || isStopForceAbortRequested()) {
                    Logger.logWarnPanelOnly("[Export] Force-stopped.");
                } else {
                    Logger.logInfoPanelOnly("[Export] Stopped.");
                }
            } finally {
                FileExportService.resetForRuntime();
                RuntimeConfig.endExportStopWorker(Thread.currentThread());
                boolean forced = forceAborted || RuntimeConfig.isExportStopForceAbortRequested();
                String doneMessage = forced
                        ? ExportShutdownStatus.forceStoppedMessage()
                        : ExportShutdownStatus.stoppedMessage();
                SwingUtilities.invokeLater(() -> {
                    if (!closedForUnload.get()) {
                        callbacks.onStopProgress().accept(doneMessage);
                        callbacks.onStopComplete().run();
                    }
                });
            }
        }, "burp-exporter-stop");
        stopThread.setDaemon(true);
        synchronized (unloadLock) {
            if (closedForUnload.get()) {
                return;
            }
            RuntimeConfig.beginExportStopWorker(stopThread);
            try {
                stopThread.start();
            } catch (RuntimeException | Error e) {
                RuntimeConfig.endExportStopWorker(stopThread);
                throw e;
            }
        }
    }

    private static boolean isStopForceAbortRequested() {
        return RuntimeConfig.isExportStopForceAbortRequested()
                || Thread.currentThread().isInterrupted();
    }

    private static void logForceAbortSkip(String remainingSteps) {
        // Clear interrupt so cleanup (clearPendingWork / close) can proceed after force-abort.
        Thread.interrupted();
        Logger.logWarnPanelOnly("[Export] Force-stop: skipping " + remainingSteps + ".");
    }

    /**
     * Runs the bounded Stop-time retry drain when search export is enabled and the queue is non-empty.
     *
     * @param callbacks stop UI hooks for phased status
     * @param retryCoordinator shared retry coordinator
     */
    private void drainRetriesDuringStop(
            ConfigControlPanel.StopUiCallbacks callbacks,
            IndexingRetryCoordinator retryCoordinator) {
        if (!RuntimeConfig.isSearchExportEnabled()) {
            return;
        }
        int retryQueued = retryCoordinator.getTotalQueueSize();
        if (retryQueued <= 0) {
            return;
        }
        long budgetMs = RuntimeConfig.remainingExportStopBudgetMs();
        if (budgetMs <= 0L) {
            Logger.logWarnPanelOnly(
                    "[Export] Stop UX budget exhausted; skipping retry drain ("
                            + retryQueued + " queued).");
            return;
        }
        postStopProgress(callbacks, ExportShutdownStatus.drainingRetriesMessage(retryQueued));
        retryCoordinator.drainPendingRetriesDuringShutdown(budgetMs);
    }

    private void postStopProgress(ConfigControlPanel.StopUiCallbacks callbacks, String message) {
        Logger.logInfoPanelOnly("[Export] " + message);
        SwingUtilities.invokeLater(() -> {
            if (!closedForUnload.get() && RuntimeConfig.isExportStopping()) {
                callbacks.onStopProgress().accept(message);
            }
        });
    }

    private void postStartProgress(
            RuntimeConfig.ExportRunToken token,
            ConfigControlPanel.StartUiCallbacks callbacks,
            String message) {
        SwingUtilities.invokeLater(() -> {
            if (!closedForUnload.get()
                    && RuntimeConfig.isExportStarting()
                    && RuntimeConfig.isExportRunActive(token)) {
                callbacks.onStartProgress().accept(message);
            }
        });
    }

    /**
     * Starts export without blocking the EDT.
     *
     * <p>Caller must invoke on the EDT. This method captures UI state, marks export running
     * immediately, then performs database bootstrap and initial snapshot pushes on a background
     * executor. If bootstrap fails, runtime state and UI start/stop controls are reverted on EDT.</p>
     *
     * @param uiCallbacks callbacks from {@link ConfigControlPanel} to revert or complete Start UI state
     */
    private void startExportAsync(ConfigControlPanel.StartUiCallbacks uiCallbacks) {
        if (closedForUnload.get()
                || !RuntimeConfig.isExportRunning()
                || RuntimeConfig.isExportStopping()) {
            return;
        }
        RuntimeConfig.ExportRunToken runToken = RuntimeConfig.currentExportRunToken();
        boolean filesSelected = fileSinkCheckbox.isSelected();
        NumericInputIssue numericIssue = numericInputIssue(true);
        if (numericIssue != null) {
            abortStartOnEdt("fix " + numericIssue.label() + ": " + numericIssue.detail(), uiCallbacks);
            return;
        }
        DestinationValidation destinationValidation = validateSelectedDestinationConfiguration();
        SearchEndpoint selectedEndpoint = destinationValidation.searchEndpoint();
        if (selectedEndpoint != null) {
            normalizeSelectedSearchUrl(selectedEndpoint);
        }
        syncSelectedAuthStateFromUi();
        ai.anomalousvectors.tools.burp.utils.IndexNaming.ResolutionResult indexNamingResolution =
                RuntimeConfig.prepareIndexNamesForCurrentRun();
        if (!indexNamingResolution.valid()) {
            abortStartOnEdt("fix index naming before Start: " + String.join(" ", indexNamingResolution.errors()), uiCallbacks);
            return;
        }
        boolean databaseSelected = isOpenSearchExportSelected() && selectedEndpoint != null;
        if (fileSinkCheckbox.isSelected() && !hasSelectedFileFormat()) {
            abortStartOnEdt(
                    "select at least one file format when Files export is enabled.",
                    uiCallbacks);
            return;
        }
        List<String> startupIssues = destinationValidation.issues();
        if (!RuntimeConfig.isAnyFileExportEnabled() && !databaseSelected) {
            String reason = startupIssues.isEmpty()
                    ? "configure at least one destination."
                    : String.join(" ", startupIssues);
            abortStartOnEdt(reason, uiCallbacks);
            return;
        }
        String url = selectedEndpoint == null ? "" : selectedEndpoint.baseUrl();
        List<String> sources = List.copyOf(getSelectedSources());
        ExportStartupStatus.Snapshot startupSnapshot =
                new ExportStartupStatus.Snapshot(filesSelected, databaseSelected);
        postStartProgress(runToken, uiCallbacks, ExportStartupStatus.initialStartingMessage(startupSnapshot));
        Logger.logDebug("[Export] Runtime traffic tool types at Start: "
                + (RuntimeConfig.getState() == null || RuntimeConfig.getState().trafficToolTypes() == null
                        ? "[]"
                        : RuntimeConfig.getState().trafficToolTypes()));
        ExportStats.recordExportStartRequested();
        BulkRateLimitBackoff.resetForStart();
        Logger.logInfoPanelOnly("[Export] Starting. Selected destinations: "
                + summarizeSelectedDestinations(filesSelected, databaseSelected) + ".");
        emitTemporaryCredentialAdvisoryIfNeeded();
        RuntimeConfig.setExportRunning(true);
        SnapshotFlushExecutor.beginRun(runToken);
        StartupSnapshotCoordinator.beginRun(runToken);
        RepeaterTabsIndexReporter.clearRunState();
        TrafficStartupBacklogSummary.startForCurrentRun(runToken);
        UrlParameterTruncationLog.startForCurrentRun();
        BodyParameterTruncationLog.startForCurrentRun();
        BodyEnumerationSkippedLog.startForCurrentRun();
        CompressedWireBodyParamsLog.startForCurrentRun();
        ParameterIntegritySessionLog.startForCurrentRun();
        TrafficLiveAttributionSummary.startForCurrentRun();
        startupExecutor.execute(() -> runStartupPipeline(
                runToken, url, sources, uiCallbacks, startupIssues, filesSelected, databaseSelected));
    }

    /** Returns whether at least one file-export format checkbox is selected. */
    private boolean hasSelectedFileFormat() {
        return fileJsonlCheckbox.isSelected() || fileBulkNdjsonCheckbox.isSelected();
    }

    /**
     * Runs database bootstrap and initial reporter startup on a background thread.
     *
     * <p>Not EDT-only. On bootstrap failure, this method posts revert work to EDT so UI state
     * remains consistent with runtime state.</p>
     *
     * @param runToken committed run token captured before asynchronous startup
     * @param url selected database base URL from UI
     * @param sources selected source keys at Start time
     * @param uiCallbacks callbacks to revert or complete Start button/indicator state
     */
    private void runStartupPipeline(
            RuntimeConfig.ExportRunToken runToken,
            String url,
            List<String> sources,
            ConfigControlPanel.StartUiCallbacks uiCallbacks,
            List<String> startupIssues,
            boolean filesSelected,
            boolean databaseSelected
    ) {
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        if (!ExportReporterLifecycle.awaitStopReclaimComplete(
                ExportReporterLifecycle.STOP_UI_RECLAIM_TIMEOUT_MS)) {
            ExportReporterLifecycle.stopAndClearPendingExportWork();
            abortStartFromWorker(
                    "previous run connection cleanup did not quiesce.",
                    uiCallbacks);
            return;
        }
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        // A failed Start or an idle connection test may leave pooled clients behind. Rebuild
        // before preflight so same-path certificate replacements take effect on every Start.
        SearchConnector.closeAll();
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        List<String> runtimeStartIssues = new ArrayList<>(startupIssues);
        if (!databaseSelected && RuntimeConfig.getState() != null && RuntimeConfig.getState().sinks() != null
                && RuntimeConfig.getState().sinks().databaseEnabled()) {
            RuntimeConfig.disableDatabaseDestination();
        }
        if (filesSelected) {
            postStartProgress(runToken, uiCallbacks, ExportStartupStatus.initializingFilesMessage());
        }
        boolean databaseEnabled = RuntimeConfig.getState() != null
                && RuntimeConfig.getState().sinks() != null
                && databaseSelected
                && !url.isEmpty();
        if (RuntimeConfig.isAnyFileExportEnabled()) {
            try {
                String fileRoot = RuntimeConfig.fileExportRoot();
                Logger.logDebug("[Files] Preflight check for " + DiagnosticText.value(fileRoot));
                Path fileRootPath = FileUtil.requireAbsoluteDirectoryPath(fileRoot);
                FileUtil.ensureDirectoryWritable(fileRootPath, "file export root");
                Logger.logInfoPanelOnly("[Files] Initializing files for selected sources.");
                Logger.logDebug("[Files] Ensuring files for sources: " + sources);
                List<FileExportService.FileInitResult> fileResults =
                        FileExportService.createSelectedExportFiles(
                                sources,
                                () -> RuntimeConfig.isExportRunActive(runToken));
                if (!RuntimeConfig.isExportRunActive(runToken)) {
                    return;
                }
                for (FileExportService.FileInitResult result : fileResults) {
                    Logger.logDebug("[Files] File "
                            + (result.path() != null ? result.path().getFileName() : result.shortName())
                            + ": " + result.status()
                            + (result.error() != null ? " (" + result.error() + ")" : ""));
                }
                if (fileResults.stream().anyMatch(r -> r.status() == FileUtil.Status.FAILED)) {
                    String reason = "one or more export files failed to initialize.";
                    logFileInitializationFailures(fileResults);
                    if (!databaseEnabled) {
                        ExportReporterLifecycle.stopAndClearPendingExportWork();
                        abortStartFromWorker(reason, uiCallbacks);
                        return;
                    }
                    recordStartIssue(runtimeStartIssues, "Files failed during start: " + reason);
                    FileExportService.disableCurrentRoot("File export initialization failed. "
                            + RuntimeConfig.searchDestinationDisplayName() + " export will continue.");
                }
            } catch (IOException | RuntimeException e) {
                String reason = e.getMessage() == null || e.getMessage().isBlank()
                        ? "File export preflight failed."
                        : "File export preflight failed: " + e.getMessage();
                if (!databaseEnabled) {
                    ExportReporterLifecycle.stopAndClearPendingExportWork();
                    abortStartFromWorker(reason, uiCallbacks);
                    return;
                }
                recordStartIssue(runtimeStartIssues, "Files failed during start: " + reason);
                FileExportService.disableCurrentRoot(reason + " "
                        + RuntimeConfig.searchDestinationDisplayName() + " export will continue.");
            }
        }
        SearchConnectionSettings connection = databaseEnabled ? SearchConnectionSettings.current() : null;
        if (databaseEnabled && connection != null && !url.isEmpty()) {
            ConfigState.SearchDestination databaseDestination = connection.destination();
            String databaseName = databaseDestination.displayName();
            SearchAuth openSearchAuth = connection.auth();
            if (!openSearchAuth.isComplete()) {
                String reason = openSearchAuth.validationMessage();
                if (!RuntimeConfig.isAnyFileExportEnabled()) {
                    ExportReporterLifecycle.stopAndClearPendingExportWork();
                    abortStartFromWorker(reason, uiCallbacks);
                    return;
                }
                recordStartIssue(runtimeStartIssues, databaseName + " failed during start: " + reason);
                disableDatabaseForCurrentRun(reason + " Files export will continue.");
                databaseEnabled = false;
            }
        }
        if (databaseEnabled && connection != null && !url.isEmpty()) {
            ConfigState.SearchDestination databaseDestination = connection.destination();
            String databaseName = databaseDestination.displayName();
            postStartProgress(runToken, uiCallbacks, "Starting: testing " + databaseName + " connection …");
            Logger.logDebug("[" + databaseName + "] Preflight connection test for " + DiagnosticText.value(url));
            var preflight = ai.anomalousvectors.tools.burp.utils.search.SearchConnectionTester.safeTestConnection(
                    connection);
            if (!RuntimeConfig.isExportRunActive(runToken)) {
                return;
            }
            Logger.logDebug("[" + databaseName + "] Preflight result: success=" + preflight.success()
                    + ", message=" + preflight.message());
            if (!preflight.success()) {
                String reason = preflight.message() == null || preflight.message().isBlank()
                        ? databaseName + " preflight failed."
                        : databaseName + " preflight failed: " + preflight.message();
                if (!RuntimeConfig.isAnyFileExportEnabled()) {
                    ExportReporterLifecycle.stopAndClearPendingExportWork();
                    abortStartFromWorker(reason, uiCallbacks);
                    return;
                }
                recordStartIssue(runtimeStartIssues, databaseName + " failed during start: " + reason);
                disableDatabaseForCurrentRun(reason + " Files export will continue.");
                databaseEnabled = false;
            }

            if (databaseEnabled) {
                postStartProgress(runToken, uiCallbacks, "Starting: creating " + databaseName + " indexes …");
                Logger.logInfoPanelOnly("[" + databaseName + "] Initializing indexes for selected sources.");
                Logger.logDebug("[" + databaseName + "] Ensuring indexes for sources: " + sources);
                List<SearchSink.IndexResult> results = SearchSink.createSelectedIndexes(connection, sources,
                        () -> RuntimeConfig.isExportRunActive(runToken));
                if (!RuntimeConfig.isExportRunActive(runToken)) {
                    return;
                }
                for (SearchSink.IndexResult r : results) {
                    Logger.logDebug("[" + databaseName + "] Index " + r.fullName() + ": " + r.status()
                            + (r.error() != null ? " (" + r.error() + ")" : ""));
                }
                if (results.stream().anyMatch(r -> r.status() == SearchSink.IndexResult.Status.FAILED)) {
                    String reason = "one or more search database indexes failed to initialize.";
                    logDatabaseIndexInitializationFailures(results);
                    if (!RuntimeConfig.isAnyFileExportEnabled()) {
                        ExportReporterLifecycle.stopAndClearPendingExportWork();
                        abortStartFromWorker(reason, uiCallbacks);
                        return;
                    }
                    recordStartIssue(
                            runtimeStartIssues,
                            databaseName + " failed during start: " + reason);
                    disableDatabaseForCurrentRun(databaseName
                            + " index initialization failed. Files export will continue.");
                }
            }
        }

        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        postStartProgress(runToken, uiCallbacks, ExportStartupStatus.startingBackgroundReportersMessage());
        if (!TrafficStartupBacklogSummary.hasExpectedStartupComponents()) {
            UrlParameterTruncationLog.flushStartupSummary();
            BodyParameterTruncationLog.flushStartupSummary();
            BodyEnumerationSkippedLog.flushStartupSummary();
            CompressedWireBodyParamsLog.flushStartupSummary();
        }
        RuntimeConfig.setExportStarting(false);
        ai.anomalousvectors.tools.burp.sinks.StreamingProxyRecovery.start();
        String runningStatus = buildRunningStatusMessage(runtimeStartIssues, filesSelected, databaseSelected);
        SwingUtilities.invokeLater(() -> {
            if (closedForUnload.get() || !RuntimeConfig.isExportRunActive(runToken)) {
                return;
            }
            uiCallbacks.onStartSuccess().run();
            onControlStatus(runningStatus);
            if (isTrafficToolSelected("repeater_tabs")) {
                RepeaterTabsIndexReporter.scheduleStartupTabWalk();
            }
        });
        if (RuntimeConfig.isAnySinkEnabled()) {
            ExporterIndexConfigReporter.pushConfigSnapshot();
            if (!RuntimeConfig.isExportRunActive(runToken)) {
                return;
            }
            ExporterIndexStatsReporter.start();
            BodyEnumerationSkippedLog.startPeriodicFlusher();
            CompressedWireBodyParamsLog.startPeriodicFlusher();
        }
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        SettingsIndexReporter.pushSnapshotNow();
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        SettingsIndexReporter.start();
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        FindingsIndexReporter.pushSnapshotNow();
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        FindingsIndexReporter.start();
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        SitemapIndexReporter.pushSnapshotNow();
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        SitemapIndexReporter.start();
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        ProxyHistoryIndexReporter.pushSnapshotNow();
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        if (isTrafficToolSelected("proxy_history")) {
            ProxyWebSocketIndexReporter.pushHistoricSnapshotNow();
            if (!RuntimeConfig.isExportRunActive(runToken)) {
                return;
            }
        }
        if (!RuntimeConfig.isExportRunActive(runToken)) {
            return;
        }
        StartupSnapshotCoordinator.activateRun(runToken);
        Logger.logInfoPanelOnly("[Export] Started. Destinations: " + RuntimeConfig.activeSinkSummary() + ".");
    }

    private boolean isTrafficToolSelected(String toolTypeKey) {
        if (toolTypeKey == null || toolTypeKey.isBlank()) {
            return false;
        }
        List<String> trafficTypes = RuntimeConfig.getState() == null
                ? null
                : RuntimeConfig.getState().trafficToolTypes();
        return trafficTypes != null && trafficTypes.contains(toolTypeKey);
    }

    private void disableDatabaseForCurrentRun(String reason) {
        if (RuntimeConfig.disableDatabaseDestination()) {
            IndexingRetryCoordinator.getInstance().clearPendingWork();
            Logger.logErrorPanelOnly("[" + RuntimeConfig.searchDestinationDisplayName() + "] " + reason);
        }
    }

    private record DestinationValidation(List<String> issues, SearchEndpoint searchEndpoint) {
    }

    private DestinationValidation validateSelectedDestinationConfiguration() {
        List<String> startupIssues = new ArrayList<>();
        if (fileSinkCheckbox.isSelected() && filePathField.getText().trim().isEmpty()) {
            recordStartIssue(startupIssues, "Files not started: root directory is blank.");
        }
        if (!databaseSinkCheckbox.isSelected()) {
            return new DestinationValidation(List.copyOf(startupIssues), null);
        }
        String configuredUrl = selectedSearchUrlField().getText();
        if (configuredUrl == null || configuredUrl.trim().isEmpty()) {
            recordStartIssue(startupIssues, selectedSearchDestination() + " not started: base URL is blank.");
            return new DestinationValidation(List.copyOf(startupIssues), null);
        }
        if (!RuntimeConfig.isSearchDestinationExportWired(selectedSearchDestinationKind())) {
            recordStartIssue(startupIssues,
                    selectedSearchDestination() + " is not wired for Start/export yet.");
            return new DestinationValidation(List.copyOf(startupIssues), null);
        }
        try {
            return new DestinationValidation(
                    List.copyOf(startupIssues),
                    SearchEndpoint.parse(configuredUrl));
        } catch (IllegalArgumentException e) {
            recordStartIssue(
                    startupIssues,
                    selectedSearchDestination() + " not started: " + e.getMessage());
            return new DestinationValidation(List.copyOf(startupIssues), null);
        }
    }

    private void recordStartIssue(List<String> startupIssues, String issue) {
        startupIssues.add(issue);
        Logger.logErrorPanelOnly("[Export] " + issue);
    }

    private void abortStartOnEdt(String reason, ConfigControlPanel.StartUiCallbacks uiCallbacks) {
        RuntimeConfig.ExportRunToken token = RuntimeConfig.currentExportRunToken();
        RuntimeConfig.setExportStopping(true);
        try {
            RuntimeConfig.setExportRunning(false);
            StartupSnapshotCoordinator.cancelRun(token);
            ExportReporterLifecycle.discardPendingRunState(0L);
        } finally {
            RuntimeConfig.setExportStopping(false);
        }
        Logger.logErrorPanelOnly("[Export] Start aborted: " + reason);
        UrlParameterTruncationLog.flushStartupSummary();
        BodyParameterTruncationLog.flushStartupSummary();
        BodyEnumerationSkippedLog.flushStartupSummary();
        RuntimeConfig.setExportStarting(false);
        if (!closedForUnload.get()) {
            onControlStatus("Start aborted: " + reason);
            uiCallbacks.onStartFailure().run();
        }
    }

    private void abortStartFromWorker(String reason, ConfigControlPanel.StartUiCallbacks uiCallbacks) {
        RuntimeConfig.ExportRunToken token = RuntimeConfig.currentExportRunToken();
        RuntimeConfig.setExportStopping(true);
        try {
            RuntimeConfig.setExportRunning(false);
            StartupSnapshotCoordinator.cancelRun(token);
            ExportReporterLifecycle.discardPendingRunState(Workers.DEFAULT_SHUTDOWN_TIMEOUT_MS);
        } finally {
            RuntimeConfig.setExportStopping(false);
        }
        Logger.logErrorPanelOnly("[Export] Start aborted: " + reason);
        UrlParameterTruncationLog.flushStartupSummary();
        BodyParameterTruncationLog.flushStartupSummary();
        BodyEnumerationSkippedLog.flushStartupSummary();
        RuntimeConfig.setExportStarting(false);
        SwingUtilities.invokeLater(() -> {
            if (!closedForUnload.get()) {
                onControlStatus("Start aborted: " + reason);
                uiCallbacks.onStartFailure().run();
            }
        });
    }

    private static String summarizeSelectedDestinations(boolean filesSelected, boolean databaseSelected) {
        String databaseName = RuntimeConfig.searchDestinationDisplayName();
        if (filesSelected && databaseSelected) {
            return "Files and " + databaseName;
        }
        if (filesSelected) {
            return "Files";
        }
        if (databaseSelected) {
            return databaseName;
        }
        return "none";
    }

    private static void logDatabaseIndexInitializationFailures(List<SearchSink.IndexResult> results) {
        String databaseName = RuntimeConfig.searchDestinationDisplayName();
        Logger.logErrorPanelOnly("[" + databaseName + "] Index initialization failed for one or more selected indexes.");
        if (results == null) {
            return;
        }
        for (SearchSink.IndexResult result : results) {
            if (result == null || result.status() != SearchSink.IndexResult.Status.FAILED) {
                continue;
            }
            String detail = result.error() == null || result.error().isBlank() ? "unknown error" : result.error();
            Logger.logErrorPanelOnly("[" + databaseName + "] Index initialization failed for "
                    + DiagnosticText.value(result.fullName()) + ": "
                    + DiagnosticText.preview(detail, DiagnosticText.EXCEPTION_BYTES));
        }
    }

    private static void logFileInitializationFailures(List<FileExportService.FileInitResult> results) {
        Logger.logErrorPanelOnly("[Files] Export file initialization failed for one or more selected files.");
        if (results == null) {
            return;
        }
        for (FileExportService.FileInitResult result : results) {
            if (result == null || result.status() != FileUtil.Status.FAILED) {
                continue;
            }
            String detail = result.error() == null || result.error().isBlank() ? "unknown error" : result.error();
            String path = result.path() == null ? result.shortName() + result.format() : result.path().toString();
            Logger.logErrorPanelOnly("[Files] Export file initialization failed for "
                    + DiagnosticText.value(path) + ": " + DiagnosticText.preview(detail, DiagnosticText.EXCEPTION_BYTES));
        }
    }

    private static String buildRunningStatusMessage(
            List<String> startupIssues,
            boolean filesSelected,
            boolean databaseSelected
    ) {
        String filesStatus = filesSelected
                ? (RuntimeConfig.isAnyFileExportEnabled()
                ? "Running -> " + activeFilesDestination()
                : "Not running")
                : null;
        String databaseStatus = databaseSelected
                ? (RuntimeConfig.isSearchExportEnabled()
                ? "Running -> " + activeOpenSearchDestination()
                : "Not running")
                : null;
        if (databaseStatus != null
                && IndexingRetryCoordinator.getInstance().isAuthorizationRecoveryPaused()) {
            databaseStatus = "Paused (authorization recovery; queued work retained)";
        }
        if (startupIssues != null) {
            for (String issue : startupIssues) {
                if (issue == null || issue.isBlank()) {
                    continue;
                }
        String databaseName = RuntimeConfig.searchDestinationDisplayName();
        String databaseNotStartedPrefix = databaseName + " not started: ";
        String databaseFailedPrefix = databaseName + " failed during start: ";
        if (issue.startsWith("Files not started: ")) {
                    filesStatus = "Not started (" + shortStatusDetail(issue.substring("Files not started: ".length())) + ")";
        } else if (issue.startsWith(databaseNotStartedPrefix)) {
            databaseStatus = "Not started (" + shortStatusDetail(issue.substring(databaseNotStartedPrefix.length())) + ")";
                } else if (issue.startsWith("Files failed during start: ")) {
                    filesStatus = "Start failed (" + shortStatusDetail(issue.substring("Files failed during start: ".length())) + ")";
        } else if (issue.startsWith(databaseFailedPrefix)) {
            databaseStatus = "Start failed (" + shortStatusDetail(issue.substring(databaseFailedPrefix.length())) + ")";
                }
            }
        }
        return buildDestinationStatusMessage(filesStatus, databaseStatus);
    }

    private static String formatControlStatusMessage(String message) {
        if (message == null || message.isBlank()) {
            return message;
        }
        String destination = RuntimeConfig.searchDestinationDisplayName();
        String databaseDisabledPrefix = destination + " export disabled after repeated ";
        String databaseContinuesSuffix = " " + destination + " export continues.";
        if (message.startsWith(databaseDisabledPrefix)
                && message.endsWith(" Files export will continue.")) {
            String detail = message.substring(
                    databaseDisabledPrefix.length(),
                    message.length() - " Files export will continue.".length());
            return buildDestinationStatusMessage("Running", "Stopped (" + shortStatusDetail(detail) + ")");
        }
        if (message.startsWith("File export stopped: ")
                && message.endsWith(databaseContinuesSuffix)) {
            String detail = message.substring(
                    "File export stopped: ".length(),
                    message.length() - databaseContinuesSuffix.length());
            return buildDestinationStatusMessage("Stopped (" + shortStatusDetail(detail) + ")", "Running");
        }
        if (message.startsWith("Local disk writes stopped")
                && message.endsWith(databaseContinuesSuffix.trim())) {
            return buildDestinationStatusMessage("Stopped (" + shortStatusDetail(message) + ")", "Running");
        }
        return message;
    }

    private static String buildDestinationStatusMessage(String filesStatus, String databaseStatus) {
        List<String> lines = new ArrayList<>(2);
        if (filesStatus != null && !filesStatus.isBlank()) {
            lines.add("Files: " + filesStatus);
        }
        if (databaseStatus != null && !databaseStatus.isBlank()) {
            lines.add(RuntimeConfig.searchDestinationDisplayName() + ": " + databaseStatus);
        }
        return lines.isEmpty() ? "Running" : String.join("\n", lines);
    }

    private static String shortStatusDetail(String detail) {
        if (detail == null || detail.isBlank()) {
            return "unknown error";
        }
        String shortened = detail.trim();
        shortened = shortened.replaceFirst("^OpenSearch preflight failed:\\s*", "");
        shortened = shortened.replaceFirst("^File export preflight failed:\\s*", "");
        shortened = shortened.replaceFirst("^OpenSearch index initialization failed\\.\\s*", "");
        shortened = shortened.replaceFirst("^(?:(?:[a-zA-Z_$][\\w$]*\\.)+[A-Za-z_$][\\w$]*Exception:\\s*)+", "");
        if (shortened.length() > 180) {
            shortened = shortened.substring(0, 177) + "...";
        }
        return shortened;
    }

    private static String activeFilesDestination() {
        String fileRoot = RuntimeConfig.fileExportRoot();
        if (fileRoot == null || fileRoot.isBlank()) {
            return "(path unavailable)";
        }
        try {
            return FileUtil.requireAbsoluteDirectoryPath(fileRoot).toString();
        } catch (IOException e) {
            return fileRoot.trim();
        }
    }

    private static String activeOpenSearchDestination() {
        String url = RuntimeConfig.searchBaseUrl();
        return (url == null || url.isBlank()) ? "(url unavailable)" : url.trim();
    }

    /**
     * Applies Burp edition-specific source availability and Community-only tooltip overrides.
     *
     * <p>Community edition forces Findings off and disables the Burp AI and Scanner traffic
     * tool-type checkboxes. Professional re-enables those controls and hides the inline Community
     * notices.</p>
     */
    private void applyEditionRestrictions() {
        boolean communityEdition = isCommunityEdition();

        issuesCheckbox.setEnabled(!communityEdition);
        issuesExpandButton.setEnabled(!communityEdition);
        Tooltips.apply(issuesCheckbox, communityEdition
                ? Tooltips.html("Unsupported in Community Edition.")
                : Tooltips.html("All findings (aka issues)."));
        issuesCommunityIndicator.setVisible(communityEdition);
        if (communityEdition) {
            issuesCheckbox.setSelected(false);
            for (JCheckBox checkbox : issueSeverityCheckboxes()) {
                checkbox.setSelected(false);
                checkbox.setEnabled(false);
            }
            for (JCheckBox checkbox : findingsFieldCheckboxes()) {
                checkbox.setSelected(false);
                checkbox.setEnabled(false);
            }
        } else {
            for (JCheckBox checkbox : issueSeverityCheckboxes()) {
                checkbox.setEnabled(true);
            }
            for (JCheckBox checkbox : findingsFieldCheckboxes()) {
                checkbox.setEnabled(true);
            }
        }

        for (JCheckBox checkbox : communityLimitedTrafficCheckboxes()) {
            checkbox.setEnabled(!communityEdition);
            if (communityEdition) {
                checkbox.setSelected(false);
            }
        }
        for (JPanel indicator : communityLimitedTrafficIndicators()) {
            indicator.setVisible(communityEdition);
        }

        refreshFieldsSectionsEnabled();
        updateRuntimeConfig();
    }

    private boolean isCommunityEdition() {
        try {
            MontoyaApi api = MontoyaApiProvider.get();
            if (api == null || api.burpSuite() == null) {
                return false;
            }
            var version = api.burpSuite().version();
            return version != null && version.edition() == BurpSuiteEdition.COMMUNITY_EDITION;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private List<JCheckBox> issueSeverityCheckboxes() {
        return List.of(
                issuesCriticalCheckbox,
                issuesHighCheckbox,
                issuesMediumCheckbox,
                issuesLowCheckbox,
                issuesInformationalCheckbox);
    }

    private List<JCheckBox> findingsFieldCheckboxes() {
        if (fieldCheckboxesByIndex == null) {
            return List.of();
        }
        java.util.Map<String, JCheckBox> findings = fieldCheckboxesByIndex.get("findings");
        return findings == null ? List.of() : List.copyOf(findings.values());
    }

    private List<JCheckBox> communityLimitedTrafficCheckboxes() {
        return TrafficToolCatalog.tools().stream()
                .filter(tool -> !tool.availableInCommunity())
                .map(this::trafficToolCheckbox)
                .toList();
    }

    private List<JPanel> communityLimitedTrafficIndicators() {
        return List.of(trafficBurpAiCommunityIndicator, trafficScannerCommunityIndicator);
    }

    private List<JCheckBox> trafficToolCheckboxes() {
        return TrafficToolCatalog.tools().stream()
                .map(this::trafficToolCheckbox)
                .toList();
    }

    private JCheckBox trafficToolCheckbox(TrafficToolCatalog.Tool tool) {
        return switch (tool) {
            case BURP_AI -> trafficBurpAiCheckbox;
            case EXTENSIONS -> trafficExtensionsCheckbox;
            case INTRUDER -> trafficIntruderCheckbox;
            case PROXY -> trafficProxyCheckbox;
            case PROXY_HISTORY -> trafficProxyHistoryCheckbox;
            case REPEATER -> trafficRepeaterCheckbox;
            case REPEATER_TABS -> trafficRepeaterTabsCheckbox;
            case SCANNER -> trafficScannerCheckbox;
            case SEQUENCER -> trafficSequencerCheckbox;
        };
    }

    private static JCheckBox newTrafficToolCheckbox(TrafficToolCatalog.Tool tool) {
        return new Tooltips.HtmlCheckBox(tool.displayLabel(), tool.enabledByDefault());
    }

    /**
     * Creates a separator used between major configuration blocks.
     *
     * @return new separator component
     */
    private JComponent panelSeparator() { return new ThickSeparator(); }

    /* ----------------------- ConfigController.Ui ----------------------- */

    /**
     * Ignores file-export runtime messages because Config Control owns that status surface.
     *
     * @param message ignored file-export status text
     */
    @Override public void onFileStatus(String message) { }

    /**
     * Updates the database-destination status area.
     *
     * <p>Caller must invoke on the EDT.</p>
     *
     * @param message status text to display (nullable)
     */
    @Override public void onDatabaseStatus(String message) {
        StatusViews.setStatus(
                databaseStatus, databaseStatusWrapper, message, STATUS_MIN_COLS, STATUS_MAX_COLS);
    }

    /**
     * Updates the Control status area on the EDT.
     *
     * <p>Safe to call from any thread. Calls from a background thread wait for the EDT; if that
     * wait is interrupted or the EDT callback fails, the update is posted asynchronously.
     * Start/Stop phase messages take precedence and cause this update to be ignored.</p>
     *
     * @param message status text to display (nullable)
     */
    @Override public void onControlStatus(String message) {
        if (closedForUnload.get()
                || RuntimeConfig.isExportStopping()
                || RuntimeConfig.isExportStarting()) {
            return;
        }
        String formattedMessage = formatControlStatusMessage(message);
        Runnable r = () -> {
            if (!closedForUnload.get()) {
                StatusViews.setStatus(
                        controlStatus,
                        controlStatusWrapper,
                        formattedMessage,
                        STATUS_MIN_COLS,
                        STATUS_MAX_COLS);
            }
        };
        if (SwingUtilities.isEventDispatchThread()) r.run();
        else {
            try { SwingUtilities.invokeAndWait(r); }
            catch (InterruptedException ie) { Thread.currentThread().interrupt(); SwingUtilities.invokeLater(r); }
            catch (InvocationTargetException ex) { SwingUtilities.invokeLater(r); }
        }
    }

    /* ----------------------- Import plumbing ----------------------- */

    /**
     * Applies an imported state to the UI.
     *
     * <p>For custom scope, rows are applied first and then the Custom radio is selected to ensure
     * enablement is updated on the final state. Runtime publication and credential synchronization
     * occur once after all controls are populated. Safe to call from any thread; background callers
     * post the update asynchronously to the EDT. A population failure releases the application
     * guard without publishing intermediate control values. Invalid pin material is rejected before
     * controls or session credentials change, with a status message and an error log entry.</p>
     *
     * @param state imported configuration; must not be {@code null}
     * @throws IllegalStateException on the EDT when destinations are reserved by an export
     */
    @Override
    public void onImportResult(ConfigState.State state) {
        runOnEdt(() -> applyImportedState(state));
    }

    private void applyImportedState(ConfigState.State state) {
        if (closedForUnload.get()) return;
        if (RuntimeConfig.areDestinationsLocked()) {
            throw new IllegalStateException("Stop the export before importing configuration.");
        }
        final Map<ConfigState.SearchDestination, SecureCredentialStore.PinnedTlsCertificate> importedPins;
        try {
            ConfigState.Sinks sinks = state.sinks();
            importedPins = sinks == null ? Map.of() : Map.of(
                    ConfigState.SearchDestination.OPEN_SEARCH, importedPin(sinks.openSearchOptions()),
                    ConfigState.SearchDestination.OPEN_SEARCH_AMAZON, importedPin(sinks.openSearchAmazonOptions()),
                    ConfigState.SearchDestination.ELASTICSEARCH, importedPin(sinks.elasticSearchOptions()));
        } catch (IllegalArgumentException e) {
            String detail = "Configuration import failed: " + e.getMessage();
            Logger.logErrorPanelOnly("[ConfigPanel] " + detail);
            onControlStatus(detail);
            return;
        }
        List<?> previousConnection = connectionConfiguration(buildCurrentState());
        configurationApplicationDepth++;
        try {
            controller().cancelCertificateImports();
            settingsCheckbox.setSelected(state.dataSources().contains(ConfigKeys.SRC_SETTINGS));
            sitemapCheckbox.setSelected(state.dataSources().contains(ConfigKeys.SRC_SITEMAP));
            issuesCheckbox.setSelected(state.dataSources().contains(ConfigKeys.SRC_FINDINGS));
            trafficCheckbox.setSelected(state.dataSources().contains(ConfigKeys.SRC_TRAFFIC));
            exporterCheckbox.setSelected(state.dataSources().contains(ConfigKeys.SRC_EXPORTER));

            List<String> settingsSub = state.settingsSub() != null ? state.settingsSub() : List.of();
            settingsProjectCheckbox.setSelected(settingsSub.contains(ConfigKeys.SRC_SETTINGS_PROJECT));
            settingsUserCheckbox.setSelected(settingsSub.contains(ConfigKeys.SRC_SETTINGS_USER));

            List<String> trafficTools = state.trafficToolTypes() != null ? state.trafficToolTypes() : List.of();
            for (TrafficToolCatalog.Tool tool : TrafficToolCatalog.tools()) {
                trafficToolCheckbox(tool).setSelected(trafficTools.contains(tool.configurationId()));
            }

            List<String> severities = state.findingsSeverities() != null ? state.findingsSeverities() : List.of();
            issuesCriticalCheckbox.setSelected(severities.contains("critical"));
            issuesHighCheckbox.setSelected(severities.contains("high"));
            issuesMediumCheckbox.setSelected(severities.contains("medium"));
            issuesLowCheckbox.setSelected(severities.contains("low"));
            issuesInformationalCheckbox.setSelected(severities.contains("informational"));

            List<String> exporterOptions = state.exporterSubOptions() != null ? state.exporterSubOptions() : List.of();
            exporterTraceCheckbox.setSelected(exporterOptions.contains(ConfigKeys.SRC_EXPORTER_TRACE));
            exporterDebugCheckbox.setSelected(exporterOptions.contains(ConfigKeys.SRC_EXPORTER_DEBUG));
            exporterInfoCheckbox.setSelected(exporterOptions.contains(ConfigKeys.SRC_EXPORTER_INFO));
            exporterWarnCheckbox.setSelected(exporterOptions.contains(ConfigKeys.SRC_EXPORTER_WARN));
            exporterErrorCheckbox.setSelected(exporterOptions.contains(ConfigKeys.SRC_EXPORTER_ERROR));
            exporterStatsCheckbox.setSelected(exporterOptions.contains(ConfigKeys.SRC_EXPORTER_STATS));
            exporterConfigCheckbox.setSelected(exporterOptions.contains(ConfigKeys.SRC_EXPORTER_CONFIG));
            exporterStatsIntervalField.setText(String.valueOf(state.exporterStatsIntervalSeconds()));
            refreshExporterStatsIntervalEnabledState();
            indexNameBaseTemplateField.setText(state.indexNameBaseTemplate());
            refreshIndexNameBaseValidationState();

            ConfigState.Sinks sinks = state.sinks();
            if (sinks != null) {
                fileSinkCheckbox.setSelected(sinks.filesEnabled());
                filePathField.setText(sinks.filesPath() != null ? sinks.filesPath() : "");
                applyFileFormatSelection(sinks.fileJsonlEnabled(), sinks.fileBulkNdjsonEnabled());
                fileTotalCapCheckbox.setSelected(sinks.fileTotalCapEnabled());
                fileTotalCapField.setText(formatGiBLimit(sinks.fileTotalCapGb()));
                fileDiskUsagePercentCheckbox.setSelected(sinks.fileDiskUsagePercentEnabled());
                fileDiskUsagePercentField.setText(String.valueOf(sinks.fileDiskUsagePercent()));
                databaseSinkCheckbox.setSelected(sinks.databaseEnabled());
                switch (sinks.searchDestinationKind()) {
                    case OPEN_SEARCH_AMAZON -> openSearchAmazonDestinationRadio.setSelected(true);
                    case ELASTICSEARCH -> elasticSearchDestinationRadio.setSelected(true);
                    default -> openSearchSinkCheckbox.setSelected(true);
                }
                openSearchUrlField.setText(sinks.openSearchUrl() != null ? sinks.openSearchUrl() : "");
                openSearchAmazonUrlField.setText(sinks.openSearchAmazonUrl() != null ? sinks.openSearchAmazonUrl() : "");
                elasticSearchUrlField.setText(sinks.elasticSearchUrl() != null ? sinks.elasticSearchUrl() : "");
                ConfigState.OpenSearchAmazonOptions awsOptions = sinks.openSearchAmazonOptions() == null
                        ? ConfigState.defaultOpenSearchAmazonOptions()
                        : sinks.openSearchAmazonOptions();
                openSearchAmazonAuthTypeCombo.setSelectedItem(awsOptions.authType());
                openSearchAmazonUserField.setText(awsOptions.username());
                openSearchAmazonRegionField.setText(awsOptions.region());
                openSearchAmazonProfileField.setText(awsOptions.profile());
                openSearchAmazonCredentialsFileField.setText(awsOptions.credentialsFilePath());
                openSearchAmazonConfigFileField.setText(awsOptions.configFilePath());
                applyAmazonDeploymentTypeSelection(awsOptions.deploymentType());
                openSearchAmazonTlsModeCombo.setSelectedItem(labelForTlsMode(awsOptions.tlsMode()));
                ConfigState.ElasticsearchOptions elasticOptions = sinks.elasticSearchOptions() == null
                        ? ConfigState.defaultElasticsearchOptions()
                        : sinks.elasticSearchOptions();
                elasticSearchAuthTypeCombo.setSelectedItem(elasticOptions.authType());
                elasticSearchUserField.setText(elasticOptions.username());
                elasticSearchCertPathField.setText(elasticOptions.certPath());
                elasticSearchCertKeyPathField.setText(elasticOptions.certKeyPath());
                elasticSearchTlsModeCombo.setSelectedItem(labelForTlsMode(elasticOptions.tlsMode()));
                refreshElasticsearchAuthTypesForEndpoint();
                boolean previousSuppressAuthSync = suppressAuthSync;
                suppressAuthSync = true;
                try {
                    openSearchTlsModeCombo.setSelectedItem(labelForTlsMode(sinks.openSearchTlsMode()));
                    openSearchUserField.setText(sinks.openSearchUser() != null ? sinks.openSearchUser() : "");
                    ConfigState.OpenSearchOptions openSearchOptions = sinks.openSearchOptions() == null
                            ? ConfigState.defaultOpenSearchOptions()
                            : sinks.openSearchOptions();
                    if (openSearchAuthTypeCombo != null) {
                        openSearchAuthTypeCombo.setSelectedItem(openSearchOptions.authType());
                    }
                    openSearchCertPathField.setText(openSearchOptions.certPath());
                    openSearchCertKeyPathField.setText(openSearchOptions.certKeyPath());
                } finally {
                    suppressAuthSync = previousSuppressAuthSync;
                }
            }

            switch (state.scopeType()) {
                case ConfigKeys.SCOPE_CUSTOM -> {
                    List<ScopeGrid.ScopeEntryInit> init = new ArrayList<>();
                    for (ConfigState.ScopeEntry ce : state.customEntries()) {
                        boolean isRegex = ce.kind() == ConfigState.Kind.REGEX;
                        init.add(new ScopeGrid.ScopeEntryInit(ce.value(), isRegex));
                    }
                    if (init.isEmpty()) init.add(new ScopeGrid.ScopeEntryInit("", true));
                    scopeGrid.setEntries(init);
                    customRadio.setSelected(true);
                }
                case ConfigKeys.SCOPE_BURP -> burpSuiteRadio.setSelected(true);
                default -> allRadio.setSelected(true);
            }

            applyExportFieldsState(state.enabledExportFieldsByIndex());
            refreshFieldsSectionsEnabled();
            refreshEnabledStates();
            applyEditionRestrictions();
        } finally {
            configurationApplicationDepth--;
        }
        ConfigState.State importedState = buildCurrentState(state.uiPreferences(), destination ->
                importedPins.getOrDefault(destination, SecureCredentialStore.loadPinnedTlsCertificate(destination.configKey())));
        if (!previousConnection.equals(connectionConfiguration(importedState))) {
            connectionSettingsChanged();
        }
        publishRuntimeConfig(importedState, () -> {
            importedPins.forEach((destination, pin) ->
                    SecureCredentialStore.savePinnedTlsCertificate(destination.configKey(), pin));
            persistSelectedAuthSecrets();
        });
        logTlsModeChangeIfNeeded(normalizeTlsModeLabel(String.valueOf(openSearchTlsModeCombo.getSelectedItem())));
    }

    /** Compares only the selected connection's non-secret, importable settings. */
    private static List<?> connectionConfiguration(ConfigState.State state) {
        ConfigState.Sinks sinks = state.sinks();
        ConfigState.SearchDestination destination = sinks.searchDestinationKind();
        return switch (destination) {
            case OPEN_SEARCH -> List.of(sinks.databaseEnabled(), destination, sinks.openSearchUrl(),
                    sinks.openSearchUser(), sinks.openSearchTlsMode(), sinks.openSearchOptions());
            case OPEN_SEARCH_AMAZON -> List.of(sinks.databaseEnabled(), destination,
                    sinks.openSearchAmazonUrl(), sinks.openSearchAmazonOptions());
            case ELASTICSEARCH -> List.of(sinks.databaseEnabled(), destination,
                    sinks.elasticSearchUrl(), sinks.elasticSearchOptions());
        };
    }

    /**
     * Applies one normalized file-format selection to the UI.
     *
     * <p>If both or neither are requested, {@code NDJSON} wins as the default selection.</p>
     */
    private void applyFileFormatSelection(boolean jsonlSelected, boolean bulkNdjsonSelected) {
        if (jsonlSelected == bulkNdjsonSelected) {
            fileBulkNdjsonCheckbox.setSelected(true);
            return;
        }
        fileJsonlCheckbox.setSelected(jsonlSelected);
        fileBulkNdjsonCheckbox.setSelected(bulkNdjsonSelected);
    }

    /** Applies imported enabled-export-fields state to Fields panel checkboxes; null = all selected. */
    private void applyExportFieldsState(java.util.Map<String, java.util.Set<String>> enabledByIndex) {
        if (fieldCheckboxesByIndex == null) return;
        for (String indexName : ai.anomalousvectors.tools.burp.utils.config.ExportFieldRegistry.INDEX_ORDER) {
            java.util.Map<String, JCheckBox> checkboxes = fieldCheckboxesByIndex.get(indexName);
            if (checkboxes == null) continue;
            java.util.Set<String> enabled = enabledByIndex != null ? enabledByIndex.get(indexName) : null;
            for (java.util.Map.Entry<String, JCheckBox> e : checkboxes.entrySet()) {
                boolean select = enabled == null || enabled.contains(e.getKey());
                e.getValue().setSelected(select);
            }
        }
    }

    private void updateRuntimeConfig() {
        updateRuntimeConfig(null);
    }

    private void updateRuntimeConfig(ConfigState.UiPreferences uiPreferences) {
        updateRuntimeConfig(uiPreferences, () -> { });
    }

    private void updateRuntimeConfig(ConfigState.UiPreferences uiPreferences, Runnable publishCredentials) {
        if (configurationApplicationDepth > 0 || closedForUnload.get()) return;
        publishRuntimeConfig(uiPreferences == null ? buildCurrentState() : buildCurrentState(uiPreferences),
                publishCredentials);
    }

    private void publishRuntimeConfig(ConfigState.State nextState, Runnable publishCredentials) {
        if (configurationApplicationDepth > 0 || closedForUnload.get()) return;
        ConfigState.State previousState = RuntimeConfig.getState();
        RuntimeConfig.TrafficExportGate previousTrafficGate = RuntimeConfig.trafficExportGate();
        RuntimeConfig.updateState(nextState, publishCredentials);
        RuntimeConfig.TrafficExportGate currentTrafficGate = RuntimeConfig.trafficExportGate();
        if (shouldPurgeQueuedTraffic(previousTrafficGate, currentTrafficGate)) {
            var token = RuntimeConfig.currentExportRunToken();
            startupExecutor.execute(() -> ExportRunContext.run(token, () -> purgeQueuedTrafficForRun(token)));
        }
        ExporterIndexStatsReporter.refreshScheduleForCurrentState();
        if (!java.util.Objects.equals(previousState, RuntimeConfig.getState())) {
            ProxyWebSocketLiveHandler.clearRunState();
            acknowledgeRunningConfigurationChange();
        }
        refreshControlStatusIfExportRunning();
    }

    /** Acknowledges completed live changes without delaying application or replaying startup work. */
    private void acknowledgeRunningConfigurationChange() {
        if (!RuntimeConfig.isExportReady() || RuntimeConfig.isExportStopping()) return;
        configurationChangedRun = RuntimeConfig.currentExportRunToken();
        if (configurationChangeLogTimer == null) {
            configurationChangeLogTimer = new Timer(300, event -> {
                if (!closedForUnload.get() && RuntimeConfig.isExportReady()
                        && !RuntimeConfig.isExportStopping()
                        && RuntimeConfig.isExportRunActive(configurationChangedRun)) {
                    Logger.logInfoPanelOnly("[Config] Configuration changes applied to the running export.");
                }
            });
            configurationChangeLogTimer.setRepeats(false);
        }
        configurationChangeLogTimer.restart();
    }

    /**
     * Rebuilds the running destination status after an accepted live source or field change.
     *
     * <p>Startup and Stop phases keep their own phased status text and are not overwritten.</p>
     */
    private void refreshControlStatusIfExportRunning() {
        if (!RuntimeConfig.isExportRunning()
                || RuntimeConfig.isExportStarting()
                || RuntimeConfig.isExportStopping()) {
            return;
        }
        String message = buildRunningStatusMessage(
                List.of(),
                fileSinkCheckbox.isSelected(),
                isOpenSearchExportSelected());
        if (RuntimeConfig.isExportRunActive(configurationChangedRun)) {
            message += "\nConfiguration changes applied.";
        }
        onControlStatus(message);
    }

    private static void purgeQueuedTrafficForRun(RuntimeConfig.ExportRunToken token) {
        int purged = TrafficExportQueue.purgeDisabledTraffic(token);
        int retriesPurged = IndexingRetryCoordinator.getInstance().purgeDisabledTraffic(token);
        if (purged > 0) {
            Logger.logInfoPanelOnly("[TrafficExportQueue] Cleared " + purged
                    + " queued document(s) after traffic export deselection.");
        }
        if (retriesPurged > 0) {
            Logger.logInfoPanelOnly("[SearchRetry] Cleared " + retriesPurged
                    + " pending traffic retry document(s) after traffic export deselection.");
        }
    }

    private static boolean shouldPurgeQueuedTraffic(
            RuntimeConfig.TrafficExportGate previous,
            RuntimeConfig.TrafficExportGate current) {
        if (previous == null || current == null || !RuntimeConfig.isExportRunning()) {
            return false;
        }
        if (!previous.anyTrafficExportEnabled()) {
            return false;
        }
        if (!current.anyTrafficExportEnabled()) {
            return true;
        }
        return (current.enabledToolMask() & previous.enabledToolMask()) != previous.enabledToolMask();
    }

    private void syncSelectedAuthStateFromUi() {
        if (configurationApplicationDepth > 0) return;
        updateRuntimeConfig(null, this::persistSelectedAuthSecrets);
    }

    /**
     * Builds the tooltip text for a required (always-enabled) field display label.
     *
     * <p>Appends a note to the field's existing tooltip so the always-on semantics live in
     * the tooltip rather than the visible label text. When the
     * field has no registered tooltip (default fall-through to the bare key), produces a
     * compact tooltip that only conveys the always-enabled note.</p>
     */
    private static int checkboxTextStartInset() {
        Icon icon = UIManager.getIcon("CheckBox.icon");
        int iconWidth = icon == null ? 0 : icon.getIconWidth();
        return iconWidth + new JCheckBox().getIconTextGap();
    }

    private void refreshFieldsSectionsEnabled() {
        if (fieldsSectionHeaderRows == null || fieldsExpandButtons == null || fieldsSubPanels == null || fieldCheckboxesByIndex == null) return;
        for (String indexName : ai.anomalousvectors.tools.burp.utils.config.ExportFieldRegistry.INDEX_ORDER_FOR_FIELDS_PANEL) {
            boolean enabled = isAnySourceOptionSelectedForFieldsIndex(indexName);
            boolean disableExpandForCommunity = "findings".equals(indexName) && isCommunityEdition();
            JPanel headerRow = fieldsSectionHeaderRows.get(indexName);
            if (headerRow != null) {
                headerRow.setEnabled(enabled);
                for (java.awt.Component c : headerRow.getComponents()) c.setEnabled(enabled);
            }
            JButton expandBtn = fieldsExpandButtons.get(indexName);
            if (expandBtn != null) expandBtn.setEnabled(!disableExpandForCommunity);
            JPanel sub = fieldsSubPanels.get(indexName);
            if (sub != null) setEnabledRecursively(sub, enabled);
            java.util.Map<String, JCheckBox> checkboxes = fieldCheckboxesByIndex.get(indexName);
            if (checkboxes != null) {
                for (JCheckBox cb : checkboxes.values()) cb.setEnabled(enabled);
            }
            // Required-field display labels are intentionally non-interactive regardless of the
            // section's enabled state; re-disable them after setEnabledRecursively() restored the
            // sub-panel's children to the section's enabled state.
            java.util.List<JLabel> requiredLabels = requiredFieldLabelsByIndex == null
                    ? null : requiredFieldLabelsByIndex.get(indexName);
            if (requiredLabels != null) {
                for (JLabel label : requiredLabels) {
                    label.setEnabled(false);
                }
            }
        }
    }

    /** True if at least one source option for this index is selected (so the Fields section should be enabled). Handles partial selection and parent-click timing: parent selected OR any child selected. */
    private boolean isAnySourceOptionSelectedForFieldsIndex(String indexName) {
        return switch (indexName) {
            case "settings" -> settingsCheckbox.isSelected() || settingsProjectCheckbox.isSelected() || settingsUserCheckbox.isSelected();
            case "sitemap" -> sitemapCheckbox.isSelected();
            case "findings" -> issuesCheckbox.isSelected() || issuesCriticalCheckbox.isSelected() || issuesHighCheckbox.isSelected()
                    || issuesMediumCheckbox.isSelected() || issuesLowCheckbox.isSelected() || issuesInformationalCheckbox.isSelected();
            case "traffic" -> trafficCheckbox.isSelected()
                    || trafficToolCheckboxes().stream().anyMatch(checkbox -> checkbox.isSelected());
            case "exporter" -> exporterCheckbox.isSelected() || exporterTraceCheckbox.isSelected() || exporterDebugCheckbox.isSelected()
                    || exporterInfoCheckbox.isSelected() || exporterWarnCheckbox.isSelected() || exporterErrorCheckbox.isSelected()
                    || exporterStatsCheckbox.isSelected() || exporterConfigCheckbox.isSelected();
            default -> false;
        };
    }

    /* ----------------------------- Wiring ----------------------------- */

    /**
     * Wires button and checkbox actions for destination and layout relayout hooks.
     *
     * <p>Caller must invoke on the EDT. Validates required fields before delegating to
     * {@link ConfigController} and keeps text fields revalidated as their contents change.</p>
     */
    private void wireButtonActions() {
        ActionListener runtimeUpdater = e -> updateRuntimeConfig();
        ActionListener sinkUpdater = e -> {
            refreshEnabledStates();
            updateRuntimeConfig();
        };

        settingsCheckbox.addActionListener(runtimeUpdater);
        sitemapCheckbox.addActionListener(runtimeUpdater);
        issuesCheckbox.addActionListener(runtimeUpdater);
        trafficCheckbox.addActionListener(runtimeUpdater);
        exporterCheckbox.addActionListener(runtimeUpdater);
        // Defer so checkbox model and other listeners run first, avoiding flakiness when toggling source
        ActionListener refreshFieldsSections = e -> SwingUtilities.invokeLater(this::refreshFieldsSectionsEnabled);
        settingsCheckbox.addActionListener(refreshFieldsSections);
        sitemapCheckbox.addActionListener(refreshFieldsSections);
        issuesCheckbox.addActionListener(refreshFieldsSections);
        trafficCheckbox.addActionListener(refreshFieldsSections);
        exporterCheckbox.addActionListener(refreshFieldsSections);
        settingsProjectCheckbox.addActionListener(runtimeUpdater);
        settingsProjectCheckbox.addActionListener(refreshFieldsSections);
        settingsUserCheckbox.addActionListener(runtimeUpdater);
        settingsUserCheckbox.addActionListener(refreshFieldsSections);
        for (JCheckBox checkbox : trafficToolCheckboxes()) {
            checkbox.addActionListener(runtimeUpdater);
            checkbox.addActionListener(refreshFieldsSections);
        }
        issuesCriticalCheckbox.addActionListener(runtimeUpdater);
        issuesCriticalCheckbox.addActionListener(refreshFieldsSections);
        issuesHighCheckbox.addActionListener(runtimeUpdater);
        issuesHighCheckbox.addActionListener(refreshFieldsSections);
        issuesMediumCheckbox.addActionListener(runtimeUpdater);
        issuesMediumCheckbox.addActionListener(refreshFieldsSections);
        issuesLowCheckbox.addActionListener(runtimeUpdater);
        issuesLowCheckbox.addActionListener(refreshFieldsSections);
        issuesInformationalCheckbox.addActionListener(runtimeUpdater);
        issuesInformationalCheckbox.addActionListener(refreshFieldsSections);
        exporterTraceCheckbox.addActionListener(runtimeUpdater);
        exporterTraceCheckbox.addActionListener(refreshFieldsSections);
        exporterDebugCheckbox.addActionListener(runtimeUpdater);
        exporterDebugCheckbox.addActionListener(refreshFieldsSections);
        exporterInfoCheckbox.addActionListener(runtimeUpdater);
        exporterInfoCheckbox.addActionListener(refreshFieldsSections);
        exporterWarnCheckbox.addActionListener(runtimeUpdater);
        exporterWarnCheckbox.addActionListener(refreshFieldsSections);
        exporterErrorCheckbox.addActionListener(runtimeUpdater);
        exporterErrorCheckbox.addActionListener(refreshFieldsSections);
        exporterStatsCheckbox.addActionListener(e -> {
            refreshExporterStatsIntervalEnabledState();
            updateRuntimeConfig();
        });
        exporterStatsCheckbox.addActionListener(refreshFieldsSections);
        exporterConfigCheckbox.addActionListener(runtimeUpdater);
        exporterConfigCheckbox.addActionListener(refreshFieldsSections);

        allRadio.addActionListener(runtimeUpdater);
        burpSuiteRadio.addActionListener(runtimeUpdater);
        customRadio.addActionListener(runtimeUpdater);

        fileSinkCheckbox.addActionListener(sinkUpdater);
        fileJsonlCheckbox.addActionListener(sinkUpdater);
        fileBulkNdjsonCheckbox.addActionListener(sinkUpdater);
        fileTotalCapCheckbox.addActionListener(sinkUpdater);
        fileDiskUsagePercentCheckbox.addActionListener(sinkUpdater);
        databaseSinkCheckbox.addActionListener(sinkUpdater);
        openSearchSinkCheckbox.addActionListener(sinkUpdater);
        openSearchTlsModeCombo.addActionListener(sinkUpdater);
        openSearchAmazonTlsModeCombo.addActionListener(sinkUpdater);
        elasticSearchTlsModeCombo.addActionListener(sinkUpdater);
        ActionListener searchDestinationUpdater = e -> {
            applySearchDestinationSelection();
            sinkUpdater.actionPerformed(e);
            refreshTemporaryCredentialWarnings();
        };
        databaseSinkCheckbox.addActionListener(searchDestinationUpdater);
        openSearchSinkCheckbox.addActionListener(searchDestinationUpdater);
        openSearchAmazonDestinationRadio.addActionListener(searchDestinationUpdater);
        elasticSearchDestinationRadio.addActionListener(searchDestinationUpdater);
        openSearchAmazonAuthTypeCombo.addActionListener(sinkUpdater);
        elasticSearchAuthTypeCombo.addActionListener(sinkUpdater);

        testConnectionButton.addActionListener(e -> {
            String configuredUrl = selectedSearchUrlField().getText();
            SearchEndpoint endpoint;
            try {
                endpoint = SearchEndpoint.parse(configuredUrl);
                normalizeSelectedSearchUrl(endpoint);
            } catch (IllegalArgumentException ex) {
                syncSelectedAuthStateFromUi();
                onDatabaseStatus("Testing ...");
                controller().testConnectionAsync(selectedSearchDestinationKind(), configuredUrl);
                return;
            }
            if (selectedSearchDestinationKind() == ConfigState.SearchDestination.OPEN_SEARCH_AMAZON) {
                syncAmazonRegionFromUrl();
            }
            syncSelectedAuthStateFromUi();
            if (selectedSearchDestinationKind() == ConfigState.SearchDestination.OPEN_SEARCH_AMAZON
                    && !ensureAmazonDeploymentTypeResolvedForTest()) {
                syncSelectedAuthStateFromUi();
                return;
            }
            emitTemporaryCredentialAdvisoryIfNeeded();
            onDatabaseStatus("Testing ...");
            controller().testConnectionAsync(selectedSearchDestinationKind(), endpoint.baseUrl());
        });
        importPinnedCertificateButton.addActionListener(e -> importPinnedCertificate());
        openSearchPasswordField.addActionListener(e -> {
            String selectedType = openSearchAuthTypeCombo == null
                    ? "None"
                    : String.valueOf(openSearchAuthTypeCombo.getSelectedItem());
            if ("Basic".equals(selectedType) && openSearchPasswordField.isEnabled() && testConnectionButton.isEnabled()) {
                testConnectionButton.doClick();
            }
        });

        DocumentListener relayout = Doc.onChange(() -> {
            filePathField.revalidate();
            openSearchUrlField.revalidate();
            openSearchAmazonUrlField.revalidate();
            elasticSearchUrlField.revalidate();
            openSearchAmazonUserField.revalidate();
            openSearchAmazonPasswordField.revalidate();
            openSearchAmazonRegionField.revalidate();
            openSearchAmazonProfileField.revalidate();
            openSearchAmazonCredentialsFileField.revalidate();
            openSearchAmazonConfigFileField.revalidate();
            openSearchAmazonAccessKeyIdField.revalidate();
            openSearchAmazonSecretAccessKeyField.revalidate();
            openSearchAmazonSessionTokenField.revalidate();
            elasticSearchUserField.revalidate();
            elasticSearchPasswordField.revalidate();
            elasticSearchApiKeyTokenField.revalidate();
            elasticSearchBearerTokenField.revalidate();
            elasticSearchCertPathField.revalidate();
            elasticSearchCertKeyPathField.revalidate();
            elasticSearchCertPassphraseField.revalidate();
            exporterStatsIntervalField.revalidate();
            indexNameBaseTemplateField.revalidate();
            updateRuntimeConfig();
        });
        filePathField.getDocument().addDocumentListener(relayout);
        openSearchUrlField.getDocument().addDocumentListener(relayout);
        openSearchAmazonUrlField.getDocument().addDocumentListener(relayout);
        elasticSearchUrlField.getDocument().addDocumentListener(relayout);
        // URL edits can change TLS availability without another destination selection.
        DocumentListener endpointEnablement = Doc.onChange(this::refreshEnabledStates);
        openSearchUrlField.getDocument().addDocumentListener(endpointEnablement);
        openSearchAmazonUrlField.getDocument().addDocumentListener(endpointEnablement);
        elasticSearchUrlField.getDocument().addDocumentListener(endpointEnablement);
        openSearchAmazonUserField.getDocument().addDocumentListener(relayout);
        openSearchAmazonPasswordField.getDocument().addDocumentListener(relayout);
        openSearchAmazonRegionField.getDocument().addDocumentListener(relayout);
        openSearchAmazonProfileField.getDocument().addDocumentListener(relayout);
        openSearchAmazonCredentialsFileField.getDocument().addDocumentListener(relayout);
        openSearchAmazonConfigFileField.getDocument().addDocumentListener(relayout);
        openSearchAmazonAccessKeyIdField.getDocument().addDocumentListener(relayout);
        openSearchAmazonSecretAccessKeyField.getDocument().addDocumentListener(relayout);
        openSearchAmazonSessionTokenField.getDocument().addDocumentListener(relayout);
        elasticSearchUserField.getDocument().addDocumentListener(relayout);
        elasticSearchPasswordField.getDocument().addDocumentListener(relayout);
        elasticSearchApiKeyTokenField.getDocument().addDocumentListener(relayout);
        elasticSearchBearerTokenField.getDocument().addDocumentListener(relayout);
        elasticSearchCertPathField.getDocument().addDocumentListener(relayout);
        elasticSearchCertKeyPathField.getDocument().addDocumentListener(relayout);
        elasticSearchCertPassphraseField.getDocument().addDocumentListener(relayout);
        fileTotalCapField.getDocument().addDocumentListener(relayout);
        fileTotalCapField.getDocument().addDocumentListener(
                Doc.onChange(this::refreshNumericValidationState));
        fileDiskUsagePercentField.getDocument().addDocumentListener(relayout);
        fileDiskUsagePercentField.getDocument().addDocumentListener(
                Doc.onChange(this::refreshNumericValidationState));
        exporterStatsIntervalField.getDocument().addDocumentListener(relayout);
        exporterStatsIntervalField.getDocument().addDocumentListener(
                Doc.onChange(this::refreshNumericValidationState));
        indexNameBaseTemplateField.getDocument().addDocumentListener(relayout);

        DocumentListener authUpdater = Doc.onChange(() -> {
            if (!suppressAuthSync) {
                syncSelectedAuthStateFromUi();
            }
            refreshTemporaryCredentialWarnings();
        });
        openSearchUserField.getDocument().addDocumentListener(authUpdater);
        openSearchPasswordField.getDocument().addDocumentListener(authUpdater);
        openSearchApiKeyTokenField.getDocument().addDocumentListener(authUpdater);
        openSearchJwtTokenField.getDocument().addDocumentListener(authUpdater);
        openSearchCertPathField.getDocument().addDocumentListener(authUpdater);
        openSearchCertKeyPathField.getDocument().addDocumentListener(authUpdater);
        openSearchCertPassphraseField.getDocument().addDocumentListener(authUpdater);
        openSearchAmazonUserField.getDocument().addDocumentListener(authUpdater);
        openSearchAmazonPasswordField.getDocument().addDocumentListener(authUpdater);
        openSearchAmazonAccessKeyIdField.getDocument().addDocumentListener(authUpdater);
        openSearchAmazonSecretAccessKeyField.getDocument().addDocumentListener(authUpdater);
        openSearchAmazonSessionTokenField.getDocument().addDocumentListener(authUpdater);
        elasticSearchUserField.getDocument().addDocumentListener(authUpdater);
        elasticSearchPasswordField.getDocument().addDocumentListener(authUpdater);
        elasticSearchApiKeyTokenField.getDocument().addDocumentListener(authUpdater);
        elasticSearchBearerTokenField.getDocument().addDocumentListener(authUpdater);
        elasticSearchCertPathField.getDocument().addDocumentListener(authUpdater);
        elasticSearchCertKeyPathField.getDocument().addDocumentListener(authUpdater);
        elasticSearchCertPassphraseField.getDocument().addDocumentListener(authUpdater);
        wireConnectionSettingChanges();
    }

    /** Fences stale results before existing listeners publish connection edits. */
    private void wireConnectionSettingChanges() {
        wireConnectionSettingChanges(ConfigState.SearchDestination.OPEN_SEARCH,
                List.of(openSearchUrlField, openSearchUserField, openSearchPasswordField,
                        openSearchApiKeyTokenField, openSearchJwtTokenField, openSearchCertPathField,
                        openSearchCertKeyPathField, openSearchCertPassphraseField),
                List.of(openSearchAuthTypeCombo, openSearchTlsModeCombo));
        wireConnectionSettingChanges(ConfigState.SearchDestination.OPEN_SEARCH_AMAZON,
                List.of(openSearchAmazonUrlField, openSearchAmazonUserField, openSearchAmazonPasswordField,
                        openSearchAmazonRegionField, openSearchAmazonProfileField,
                        openSearchAmazonCredentialsFileField, openSearchAmazonConfigFileField,
                        openSearchAmazonAccessKeyIdField, openSearchAmazonSecretAccessKeyField,
                        openSearchAmazonSessionTokenField),
                List.of(openSearchAmazonAuthTypeCombo, openSearchAmazonTlsModeCombo,
                        openSearchAmazonDeploymentTypeCombo));
        wireConnectionSettingChanges(ConfigState.SearchDestination.ELASTICSEARCH,
                List.of(elasticSearchUrlField, elasticSearchUserField, elasticSearchPasswordField,
                        elasticSearchApiKeyTokenField, elasticSearchBearerTokenField,
                        elasticSearchCertPathField, elasticSearchCertKeyPathField,
                        elasticSearchCertPassphraseField),
                List.of(elasticSearchAuthTypeCombo, elasticSearchTlsModeCombo));
        databaseSinkCheckbox.addItemListener(event -> connectionSettingsChanged());
        java.awt.event.ItemListener selectedDestinationChanged = event -> {
            if (event.getStateChange() == java.awt.event.ItemEvent.SELECTED) connectionSettingsChanged();
        };
        openSearchSinkCheckbox.addItemListener(selectedDestinationChanged);
        openSearchAmazonDestinationRadio.addItemListener(selectedDestinationChanged);
        elasticSearchDestinationRadio.addItemListener(selectedDestinationChanged);
    }

    private void wireConnectionSettingChanges(ConfigState.SearchDestination destination,
            List<? extends JTextField> fields, List<? extends JComboBox<?>> selectors) {
        Runnable changed = () -> {
            if (selectedSearchDestinationKind() == destination) connectionSettingsChanged();
        };
        for (JTextField field : fields) {
            field.getDocument().addDocumentListener(Doc.onChange(changed));
        }
        for (JComboBox<?> selector : selectors) {
            selector.addItemListener(event -> {
                if (event.getStateChange() == java.awt.event.ItemEvent.SELECTED) changed.run();
            });
        }
    }

    private void connectionSettingsChanged() {
        if (configurationApplicationDepth > 0 || closedForUnload.get() || controller == null) return;
        controller.connectionSettingsChanged(selectedSearchDestinationKind());
    }

    /** Avoids document-change events that would retire a test of an unchanged endpoint. */
    private void normalizeSelectedSearchUrl(SearchEndpoint endpoint) {
        JTextField field = selectedSearchUrlField();
        if (!endpoint.baseUrl().equals(field.getText())) {
            field.setText(endpoint.baseUrl());
        }
    }

    private JPanel buildSettingsSubPanel() {
        JPanel p = new JPanel(new MigLayout("insets 0, wrap 1", "[left]"));
        p.add(settingsProjectCheckbox);
        p.add(settingsUserCheckbox);
        return p;
    }

    private JPanel buildIssuesSubPanel() {
        JPanel p = new JPanel(new MigLayout("insets 0, wrap 1", "[left]"));
        p.add(issuesCriticalCheckbox);
        p.add(issuesHighCheckbox);
        p.add(issuesMediumCheckbox);
        p.add(issuesLowCheckbox);
        p.add(issuesInformationalCheckbox);
        return p;
    }

    private JPanel buildExporterSubPanel() {
        JPanel p = new JPanel(new MigLayout("insets 0, wrap 1", "[left]"));
        p.add(exporterTraceCheckbox);
        p.add(exporterDebugCheckbox);
        p.add(exporterInfoCheckbox);
        p.add(exporterWarnCheckbox);
        p.add(exporterErrorCheckbox);
        p.add(buildExporterStatsRow());
        p.add(exporterConfigCheckbox);
        refreshExporterStatsIntervalEnabledState();
        return p;
    }

    private JPanel buildExporterStatsRow() {
        JPanel row = new JPanel(new MigLayout("insets 0, gapx 8, gapy 0, novisualpadding", "[left][pref][40!][left]", "[]"));
        row.setOpaque(false);
        row.add(exporterStatsCheckbox);
        row.add(Tooltips.label("Interval:",
                Tooltips.html(
                        "Frequency for exporter stats snapshots.",
                        "This controls how often the Exporter index receives stats documents."
                )));
        row.add(exporterStatsIntervalField, "w 40!");
        row.add(exporterStatsIntervalValidationIndicator, "hidemode 3");
        row.add(new JLabel("sec"));
        return row;
    }

    private void refreshExporterStatsIntervalEnabledState() {
        exporterStatsIntervalField.setEnabled(exporterStatsCheckbox.isSelected());
    }

    /** Builds inline OpenSearch authentication controls (auth type + type-specific credential fields). */
    private JPanel buildAuthFormPanel() {
        ConfigOpenSearchInlinePanels.AuthFormResult result = ConfigOpenSearchInlinePanels.buildAuthFormPanel(
                new ConfigOpenSearchInlinePanels.AuthFormFields(
                        openSearchUserField,
                        openSearchPasswordField,
                        openSearchApiKeyTokenField,
                        openSearchJwtTokenField,
                        openSearchCertPathField,
                        openSearchCertKeyPathField,
                        openSearchCertPassphraseField,
                        openSearchBearerTokenWarning),
                this::syncSelectedAuthStateFromUi,
                () -> suppressAuthSync);
        openSearchAuthTypeCombo = result.authTypeCombo();
        openSearchAuthTypeCombo.addActionListener(e -> refreshTemporaryCredentialWarnings());
        return result.panel();
    }

    private JPanel buildOpenSearchAmazonOptionsPanel() {
        JPanel panel = new JPanel(new MigLayout(
                "insets 0, hidemode 3, wrap 2", ConfigDestinationPanel.FIELD_COLS, "[top]"));
        panel.setOpaque(false);

        String authTip = Tooltips.htmlRaw(
                "<b>Auth type</b>",
                "Select how Amazon OpenSearch Service authenticates export requests.",
                "Hover each dropdown item for guidance.",
                "IAM Profile is usually best for long or unattended runs; Basic is for FGAC internal users.");
        String usernameTip = Tooltips.htmlRaw(
                "<b>Username</b>",
                "Amazon OpenSearch Service Basic auth username.",
                "Stored in exported config as a non-secret.");
        String passwordTip = Tooltips.htmlRaw(
                "<b>Password</b>",
                "Amazon OpenSearch Service Basic auth password.",
                "Stored only within in-process memory.");
        String regionTip = Tooltips.htmlRaw(
                "<b>Region</b>",
                "AWS region used for SigV4 signing.",
                "Filled automatically when you leave the Amazon OpenSearch URL field if the host embeds a region"
                        + " (<code>.es.amazonaws.com</code> / <code>.aoss.amazonaws.com</code>).",
                "Enter a region only when detection fails (custom VPC endpoints).");
        String profileTip = Tooltips.htmlRaw(
                "<b>Profile</b>",
                "AWS shared-config profile name for <b>IAM SigV4 - Profile</b>.",
                "During export, the AWS SDK reuses temporary profile credentials and refreshes them as needed.",
                "Temporary credentials renew only when the profile is SSO, assume-role, or credential_process and the AWS SDK refresh succeeds.",
                "A profile that stores a fixed session token does not renew.");
        String credentialsFileTip = Tooltips.htmlRaw(
                "<b>Credentials file</b>",
                "AWS shared credentials file path for <b>IAM SigV4 - Profile</b>.",
                "Auto-populated with the SDK default path when you select Profile auth"
                        + " (typically <code>" + SearchDeployment.defaultAwsCredentialsFilePath() + "</code>).",
                "Change only when using a non-default credentials file.");
        String configFileTip = Tooltips.htmlRaw(
                "<b>Config file</b>",
                "AWS shared config file path for <b>IAM SigV4 - Profile</b>.",
                "Auto-populated with the SDK default path when you select Profile auth"
                        + " (typically <code>" + SearchDeployment.defaultAwsConfigFilePath() + "</code>).",
                "Change only when using a non-default config file.");
        String accessKeyTip = Tooltips.htmlRaw(
                "<b>Access Key ID</b>",
                "AWS access key ID for SigV4 signing.",
                "Stored only within in-process memory.");
        String secretKeyTip = Tooltips.htmlRaw(
                "<b>Secret Access Key</b>",
                "AWS secret access key for SigV4 signing.",
                "Stored only within in-process memory.");
        String sessionTokenTip = withTemporaryCredentialRisk(
                "<b>Session Token</b>",
                "Optional AWS session token for temporary credentials (STS/SSO/AssumeRole).",
                "Leave blank for long-term access keys.",
                "When present, credentials expire and are not renewed by the exporter.",
                "That raises mid-run authentication-failure risk on long exports.",
                "Prefer <b>IAM SigV4 - Profile</b>, or Static keys with this field blank.",
                "Stored only within in-process memory.");
        String deploymentTip = Tooltips.htmlRaw(
                "<b>Deployment type</b>",
                "Shown only when Hosted vs Serverless cannot be detected from the endpoint.",
                "Hosted signs with service <code>es</code>; Serverless signs with <code>aoss</code>.");
        Tooltips.apply(openSearchAmazonUserField, usernameTip);
        Tooltips.apply(openSearchAmazonPasswordField, passwordTip);
        Tooltips.apply(openSearchAmazonRegionField, regionTip);
        Tooltips.apply(openSearchAmazonProfileField, profileTip);
        Tooltips.apply(openSearchAmazonCredentialsFileField, credentialsFileTip);
        Tooltips.apply(openSearchAmazonConfigFileField, configFileTip);
        Tooltips.apply(openSearchAmazonAccessKeyIdField, accessKeyTip);
        Tooltips.apply(openSearchAmazonSecretAccessKeyField, secretKeyTip);
        Tooltips.apply(openSearchAmazonSessionTokenField, sessionTokenTip);
        Tooltips.apply(openSearchAmazonDeploymentTypeCombo, deploymentTip);

        JPanel contentCards = destinationAuthContentCards("os.amazon.authContent");
        JPanel staticIamCard = destinationAuthCard("os.amazon.authCard.iamStatic");
        JPanel profileIamCard = destinationAuthCard("os.amazon.authCard.iamProfile");
        JPanel basicCard = destinationAuthCard("os.amazon.authCard.basic");
        JPanel noneCard = destinationAuthCard("os.amazon.authCard.none");

        addDestinationAuthFieldRow(staticIamCard, "Access Key ID:", openSearchAmazonAccessKeyIdField, accessKeyTip);
        addDestinationAuthFieldRow(staticIamCard, "Secret Access Key:", openSearchAmazonSecretAccessKeyField, secretKeyTip);
        addDestinationAuthFieldRow(staticIamCard, "Session Token:", openSearchAmazonSessionTokenField, sessionTokenTip);
        staticIamCard.add(openSearchAmazonSessionTokenWarning, "span 2, growx, wrap");
        addDestinationAuthFieldRow(profileIamCard, "Profile:", openSearchAmazonProfileField, profileTip);
        addDestinationAuthFieldRow(profileIamCard, "Credentials file:", openSearchAmazonCredentialsFileField, credentialsFileTip);
        addDestinationAuthFieldRow(profileIamCard, "Config file:", openSearchAmazonConfigFileField, configFileTip);
        openSearchAmazonRegionLabel.setName("os.amazon.iam.common");
        Tooltips.apply(openSearchAmazonRegionLabel, regionTip);
        openSearchAmazonDeploymentTypePanel.setName("os.amazon.deployment.panel");
        openSearchAmazonDeploymentTypePanel.setOpaque(false);
        openSearchAmazonDeploymentTypePanel.add(Tooltips.label("Deployment type:", deploymentTip), "alignx left, top");
        openSearchAmazonDeploymentTypePanel.add(openSearchAmazonDeploymentTypeCombo, "alignx left, top");
        openSearchAmazonDeploymentTypePanel.setVisible(false);
        addDestinationAuthFieldRow(basicCard, "Amazon Username:", openSearchAmazonUserField, usernameTip);
        addDestinationAuthFieldRow(basicCard, "Amazon Password:", openSearchAmazonPasswordField, passwordTip);

        contentCards.add(staticIamCard, "hidemode 3");
        contentCards.add(profileIamCard, "hidemode 3");
        contentCards.add(basicCard, "hidemode 3");
        contentCards.add(noneCard, "hidemode 3");

        Consumer<String> applyAuthTypeVisibility = selectedType -> {
            boolean staticIam = ConfigState.OPEN_SEARCH_AMAZON_AUTH_STATIC.equals(selectedType);
            boolean profileIam = ConfigState.OPEN_SEARCH_AMAZON_AUTH_PROFILE.equals(selectedType);
            staticIamCard.setVisible(staticIam);
            profileIamCard.setVisible(profileIam);
            if (staticIam) {
                attachAmazonRegionRow(staticIamCard);
            } else if (profileIam) {
                attachAmazonRegionRow(profileIamCard);
            } else {
                detachAmazonRegionRow();
            }
            openSearchAmazonRegionLabel.setVisible(staticIam || profileIam);
            openSearchAmazonRegionField.setVisible(staticIam || profileIam);
            basicCard.setVisible("Basic".equals(selectedType));
            noneCard.setVisible("None".equals(selectedType));
            if (profileIam) {
                ensureAmazonProfileDefaultPaths();
            }
            updateAmazonDeploymentTypeVisibility(false);
            contentCards.revalidate();
            contentCards.repaint();
            refreshTemporaryCredentialWarnings();
        };
        openSearchAmazonAuthTypeCombo.addActionListener(e ->
                applyAuthTypeVisibility.accept(String.valueOf(openSearchAmazonAuthTypeCombo.getSelectedItem())));
        applyAuthTypeVisibility.accept(String.valueOf(openSearchAmazonAuthTypeCombo.getSelectedItem()));
        openSearchAmazonSessionTokenField.getDocument().addDocumentListener(
                Doc.onChange(this::refreshTemporaryCredentialWarnings));
        openSearchAmazonUrlField.addFocusListener(new FocusAdapter() {
            @Override
            public void focusLost(FocusEvent e) {
                syncAmazonRegionFromUrl();
                updateAmazonDeploymentTypeVisibility(false);
                refreshAmazonAuthTypesForEndpoint();
            }
        });
        openSearchAmazonDeploymentTypeCombo.addActionListener(e -> {
            boolean deploymentSelectionVisible = openSearchAmazonDeploymentTypePanel.isVisible();
            refreshAmazonAuthTypesForEndpoint();
            // Rebuilding the auth model fires its listener, which otherwise hides this explicit choice.
            if (deploymentSelectionVisible) {
                updateAmazonDeploymentTypeVisibility(true);
            }
        });

        panel.add(Tooltips.label("Auth type:", authTip), "alignx left, top");
        panel.add(openSearchAmazonAuthTypeCombo, "alignx left, top, wrap");
        panel.add(contentCards, "span 2, alignx left, top, wrap");
        panel.add(openSearchAmazonDeploymentTypePanel, "span 2, hidemode 3, alignx left, top");
        refreshAmazonAuthTypesForEndpoint();
        return panel;
    }

    /**
     * Places the shared Region label/field at the top of the active IAM auth card.
     *
     * <p>Caller must invoke on the EDT. The region field is a single Swing component, so it is
     * reparented when switching between Static and Profile cards. Using the card's two-column
     * grid keeps the Region text box right-edge-aligned with longer fields below it.</p>
     *
     * @param card Static or Profile IAM card that should own the Region row
     */
    private void attachAmazonRegionRow(JPanel card) {
        if (card == null) {
            return;
        }
        if (openSearchAmazonRegionLabel.getParent() == card
                && openSearchAmazonRegionField.getParent() == card) {
            return;
        }
        detachAmazonRegionRow();
        card.add(openSearchAmazonRegionLabel, "alignx left, top", 0);
        card.add(openSearchAmazonRegionField, "alignx left, top", 1);
        card.revalidate();
        card.repaint();
    }

    /** Removes the Region label/field from whatever card currently owns them. */
    private void detachAmazonRegionRow() {
        Container labelParent = openSearchAmazonRegionLabel.getParent();
        if (labelParent != null) {
            labelParent.remove(openSearchAmazonRegionLabel);
            labelParent.revalidate();
            labelParent.repaint();
        }
        Container fieldParent = openSearchAmazonRegionField.getParent();
        if (fieldParent != null) {
            fieldParent.remove(openSearchAmazonRegionField);
            fieldParent.revalidate();
            fieldParent.repaint();
        }
    }

    private JPanel buildElasticsearchOptionsPanel() {
        JPanel panel = new JPanel(new MigLayout(
                "insets 0, wrap 2", ConfigDestinationPanel.FIELD_COLS, "[top]"));
        panel.setOpaque(false);

        String authTip = Tooltips.htmlRaw(
                "<b>Auth type</b>",
                "Select how Elasticsearch authenticates export requests.",
                "Hover each dropdown item for guidance.",
                "API key is usually best for long or unattended export runs.");
        String usernameTip = Tooltips.htmlRaw(
                "<b>Username</b>",
                "Elasticsearch Basic auth username.",
                "Stored in exported config as a non-secret.");
        String passwordTip = Tooltips.htmlRaw(
                "<b>Password</b>",
                "Elasticsearch Basic auth password.",
                "Stored only within in-process memory.");
        String apiKeyTokenTip = Tooltips.htmlRaw(
                "<b>API Key</b>",
                "Elasticsearch API key token for export/indexing.",
                "Prefer a scoped key that can outlast the export run.",
                "Stored only within in-process memory.");
        String bearerTokenTip = withTemporaryCredentialRisk(
                "<b>Bearer Token</b>",
                "Elasticsearch bearer/JWT/OIDC access token.",
                "Many bearer tokens are short-lived. Prefer <b>API key</b> for multi-day or unattended export runs.",
                "Stored only within in-process memory.");
        String certPathTip = Tooltips.htmlRaw(
                "<b>Cert Path</b>",
                "Path to the Elasticsearch client certificate file used for mutual TLS / PKI auth.");
        String keyPathTip = Tooltips.htmlRaw(
                "<b>Key Path</b>",
                "Path to the Elasticsearch client private key file used with the client certificate.");
        String passphraseTip = Tooltips.htmlRaw(
                "<b>Passphrase</b>",
                "Optional passphrase for the Elasticsearch client private key.",
                "Stored only within in-process memory.");
        Tooltips.apply(elasticSearchUserField, usernameTip);
        Tooltips.apply(elasticSearchPasswordField, passwordTip);
        Tooltips.apply(elasticSearchApiKeyTokenField, apiKeyTokenTip);
        Tooltips.apply(elasticSearchBearerTokenField, bearerTokenTip);
        Tooltips.apply(elasticSearchCertPathField, certPathTip);
        Tooltips.apply(elasticSearchCertKeyPathField, keyPathTip);
        Tooltips.apply(elasticSearchCertPassphraseField, passphraseTip);

        JPanel contentCards = destinationAuthContentCards("os.elasticsearch.authContent");
        JPanel apiKeyCard = destinationAuthCard("os.elasticsearch.authCard.apikey");
        JPanel bearerCard = destinationAuthCard("os.elasticsearch.authCard.bearer");
        JPanel certCard = destinationAuthCard("os.elasticsearch.authCard.certificate");
        JPanel basicCard = destinationAuthCard("os.elasticsearch.authCard.basic");
        JPanel noneCard = destinationAuthCard("os.elasticsearch.authCard.none");

        addDestinationAuthFieldRow(apiKeyCard, "API Key:", elasticSearchApiKeyTokenField, apiKeyTokenTip);
        addDestinationAuthFieldRow(bearerCard, "Bearer Token:", elasticSearchBearerTokenField, bearerTokenTip);
        bearerCard.add(elasticSearchBearerTokenWarning, "span 2, growx, wrap");
        addDestinationAuthFieldRow(certCard, "Cert Path:", elasticSearchCertPathField, certPathTip);
        addDestinationAuthFieldRow(certCard, "Key Path:", elasticSearchCertKeyPathField, keyPathTip);
        addDestinationAuthFieldRow(certCard, "Passphrase:", elasticSearchCertPassphraseField, passphraseTip);
        addDestinationAuthFieldRow(basicCard, "Username:", elasticSearchUserField, usernameTip);
        addDestinationAuthFieldRow(basicCard, "Password:", elasticSearchPasswordField, passwordTip);

        contentCards.add(apiKeyCard, "hidemode 3");
        contentCards.add(bearerCard, "hidemode 3");
        contentCards.add(certCard, "hidemode 3");
        contentCards.add(basicCard, "hidemode 3");
        contentCards.add(noneCard, "hidemode 3");

        Consumer<String> applyAuthTypeVisibility = selectedType -> {
            apiKeyCard.setVisible("API key".equals(selectedType));
            bearerCard.setVisible("Bearer token".equals(selectedType));
            certCard.setVisible("Certificate".equals(selectedType));
            basicCard.setVisible("Basic".equals(selectedType));
            noneCard.setVisible("None".equals(selectedType));
            contentCards.revalidate();
            contentCards.repaint();
            refreshTemporaryCredentialWarnings();
        };
        elasticSearchAuthTypeCombo.addActionListener(e ->
                applyAuthTypeVisibility.accept(String.valueOf(elasticSearchAuthTypeCombo.getSelectedItem())));
        applyAuthTypeVisibility.accept(String.valueOf(elasticSearchAuthTypeCombo.getSelectedItem()));
        elasticSearchBearerTokenField.getDocument().addDocumentListener(
                Doc.onChange(this::refreshTemporaryCredentialWarnings));
        elasticSearchUrlField.addFocusListener(new FocusAdapter() {
            @Override
            public void focusLost(FocusEvent e) {
                refreshElasticsearchAuthTypesForEndpoint();
            }
        });

        panel.add(Tooltips.label("Auth type:", authTip), "alignx left, top");
        panel.add(elasticSearchAuthTypeCombo, "alignx left, top, wrap");
        panel.add(contentCards, "span 2, alignx left, top");
        refreshElasticsearchAuthTypesForEndpoint();
        return panel;
    }

    private static JPanel destinationAuthContentCards(String name) {
        JPanel panel = new JPanel(new MigLayout("insets 0, hidemode 3", "[left]", "[]"));
        panel.setName(name);
        panel.setOpaque(false);
        return panel;
    }

    private static JPanel destinationAuthCard(String name) {
        JPanel panel = new JPanel(new MigLayout(
                "insets 0, wrap 2", ConfigDestinationPanel.FIELD_COLS, "[]"));
        panel.setName(name);
        panel.setOpaque(false);
        return panel;
    }

    private static void addDestinationAuthFieldRow(JPanel panel, String label, Component field, String tooltip) {
        panel.add(Tooltips.label(label, tooltip), "alignx left, top");
        panel.add(field, "alignx left, top");
    }

    private JPanel buildDestinationTlsPanel(
            JComboBox<String> tlsModeCombo,
            JButton importButton,
            String comboName,
            String importButtonName,
            ConfigState.SearchDestination destination) {
        tlsModeCombo.setName(comboName);
        tlsModeCombo.setSelectedItem("Verify");
        importButton.setName(importButtonName);
        String tlsModeTip = Tooltips.htmlRaw(
                "<b>TLS mode</b>",
                "Select how " + destination.displayName() + " HTTPS server certificates are trusted.",
                "",
                "<b>Verify</b>",
                "&nbsp;&nbsp;Use the JVM trust store. Recommended for production.",
                "<b>Trust pinned certificate</b>",
                "&nbsp;&nbsp;Trust the imported X.509 server certificate for this Burp session; hostname verification remains enabled.",
                "<b>Trust all certificates</b>",
                "&nbsp;&nbsp;Disable verification. Lab/testing only; allows man-in-the-middle interception.");
        String importTip = Tooltips.htmlRaw(
                "<b>Import pinned certificate</b>",
                "Import a pinned X.509 server certificate for " + destination.displayName() + " TLS trust.",
                "Common file types: <code>.cer</code>, <code>.crt</code>, <code>.der</code>, <code>.pem</code>.",
                "Imported certificate bytes and source path stay in session memory only.");
        Tooltips.apply(importButton, importTip);

        JPanel pinnedPanel = new JPanel(new MigLayout("insets 0", "[pref]", "[]"));
        pinnedPanel.setOpaque(false);
        pinnedPanel.add(importButton);
        Consumer<String> applyPinnedVisibility = selectedMode -> {
            boolean pinned = ConfigState.OPEN_SEARCH_TLS_PINNED.equals(normalizeTlsModeLabel(selectedMode));
            pinnedPanel.setVisible(pinned);
            importButton.setVisible(pinned);
        };
        tlsModeCombo.addActionListener(e -> {
            applyPinnedVisibility.accept(String.valueOf(tlsModeCombo.getSelectedItem()));
            pinnedPanel.revalidate();
            pinnedPanel.repaint();
        });
        importButton.addActionListener(e -> importPinnedCertificate(destination));
        applyPinnedVisibility.accept(String.valueOf(tlsModeCombo.getSelectedItem()));

        JPanel panel = new JPanel(new MigLayout(
                "insets 0, hidemode 3, wrap 2", ConfigDestinationPanel.FIELD_COLS, "[]"));
        panel.setOpaque(false);
        panel.add(Tooltips.label("TLS mode:", tlsModeTip), "alignx left, top");
        panel.add(tlsModeCombo, "alignx left, top, wrap");
        panel.add(pinnedPanel, "span 2, hidemode 3, alignx left, top");
        return panel;
    }

    /** Builds inline TLS controls (mode selection + optional pinned-certificate import). */
    private JPanel buildTlsPanel() {
        return ConfigOpenSearchInlinePanels.buildTlsPanel(
                new ConfigOpenSearchInlinePanels.TlsFormFields(
                        openSearchTlsModeCombo,
                        importPinnedCertificateButton,
                        openSearchSinkCheckbox),
                selectedMode -> logTlsModeChangeIfNeeded(normalizeTlsModeLabel(selectedMode)));
    }

    private void importPinnedCertificate() {
        importPinnedCertificate(ConfigState.SearchDestination.OPEN_SEARCH);
    }

    private void importPinnedCertificate(ConfigState.SearchDestination destination) {
        ConfigState.SearchDestination selectedDestination = destination == null
                ? ConfigState.SearchDestination.OPEN_SEARCH
                : destination;
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Import " + selectedDestination.displayName() + " TLS Certificate");
        chooser.setAcceptAllFileFilterUsed(true);
        chooser.setFileFilter(new FileNameExtensionFilter(
                "Certificate files (*.cer, *.crt, *.der, *.pem)", "cer", "crt", "der", "pem"));
        int choice = chooser.showOpenDialog(this);
        if (choice != JFileChooser.APPROVE_OPTION) {
            Logger.logDebug("[ConfigPanel] " + selectedDestination.displayName()
                    + " pinned TLS certificate import canceled.");
            return;
        }
        applyPinnedCertificateImport(selectedDestination, chooser.getSelectedFile().toPath());
    }

    private void applyPinnedCertificateImport(ConfigState.SearchDestination destination, Path selectedPath) {
        ConfigState.SearchDestination selectedDestination = destination == null
                ? ConfigState.SearchDestination.OPEN_SEARCH
                : destination;
        Logger.logDebug("[ConfigPanel] Importing " + selectedDestination.displayName()
                + " pinned TLS certificate from " + selectedPath);
        connectionSettingsChanged();
        controller().importPinnedCertificateAsync(selectedDestination, selectedPath);
    }

    private static SecureCredentialStore.PinnedTlsCertificate importedPin(
            ConfigState.OpenSearchOptions openSearchOptions) {
        return importedPin(
                ConfigState.SearchDestination.OPEN_SEARCH,
                openSearchOptions == null ? "" : openSearchOptions.pinnedTlsCertificateSourcePath(),
                openSearchOptions == null ? "" : openSearchOptions.pinnedTlsCertificateFingerprintSha256(),
                openSearchOptions == null ? "" : openSearchOptions.pinnedTlsCertificateEncodedBase64());
    }

    private static SecureCredentialStore.PinnedTlsCertificate importedPin(
            ConfigState.OpenSearchAmazonOptions openSearchAmazonOptions) {
        return importedPin(
                ConfigState.SearchDestination.OPEN_SEARCH_AMAZON,
                openSearchAmazonOptions == null ? "" : openSearchAmazonOptions.pinnedTlsCertificateSourcePath(),
                openSearchAmazonOptions == null ? "" : openSearchAmazonOptions.pinnedTlsCertificateFingerprintSha256(),
                openSearchAmazonOptions == null ? "" : openSearchAmazonOptions.pinnedTlsCertificateEncodedBase64());
    }

    private static SecureCredentialStore.PinnedTlsCertificate importedPin(
            ConfigState.ElasticsearchOptions elasticsearchOptions) {
        return importedPin(
                ConfigState.SearchDestination.ELASTICSEARCH,
                elasticsearchOptions == null ? "" : elasticsearchOptions.pinnedTlsCertificateSourcePath(),
                elasticsearchOptions == null ? "" : elasticsearchOptions.pinnedTlsCertificateFingerprintSha256(),
                elasticsearchOptions == null ? "" : elasticsearchOptions.pinnedTlsCertificateEncodedBase64());
    }

    private static SecureCredentialStore.PinnedTlsCertificate importedPin(
            ConfigState.SearchDestination destination,
            String sourcePath,
            String fingerprintSha256,
            String encodedBase64) {
        try {
            return SecureCredentialStore.PinnedTlsCertificate.fromConfig(sourcePath, fingerprintSha256, encodedBase64);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(destination.displayName() + ": " + e.getMessage(), e);
        }
    }

    private void logTlsModeChangeIfNeeded(String normalizedMode) {
        if (configurationApplicationDepth > 0
                || normalizedMode == null || normalizedMode.equals(lastLoggedTlsMode)) {
            return;
        }
        lastLoggedTlsMode = normalizedMode;
        String label = labelForTlsMode(normalizedMode);
        Logger.logDebug("[ConfigPanel] OpenSearch TLS mode set to " + label + ".");
        if (ConfigState.OPEN_SEARCH_TLS_PINNED.equals(normalizedMode) && !SearchTlsSupport.hasPinnedCertificate()) {
            Logger.logInfoPanelOnly("[ConfigPanel] OpenSearch TLS mode requires an imported pinned certificate before test/start.");
        } else if (ConfigState.OPEN_SEARCH_TLS_INSECURE.equals(normalizedMode)) {
            Logger.logInfoPanelOnly("[ConfigPanel] OpenSearch TLS mode is trusting all certificates insecurely.");
        }
    }

    private static String normalizeTlsModeLabel(String label) {
        return ConfigOpenSearchInlinePanels.normalizeTlsModeLabel(label);
    }

    private static String labelForTlsMode(String mode) {
        return switch (ConfigState.normalizeOpenSearchTlsMode(mode)) {
            case ConfigState.OPEN_SEARCH_TLS_PINNED -> "Trust pinned certificate";
            case ConfigState.OPEN_SEARCH_TLS_INSECURE -> "Trust all certificates";
            default -> "Verify";
        };
    }

    private String selectedTlsMode() {
        return normalizeTlsModeLabel(String.valueOf(openSearchTlsModeCombo.getSelectedItem()));
    }

    private static String selectedTlsMode(JComboBox<String> comboBox) {
        return normalizeTlsModeLabel(String.valueOf(comboBox.getSelectedItem()));
    }

    /**
     * Caches auth values in memory for the current Burp session.
     */
    private void persistSelectedAuthSecrets() {
        String selectedType = openSearchAuthTypeCombo == null
                ? "None"
                : String.valueOf(openSearchAuthTypeCombo.getSelectedItem());
        SecureCredentialStore.saveSelectedAuthType(ConfigState.SearchDestination.OPEN_SEARCH.configKey(), selectedType);
        SecureCredentialStore.saveSelectedAuthType(
                ConfigState.SearchDestination.OPEN_SEARCH_AMAZON.configKey(),
                String.valueOf(openSearchAmazonAuthTypeCombo.getSelectedItem()));
        SecureCredentialStore.saveSelectedAuthType(
                ConfigState.SearchDestination.ELASTICSEARCH.configKey(),
                String.valueOf(elasticSearchAuthTypeCombo.getSelectedItem()));
        switch (selectedType) {
            case "Basic" -> SecureCredentialStore.saveBasicCredentials(
                    ConfigState.SearchDestination.OPEN_SEARCH.configKey(),
                    openSearchUserField.getText(),
                    passwordText(openSearchPasswordField));
            case "API key" -> SecureCredentialStore.saveApiKeyCredentials(
                    ConfigState.SearchDestination.OPEN_SEARCH.configKey(),
                    passwordText(openSearchApiKeyTokenField));
            case "Bearer token" -> SecureCredentialStore.saveJwtCredentials(
                    ConfigState.SearchDestination.OPEN_SEARCH.configKey(),
                    openSearchJwtTokenField.getText());
            case "Certificate" -> SecureCredentialStore.saveCertificateCredentials(
                    ConfigState.SearchDestination.OPEN_SEARCH.configKey(),
                    openSearchCertPathField.getText(),
                    openSearchCertKeyPathField.getText(),
                    passwordText(openSearchCertPassphraseField));
            default -> { }
        }
        if ("Basic".equals(String.valueOf(openSearchAmazonAuthTypeCombo.getSelectedItem()))) {
            SecureCredentialStore.saveBasicCredentials(
                    ConfigState.SearchDestination.OPEN_SEARCH_AMAZON.configKey(),
                    openSearchAmazonUserField.getText(),
                    passwordText(openSearchAmazonPasswordField));
        } else if (ConfigState.OPEN_SEARCH_AMAZON_AUTH_STATIC.equals(
                String.valueOf(openSearchAmazonAuthTypeCombo.getSelectedItem()))) {
            SecureCredentialStore.saveAwsStaticCredentials(
                    ConfigState.SearchDestination.OPEN_SEARCH_AMAZON.configKey(),
                    openSearchAmazonAccessKeyIdField.getText(),
                    passwordText(openSearchAmazonSecretAccessKeyField),
                    passwordText(openSearchAmazonSessionTokenField));
        }
        String elasticDestination = ConfigState.SearchDestination.ELASTICSEARCH.configKey();
        switch (String.valueOf(elasticSearchAuthTypeCombo.getSelectedItem())) {
            case "Basic" -> SecureCredentialStore.saveBasicCredentials(
                    elasticDestination,
                    elasticSearchUserField.getText(),
                    passwordText(elasticSearchPasswordField));
            case "API key" -> SecureCredentialStore.saveApiKeyCredentials(
                    elasticDestination,
                    passwordText(elasticSearchApiKeyTokenField));
            case "Bearer token" -> SecureCredentialStore.saveJwtCredentials(
                    elasticDestination,
                    passwordText(elasticSearchBearerTokenField));
            case "Certificate" -> SecureCredentialStore.saveCertificateCredentials(
                    elasticDestination,
                    elasticSearchCertPathField.getText(),
                    elasticSearchCertKeyPathField.getText(),
                    passwordText(elasticSearchCertPassphraseField));
            default -> { }
        }
    }

    private JPanel buildTrafficSubPanel() {
        JPanel p = new JPanel(new MigLayout("insets 0, wrap 1", "[left]"));
        for (TrafficToolCatalog.Tool tool : TrafficToolCatalog.tools()) {
            JCheckBox checkbox = trafficToolCheckbox(tool);
            JPanel indicator = trafficToolIndicator(tool);
            p.add(indicator == null ? checkbox : buildTrafficToolRow(checkbox, indicator));
        }
        return p;
    }

    private JPanel trafficToolIndicator(TrafficToolCatalog.Tool tool) {
        return switch (tool) {
            case BURP_AI -> trafficBurpAiCommunityIndicator;
            case REPEATER_TABS -> trafficRepeaterTabsInfoIndicator;
            case SCANNER -> trafficScannerCommunityIndicator;
            default -> null;
        };
    }

    private static JPanel buildTrafficToolRow(JCheckBox checkbox, JPanel communityIndicator) {
        JPanel row = new JPanel(new MigLayout("insets 0, aligny center, hidemode 3", "[left]8[pref!]"));
        row.setOpaque(false);
        row.add(checkbox, "aligny center");
        row.add(communityIndicator, "aligny center, hidemode 3");
        return row;
    }

    private void wireSourcesExpandCollapse(JButton expandButton, JPanel subPanel) {
        expandButton.addActionListener(e -> {
            boolean show = !subPanel.isVisible();
            subPanel.setVisible(show);
            expandButton.setText(show ? EXPAND_EXPANDED : EXPAND_COLLAPSED);
            subPanel.revalidate();
            subPanel.repaint();
        });
    }

    /**
     * Enables/disables sink controls based on checkbox selections.
     *
     * <p>EDT only. Keeps paired text fields and buttons in sync with their enable toggles.</p>
     */
    private void refreshEnabledStates() {
        refreshExporterStatsIntervalEnabledState();

        boolean files = fileSinkCheckbox.isSelected();
        filePathField.setEnabled(files);
        fileJsonlCheckbox.setEnabled(files);
        fileBulkNdjsonCheckbox.setEnabled(files);
        fileTotalCapCheckbox.setEnabled(files);
        fileTotalCapField.setEnabled(files && fileTotalCapCheckbox.isSelected());
        fileDiskUsagePercentCheckbox.setEnabled(files);
        fileDiskUsagePercentField.setEnabled(files && fileDiskUsagePercentCheckbox.isSelected());

        boolean databaseSelected = databaseSinkCheckbox.isSelected();
        boolean openSearchSelected = databaseSelected && openSearchSinkCheckbox.isSelected();
        boolean amazonSelected = databaseSelected && openSearchAmazonDestinationRadio.isSelected();
        boolean elasticSearchSelected = databaseSelected && elasticSearchDestinationRadio.isSelected();
        openSearchSinkCheckbox.setEnabled(databaseSelected);
        openSearchAmazonDestinationRadio.setEnabled(databaseSelected);
        elasticSearchDestinationRadio.setEnabled(databaseSelected);
        openSearchUrlField.setEnabled(openSearchSelected);
        openSearchAmazonUrlField.setEnabled(amazonSelected);
        openSearchAmazonAuthTypeCombo.setEnabled(amazonSelected);
        openSearchAmazonTlsModeCombo.setEnabled(amazonSelected && isHttpsEndpoint(openSearchAmazonUrlField));
        openSearchAmazonUserField.setEnabled(amazonSelected);
        openSearchAmazonPasswordField.setEnabled(amazonSelected);
        openSearchAmazonRegionField.setEnabled(amazonSelected);
        openSearchAmazonProfileField.setEnabled(amazonSelected);
        openSearchAmazonCredentialsFileField.setEnabled(amazonSelected);
        openSearchAmazonConfigFileField.setEnabled(amazonSelected);
        openSearchAmazonAccessKeyIdField.setEnabled(amazonSelected);
        openSearchAmazonSecretAccessKeyField.setEnabled(amazonSelected);
        openSearchAmazonSessionTokenField.setEnabled(amazonSelected);
        openSearchAmazonDeploymentTypeCombo.setEnabled(amazonSelected);
        elasticSearchUrlField.setEnabled(elasticSearchSelected);
        elasticSearchAuthTypeCombo.setEnabled(elasticSearchSelected);
        elasticSearchTlsModeCombo.setEnabled(elasticSearchSelected && isHttpsEndpoint(elasticSearchUrlField));
        elasticSearchUserField.setEnabled(elasticSearchSelected);
        elasticSearchPasswordField.setEnabled(elasticSearchSelected);
        elasticSearchApiKeyTokenField.setEnabled(elasticSearchSelected);
        elasticSearchBearerTokenField.setEnabled(elasticSearchSelected);
        elasticSearchCertPathField.setEnabled(elasticSearchSelected);
        elasticSearchCertKeyPathField.setEnabled(elasticSearchSelected);
        elasticSearchCertPassphraseField.setEnabled(elasticSearchSelected);
        testConnectionButton.setEnabled(openSearchSelected || amazonSelected || elasticSearchSelected);
        if (openSearchAuthFormPanel != null) {
            setEnabledRecursively(openSearchAuthFormPanel, openSearchSelected);
        }
        if (openSearchTlsPanel != null) {
            setEnabledRecursively(openSearchTlsPanel, openSearchSelected && isHttpsEndpoint(openSearchUrlField));
        }
        importPinnedCertificateButton.setEnabled(openSearchSelected
                && isHttpsEndpoint(openSearchUrlField)
                && ConfigState.OPEN_SEARCH_TLS_PINNED.equals(selectedTlsMode()));
        importOpenSearchAmazonPinnedCertificateButton.setEnabled(amazonSelected
                && isHttpsEndpoint(openSearchAmazonUrlField)
                && ConfigState.OPEN_SEARCH_TLS_PINNED.equals(selectedTlsMode(openSearchAmazonTlsModeCombo)));
        importElasticsearchPinnedCertificateButton.setEnabled(elasticSearchSelected
                && isHttpsEndpoint(elasticSearchUrlField)
                && ConfigState.OPEN_SEARCH_TLS_PINNED.equals(selectedTlsMode(elasticSearchTlsModeCombo)));
        boolean locked = RuntimeConfig.areDestinationsLocked();
        indexNameBaseTemplateField.setEnabled(!locked);
        if (locked && destinationPanel != null) disableDestinationInputs(destinationPanel);
    }

    /** Keeps disabled inputs distinct from readable headings, help and connection status. */
    private static void disableDestinationInputs(Component component) {
        if (component instanceof javax.swing.AbstractButton || component instanceof JTextField
                || component instanceof JComboBox<?>) component.setEnabled(false);
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) disableDestinationInputs(child);
        }
    }

    /** Registers one reversible lifecycle observer; all Swing updates remain on the EDT. */
    private void registerDestinationLifecycleListener() {
        if (destinationLifecycleListener == null) destinationLifecycleListener = this::refreshDestinationAvailability;
        RuntimeConfig.registerTrafficGateListener(destinationLifecycleListener);
        refreshDestinationAvailability();
    }

    private void refreshDestinationAvailability() {
        runOnEdt(() -> {
            if (closedForUnload.get()) return;
            boolean locked = RuntimeConfig.areDestinationsLocked();
            if (!locked && destinationsLocked && destinationPanel != null) {
                setEnabledRecursively(destinationPanel, true);
            }
            destinationsLocked = locked;
            refreshEnabledStates();
            refreshConfigImportAvailability(this, !locked);
        });
    }

    private static void refreshConfigImportAvailability(Component component, boolean enabled) {
        if ("control.import".equals(component.getName())) component.setEnabled(enabled);
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) refreshConfigImportAvailability(child, enabled);
        }
    }

    private void applySearchDestinationSelection() {
        refreshEnabledStates();
    }

    private void applyAmazonDeploymentTypeSelection(String deploymentType) {
        String normalized = ConfigState.normalizeDeploymentType(deploymentType);
        switch (normalized) {
            case ConfigState.DEPLOYMENT_SERVERLESS -> {
                openSearchAmazonDeploymentTypeCombo.setSelectedItem("Serverless");
                updateAmazonDeploymentTypeVisibility(true);
            }
            case ConfigState.DEPLOYMENT_HOSTED -> {
                openSearchAmazonDeploymentTypeCombo.setSelectedItem("Hosted");
                updateAmazonDeploymentTypeVisibility(true);
            }
            default -> updateAmazonDeploymentTypeVisibility(false);
        }
        refreshAmazonAuthTypesForEndpoint();
    }

    /**
     * Restricts Amazon auth-type choices to those valid for the current endpoint / deployment.
     *
     * <p>Caller must invoke on the EDT. Serverless endpoints keep only IAM SigV4 options.</p>
     */
    private void refreshAmazonAuthTypesForEndpoint() {
        String resolved = selectedAmazonDeploymentType();
        if (ConfigState.DEPLOYMENT_AUTO.equals(resolved)) {
            resolved = SearchDeployment.detectAmazonOpenSearchDeploymentType(openSearchAmazonUrlField.getText());
        }
        replaceAuthTypeItems(
                openSearchAmazonAuthTypeCombo,
                SearchDeployment.amazonSearchAuthTypesForUrl(openSearchAmazonUrlField.getText(), resolved),
                ConfigState.OPEN_SEARCH_AMAZON_AUTH_PROFILE);
    }

    /**
     * Restricts Elasticsearch auth-type choices to those valid for the current endpoint.
     *
     * <p>Caller must invoke on the EDT. Elastic Cloud Serverless keeps API key / bearer only.</p>
     */
    private void refreshElasticsearchAuthTypesForEndpoint() {
        replaceAuthTypeItems(
                elasticSearchAuthTypeCombo,
                SearchDeployment.elasticsearchAuthTypesForUrl(elasticSearchUrlField.getText()),
                "API key");
    }

    private static void replaceAuthTypeItems(
            JComboBox<String> combo,
            java.util.List<String> items,
            String preferredFallback) {
        if (combo == null || items == null || items.isEmpty()) {
            return;
        }
        String current = String.valueOf(combo.getSelectedItem());
        boolean unchanged = combo.getItemCount() == items.size();
        if (unchanged) {
            for (int i = 0; i < items.size(); i++) {
                if (!items.get(i).equals(combo.getItemAt(i))) {
                    unchanged = false;
                    break;
                }
            }
        }
        if (unchanged) {
            return;
        }
        javax.swing.DefaultComboBoxModel<String> model = new javax.swing.DefaultComboBoxModel<>();
        String longest = items.get(0);
        for (String item : items) {
            model.addElement(item);
            if (item.length() > longest.length()) {
                longest = item;
            }
        }
        combo.setModel(model);
        combo.setPrototypeDisplayValue(longest);
        if (items.contains(current)) {
            combo.setSelectedItem(current);
        } else if (items.contains(preferredFallback)) {
            combo.setSelectedItem(preferredFallback);
        } else {
            combo.setSelectedItem(items.get(0));
        }
    }

    private String selectedAmazonDeploymentType() {
        if (!openSearchAmazonDeploymentTypePanel.isVisible()) {
            return ConfigState.DEPLOYMENT_AUTO;
        }
        String selected = String.valueOf(openSearchAmazonDeploymentTypeCombo.getSelectedItem());
        return "Serverless".equals(selected)
                ? ConfigState.DEPLOYMENT_SERVERLESS
                : ConfigState.DEPLOYMENT_HOSTED;
    }

    private boolean ensureAmazonDeploymentTypeResolvedForTest() {
        if (!isAmazonIamAuthSelected()) {
            updateAmazonDeploymentTypeVisibility(false);
            return true;
        }
        String detected = SearchDeployment.detectAmazonOpenSearchDeploymentType(openSearchAmazonUrlField.getText());
        if (!ConfigState.DEPLOYMENT_AUTO.equals(detected)) {
            updateAmazonDeploymentTypeVisibility(false);
            return true;
        }
        if (openSearchAmazonDeploymentTypePanel.isVisible()) {
            return true;
        }
        String message = "Deployment type could not be detected from the endpoint. Select Hosted or Serverless to continue.";
        onDatabaseStatus(message);
        Logger.logWarnPanelOnly("[Amazon OpenSearch] " + message);
        updateAmazonDeploymentTypeVisibility(true);
        flashAmazonDeploymentTypeCombo();
        return false;
    }

    /**
     * Fills the Region field from the Amazon URL when the host embeds a detectable region.
     *
     * <p>Caller must invoke on the EDT. Overwrites a blank or previously auto-detected value; leaves
     * an operator-entered custom region alone when the URL no longer embeds a region.</p>
     */
    private void syncAmazonRegionFromUrl() {
        String detected = SearchDeployment.detectAmazonOpenSearchRegion(openSearchAmazonUrlField.getText());
        if (detected.isBlank()) {
            return;
        }
        String current = openSearchAmazonRegionField.getText() == null
                ? ""
                : openSearchAmazonRegionField.getText().trim();
        if (current.equals(detected)) {
            return;
        }
        openSearchAmazonRegionField.setText(detected);
    }

    /**
     * Populates blank Profile credentials/config path fields with the SDK default locations.
     *
     * <p>Caller must invoke on the EDT. Existing non-blank paths are left unchanged.</p>
     */
    private void ensureAmazonProfileDefaultPaths() {
        if (openSearchAmazonCredentialsFileField.getText() == null
                || openSearchAmazonCredentialsFileField.getText().isBlank()) {
            openSearchAmazonCredentialsFileField.setText(SearchDeployment.defaultAwsCredentialsFilePath());
        }
        if (openSearchAmazonConfigFileField.getText() == null
                || openSearchAmazonConfigFileField.getText().isBlank()) {
            openSearchAmazonConfigFileField.setText(SearchDeployment.defaultAwsConfigFilePath());
        }
    }

    private boolean isAmazonIamAuthSelected() {
        String selectedType = String.valueOf(openSearchAmazonAuthTypeCombo.getSelectedItem());
        return ConfigState.OPEN_SEARCH_AMAZON_AUTH_STATIC.equals(selectedType)
                || ConfigState.OPEN_SEARCH_AMAZON_AUTH_PROFILE.equals(selectedType);
    }

    private void updateAmazonDeploymentTypeVisibility(boolean visible) {
        if (openSearchAmazonDeploymentTypePanel == null) {
            return;
        }
        openSearchAmazonDeploymentTypePanel.setVisible(visible);
        if (!visible) {
            amazonDeploymentTypePromptShown = false;
            if (amazonDeploymentTypeDefaultBorder != null) {
                openSearchAmazonDeploymentTypeCombo.setBorder(amazonDeploymentTypeDefaultBorder);
            }
        }
        openSearchAmazonDeploymentTypePanel.revalidate();
        openSearchAmazonDeploymentTypePanel.repaint();
    }

    private void flashAmazonDeploymentTypeCombo() {
        if (amazonDeploymentTypeDefaultBorder == null) {
            amazonDeploymentTypeDefaultBorder = openSearchAmazonDeploymentTypeCombo.getBorder();
        }
        if (amazonDeploymentTypePromptShown) {
            return;
        }
        amazonDeploymentTypePromptShown = true;
        Border bright = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(220, 38, 38), 2, true),
                BorderFactory.createEmptyBorder(2, 2, 2, 2));
        Border subtle = BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(new Color(180, 70, 70), 1, true),
                BorderFactory.createEmptyBorder(2, 2, 2, 2));
        openSearchAmazonDeploymentTypeCombo.setBorder(bright);
        Timer timer = new Timer(350, e -> openSearchAmazonDeploymentTypeCombo.setBorder(subtle));
        timer.setRepeats(false);
        timer.start();
    }

    private String selectedSearchDestination() {
        if (openSearchAmazonDestinationRadio.isSelected()) {
            return DESTINATION_OPENSEARCH_AMAZON;
        }
        if (elasticSearchDestinationRadio.isSelected()) {
            return DESTINATION_ELASTICSEARCH;
        }
        return DESTINATION_OPENSEARCH;
    }

    private String selectedSearchDestinationKey() {
        if (openSearchAmazonDestinationRadio.isSelected()) {
            return ConfigState.SearchDestination.OPEN_SEARCH_AMAZON.configKey();
        }
        if (elasticSearchDestinationRadio.isSelected()) {
            return ConfigState.SearchDestination.ELASTICSEARCH.configKey();
        }
        return ConfigState.SearchDestination.OPEN_SEARCH.configKey();
    }

    private ConfigState.SearchDestination selectedSearchDestinationKind() {
        return ConfigState.normalizeSearchDestination(selectedSearchDestinationKey());
    }

    private JTextField selectedSearchUrlField() {
        if (openSearchAmazonDestinationRadio.isSelected()) {
            return openSearchAmazonUrlField;
        }
        if (elasticSearchDestinationRadio.isSelected()) {
            return elasticSearchUrlField;
        }
        return openSearchUrlField;
    }

    private static boolean isHttpsEndpoint(JTextField field) {
        String text = field == null ? "" : field.getText();
        return text != null && text.trim().regionMatches(true, 0, "https://", 0, "https://".length());
    }

    private boolean isOpenSearchExportSelected() {
        return databaseSinkCheckbox.isSelected()
                && RuntimeConfig.isSearchDestinationExportWired(selectedSearchDestinationKind());
    }

    private static void setEnabledRecursively(Component c, boolean enabled) {
        c.setEnabled(enabled);
        if (c instanceof java.awt.Container container) {
            for (Component child : container.getComponents()) {
                setEnabledRecursively(child, enabled);
            }
        }
    }

    /**
     * Collects the currently selected data sources.
     *
     * @return ordered list of source keys suitable for {@link ConfigKeys}
     */
    private List<String> getSelectedSources() {
        List<String> selected = new ArrayList<>();
        if (settingsCheckbox.isSelected()) selected.add(ConfigKeys.SRC_SETTINGS);
        if (sitemapCheckbox.isSelected())  selected.add(ConfigKeys.SRC_SITEMAP);
        if (issuesCheckbox.isSelected())   selected.add(ConfigKeys.SRC_FINDINGS);
        if (trafficCheckbox.isSelected())  selected.add(ConfigKeys.SRC_TRAFFIC);
        if (exporterCheckbox.isSelected()) selected.add(ConfigKeys.SRC_EXPORTER);
        return selected;
    }

    /**
     * Installs undo/redo bindings and enter-key shortcuts on text fields and the TLS mode combo.
     *
     * <p>EDT only. Enter triggers the most relevant action for each field; on the OpenSearch TLS
     * mode dropdown it runs Test Connection when that button is enabled.</p>
     */
    private void wireTextFieldEnhancements() {
        TextFieldUndo.install(filePathField);
        TextFieldUndo.install(openSearchUrlField);
        TextFieldUndo.install(openSearchAmazonUrlField);
        TextFieldUndo.install(openSearchAmazonCredentialsFileField);
        TextFieldUndo.install(openSearchAmazonConfigFileField);
        TextFieldUndo.install(openSearchAmazonAccessKeyIdField);
        TextFieldUndo.install(elasticSearchUrlField);
        TextFieldUndo.install(fileTotalCapField);
        TextFieldUndo.install(fileDiskUsagePercentField);
        TextFieldUndo.install(exporterStatsIntervalField);
        TextFieldUndo.install(indexNameBaseTemplateField);
        indexNameBaseTemplateField.getDocument().addDocumentListener(Doc.onChange(this::refreshIndexNameBaseValidationState));
        openSearchUrlField.addActionListener(e -> testConnectionButton.doClick());

        openSearchTlsModeCombo.getInputMap(JComponent.WHEN_FOCUSED).put(
                KeyStroke.getKeyStroke(KeyEvent.VK_ENTER, 0), TLS_MODE_ENTER_TEST_CONNECTION);
        openSearchTlsModeCombo.getActionMap().put(TLS_MODE_ENTER_TEST_CONNECTION, new AbstractAction() {
            @Serial private static final long serialVersionUID = 1L;

            @Override
            public void actionPerformed(ActionEvent e) {
                if (testConnectionButton.isEnabled()) {
                    testConnectionButton.doClick();
                }
            }
        });
    }

    private JPanel buildFileLimitsPanel() {
        JPanel panel = new JPanel(new MigLayout("insets 0, gapx 8, gapy 0, novisualpadding",
                "[left][40!][pref!][left][left][40!][pref!][left]", "[]"));
        panel.setOpaque(false);
        panel.setAlignmentX(Component.LEFT_ALIGNMENT);
        panel.add(fileTotalCapCheckbox);
        panel.add(fileTotalCapField, "w 40!");
        panel.add(fileTotalCapValidationIndicator, "hidemode 3");
        panel.add(new JLabel("GiB"), "gapright 12");
        panel.add(fileDiskUsagePercentCheckbox);
        panel.add(fileDiskUsagePercentField, "w 40!");
        panel.add(fileDiskUsagePercentValidationIndicator, "hidemode 3");
        panel.add(new JLabel("%"));
        return panel;
    }

    private JPanel buildGlobalIndexNamingPanel() {
        JPanel panel = new JPanel(new MigLayout("insets 0, hidemode 3, gapx 8", "[pref!][pref][pref!]", "[]"));
        panel.setOpaque(false);

        String tooltip = indexBaseNameTooltip();
        panel.add(Tooltips.label("Index Base Name:", tooltip));
        panel.add(indexNameBaseTemplateField, "aligny center");
        panel.add(indexNameBaseValidationIndicator, "aligny center");
        return panel;
    }

    /** Prepares the inline Index Base Name validation indicator to match regex-style glyph feedback. */
    private void configureIndexNameBaseValidationUi() {
        ValidationIndicator.hide(indexNameBaseValidationIndicator, indexNameBaseTemplateField.getFont());
    }

    /** Revalidates the Index Base Name field against the same OpenSearch rules used at Start. */
    private void refreshIndexNameBaseValidationState() {
        ai.anomalousvectors.tools.burp.utils.IndexNaming.BaseTemplateValidation validation =
                ai.anomalousvectors.tools.burp.utils.IndexNaming.validateBaseTemplateDetailed(
                indexNameBaseTemplateField.getText(),
                Instant.now());
        if (validation.valid()) {
            ValidationIndicator.good(
                    indexNameBaseValidationIndicator,
                    indexNameBaseTemplateField.getFont(),
                    validIndexBaseNameTooltip());
        } else {
            ValidationIndicator.bad(
                    indexNameBaseValidationIndicator,
                    indexNameBaseTemplateField.getFont(),
                    invalidIndexBaseNameTooltip(validation));
        }
        if (indexNameBaseValidationIndicator.getParent() != null) {
            indexNameBaseValidationIndicator.getParent().revalidate();
            indexNameBaseValidationIndicator.getParent().repaint();
        }
    }

    private static String repeaterTabsStartupInfoTooltip() {
        return Tooltips.htmlRaw(
                "<b>Repeater Tabs startup</b>",
                "Burp does not expose Repeater tabs through the Montoya API. On Start, the exporter will walk "
                        + "existing Repeater tabs with a synchronous Swing UI pass on the EDT (Event Dispatch "
                        + "Thread). One startup pass runs normally, with at most one retry for unavailable tabs "
                        + "or editor bindings. Captured tabs are then correlated for export.",
                "",
                "What to expect:",
                "&nbsp;&nbsp;- The extension temporarily controls Burp's UI to walk the Repeater tabs and capture their traffic",
                "&nbsp;&nbsp;- Your previous tool, selected tab, and expanded/collapsed groups are restored on a best-effort basis",
                "&nbsp;&nbsp;- A common duration is about 10-30 seconds; large tab sets can take longer"
        );
    }

    private static String indexBaseNameTooltip() {
        return Tooltips.htmlRaw(
                "<b>Index Base Name</b>",
                "Shared base used to derive all search database index names and file basenames.",
                ConfigDestinationPanel.DESTINATION_LOCK_HINT,
                "Enter only the shared base. Fixed suffixes are appended automatically:",
                "&nbsp;&nbsp;<code>-exporter</code>, <code>-findings</code>, <code>-settings</code>, <code>-sitemap</code>, <code>-traffic</code>",
                "",
                "Default:",
                "&nbsp;&nbsp;<code>tool-burp</code>",
                "",
                "Examples:",
                "&nbsp;&nbsp;<code>tool-burp</code>",
                "&nbsp;&nbsp;<code>${now:yyyyMMdd}-tool-burp</code>",
                "&nbsp;&nbsp;<code>${now:yyyyMMdd-HHmmss}-tool-burp</code>",
                "",
                "Supported date-time variables:",
                "&nbsp;&nbsp;<code>{NOW}</code> or <code>{DATE-TIME}</code> for the built-in current local date/time value",
                "&nbsp;&nbsp;<code>${now:yyyyMMdd}</code> or <code>${now:yyyyMMdd-HHmmss}</code> for explicit Java date-time formats",
                "",
                "Search database naming requirements after suffixes are appended:",
                "&nbsp;&nbsp;- lowercase only",
                "&nbsp;&nbsp;- cannot start with <code>-</code>, <code>_</code>, or <code>+</code>",
                "&nbsp;&nbsp;- cannot be <code>.</code> or <code>..</code>",
                "&nbsp;&nbsp;- cannot contain spaces or <code>\\ / * ? \" &lt; &gt; | , # :</code>",
                "&nbsp;&nbsp;- cannot contain unresolved variable syntax",
                "&nbsp;&nbsp;- must stay within 255 UTF-8 bytes",
                "",
                "Resolution timing:",
                "&nbsp;&nbsp;Date-time variables resolve on each <b>Start</b> and remain fixed for that full run."
        );
    }

    private static String validIndexBaseNameTooltip() {
        return Tooltips.htmlRaw(
                "<b>Valid Index Base Name</b>",
                "All resolved index names currently satisfy the search database naming rules.",
                "Blank is also allowed and falls back to <code>tool-burp</code>."
        );
    }

    private static String invalidIndexBaseNameTooltip(
            ai.anomalousvectors.tools.burp.utils.IndexNaming.BaseTemplateValidation validation) {
        String displayName = Tooltips.escapeHtml(validation.failingDisplayName());
        String resolvedName = Tooltips.escapeHtml(validation.failingResolvedName());
        String error = Tooltips.escapeHtml(validation.error());
        return Tooltips.htmlRaw(
                "<b>Invalid Index Base Name</b>",
                "<b>Error:</b> " + error,
                "<b>Failing resolved index:</b> " + displayName,
                "<b>Resolved name:</b> <code>" + resolvedName + "</code>",
                "",
                "<b>Requirements</b>",
                "All resolved index names must:",
                "&nbsp;&nbsp;- be lowercase",
                "&nbsp;&nbsp;- not start with <code>-</code>, <code>_</code>, or <code>+</code>",
                "&nbsp;&nbsp;- not be <code>.</code> or <code>..</code>",
                "&nbsp;&nbsp;- not contain spaces or <code>\\ / * ? \" &lt; &gt; | , # :</code>",
                "&nbsp;&nbsp;- not contain unsupported or unresolved variable syntax",
                "&nbsp;&nbsp;- stay within 255 UTF-8 bytes after the suffix is appended"
        );
    }

    /** Returns {@code value} if non-null and non-blank, otherwise {@code fallback}. */
    private static String nonBlankOr(String value, String fallback) {
        return (value != null && !value.isBlank()) ? value.trim() : (fallback != null ? fallback : "");
    }

    /**
     * Builds the current UI state into a serializable config object.
     *
     * @return assembled {@link ConfigState.State} reflecting user selections
     */
    private ConfigState.State buildCurrentState() {
        return buildCurrentState(currentUiPreferences());
    }

    private ConfigState.State buildCurrentState(ConfigState.UiPreferences uiPreferences) {
        return buildCurrentState(uiPreferences, destination ->
                SecureCredentialStore.loadPinnedTlsCertificate(destination.configKey()));
    }

    /** Builds importable controls with pins prepared before atomic runtime publication. */
    private ConfigState.State buildCurrentState(ConfigState.UiPreferences uiPreferences,
            Function<ConfigState.SearchDestination, SecureCredentialStore.PinnedTlsCertificate> pinSource) {
        List<String> selectedSources = getSelectedSources();

        String scopeType;
        List<ConfigState.ScopeEntry> custom = new ArrayList<>();
        if (allRadio.isSelected()) {
            scopeType = ConfigKeys.SCOPE_ALL;
        } else if (burpSuiteRadio.isSelected()) {
            scopeType = ConfigKeys.SCOPE_BURP;
        } else if (customRadio.isSelected()) {
            scopeType = ConfigKeys.SCOPE_CUSTOM;
            List<String> vals  = scopeGrid.values();
            List<Boolean> kinds = scopeGrid.regexKinds();
            int n = Math.min(vals.size(), kinds.size());
            for (int i = 0; i < n; i++) {
                String v = vals.get(i);
                if (v == null || v.trim().isEmpty()) continue;
                boolean isRegex = Boolean.TRUE.equals(kinds.get(i));
                custom.add(new ConfigState.ScopeEntry(
                        v.trim(), isRegex ? ConfigState.Kind.REGEX : ConfigState.Kind.STRING));
            }
        } else {
            scopeType = ConfigKeys.SCOPE_ALL;
        }

        boolean filesEnabled = fileSinkCheckbox.isSelected();
        boolean databaseEnabled = databaseSinkCheckbox.isSelected();
        String  osUrl        = openSearchUrlField.getText();
        String  awsUrl       = openSearchAmazonUrlField.getText();
        String  elasticUrl   = elasticSearchUrlField.getText();
        String  filesRoot    = filePathField.getText();

        List<String> settingsSub = new ArrayList<>();
        if (settingsProjectCheckbox.isSelected()) settingsSub.add(ConfigKeys.SRC_SETTINGS_PROJECT);
        if (settingsUserCheckbox.isSelected()) settingsSub.add(ConfigKeys.SRC_SETTINGS_USER);

        List<String> trafficToolTypes = TrafficToolCatalog.tools().stream()
                .filter(tool -> trafficToolCheckbox(tool).isSelected())
                .map(tool -> tool.configurationId())
                .toList();

        List<String> findingsSeverities = new ArrayList<>();
        if (issuesCriticalCheckbox.isSelected()) findingsSeverities.add("critical");
        if (issuesHighCheckbox.isSelected()) findingsSeverities.add("high");
        if (issuesMediumCheckbox.isSelected()) findingsSeverities.add("medium");
        if (issuesLowCheckbox.isSelected()) findingsSeverities.add("low");
        if (issuesInformationalCheckbox.isSelected()) findingsSeverities.add("informational");

        List<String> exporterSubOptions = new ArrayList<>();
        if (exporterTraceCheckbox.isSelected()) exporterSubOptions.add(ConfigKeys.SRC_EXPORTER_TRACE);
        if (exporterDebugCheckbox.isSelected()) exporterSubOptions.add(ConfigKeys.SRC_EXPORTER_DEBUG);
        if (exporterInfoCheckbox.isSelected()) exporterSubOptions.add(ConfigKeys.SRC_EXPORTER_INFO);
        if (exporterWarnCheckbox.isSelected()) exporterSubOptions.add(ConfigKeys.SRC_EXPORTER_WARN);
        if (exporterErrorCheckbox.isSelected()) exporterSubOptions.add(ConfigKeys.SRC_EXPORTER_ERROR);
        if (exporterStatsCheckbox.isSelected()) exporterSubOptions.add(ConfigKeys.SRC_EXPORTER_STATS);
        if (exporterConfigCheckbox.isSelected()) exporterSubOptions.add(ConfigKeys.SRC_EXPORTER_CONFIG);

        String authType = openSearchAuthTypeCombo != null
                ? String.valueOf(openSearchAuthTypeCombo.getSelectedItem())
                : ConfigState.DEFAULT_OPEN_SEARCH_AUTH_TYPE;
        boolean authBasic = "Basic".equals(authType);
        String osUser = credentialValue(openSearchUserField.getText());
        String osPass = authBasic ? credentialValue(passwordText(openSearchPasswordField)) : "";
        SecureCredentialStore.PinnedTlsCertificate pinnedTlsCertificate = pinSource.apply(
                ConfigState.SearchDestination.OPEN_SEARCH);
        String pinnedTlsCertificateBase64 = pinnedTlsCertificate.encodedBytes().length == 0
                ? ""
                : Base64.getEncoder().encodeToString(pinnedTlsCertificate.encodedBytes());
        SecureCredentialStore.PinnedTlsCertificate amazonPinnedTlsCertificate =
                pinSource.apply(ConfigState.SearchDestination.OPEN_SEARCH_AMAZON);
        String amazonPinnedTlsCertificateBase64 = amazonPinnedTlsCertificate.encodedBytes().length == 0
                ? ""
                : Base64.getEncoder().encodeToString(amazonPinnedTlsCertificate.encodedBytes());
        SecureCredentialStore.PinnedTlsCertificate elasticPinnedTlsCertificate =
                pinSource.apply(ConfigState.SearchDestination.ELASTICSEARCH);
        String elasticPinnedTlsCertificateBase64 = elasticPinnedTlsCertificate.encodedBytes().length == 0
                ? ""
                : Base64.getEncoder().encodeToString(elasticPinnedTlsCertificate.encodedBytes());
        String searchDestination = selectedSearchDestinationKey();
        String awsAuthType = String.valueOf(openSearchAmazonAuthTypeCombo.getSelectedItem());
        String elasticAuthType = String.valueOf(elasticSearchAuthTypeCombo.getSelectedItem());
        String awsUser = credentialValue(openSearchAmazonUserField.getText());
        String awsRegion = nonBlankOr(openSearchAmazonRegionField.getText(), "");
        String awsProfile = nonBlankOr(openSearchAmazonProfileField.getText(), "");
        String awsCredentialsFile = nonBlankOr(openSearchAmazonCredentialsFileField.getText(), "");
        String awsConfigFile = nonBlankOr(openSearchAmazonConfigFileField.getText(), "");
        String elasticUser = credentialValue(elasticSearchUserField.getText());
        String elasticCertPath = nonBlankOr(elasticSearchCertPathField.getText(), "");
        String elasticCertKeyPath = nonBlankOr(elasticSearchCertKeyPathField.getText(), "");
        return new ConfigState.State(
                selectedSources,
                scopeType,
                custom,
                new ConfigState.Sinks(filesEnabled, filesRoot, fileJsonlCheckbox.isSelected(),
                        fileBulkNdjsonCheckbox.isSelected(),
                        fileTotalCapCheckbox.isSelected(), currentFileTotalCapGb(),
                        fileDiskUsagePercentCheckbox.isSelected(), currentFileDiskUsagePercent(),
                        databaseEnabled, osUrl,
                        osUser,
                        osPass,
                        selectedTlsMode(),
                        new ConfigState.OpenSearchOptions(
                                authType,
                                "",
                                nonBlankOr(openSearchCertPathField.getText(), ""),
                                nonBlankOr(openSearchCertKeyPathField.getText(), ""),
                                pinnedTlsCertificate.sourcePath(),
                                pinnedTlsCertificate.fingerprintSha256(),
                                pinnedTlsCertificateBase64),
                        searchDestination,
                        awsUrl,
                        new ConfigState.OpenSearchAmazonOptions(
                                awsAuthType,
                                awsUser,
                                awsRegion,
                                awsProfile,
                                awsCredentialsFile,
                                awsConfigFile,
                                selectedAmazonDeploymentType(),
                                selectedTlsMode(openSearchAmazonTlsModeCombo),
                                amazonPinnedTlsCertificate.sourcePath(),
                                amazonPinnedTlsCertificate.fingerprintSha256(),
                                amazonPinnedTlsCertificateBase64),
                        elasticUrl,
                        new ConfigState.ElasticsearchOptions(
                                elasticAuthType,
                                elasticUser,
                                elasticCertPath,
                                elasticCertKeyPath,
                                ConfigState.DEPLOYMENT_AUTO,
                                selectedTlsMode(elasticSearchTlsModeCombo),
                                elasticPinnedTlsCertificate.sourcePath(),
                                elasticPinnedTlsCertificate.fingerprintSha256(),
                                elasticPinnedTlsCertificateBase64)),
                settingsSub,
                trafficToolTypes,
                findingsSeverities,
                exporterSubOptions,
                currentExporterStatsIntervalSeconds(),
                nonBlankOr(indexNameBaseTemplateField.getText(), ConfigState.DEFAULT_INDEX_NAME_BASE_TEMPLATE),
                buildEnabledExportFieldsByIndex(),
                uiPreferences
        );
    }

    private static ConfigState.UiPreferences currentUiPreferences() {
        ConfigState.State current = RuntimeConfig.getState();
        return current == null || current.uiPreferences() == null
                ? ConfigState.defaultUiPreferences()
                : current.uiPreferences();
    }

    /**
     * Builds enabled export fields from Fields panel checkboxes.
     *
     * <p>{@code null} means every toggleable field is on (omit {@code exportFields} from JSON).
     * When only some indexes differ from all-on, the map lists just those indexes; others are
     * implied all-on on import and at runtime.</p>
     */
    private java.util.Map<String, java.util.Set<String>> buildEnabledExportFieldsByIndex() {
        if (fieldCheckboxesByIndex == null) return null;
        java.util.Map<String, java.util.Set<String>> raw = new java.util.LinkedHashMap<>();
        for (String indexName : ai.anomalousvectors.tools.burp.utils.config.ExportFieldRegistry.INDEX_ORDER) {
            java.util.Map<String, JCheckBox> checkboxes = fieldCheckboxesByIndex.get(indexName);
            if (checkboxes == null) continue;
            java.util.Set<String> enabled = new java.util.LinkedHashSet<>();
            for (java.util.Map.Entry<String, JCheckBox> e : checkboxes.entrySet()) {
                if (e.getValue().isSelected()) {
                    enabled.add(e.getKey());
                }
            }
            raw.put(indexName, java.util.Collections.unmodifiableSet(enabled));
        }
        return ai.anomalousvectors.tools.burp.utils.config.ExportFieldRegistry.compactEnabledFieldsForExport(raw);
    }

    /**
     * Reads the cap on the EDT, retaining the last valid value during incomplete or invalid edits.
     */
    private double currentFileTotalCapGb() {
        lastValidFileTotalCapGb = validatedNumberOrLast(fileTotalCapField,
                ConfigState::parseFileTotalCapGb, lastValidFileTotalCapGb);
        return lastValidFileTotalCapGb;
    }

    private int currentFileDiskUsagePercent() {
        lastValidFileDiskUsagePercent = validatedNumberOrLast(fileDiskUsagePercentField,
                ConfigState::parseFileDiskUsagePercent, lastValidFileDiskUsagePercent);
        return lastValidFileDiskUsagePercent;
    }

    private int currentExporterStatsIntervalSeconds() {
        lastValidExporterStatsIntervalSeconds = validatedNumberOrLast(exporterStatsIntervalField,
                ConfigState::parseExporterStatsIntervalSeconds, lastValidExporterStatsIntervalSeconds);
        return lastValidExporterStatsIntervalSeconds;
    }

    /** Keeps incomplete live edits visible while unrelated changes use the last valid value. */
    private static <N extends Number> N validatedNumberOrLast(JTextField field, Function<String, N> parser, N last) {
        try {
            return parser.apply(field.getText());
        } catch (IllegalArgumentException ignored) {
            return last;
        }
    }

    private static boolean isNumberInputValid(JTextField field, Function<String, ? extends Number> parser) {
        try {
            parser.apply(field.getText());
            return true;
        } catch (IllegalArgumentException ignored) {
            return false;
        }
    }

    private record NumericInputIssue(String label, String detail) { }

    /** Start checks only selected controls; config export must not silently serialize invalid text. */
    private NumericInputIssue numericInputIssue(boolean selectedOnly) {
        if ((!selectedOnly || (fileSinkCheckbox.isSelected() && fileTotalCapCheckbox.isSelected()))
                && !isNumberInputValid(fileTotalCapField, ConfigState::parseFileTotalCapGb)) {
            return new NumericInputIssue("the total file cap", ConfigState.FILE_TOTAL_CAP_VALIDATION_MESSAGE);
        }
        if ((!selectedOnly || (fileSinkCheckbox.isSelected() && fileDiskUsagePercentCheckbox.isSelected()))
                && !isNumberInputValid(fileDiskUsagePercentField, ConfigState::parseFileDiskUsagePercent)) {
            return new NumericInputIssue("the disk-used percentage", ConfigState.FILE_DISK_USED_PERCENT_VALIDATION_MESSAGE);
        }
        if ((!selectedOnly || (exporterCheckbox.isSelected() && exporterStatsCheckbox.isSelected()))
                && !isNumberInputValid(exporterStatsIntervalField, ConfigState::parseExporterStatsIntervalSeconds)) {
            return new NumericInputIssue("the Exporter Stats interval", ConfigState.EXPORTER_STATS_INTERVAL_VALIDATION_MESSAGE);
        }
        return null;
    }

    /** Updates shared inline validation feedback on the EDT without changing entered text. */
    private void refreshNumericValidationState() {
        refreshNumberValidation(fileTotalCapField, fileTotalCapValidationIndicator,
                ConfigState::parseFileTotalCapGb, "Invalid total file cap", ConfigState.FILE_TOTAL_CAP_VALIDATION_MESSAGE);
        refreshNumberValidation(fileDiskUsagePercentField, fileDiskUsagePercentValidationIndicator,
                ConfigState::parseFileDiskUsagePercent, "Invalid disk-used percentage",
                ConfigState.FILE_DISK_USED_PERCENT_VALIDATION_MESSAGE);
        refreshNumberValidation(exporterStatsIntervalField, exporterStatsIntervalValidationIndicator,
                ConfigState::parseExporterStatsIntervalSeconds, "Invalid Exporter Stats interval",
                ConfigState.EXPORTER_STATS_INTERVAL_VALIDATION_MESSAGE);
    }

    private static void refreshNumberValidation(JTextField field, JLabel indicator,
            Function<String, ? extends Number> parser, String title, String detail) {
        if (isNumberInputValid(field, parser)) {
            ValidationIndicator.hide(indicator, field.getFont());
        } else {
            ValidationIndicator.bad(indicator, field.getFont(), Tooltips.htmlRaw("<b>" + title + "</b>", detail,
                    "The last valid value remains in effect while editing."));
        }
        if (indicator.getParent() != null) {
            indicator.getParent().revalidate();
            indicator.getParent().repaint();
        }
    }

    /** Formats a GB limit back to a trimmed string suitable for the UI text fields. */
    private static String formatGiBLimit(double gb) {
        return BigDecimal.valueOf(gb)
                .stripTrailingZeros()
                .toPlainString();
    }

    /**
     * Prompts for a save location and exports the current config to JSON asynchronously.
     *
     * <p>EDT only. Uses {@link FileUtil#ensureJsonExtension(java.io.File)} to normalize the file
     * name, then delegates background target inspection and writing to
     * {@link ConfigController#exportConfigAsync(java.nio.file.Path, String,
     * java.util.function.Function)}. Replacement confirmation remains parented to this panel
     * on the EDT.</p>
     */
    private void exportConfig() {
        NumericInputIssue numericIssue = numericInputIssue(false);
        if (numericIssue != null) {
            onControlStatus("Fix " + numericIssue.label() + " before exporting configuration: " + numericIssue.detail());
            return;
        }
        ConfigState.State currentState = buildCurrentState();
        ai.anomalousvectors.tools.burp.utils.IndexNaming.ResolutionResult indexNamingResolution =
                ai.anomalousvectors.tools.burp.utils.IndexNaming.resolveAllConfiguredNames(
                        currentState,
                        java.time.Instant.now());
        if (!indexNamingResolution.valid()) {
            onControlStatus("Fix index naming before export: " + String.join(" ", indexNamingResolution.errors()));
            return;
        }
        String json = ConfigJsonMapper.build(currentState);
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export Config");
        chooser.setFileFilter(new FileNameExtensionFilter("JSON files (*.json)", "json"));
        chooser.setSelectedFile(new File("burp-exporter-config.json"));
        int result = chooser.showSaveDialog(this);
        if (result != JFileChooser.APPROVE_OPTION) { onControlStatus("Export cancelled."); return; }
        Path out = FileUtil.ensureJsonExtension(chooser.getSelectedFile()).toPath();
        controller().exportConfigAsync(out, json,
                kind -> WholeFileSaveDialogs.confirmReplacement(this, out, kind));
    }

    /**
     * Prompts for a config file and imports it asynchronously via the controller.
     *
     * <p>EDT only. Delegates parsing and UI application to
     * {@link ConfigController#importConfigAsync(java.nio.file.Path)}.</p>
     */
    private void importConfig() {
        if (RuntimeConfig.areDestinationsLocked()) return;
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Import Config");
        chooser.setFileFilter(new FileNameExtensionFilter("JSON files (*.json)", "json"));
        int result = chooser.showOpenDialog(this);
        if (result != JFileChooser.APPROVE_OPTION) { onControlStatus("Import cancelled."); return; }
        controller().importConfigAsync(chooser.getSelectedFile().toPath());
    }

    /** Assign stable names used by headless tests. */
    private void assignComponentNames() {
        settingsCheckbox.setName("src.settings");
        sitemapCheckbox.setName("src.sitemap");
        issuesCheckbox.setName("src.issues");
        trafficCheckbox.setName("src.traffic");
        exporterCheckbox.setName("src.exporter");
        settingsProjectCheckbox.setName("src.settings.project");
        settingsUserCheckbox.setName("src.settings.user");
        settingsExpandButton.setName("src.settings.expand");
        issuesCriticalCheckbox.setName("src.issues.critical");
        issuesHighCheckbox.setName("src.issues.high");
        issuesMediumCheckbox.setName("src.issues.medium");
        issuesLowCheckbox.setName("src.issues.low");
        issuesInformationalCheckbox.setName("src.issues.informational");
        issuesExpandButton.setName("src.issues.expand");
        for (TrafficToolCatalog.Tool tool : TrafficToolCatalog.tools()) {
            trafficToolCheckbox(tool).setName("src.traffic." + tool.configurationId());
        }
        trafficExpandButton.setName("src.traffic.expand");
        exporterTraceCheckbox.setName("src.exporter.trace");
        exporterDebugCheckbox.setName("src.exporter.debug");
        exporterInfoCheckbox.setName("src.exporter.info");
        exporterWarnCheckbox.setName("src.exporter.warn");
        exporterErrorCheckbox.setName("src.exporter.error");
        exporterStatsCheckbox.setName("src.exporter.stats");
        exporterStatsIntervalField.setName("src.exporter.stats.intervalSeconds");
        exporterConfigCheckbox.setName("src.exporter.config");
        exporterExpandButton.setName("src.exporter.expand");
        indexNameBaseTemplateField.setName("indexNaming.baseTemplate");
        indexNameBaseValidationIndicator.setName("indexNaming.baseTemplate.indicator");

        allRadio.setName("scope.all");
        burpSuiteRadio.setName("scope.burp");
        customRadio.setName("scope.custom");

        fileSinkCheckbox.setName("files.enable");
        filePathField.setName("files.path");
        fileJsonlCheckbox.setName("files.format.jsonl");
        fileBulkNdjsonCheckbox.setName("files.format.bulkNdjson");
        fileTotalCapCheckbox.setName("files.limit.total.enable");
        fileTotalCapField.setName("files.limit.total.gib");
        fileTotalCapValidationIndicator.setName("files.limit.total.validation");
        fileDiskUsagePercentCheckbox.setName("files.limit.diskPercent.enable");
        fileDiskUsagePercentField.setName("files.limit.diskPercent.value");

        databaseSinkCheckbox.setName("database.enable");
        openSearchSinkCheckbox.setName("os.destination.openSearch");
        openSearchAmazonDestinationRadio.setName("os.destination.amazon");
        elasticSearchDestinationRadio.setName("os.destination.elasticsearch");
        openSearchUrlField.setName("os.url");
        openSearchAmazonUrlField.setName("os.amazon.url");
        elasticSearchUrlField.setName("os.elasticsearch.url");
        openSearchAmazonAuthTypeCombo.setName("os.amazon.authType");
        openSearchAmazonUserField.setName("os.amazon.username");
        openSearchAmazonPasswordField.setName("os.amazon.password");
        openSearchAmazonRegionField.setName("os.amazon.region");
        openSearchAmazonProfileField.setName("os.amazon.profile");
        openSearchAmazonCredentialsFileField.setName("os.amazon.credentialsFile");
        openSearchAmazonConfigFileField.setName("os.amazon.configFile");
        openSearchAmazonAccessKeyIdField.setName("os.amazon.accessKeyId");
        openSearchAmazonSecretAccessKeyField.setName("os.amazon.secretAccessKey");
        openSearchAmazonSessionTokenField.setName("os.amazon.sessionToken");
        openSearchAmazonDeploymentTypeCombo.setName("os.amazon.deploymentType");
        elasticSearchAuthTypeCombo.setName("os.elasticsearch.authType");
        elasticSearchUserField.setName("os.elasticsearch.username");
        elasticSearchPasswordField.setName("os.elasticsearch.password");
        elasticSearchApiKeyTokenField.setName("os.elasticsearch.apiKey");
        elasticSearchBearerTokenField.setName("os.elasticsearch.bearerToken");
        elasticSearchCertPathField.setName("os.elasticsearch.certPath");
        elasticSearchCertKeyPathField.setName("os.elasticsearch.certKeyPath");
        elasticSearchCertPassphraseField.setName("os.elasticsearch.certPassphrase");
        testConnectionButton.setName("os.test");

        controlStatusWrapper.setName("control.statusWrapper");
        controlStatus.setName("control.status");
    }

    /**
     * Assigns tooltips for all ConfigPanel controls.
     *
     * <p>EDT only. Consolidated here to keep tooltip text consistent and discoverable.</p>
     */
    private void assignToolTips() {
        Tooltips.apply(settingsCheckbox, Tooltips.html("All settings."));
        Tooltips.apply(sitemapCheckbox, Tooltips.html("All in-scope sitemaps."));
        Tooltips.apply(issuesCheckbox, Tooltips.html("All findings (aka issues)."));
        Tooltips.apply(trafficCheckbox, Tooltips.html("All in-scope traffic."));
        Tooltips.apply(exporterCheckbox, Tooltips.html(
                "Burp Exporter runtime logs and metrics.",
                "Controls logs, stats snapshots, and config snapshots exported to the Exporter index."
        ));
        Tooltips.apply(settingsExpandButton, Tooltips.html("Settings sub-options."));
        Tooltips.apply(issuesExpandButton, Tooltips.html("Issues sub-options."));
        Tooltips.apply(trafficExpandButton, Tooltips.html("Traffic sub-options."));
        Tooltips.apply(exporterExpandButton, Tooltips.html("Exporter sub-options."));
        Tooltips.apply(settingsProjectCheckbox, Tooltips.html("Project settings."));
        Tooltips.apply(settingsUserCheckbox, Tooltips.html("User settings."));
        Tooltips.apply(trafficBurpAiCheckbox, Tooltips.html("Traffic sent from Burp AI."));
        Tooltips.apply(trafficExtensionsCheckbox, Tooltips.html("Traffic sent from all other extensions."));
        Tooltips.apply(trafficIntruderCheckbox, Tooltips.html("Traffic sent from Intruder."));
        Tooltips.apply(trafficProxyCheckbox, Tooltips.html(
                "Live traffic from Proxy (HTTP and WebSocket frames).",
                "HTTP uses native Proxy callbacks; streamed responses may also produce independent History-backed snapshots for up to five minutes.",
                "Live WebSocket frames use callback observations without History conversation/message ids.",
                "For historic proxy traffic already in the table when Start is clicked, select Proxy History."));
        Tooltips.apply(trafficProxyHistoryCheckbox, Tooltips.html(
                "Historic traffic from Proxy History (HTTP pairs and WebSocket frames).",
                "This exports a one-time snapshot when Start is clicked.",
                "The export is performed in smart batches to minimize performance impact to Burp. ",
                "For ongoing and future proxy traffic, select Proxy."
        ));
        Tooltips.apply(trafficRepeaterCheckbox, Tooltips.html(
                "Traffic sent from live Repeater requests.",
                "Best-effort Repeater tab and group fields are included when Burp exposes a "
                        + "confident match.",
                "Identical concurrent Repeater tabs can intentionally export null tab/group "
                        + "metadata instead of guessing."
        ));
        Tooltips.apply(trafficRepeaterTabsCheckbox, Tooltips.html(
                "Historic traffic from Repeater tabs.",
                "This exports a one-time snapshot when Start is clicked.",
                "Repeater tab and group labels are included when readable in Burp.",
                "For ongoing and future Repeater traffic, select Repeater."
        ));
        Tooltips.apply(trafficScannerCheckbox, Tooltips.html("All in-scope traffic sent from Scanner."));
        Tooltips.apply(trafficSequencerCheckbox, Tooltips.html("All in-scope traffic sent from Sequencer."));
        Tooltips.apply(exporterTraceCheckbox, Tooltips.html("Exporter trace-level log events."));
        Tooltips.apply(exporterDebugCheckbox, Tooltips.html("Exporter debug-level log events."));
        Tooltips.apply(exporterInfoCheckbox, Tooltips.html("Exporter info-level log events."));
        Tooltips.apply(exporterWarnCheckbox, Tooltips.html("Exporter warning log events."));
        Tooltips.apply(exporterErrorCheckbox, Tooltips.html("Exporter error log events."));
        Tooltips.apply(exporterStatsCheckbox, Tooltips.html(
                "Periodic exporter runtime stats snapshots.",
                "These documents include resource usage and exporter counters."
        ));
        Tooltips.apply(exporterStatsIntervalField, Tooltips.html(
                "Stats snapshot interval in seconds.",
                "Default: 30 seconds.",
                "Enter a positive whole number. Invalid edits keep the last valid interval active."
        ));
        Tooltips.apply(exporterConfigCheckbox, Tooltips.html(
                "Exporter config snapshots when Start completes.",
                "Includes the normalized source, scope, and destination selections."
        ));
        Tooltips.apply(indexNameBaseTemplateField, indexBaseNameTooltip());

        Tooltips.apply(allRadio, Tooltips.html("Export all observed."));
        Tooltips.apply(burpSuiteRadio, Tooltips.html("Export Burp Suite's project scope."));
        Tooltips.apply(customRadio, Tooltips.html("Export custom scope."));

        Tooltips.apply(fileSinkCheckbox, Tooltips.htmlRaw(
                "<b>Files</b>",
                "Enable on-disk export under the selected root directory.",
                "Can run alone or together with one Database destination.",
                "File format and disk-usage limits apply only when Files is selected."
        ));
        Tooltips.apply(filePathField, Tooltips.htmlRaw(
                "<b>File root directory</b>",
                "Absolute directory where exporter-managed files are written.",
                "",
                "Examples:",
                "&nbsp;&nbsp;<code>/path/to/directory</code>",
                "&nbsp;&nbsp;<code>c:\\path\\to\\directory</code>"
        ));
        Tooltips.apply(fileJsonlCheckbox, Tooltips.htmlRaw(
                "<b>JSONL (JSON Lines)</b>",
                "Write one filtered, standalone JSON object per line without bulk action metadata.",
                "Best for local grep, line-by-line tooling, or simple downstream processing.",
                "For search-database <code>_bulk</code> imports, convert these objects to bulk NDJSON or select <b>NDJSON</b> before exporting."
        ));
        Tooltips.apply(fileBulkNdjsonCheckbox, Tooltips.htmlRaw(
                "<b>NDJSON (Newline-Delimited JSON)</b>",
                "Write two lines per document: bulk action metadata, then the JSON body, for later <code>_bulk</code> re-import."
        ));
        Tooltips.apply(fileTotalCapCheckbox, Tooltips.htmlRaw(
                "<b>Total file cap</b>",
                "Stop all file export under the selected root when exporter-managed files reach the configured combined GiB cap.",
                "Database export can continue after this cap is hit when Database remains enabled."
        ));
        Tooltips.apply(fileTotalCapField, Tooltips.htmlRaw(
                "<b>Total file cap (GiB)</b>",
                "Combined GiB limit across exporter-managed files in the selected root.",
                "Decimal limits must represent at least one byte. Invalid edits keep the last valid limit active.",
                "Database export can continue after this cap is hit when Database remains enabled."
        ));
        Tooltips.apply(fileDiskUsagePercentCheckbox, Tooltips.htmlRaw(
                "<b>Volume used-percent stop</b>",
                "Optional advanced stop condition based on the destination volume's used percent.",
                "This does not replace the built-in low-disk free-space reserve."
        ));
        Tooltips.apply(fileDiskUsagePercentField, Tooltips.htmlRaw(
                "<b>Volume used-percent threshold</b>",
                "Stop file export when the destination volume is at or above this used-percent threshold.",
                "Enter a whole-number percentage from 1 to 100. Invalid edits keep the last valid threshold active.",
                "This does not replace the built-in low-disk free-space reserve."
        ));

        Tooltips.apply(databaseSinkCheckbox, Tooltips.htmlRaw(
                "<b>Database</b>",
                "Enable export to exactly one search database destination.",
                "Choose Amazon OpenSearch, Elasticsearch, or OpenSearch below.",
                "Leave Database unchecked to export to Files only."
        ));
        Tooltips.apply(openSearchSinkCheckbox, Tooltips.htmlRaw(
                "<b>OpenSearch</b>",
                "Upstream OpenSearch destination.",
                "Uses the shared database export, retry, and capacity controls."
        ));
        Tooltips.apply(openSearchAmazonDestinationRadio, Tooltips.htmlRaw(
                "<b>Amazon OpenSearch</b>",
                "Amazon OpenSearch Service / Serverless destination.",
                "Supports IAM SigV4 (profile or static), Basic, and None.",
                "Default auth is <b>IAM SigV4 - Profile</b> for long runs.",
                "Uses the shared database export, retry, and capacity controls.",
                "Profile authentication reuses SDK credentials during export; temporary credentials renew only for SSO/assume-role/credential_process profiles.",
                "Pasted Static session tokens are not renewed and raise mid-run auth-failure risk."
        ));
        Tooltips.apply(elasticSearchDestinationRadio, Tooltips.htmlRaw(
                "<b>Elasticsearch</b>",
                "Elasticsearch destination (hosted, serverless, or self-hosted).",
                "Supports API key, Bearer token, Certificate, Basic, and None.",
                "Uses the shared database export, retry, and capacity controls."
        ));
        Tooltips.apply(openSearchUrlField, Tooltips.htmlRaw(
                "<b>OpenSearch URL</b>",
                "Root URL of the OpenSearch destination.",
                "Do not include a path, query string, fragment, or embedded credentials.",
                "",
                "Examples:",
                "&nbsp;&nbsp;<code>https://opensearch.url:9200</code>",
                "&nbsp;&nbsp;<code>http://10.0.0.1:9200</code>"
        ));
        Tooltips.apply(openSearchAmazonUrlField, Tooltips.htmlRaw(
                "<b>Amazon OpenSearch URL</b>",
                "Root URL of the Amazon OpenSearch destination.",
                "Do not include a path, query string, fragment, or embedded credentials.",
                "Hosted domains usually contain <code>.es.amazonaws.com</code>; serverless collections usually contain <code>.aoss.amazonaws.com</code>.",
                "Region and deployment type are auto-detected from those hosts when possible.",
                "",
                "Examples:",
                "&nbsp;&nbsp;<code>https://my-hosted-opensearch-project-00000000000000000000abc123.us-east-1.es.amazonaws.com</code>",
                "&nbsp;&nbsp;<code>https://00000000000000abc123.us-east-1.aoss.amazonaws.com</code>"
        ));
        Tooltips.apply(elasticSearchUrlField, Tooltips.htmlRaw(
                "<b>Elasticsearch URL</b>",
                "Root URL of the Elasticsearch destination.",
                "Do not include a path, query string, fragment, or embedded credentials.",
                "",
                "Examples:",
                "&nbsp;&nbsp;<code>https://my-serverless-elasticsearch-project.es.us-east-1.aws.elastic.cloud</code>",
                "&nbsp;&nbsp;<code>https://00000000000000000000000000abc123.us-east4.gcp.elastic-cloud.com</code>",
                "&nbsp;&nbsp;<code>http://self-hosted-elasticsearch.url:9200</code>"
        ));
        Tooltips.apply(Tooltips.preferTipToRight(testConnectionButton), Tooltips.htmlRaw(
                "<b>Test Connection</b>",
                "Test connectivity and authentication against the selected database destination.",
                "Status output includes connection, authentication, trust, and reported version.",
                "Secrets stay in session memory only."
        ));
    }

    /**
     * Runs a task on the EDT, executing immediately when already on the EDT.
     *
     * @param r task to run
     */
    private void runOnEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) r.run();
        else SwingUtilities.invokeLater(r);
    }

    private static String passwordText(JPasswordField field) {
        if (field == null) {
            return "";
        }
        char[] password = field.getPassword();
        if (password == null) {
            return "";
        }
        try {
            return new String(password);
        } finally {
            java.util.Arrays.fill(password, '\0');
        }
    }

    private static String credentialValue(String value) {
        return value == null ? "" : value;
    }

    private ConfigController controller() {
        if (controller == null) {
            controller = new ConfigController(this);
        }
        return controller;
    }

    /**
     * Closes Config-owned work and fences every later background or queued EDT callback.
     *
     * <p>Called explicitly by the extension unload owner before the suite tab is deregistered.
     * Ordinary Swing hierarchy removal still uses {@link #removeNotify()} and remains reversible.
     * This method is idempotent and does not mutate Swing components off the EDT.</p>
     */
    public void closeForUnload() {
        synchronized (unloadLock) {
            if (!closedForUnload.compareAndSet(false, true)) {
                return;
            }
        }
        if (configurationChangeLogTimer != null) configurationChangeLogTimer.stop();
        RuntimeConfig.unregisterTrafficGateListener(destinationLifecycleListener);
        ConfigController current = controller;
        controller = null;
        if (current != null) {
            current.close();
        }
        ControlStatusBridge.clear();
        ExportControlBridge.clear();
    }

    /**
     * Cancels Config UI operations when Burp removes this panel from the display hierarchy.
     *
     * <p>A later action after reattachment lazily creates a fresh controller. Ordinary Export
     * Stop does not invoke this lifecycle hook and therefore does not cancel Config operations.</p>
     */
    @Override
    public void removeNotify() {
        RuntimeConfig.unregisterTrafficGateListener(destinationLifecycleListener);
        if (configurationChangeLogTimer != null) configurationChangeLogTimer.stop();
        ConfigController current = controller;
        controller = null;
        if (current != null) {
            current.close();
        }
        super.removeNotify();
    }

    /** Rebuild transient collaborators after deserialization. */
    @Serial
    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        lastValidFileTotalCapGb = ConfigState.normalizeFileTotalCapGb(lastValidFileTotalCapGb);
        if (lastValidFileDiskUsagePercent < 1 || lastValidFileDiskUsagePercent > 100) {
            lastValidFileDiskUsagePercent = ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT;
        }
        lastValidExporterStatsIntervalSeconds = ConfigState.normalizeExporterStatsIntervalSeconds(
                lastValidExporterStatsIntervalSeconds);
        this.closedForUnload = new AtomicBoolean();
        this.unloadLock = new Object();
        this.controller = new ConfigController(this);
        ControlStatusBridge.register(this::onControlStatus);
        refreshDestinationAvailability();
    }

}
