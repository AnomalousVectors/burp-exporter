package ai.anomalousvectors.tools.burp.utils.search;

import java.io.IOException;
import java.util.ArrayList;

import ai.anomalousvectors.tools.burp.utils.DiagnosticText;

import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.config.SecureCredentialStore;

/**
 * Captures one database operation's endpoint, authentication, trust and AWS signing inputs.
 *
 * <p>Immutable and thread-safe. Capture only copies in-memory values under the session publication
 * monitor; certificate files, profile providers and network I/O are resolved afterward. Instances
 * contain sensitive credentials and must not be serialized, logged or retained beyond their
 * operation. Later operations capture live edits independently.</p>
 */
public final class SearchConnectionSettings {
    private final String baseUrl;
    private final ConfigState.SearchDestination destination;
    private final SearchAuth auth;
    private final String tlsMode;
    private final SecureCredentialStore.PinnedTlsCertificate pin;
    private final ConfigState.OpenSearchAmazonOptions amazonOptions;
    private final SecureCredentialStore.AwsStaticCredentials awsCredentials;
    private final String deploymentType;

    private SearchConnectionSettings(String baseUrl, ConfigState.SearchDestination destination,
            SearchAuth override, ConfigState.State state) {
        this.baseUrl = baseUrl;
        this.destination = destination;
        auth = override == null ? SearchAuth.fromState(state, destination) : override;
        tlsMode = SearchTlsSupport.currentTlsMode(destination);
        pin = SecureCredentialStore.loadPinnedTlsCertificate(destination.configKey());
        amazonOptions = state == null || state.sinks() == null
                ? ConfigState.defaultOpenSearchAmazonOptions() : state.sinks().openSearchAmazonOptions();
        awsCredentials = destination == ConfigState.SearchDestination.OPEN_SEARCH_AMAZON
                && ConfigState.OPEN_SEARCH_AMAZON_AUTH_STATIC.equals(amazonOptions.authType())
                ? SecureCredentialStore.loadAwsStaticCredentials(destination.configKey())
                : new SecureCredentialStore.AwsStaticCredentials("", "", "");
        deploymentType = state == null || state.sinks() == null ? ConfigState.DEPLOYMENT_AUTO
                : switch (destination) {
                    case OPEN_SEARCH -> ConfigState.DEPLOYMENT_AUTO;
                    case OPEN_SEARCH_AMAZON -> state.sinks().openSearchAmazonOptions().deploymentType();
                    case ELASTICSEARCH -> state.sinks().elasticSearchOptions().deploymentType();
                };
    }

    /**
     * Captures a selected destination before handing its connection test to a worker.
     *
     * @param destination selected destination; null selects OpenSearch
     * @param baseUrl caller-selected endpoint; validation occurs when the operation starts
     * @return detached sensitive operation settings
     */
    public static SearchConnectionSettings capture(ConfigState.SearchDestination destination, String baseUrl) {
        return capture(destination, baseUrl, null);
    }

    /**
     * Captures the selected runtime endpoint and its connection settings atomically.
     * @return sensitive settings for one operation; validate the endpoint before transport use
     */
    public static SearchConnectionSettings current() {
        return SecureCredentialStore.withSnapshot(() -> {
            ConfigState.State state = RuntimeConfig.getState();
            return new SearchConnectionSettings(state.sinks().selectedSearchUrl(),
                    state.sinks().searchDestinationKind(), null, state);
        });
    }

    static SearchConnectionSettings capture(ConfigState.SearchDestination destination, String baseUrl, SearchAuth auth) {
        return SecureCredentialStore.withSnapshot(() -> new SearchConnectionSettings(baseUrl,
                destination == null ? ConfigState.SearchDestination.OPEN_SEARCH : destination,
                auth, RuntimeConfig.getState()));
    }

    /**
     * Captures trust, destination and signing options for caller-supplied endpoint/authentication.
     * @param baseUrl caller-owned endpoint
     * @param auth explicit authentication; null disables authorization-header and certificate auth
     * @return sensitive operation settings
     */
    public static SearchConnectionSettings explicit(String baseUrl, SearchAuth auth) {
        return SecureCredentialStore.withSnapshot(() -> new SearchConnectionSettings(baseUrl,
                RuntimeConfig.searchDestinationKind(), auth == null ? SearchAuth.none() : auth,
                RuntimeConfig.getState()));
    }

    /**
     * Captures runtime settings only when a previously selected endpoint still matches.
     * @param baseUrl endpoint retained by the caller for the pending attempt
     * @return coherent sensitive settings for that endpoint
     * @throws IOException when a live endpoint change requires a new attempt
     */
    public static SearchConnectionSettings runtime(String baseUrl) throws IOException {
        SearchConnectionSettings settings = SecureCredentialStore.withSnapshot(() -> {
            ConfigState.State state = RuntimeConfig.getState();
            ConfigState.SearchDestination destination = RuntimeConfig.searchDestinationKind();
            if (state != null && state.sinks() != null) {
                String configured = state.sinks().selectedSearchUrl();
                if (configured == null || configured.isBlank()
                        || !SearchEndpoint.parse(configured).equals(SearchEndpoint.parse(baseUrl))) {
                    return null;
                }
            }
            return new SearchConnectionSettings(baseUrl, destination, null, state);
        });
        if (settings == null) {
            throw new IOException("Database connection settings changed before request preparation; retry with current settings.");
        }
        return settings;
    }

    /** Returns the captured endpoint value, which callers must validate before transport use. */
    public String baseUrl() { return baseUrl; }

    /** Returns the captured destination product. */
    public ConfigState.SearchDestination destination() { return destination; }

    /** Returns the sensitive immutable authentication descriptor; never log its values. */
    public SearchAuth auth() { return auth; }

    /**
     * Redacts diagnostics using the credentials captured for this operation.
     *
     * <p>Invoke around response/error conversion, including its exception handlers. Only
     * credential references are scoped; request and response log entries are not buffered.
     * The context ends on return or failure and is confined to the calling thread.</p>
     * @param operation owner of diagnostic conversion and publication
     * @param <T> result type
     * @param <E> checked failure type
     * @return operation result
     * @throws E original operation failure
     */
    public <T, E extends Exception> T withDiagnostics(DiagnosticText.Operation<T, E> operation) throws E {
        var credentials = new ArrayList<>(auth.diagnosticCredentials());
        credentials.add(awsCredentials.accessKeyId());
        credentials.add(awsCredentials.secretAccessKey());
        credentials.add(awsCredentials.sessionToken());
        return DiagnosticText.withCredentials(credentials, operation);
    }

    /** Returns the captured effective TLS mode, including the explicit insecure override. */
    public String tlsMode() { return tlsMode; }

    /** Returns whether the captured trust policy intentionally bypasses certificate checks. */
    public boolean insecure() { return SearchTlsSupport.isInsecureMode(tlsMode); }

    /** Returns the captured pin fingerprint for cache identity and trust status. */
    public String pinFingerprint() { return pin.fingerprintSha256(); }

    SecureCredentialStore.PinnedTlsCertificate pin() {
        return new SecureCredentialStore.PinnedTlsCertificate(pin.sourcePath(), pin.fingerprintSha256(),
                pin.encodedBytes().clone());
    }

    ConfigState.OpenSearchAmazonOptions amazonOptions() { return amazonOptions; }

    SecureCredentialStore.AwsStaticCredentials awsCredentials() { return awsCredentials; }

    /** Returns the captured deployment choice used for index-mapping adaptation. */
    public String deploymentType() { return deploymentType; }

    /** Returns whether this operation uses AWS static or profile SigV4 signing. */
    public boolean signed() {
        return destination == ConfigState.SearchDestination.OPEN_SEARCH_AMAZON
                && (ConfigState.OPEN_SEARCH_AMAZON_AUTH_STATIC.equals(amazonOptions.authType())
                || ConfigState.OPEN_SEARCH_AMAZON_AUTH_PROFILE.equals(amazonOptions.authType()));
    }
}
