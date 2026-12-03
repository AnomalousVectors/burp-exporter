package ai.anomalousvectors.tools.burp.utils.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** Verifies authentication import validation without changing supported modes or model defaults. */
class JsonAuthTypeValidationTest {
    private static final String[] DESTINATIONS = {"openSearch", "openSearchAmazon", "elasticsearch"};

    @ParameterizedTest
    @MethodSource("invalidTypes")
    void rejectsMalformedExplicitTypesEvenWhenDatabaseIsDisabled(String destination, String value) {
        assertThatThrownBy(() -> ConfigJsonMapper.parse(config(destination, "\"type\":" + value)))
                .isInstanceOf(IOException.class)
                .hasMessage("Invalid config: 'sinks.database." + destination
                        + ".auth.type' must be a string or null.");
    }

    private static Stream<Arguments> invalidTypes() {
        return Stream.of(DESTINATIONS).flatMap(destination ->
                Stream.of("true", "false", "123", "1.5", "{}", "[]", "{\"secret\":\"fixture\"}")
                        .map(value -> Arguments.of(destination, value)));
    }

    @ParameterizedTest
    @MethodSource("defaultTypes")
    void preservesOmittedNullAndBlankDefaults(String destination, String authMembers) throws IOException {
        var sinks = ConfigJsonMapper.parseState(config(destination, authMembers)).sinks();
        assertThat(authType(sinks, destination)).isEqualTo(defaultType(destination));
    }

    private static Stream<Arguments> defaultTypes() {
        return Stream.of(DESTINATIONS).flatMap(destination ->
                Stream.of("", "\"type\":null", "\"type\":\"\"", "\"type\":\"  \\t\"")
                        .map(value -> Arguments.of(destination, value)));
    }

    @ParameterizedTest
    @MethodSource("supportedTypes")
    void preservesSupportedModesAndAliasesThroughRoundTrip(String destination, String label, String expected)
            throws IOException {
        var original = ConfigJsonMapper.parseState(config(destination, "\"type\":\"" + label + "\""));
        var restored = ConfigJsonMapper.parseState(ConfigJsonMapper.build(original));
        assertThat(authType(original.sinks(), destination)).isEqualTo(expected);
        assertThat(authType(restored.sinks(), destination)).isEqualTo(expected);
        if (destination.equals("openSearchAmazon")) {
            assertThat(ConfigState.normalizeOpenSearchAmazonAuthType(label)).isEqualTo(expected);
        }
    }

    private static Stream<Arguments> supportedTypes() {
        Stream<Arguments> search = Stream.of("openSearch", "elasticsearch").flatMap(destination ->
                Stream.of("Basic", "None", "API key", "Bearer token", "Certificate")
                        .map(label -> Arguments.of(destination, label, label)));
        Stream<Arguments> staticAliases = Stream.of("IAM SigV4 - Static credentials", "iam sigv4 static credentials",
                "iam (sigv4)", "iam", "sigv4", "aws sigv4", "aws_sigv4", "  AwS_SiGv4  ")
                .map(label -> Arguments.of("openSearchAmazon", label, ConfigState.OPEN_SEARCH_AMAZON_AUTH_STATIC));
        Stream<Arguments> profileAliases = Stream.of("IAM SigV4 - Profile", "iam sigv4 profile", "profile", "  PROFILE  ")
                .map(label -> Arguments.of("openSearchAmazon", label, ConfigState.OPEN_SEARCH_AMAZON_AUTH_PROFILE));
        Stream<Arguments> basicAndNone = Stream.of("Basic", "None")
                .flatMap(label -> Stream.of(label, label.toLowerCase(java.util.Locale.ROOT)))
                .map(label -> Arguments.of("openSearchAmazon", label, label.equalsIgnoreCase("Basic") ? "Basic" : "None"));
        return Stream.of(search, staticAliases, profileAliases, basicAndNone).flatMap(stream -> stream);
    }

    @ParameterizedTest
    @MethodSource("unknownLabels")
    void rejectsUnknownLabelsWithoutEchoingUntrustedValues(String destination, String label) {
        assertThatThrownBy(() -> ConfigJsonMapper.parse(config(destination, "\"type\":\"" + label + "\"")))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("sinks.database." + destination + ".auth.type")
                .hasMessageContaining("Allowed values:")
                .hasMessageNotContaining(label);
        assertThat(ConfigState.normalizeOpenSearchAmazonAuthType(label))
                .isEqualTo(ConfigState.DEFAULT_OPEN_SEARCH_AMAZON_AUTH_TYPE);
    }

    private static Stream<Arguments> unknownLabels() {
        return Stream.of(DESTINATIONS).flatMap(destination ->
                Stream.of("unexpected", "sensitive-fixture-".repeat(200))
                        .map(label -> Arguments.of(destination, label)));
    }

    private static String config(String destination, String authMembers) {
        return """
                {"dataSources":[],"sinks":{"database":{"enabled":false,"%s":{"auth":{%s}}}}}
                """.formatted(destination, authMembers);
    }

    private static String defaultType(String destination) {
        return destination.equals("openSearchAmazon") ? ConfigState.DEFAULT_OPEN_SEARCH_AMAZON_AUTH_TYPE
                : ConfigState.DEFAULT_OPEN_SEARCH_AUTH_TYPE;
    }

    private static String authType(ConfigState.Sinks sinks, String destination) {
        return switch (destination) {
            case "openSearchAmazon" -> sinks.openSearchAmazonOptions().authType();
            case "elasticsearch" -> sinks.elasticSearchOptions().authType();
            default -> sinks.openSearchOptions().authType();
        };
    }
}
