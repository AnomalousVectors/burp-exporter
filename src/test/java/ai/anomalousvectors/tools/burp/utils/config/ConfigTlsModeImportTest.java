package ai.anomalousvectors.tools.burp.utils.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;
import java.util.stream.Stream;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class ConfigTlsModeImportTest {

    @ParameterizedTest
    @MethodSource("invalidModes")
    void rejectsExplicitInvalidModesWithoutEchoingTheirContents(String destination, String value) {
        assertThatThrownBy(() -> ConfigJsonMapper.parse(configuration(destination, "\"tlsMode\":" + value)))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("sinks.database." + destination + ".tlsMode")
                .hasMessageNotContaining("untrusted-tls-fixture");
    }

    private static Stream<Arguments> invalidModes() {
        return destinations().flatMap(destination -> Stream.of(
                "true", "false", "123", "1.5", "{}", "[]", "\"\"", "\"   \"", "\"pinned-typo\"",
                "{\"secret\":\"untrusted-tls-fixture\"}",
                "\"" + "untrusted-tls-fixture-".repeat(100) + "\"")
                .map(value -> Arguments.of(destination, value)));
    }

    @ParameterizedTest
    @MethodSource("supportedModes")
    void preservesCanonicalModesAndAliasesAcrossConfigRoundTrip(
            String destination, String value, String expected) throws IOException {
        var parsed = ConfigJsonMapper.parse(configuration(destination, "\"tlsMode\":\"" + value + "\""));
        assertThat(parsed.report().isEmpty()).isTrue();
        assertThat(mode(parsed.state(), destination)).isEqualTo(expected);
        var reloaded = ConfigJsonMapper.parseState(ConfigJsonMapper.build(parsed.state()));
        assertThat(mode(reloaded, destination)).isEqualTo(expected);
    }

    private static Stream<Arguments> supportedModes() {
        return destinations().flatMap(destination -> Stream.of(
                Arguments.of(destination, "verify", "verify"),
                Arguments.of(destination, "Verify", "verify"),
                Arguments.of(destination, "pinned", "pinned"),
                Arguments.of(destination, "Trust pinned certificate", "pinned"),
                Arguments.of(destination, "trust-pinned-certificate", "pinned"),
                Arguments.of(destination, "  PiNnEd  ", "pinned"),
                Arguments.of(destination, "insecure", "insecure"),
                Arguments.of(destination, "Trust all certificates", "insecure"),
                Arguments.of(destination, "trust-all-certificates", "insecure")));
    }

    @ParameterizedTest
    @MethodSource("defaultModes")
    void omittedAndNullModesRetainVerifiedDefaults(String destination, String fields) throws IOException {
        var parsed = ConfigJsonMapper.parse(configuration(destination, fields));
        assertThat(parsed.report().isEmpty()).isTrue();
        assertThat(mode(parsed.state(), destination)).isEqualTo(ConfigState.OPEN_SEARCH_TLS_VERIFY);
    }

    private static Stream<Arguments> defaultModes() {
        return destinations().flatMap(destination -> Stream.of("", "\"tlsMode\":null")
                .map(fields -> Arguments.of(destination, fields)));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = { "   ", "unsupported" })
    void defensiveProgrammaticNormalizationKeepsItsVerifiedFallback(String value) {
        assertThat(ConfigState.normalizeOpenSearchTlsMode(value)).isEqualTo(ConfigState.OPEN_SEARCH_TLS_VERIFY);
    }

    private static Stream<String> destinations() {
        return Stream.of("openSearch", "openSearchAmazon", "elasticsearch");
    }

    private static String configuration(String destination, String fields) {
        return "{\"sinks\":{\"database\":{\"" + destination + "\":{" + fields + "}}}}";
    }

    private static String mode(ConfigState.State state, String destination) {
        return switch (destination) {
            case "openSearchAmazon" -> state.sinks().openSearchAmazonOptions().tlsMode();
            case "elasticsearch" -> state.sinks().elasticSearchOptions().tlsMode();
            default -> state.sinks().openSearchTlsMode();
        };
    }
}
