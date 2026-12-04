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

/** Covers operational integer validation without changing optional defaults or model fallbacks. */
class JsonIntegerSettingsValidationTest {
    @ParameterizedTest
    @MethodSource("invalidImports")
    void rejectsMalformedExplicitValuesEvenWhenTheirFeaturesAreDisabled(boolean disk, String value) {
        assertThatThrownBy(() -> ConfigJsonMapper.parse(config(disk, value)))
                .isInstanceOf(IOException.class)
                .hasMessageContaining(disk ? "sinks.files.limits.maxDiskUsedPercent"
                        : "dataSourceOptions.exporterStatsIntervalSeconds")
                .hasMessageNotContaining("sensitive-fixture");
    }

    private static Stream<Arguments> invalidImports() {
        return Stream.of(true, false).flatMap(disk -> Stream.of("0", "-1", "2147483648", "-2147483649",
                        "1.5", "1.0", "1e2", "true", "false", "[]", "{}", "\"sensitive-fixture\"")
                .map(value -> Arguments.of(disk, value)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"101", "2147483647"})
    void rejectsOutOfRangeDiskThresholds(String value) {
        assertThatThrownBy(() -> ConfigJsonMapper.parse(config(true, value)))
                .isInstanceOf(IOException.class)
                .hasMessageContaining(ConfigState.FILE_DISK_USED_PERCENT_VALIDATION_MESSAGE);
    }

    @ParameterizedTest
    @MethodSource("validImports")
    void preservesValidIntegersThroughRoundTrip(boolean disk, String value) throws IOException {
        var original = ConfigJsonMapper.parseState(config(disk, value));
        var restored = ConfigJsonMapper.parseState(ConfigJsonMapper.build(original));
        assertThat(disk ? restored.sinks().fileDiskUsagePercent() : restored.exporterStatsIntervalSeconds())
                .isEqualTo(Integer.parseInt(value));
    }

    private static Stream<Arguments> validImports() {
        return Stream.concat(Stream.of("1", "42", "95", "100").map(v -> Arguments.of(true, v)),
                Stream.of("1", "30", "120", "2147483647").map(v -> Arguments.of(false, v)));
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"sinks\":{\"files\":{\"limits\":{\"maxDiskUsedPercent\":null}}}}",
            "{\"dataSourceOptions\":{\"exporterStatsIntervalSeconds\":null}}"})
    void preservesMissingAndNullDefaults(String json) throws IOException {
        var state = ConfigJsonMapper.parseState(json);
        assertThat(state.sinks().fileDiskUsagePercent()).isEqualTo(ConfigState.DEFAULT_FILE_MAX_DISK_USED_PERCENT);
        assertThat(state.exporterStatsIntervalSeconds()).isEqualTo(ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "0", "-1", "1.5", "1e2", "NaN", "Infinity", "2147483648", "bad"})
    void typedEntryParsersRejectInvalidText(String raw) {
        assertThatThrownBy(() -> ConfigState.parseFileDiskUsagePercent(raw))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage(ConfigState.FILE_DISK_USED_PERCENT_VALIDATION_MESSAGE);
        assertThatThrownBy(() -> ConfigState.parseExporterStatsIntervalSeconds(raw))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage(ConfigState.EXPORTER_STATS_INTERVAL_VALIDATION_MESSAGE);
    }

    @ParameterizedTest
    @ValueSource(strings = {" 42 ", "+42", "0042"})
    void entryParsersPreserveValidExistingIntegerNotation(String raw) {
        assertThat(ConfigState.parseFileDiskUsagePercent(raw)).isEqualTo(42);
        assertThat(ConfigState.parseExporterStatsIntervalSeconds(raw)).isEqualTo(42);
    }

    private static String config(boolean disk, String value) {
        return disk ? """
                {"dataSources":[],"sinks":{"files":{"enabled":false,"limits":{
                 "diskUsedPercentEnabled":false,"maxDiskUsedPercent":%s}}}}
                """.formatted(value) : """
                {"dataSources":[],"dataSourceOptions":{"exporter":[],"exporterStatsIntervalSeconds":%s}}
                """.formatted(value);
    }
}
