package ai.anomalousvectors.tools.burp.utils.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Verifies file caps are validated before imported state can reach UI or runtime owners. */
class JsonFileCapValidationTest {
    @ParameterizedTest
    @ValueSource(strings = {"1e309", "1e-309", "0", "-1", "null", "true", "\"1.25\"", "{}"})
    void rejectsInvalidExplicitCapsEvenWhenFilesAndItsCapAreDisabled(String value) {
        String json = """
                {"sinks":{"files":{"enabled":false,"limits":{
                 "totalEnabled":false,"totalGb":%s}}}}
                """.formatted(value);
        assertThatThrownBy(() -> ConfigJsonMapper.parse(json))
                .isInstanceOf(IOException.class)
                .hasMessageContaining("sinks.files.limits.totalGb")
                .hasMessageContaining(ConfigState.FILE_TOTAL_CAP_VALIDATION_MESSAGE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"0.0001", "0.0005", "1.23456", "9.313225746154785e-10", "1e308"})
    void preservesValidNumericCapsThroughJsonRoundTrip(String value) throws IOException {
        var original = ConfigJsonMapper.parseState("""
                {"sinks":{"files":{"limits":{"totalGb":%s}}}}
                """.formatted(value));
        var restored = ConfigJsonMapper.parseState(ConfigJsonMapper.build(original));
        assertThat(restored.sinks().fileTotalCapGb()).isEqualTo(Double.parseDouble(value));
        assertThat(restored.sinks().fileTotalCapBytes()).isEqualTo(original.sinks().fileTotalCapBytes());
    }
}
