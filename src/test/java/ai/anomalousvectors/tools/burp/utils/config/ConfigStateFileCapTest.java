package ai.anomalousvectors.tools.burp.utils.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Verifies shared decimal-cap validation and safe byte conversion at numeric boundaries. */
class ConfigStateFileCapTest {
    @ParameterizedTest
    @ValueSource(strings = {"1.25", "0.0001", "0.0005", "1.23456",
            "9.313225746154785e-10", "1e308", " 1.25 "})
    void parsesUsableDecimalCapsWithoutDisplayRounding(String input) {
        double cap = ConfigState.parseFileTotalCapGb(input);
        assertThat(cap).isEqualTo(Double.parseDouble(input));
        assertThat(ConfigState.isValidFileTotalCapGb(cap)).isTrue();
        assertThat(ConfigState.gbToBytes(cap)).isPositive();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", " ", "invalid", "NaN", "Infinity", "1e309", "1e-309",
            "0", "-1", "0x1.0p0", "1e2147483647", "1e-2147483647"})
    void rejectsMalformedOverflowAndSubByteInputs(String input) {
        assertThatThrownBy(() -> ConfigState.parseFileTotalCapGb(input))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage(ConfigState.FILE_TOTAL_CAP_VALIDATION_MESSAGE);
    }

    @Test
    void rejectsAbsentInput() {
        assertThatThrownBy(() -> ConfigState.parseFileTotalCapGb(null))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage(ConfigState.FILE_TOTAL_CAP_VALIDATION_MESSAGE);
    }

    @ParameterizedTest
    @ValueSource(doubles = {Double.NaN, Double.POSITIVE_INFINITY, Double.NEGATIVE_INFINITY,
            0, -1, 1e-309})
    void defensiveModelNormalizationNeverRetainsUnusableCaps(double input) {
        assertThat(ConfigState.isValidFileTotalCapGb(input)).isFalse();
        assertThat(ConfigState.normalizeFileTotalCapGb(input))
                .isEqualTo(ConfigState.DEFAULT_FILE_TOTAL_CAP_GB);
        assertThat(ConfigState.gbToBytes(input)).isEqualTo(5_368_709_120L);
    }

    @ParameterizedTest
    @ValueSource(longs = {1, 2, 3, 107_374, 536_871, 123_456_789})
    void byteDerivedCapsRoundTripWithoutSubByteTruncation(long bytes) {
        double cap = ConfigState.bytesToGb(bytes);
        assertThat(ConfigState.isValidFileTotalCapGb(cap)).isTrue();
        assertThat(ConfigState.gbToBytes(cap)).isEqualTo(bytes);
    }

    @Test
    void largeFiniteCapsKeepTheExistingSaturatingByteLimit() {
        assertThat(ConfigState.gbToBytes(Double.MAX_VALUE)).isEqualTo(Long.MAX_VALUE);
        assertThat(ConfigState.gbToBytes(ConfigState.MIN_FILE_TOTAL_CAP_GB)).isEqualTo(1L);
    }
}
