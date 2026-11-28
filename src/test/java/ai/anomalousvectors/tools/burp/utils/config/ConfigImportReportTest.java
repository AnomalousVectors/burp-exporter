package ai.anomalousvectors.tools.burp.utils.config;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

class ConfigImportReportTest {

    @Test
    void oversizedWarningDetails_areBoundedDistinctAndLeaveRawReportValuesIntact() {
        ConfigImportReport report = new ConfigImportReport();
        String prefix = "x".repeat(60_000);
        report.add(ConfigImportReport.Kind.UNKNOWN_VALUE, "dataSources", prefix + "A");
        report.add(ConfigImportReport.Kind.UNKNOWN_VALUE, "dataSources", prefix + "B");
        var lines = report.formatLogLines(20);

        assertThat(report.warningCount()).isEqualTo(2);
        assertThat(report.warnings().getFirst().rejectedValue()).isEqualTo(prefix + "A");
        assertThat(lines.get(1)).contains("dataSources", "[truncated;").isNotEqualTo(lines.get(2));
        assertThat(lines.get(1).getBytes(StandardCharsets.UTF_8).length).isLessThan(600);
        assertThat(report.formatControlStatusSummary(null).length()).isLessThan(1_300);
    }

    @Test
    void warningValues_cannotIntroduceExtraPhysicalLogLines() {
        ConfigImportReport report = new ConfigImportReport();
        report.add(ConfigImportReport.Kind.UNKNOWN_VALUE, "path\ncontinuation", "value\r\nnext\tfield");
        assertThat(report.formatLogLines(20)).allSatisfy(line -> assertThat(line).doesNotContain("\n", "\r", "\t"));
        assertThat(report.formatControlStatusSummary(null)).contains("path continuation", "value next field");
    }

    @Test
    void formatControlStatusSummary_empty_returnsSimplePathMessage() {
        ConfigImportReport report = new ConfigImportReport();
        String status = report.formatControlStatusSummary(Path.of("C:\\cfg.json"));
        assertThat(status).isEqualTo("Imported configuration from: C:\\cfg.json");
    }

    @Test
    void formatControlStatusSummary_withWarnings_listsSkippedValuesAndAppliedNote() {
        ConfigImportReport report = new ConfigImportReport();
        report.add(ConfigImportReport.Kind.UNKNOWN_VALUE, "dataSources", "legacy");
        report.add(ConfigImportReport.Kind.UNKNOWN_VALUE, "exportFields.traffic", "request.body.removed");

        String status = report.formatControlStatusSummary(Path.of("cfg.json"));

        assertThat(status)
                .contains("Imported configuration from: cfg.json")
                .contains("2 setting(s) were not recognized and were skipped")
                .contains("Skipped:")
                .contains("dataSources \"legacy\"")
                .contains("exportFields.traffic \"request.body.removed\"")
                .contains("All other settings were applied");
    }

    @Test
    void formatLogLines_capsOutputAndNotesRemaining() {
        ConfigImportReport report = new ConfigImportReport();
        for (int i = 0; i < 25; i++) {
            report.add(ConfigImportReport.Kind.UNKNOWN_KEY, "exportFields.traffic", "field" + i);
        }

        var lines = report.formatLogLines(3);

        assertThat(lines.getFirst()).contains("25 value(s) were not recognized");
        assertThat(lines).anyMatch(line -> line.contains("… and 22 more"));
        assertThat(lines.getLast()).contains("All other settings from the file were applied");
    }
}
