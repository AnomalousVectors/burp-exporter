package ai.anomalousvectors.tools.burp.ui;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;

class SinkCountTableSnapshotTest {

    @BeforeEach
    void resetStats() {
        ExportStats.resetForTests();
    }

    @AfterEach
    void clearStats() {
        ExportStats.resetForTests();
    }

    @Test
    void fileSnapshot_hasExactRowWidthsAndSortableNumericValues() {
        FileExportStats.recordSuccess("traffic", 1_234L);
        FileExportStats.recordTrafficToolTypeSuccess("PROXY", 1_234L);
        FileExportStats.recordArtifactRegistration("traffic", 1_024L);
        FileExportStats.recordExportedBytes("traffic", 2_048L);
        FileExportStats.recordArtifactCompletion(
                "traffic", 1_024L, 3_072L, 3_072L, FileExportStats.ArtifactIntegrity.OK, null);

        SinkCountTableSnapshot snapshot = SinkCountTableSnapshot.file();

        assertThat(snapshot.columns()).hasSize(10);
        assertThat(snapshot.rows()).allSatisfy(row -> assertThat(row.values()).hasSize(10));
        SinkCountTableSnapshot.Row traffic = rowNamed(snapshot, "Traffic");
        assertThat(traffic.values().get(1)).isInstanceOf(Number.class);
        assertThat(traffic.values().get(4)).isInstanceOf(Number.class).hasToString("1.0 KiB");
        assertThat(traffic.values().get(5)).isInstanceOf(Number.class).hasToString("2.0 KiB");
        assertThat(rowNamed(snapshot, "    Proxy new").values()).hasSize(10);
        assertThat(traffic.toTextValues())
                .containsExactly("Traffic", "1,234", "0", "0", "1.0 KiB", "2.0 KiB", "3.0 KiB", "OK", "-", "-");
        assertThat(rowNamed(snapshot, "Exporter").values().get(7)).isEqualTo("-");
        assertThat(rowNamed(snapshot, "Total").values().get(7)).isEqualTo("OK");
    }

    @Test
    void fileSnapshot_usesDashForUnselectedIntegrityIncludingTotalAndText() {
        SinkCountTableSnapshot snapshot = SinkCountTableSnapshot.file();

        assertThat(snapshot.rows()).isNotEmpty().allSatisfy(row -> {
            assertThat(row.toSwingValues()[7]).isEqualTo("-");
            assertThat(row.toTextValues()[7]).isEqualTo("-");
        });
        assertThat(FileExportStats.getArtifactIntegrity("traffic"))
                .isEqualTo(FileExportStats.ArtifactIntegrity.NOT_SELECTED);
    }

    @Test
    void fileSnapshot_preservesPendingIntegrityForSelectedArtifactsAndTotal() {
        FileExportStats.recordArtifactRegistration("traffic", 0L);

        SinkCountTableSnapshot snapshot = SinkCountTableSnapshot.file();

        assertThat(rowNamed(snapshot, "Traffic").toTextValues()[7]).isEqualTo("Pending");
        assertThat(rowNamed(snapshot, "Total").values().get(7)).isEqualTo("Pending");
    }

    @Test
    void fileSnapshot_preservesFailedIntegrityForSelectedArtifactsAndTotal() {
        FileExportStats.recordArtifactRegistration("traffic", 0L);
        FileExportStats.recordArtifactCompletion(
                "traffic", 0L, 1L, 0L, FileExportStats.ArtifactIntegrity.FAILED, "Fixture size mismatch");

        SinkCountTableSnapshot snapshot = SinkCountTableSnapshot.file();

        assertThat(rowNamed(snapshot, "Traffic").toTextValues()[7]).isEqualTo("Failed");
        assertThat(rowNamed(snapshot, "Total").values().get(7)).isEqualTo("Failed");
    }

    @Test
    void databaseSnapshot_preservesSharedOrderLabelsAndNumericRows() {
        ExportStats.recordExported("traffic", 1_234L);
        ExportStats.recordTrafficToolTypeSuccess("PROXY", 1_234L);

        SinkCountTableSnapshot snapshot = SinkCountTableSnapshot.database();

        assertThat(snapshot.columns()).containsExactly(
                "Index",
                "Exported",
                "Failures",
                "Queued",
                "Recovered Failures",
                "Retry Drops",
                "Permanent Drops",
                "Last Live Bulk (ms)",
                "Last Error");
        assertThat(snapshot.rows()).allSatisfy(row -> assertThat(row.values()).hasSize(9));
        SinkCountTableSnapshot.Row traffic = rowNamed(snapshot, "Traffic");
        assertThat(traffic.values().get(1)).isEqualTo(1_234L);
        assertThat(traffic.toTextValues()[1]).isEqualTo("1,234");
        assertThat(rowNamed(snapshot, "    Proxy new").values().get(1)).isEqualTo(1_234L);
        assertThat(snapshot.rows().getLast().values().getFirst()).isEqualTo("Total");
    }

    @Test
    void databaseSnapshot_displaysOnlyLiveTrafficBulkTimingAcrossSnapshotActivity() {
        ExportStats.recordProxyHistorySnapshot(10, 10, 900L, 10, 1, 512L, 20L, 20L, 880L, 1);
        SinkCountTableSnapshot initial = SinkCountTableSnapshot.database();
        assertThat(initial.rows()).allSatisfy(row -> assertThat(row.values().get(7)).isEqualTo("-"));

        ExportStats.recordLastLiveBulkDurationMs("traffic", 123L);
        ExportStats.recordLastLiveBulkDurationMs("findings", 456L);
        ExportStats.recordProxyHistorySnapshot(20, 20, 1_800L, 20, 1, 1_024L, 40L, 40L, 1_760L, 1);
        SinkCountTableSnapshot snapshot = SinkCountTableSnapshot.database();

        assertThat(rowNamed(snapshot, "Traffic").toSwingValues()[7]).isEqualTo(123L);
        assertThat(rowNamed(snapshot, "Traffic").toTextValues()[7]).isEqualTo("123");
        assertThat(snapshot.rows().stream().filter(row -> !"Traffic".equals(row.values().getFirst())))
                .allSatisfy(row -> {
                    assertThat(row.toSwingValues()[7]).isEqualTo("-");
                    assertThat(row.toTextValues()[7]).isEqualTo("-");
                });
    }

    @Test
    void constructor_rejectsRowsThatDoNotMatchColumnSchema() {
        SinkCountTableSnapshot.Row shortRow = new SinkCountTableSnapshot.Row(List.of("only one"));

        assertThatThrownBy(() -> new SinkCountTableSnapshot(List.of("one", "two"), List.of(shortRow)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Sink count row width does not match its columns");
    }

    private static SinkCountTableSnapshot.Row rowNamed(SinkCountTableSnapshot snapshot, String label) {
        return snapshot.rows().stream()
                .filter(row -> label.equals(row.values().getFirst()))
                .findFirst()
                .orElseThrow();
    }
}
