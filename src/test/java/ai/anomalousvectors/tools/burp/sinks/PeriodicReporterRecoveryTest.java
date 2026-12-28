package ai.anomalousvectors.tools.burp.sinks;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.AbstractList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import ai.anomalousvectors.tools.burp.testutils.LazySchedulers;
import ai.anomalousvectors.tools.burp.testutils.Reflect;
import ai.anomalousvectors.tools.burp.utils.ExportStats;
import ai.anomalousvectors.tools.burp.utils.FileExportStats;
import ai.anomalousvectors.tools.burp.utils.Logger;
import ai.anomalousvectors.tools.burp.utils.MontoyaApiProvider;
import ai.anomalousvectors.tools.burp.utils.SystemMetrics;
import ai.anomalousvectors.tools.burp.utils.concurrent.ExportRunContext;
import ai.anomalousvectors.tools.burp.utils.concurrent.LazyScheduler;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator.Lane;
import ai.anomalousvectors.tools.burp.utils.concurrent.StartupSnapshotCoordinator.Status;
import ai.anomalousvectors.tools.burp.utils.config.ConfigKeys;
import ai.anomalousvectors.tools.burp.utils.config.ConfigState;
import ai.anomalousvectors.tools.burp.utils.config.RuntimeConfig;
import ai.anomalousvectors.tools.burp.utils.search.SearchClientWrapper;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.burpsuite.BurpSuite;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueDefinition;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import burp.api.montoya.sitemap.SiteMap;

/** Exercises failure and recovery on each reporter's owned scheduler without remote traffic. */
@Timeout(20)
class PeriodicReporterRecoveryTest {
    private static final String FAILURE = "Transient fixture failure password=private-marker\nforged-line";
    private final ConfigState.State previousState = RuntimeConfig.getState();
    private final MontoyaApi previousApi = MontoyaApiProvider.get();

    @TempDir
    Path directory;

    @AfterEach
    void cleanup() {
        ExportReporterLifecycle.resetForTests();
        MontoyaApiProvider.set(previousApi);
        RuntimeConfig.updateState(previousState);
    }

    @Test
    void mixedSelectionsExportOnlyTheRequestedPhasesAndRestartWithFreshKeys() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var old = issue("old");
        var added = issue("added");
        var stopped = issue("while-stopped");
        var later = issue("later");
        when(map.issues()).thenReturn(List.of(old));
        var request = exchange();
        when(map.requestResponses()).thenReturn(List.of(request));
        var timing = new ConfigState.SnapshotOptions(List.of("existing"), List.of("new"));
        configure(api, timing);
        captureBoth();
        assertThat(Files.readString(output("sitemap"))).contains("example.invalid/recovered");
        assertThat(output("findings")).doesNotExist();
        assertThat(ExportStats.getSuccessCount("findings")).isZero();
        assertThat(LazySchedulers.peek(SitemapIndexReporter.class, "SCHEDULER")).isNull();
        assertThat(LazySchedulers.peek(FindingsIndexReporter.class, "SCHEDULER")).isNotNull();
        when(map.issues()).thenReturn(List.of(old, added));
        FindingsIndexReporter.pushNewIssuesOnly();
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(Files.readString(output("findings"))).containsOnlyOnce("\"added\"").doesNotContain("\"old\"");

        when(map.issues()).thenReturn(List.of(old, added, stopped));
        configure(api, new ConfigState.SnapshotOptions(List.of(), List.of("new")));
        captureBoth();
        when(map.issues()).thenReturn(List.of(old, added, stopped, later));
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(Files.readString(output("findings"))).contains("\"later\"").doesNotContain("while-stopped");
    }

    @Test
    void newOnlyComparesEligibleDetailsAcrossScopeChangesWithoutReadingKnownEvidence() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var retained = issue("retained");
        var excluded = issue("excluded");
        var added = issue("added");
        when(excluded.severity()).thenReturn(AuditIssueSeverity.FALSE_POSITIVE);
        String large = "界".repeat(128 * 1024);
        when(retained.detail()).thenReturn(large);
        when(retained.definition()).thenAnswer(call -> {
            assertThat(ExportStats.getSnapshotBuildAheadReservedBytes())
                    .isGreaterThanOrEqualTo(large.getBytes(StandardCharsets.UTF_8).length);
            return null;
        });
        when(map.issues()).thenReturn(List.of(retained, excluded))
                .thenReturn(List.of(retained, excluded, added, added));
        configure(api, new ConfigState.SnapshotOptions(List.of(), List.of("new")));
        var all = RuntimeConfig.getState();
        RuntimeConfig.updateState(new ConfigState.State(all.dataSources(), ConfigKeys.SCOPE_CUSTOM, List.of(),
                all.sinks(), all.settingsSub(), all.trafficToolTypes(), all.snapshotOptions(), null));
        captureBoth();
        FindingsIndexReporter.pushNewIssuesOnly();
        verify(added, never()).detail();
        RuntimeConfig.updateState(all);
        FindingsIndexReporter.pushNewIssuesOnly();
        FindingsIndexReporter.pushNewIssuesOnly();
        verify(excluded, never()).detail();
        verify(retained, times(3)).definition();
        verify(retained, never()).requestResponses();
        verify(retained, never()).remediation();
        verify(retained, never()).collaboratorInteractions();
        verify(added, times(2)).requestResponses();
        assertThat(Files.readAllLines(output("findings"))).hasSize(2).last().asString().contains("\"added\"");
        assertThat(ExportStats.getSnapshotBuildAheadReservedBytes()).isZero();
    }

    @Test
    void startupAndPeriodicComparisonsRetryTransientIdentityFailuresWithoutDuplicates() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var issue = issue("stable");
        var def = mock(AuditIssueDefinition.class);
        when(def.typeIndex()).thenReturn(7);
        when(issue.definition()).thenThrow(new IllegalStateException(FAILURE)).thenReturn(def);
        when(issue.detail()).thenReturn("original");
        when(map.issues()).thenReturn(List.of(issue));
        configure(api);
        captureBoth();
        assertThat(Files.readString(output("findings"))).contains("\"type_id\":7", "\"description\":\"original\"");
        verify(issue, times(2)).definition();
        verify(issue).name();
        verify(issue).baseUrl();

        when(def.typeIndex()).thenThrow(new IllegalStateException(FAILURE)).thenReturn(7);
        // The estimator reads the detail separately before admission.
        when(issue.detail()).thenReturn("original").thenThrow(new IllegalStateException(FAILURE)).thenReturn("original");
        FindingsIndexReporter.pushNewIssuesOnly();
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(FileExportStats.getWrittenCount("findings")).isOne();

        when(issue.detail()).thenReturn("edited", "edited", "next");
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(Files.readAllLines(output("findings")).get(3)).contains("\"description\":\"edited\"");
        FindingsIndexReporter.pushNewIssuesOnly();
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(Files.readAllLines(output("findings"))).hasSize(6).last().asString()
                .contains("\"description\":\"next\"");
        assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void persistentIdentityFailuresPreserveRowsBesideRealZeroOrBlankAndWarnOnce(boolean missingType)
            throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var sibling = issue("same");
        var target = issue("same");
        var unavailable = new AtomicBoolean(true);
        var zero = mock(AuditIssueDefinition.class);
        var seven = mock(AuditIssueDefinition.class);
        when(seven.typeIndex()).thenReturn(7);
        when(sibling.definition()).thenReturn(missingType ? zero : seven);
        when(sibling.detail()).thenReturn(missingType ? "original" : "");
        when(sibling.remediation()).thenReturn("sibling");
        when(target.remediation()).thenReturn("target-fix");
        when(target.definition()).thenAnswer(call -> {
            if (missingType && unavailable.get()) throw new IllegalStateException(FAILURE);
            return seven;
        });
        when(target.detail()).thenAnswer(call -> {
            if (!missingType && unavailable.get()) throw new IllegalStateException(FAILURE);
            return "original";
        });
        when(map.issues()).thenReturn(List.of(sibling)).thenReturn(List.of(sibling, target, target));
        configure(api);
        captureBoth();
        List<String> warnings = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if (level.equals("WARN") && message.startsWith("[Findings]")) warnings.add(message);
        };
        Logger.registerListener(listener);
        try {
            FindingsIndexReporter.pushNewIssuesOnly();
            FindingsIndexReporter.pushNewIssuesOnly();
            var rows = Files.readAllLines(output("findings"));
            assertThat(rows).hasSize(4);
            assertThat(rows.get(1)).contains("sibling");
            assertThat(rows.get(3)).contains("target-fix", missingType ? "\"type_id\":0" : "\"description\":\"\"");
            unavailable.set(false);
            FindingsIndexReporter.pushNewIssuesOnly();
            FindingsIndexReporter.pushNewIssuesOnly();
            var recovered = Files.readAllLines(output("findings"));
            assertThat(recovered).hasSize(6);
            assertThat(recovered.get(5)).contains("target-fix", "\"type_id\":7", "\"description\":\"original\"");
            javax.swing.SwingUtilities.invokeAndWait(() -> { });
            assertThat(warnings).singleElement().asString().contains("corrected copy").doesNotContain("private-marker");
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
        } finally {
            Logger.unregisterListener(listener);
        }
    }

    @Test
    void existingOnlyKeepsPartialFindingAndEnablingNewAllowsOneCorrection() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var issue = issue("retained");
        var def = mock(AuditIssueDefinition.class);
        when(def.typeIndex()).thenThrow(new IllegalStateException(FAILURE))
                .thenThrow(new IllegalStateException(FAILURE)).thenReturn(7);
        when(def.background()).thenThrow(new IllegalStateException(FAILURE));
        when(def.remediation()).thenReturn("available");
        when(issue.definition()).thenReturn(def);
        when(map.issues()).thenReturn(List.of(issue));
        configure(api, new ConfigState.SnapshotOptions(List.of(), List.of("existing")));
        captureBoth();
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(Files.readString(output("findings"))).contains("\"type_id\":0", "available");
        var state = RuntimeConfig.getState();
        RuntimeConfig.updateState(new ConfigState.State(state.dataSources(), state.scopeType(), state.customEntries(),
                state.sinks(), state.settingsSub(), state.trafficToolTypes(), ConfigState.DEFAULT_SNAPSHOT_OPTIONS, null));
        FindingsIndexReporter.refreshScheduleForCurrentState();
        FindingsIndexReporter.pushNewIssuesOnly();
        FindingsIndexReporter.pushNewIssuesOnly();
        var rows = Files.readAllLines(output("findings"));
        assertThat(rows).hasSize(4);
        assertThat(rows.get(3)).contains("\"type_id\":7", "available");
    }

    @Test
    void retiredRunDoesNotRetryFailedDefinitionOrClaimTheReplacementFinding() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var issue = issue("replacement");
        var def = mock(AuditIssueDefinition.class);
        when(def.typeIndex()).thenReturn(7);
        when(issue.definition()).thenAnswer(call -> {
            RuntimeConfig.setExportRunning(false);
            RuntimeConfig.setExportRunning(true);
            throw new IllegalStateException(FAILURE);
        }).thenReturn(def);
        when(map.issues()).thenReturn(List.of(issue));
        configure(api);
        FindingsIndexReporter.pushNewIssuesOnly();
        verify(issue).definition();
        assertThat(output("findings")).doesNotExist();
        assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
        FindingsIndexReporter.pushNewIssuesOnly();
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(Files.readString(output("findings"))).containsOnlyOnce("\"replacement\"").contains("\"type_id\":7");
    }

    @Test
    void newOnlyNeverExportsAnIncompleteComparisonOfABaselineIssue() {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var issue = issue("baseline");
        var def = mock(AuditIssueDefinition.class);
        when(def.typeIndex()).thenReturn(7);
        when(issue.definition()).thenThrow(new IllegalStateException(FAILURE)).thenReturn(def);
        when(map.issues()).thenReturn(List.of(issue));
        configure(api, new ConfigState.SnapshotOptions(List.of(), List.of("new")));
        captureBoth();
        assertThat(StartupSnapshotCoordinator.startupStatus()).containsEntry(Lane.FINDINGS, Status.FINISHED);
        when(issue.definition()).thenThrow(new IllegalStateException(FAILURE))
                .thenThrow(new IllegalStateException(FAILURE)).thenReturn(def);
        FindingsIndexReporter.pushNewIssuesOnly();
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(output("findings")).doesNotExist();
        assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
    }

    @Test
    void findingsDeliverHealthyRowsBeforeTheyDisappearAndRetryOnlyTheFailedRow() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var first = issue("first-pending");
        var last = issue("last-recovered");
        var recovered = last.httpService();
        when(last.httpService()).thenThrow(new IllegalStateException(FAILURE)).thenReturn(recovered);
        var after = issue("after-failure");
        var rows = List.of(first, first, last, after);
        when(map.issues()).thenReturn(List.of()).thenReturn(rows).thenReturn(List.of(last)).thenReturn(rows);
        configure(api, new ConfigState.SnapshotOptions(List.of(), List.of("new")));
        captureBoth();

        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(FileExportStats.getWrittenCount("findings")).isEqualTo(2);
        assertThat(Files.readString(output("findings")))
                .contains("first-pending", "after-failure").doesNotContain("last-recovered");
        assertThat(ExportStats.getSnapshotBuildAheadReservedBytes()).isZero();
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(FileExportStats.getWrittenCount("findings")).isEqualTo(3);
        FindingsIndexReporter.pushNewIssuesOnly();
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(FileExportStats.getWrittenCount("findings")).isEqualTo(3);
        assertThat(Files.readString(output("findings")))
                .containsOnlyOnce("\"first-pending\"").containsOnlyOnce("\"last-recovered\"");
        assertThat(ExportStats.getSnapshotBuildAheadReservedBytes()).isZero();
    }

    @Test
    void sitemapRecoversOnlyUnsentItemsAfterRepeatedFingerprintFailures() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var initial = exchange("initial");
        var first = exchange("pending");
        var last = exchange("last");
        var request = last.request();
        var wire = request.toByteArray();
        when(request.toByteArray()).thenThrow(new IllegalStateException(FAILURE))
                .thenThrow(new IllegalStateException(FAILURE)).thenReturn(wire);
        var after = exchange("after");
        when(map.requestResponses()).thenReturn(List.of(initial)).thenReturn(List.of(initial, first, first, last, after));
        configure(api, new ConfigState.SnapshotOptions(List.of("existing", "new"), List.of()));
        captureBoth();

        for (int i = 0; i < 2; i++) {
            SitemapIndexReporter.pushNewItemsOnly();
            assertThat(FileExportStats.getWrittenCount("sitemap")).isEqualTo(3);
            assertThat(ExportStats.getSnapshotBuildAheadReservedBytes()).isZero();
        }
        SitemapIndexReporter.pushNewItemsOnly();
        SitemapIndexReporter.pushNewItemsOnly();
        assertThat(FileExportStats.getWrittenCount("sitemap")).isEqualTo(4);
        var lines = Files.readAllLines(output("sitemap"));
        assertThat(lines).hasSize(8);
        assertThat(lines.get(1)).contains("example.invalid/initial");
        assertThat(lines.get(3)).contains("example.invalid/pending");
        assertThat(lines.get(5)).contains("example.invalid/after");
        assertThat(lines.get(7)).contains("example.invalid/last");
        assertThat(ExportStats.getSnapshotBuildAheadReservedBytes()).isZero();
    }

    @Test
    void startupPreparationFailuresStayEligibleWithoutReplayingSuccessfulSiblings() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var brokenIssue = issue("failed-issue");
        var brokenItem = exchange("failed-item");
        var service = service();
        when(brokenIssue.httpService()).thenThrow(new IllegalStateException(FAILURE)).thenReturn(service);
        when(brokenItem.httpService()).thenThrow(new IllegalStateException(FAILURE)).thenReturn(service);
        var goodIssue = issue("good-issue");
        var goodItem = exchange("good-item");
        when(map.issues()).thenReturn(List.of(goodIssue, brokenIssue));
        when(map.requestResponses()).thenReturn(List.of(goodItem, brokenItem));
        configure(api);
        captureBoth();

        assertThat(Files.readString(output("findings"))).contains("good-issue").doesNotContain("failed-issue");
        assertThat(Files.readString(output("sitemap"))).contains("/good-item").doesNotContain("/failed-item");
        for (int pass = 0; pass < 2; pass++) {
            FindingsIndexReporter.pushNewIssuesOnly();
            SitemapIndexReporter.pushNewItemsOnly();
            assertThat(FileExportStats.getWrittenCount("findings")).isEqualTo(2);
            assertThat(FileExportStats.getWrittenCount("sitemap")).isEqualTo(2);
            assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
        }
        assertThat(Files.readString(output("findings"))).containsOnlyOnce("\"failed-issue\"");
        assertThat(Files.readAllLines(output("sitemap")).get(3)).contains("example.invalid/failed-item");
        assertThat(FileExportStats.getTotalFailureCount()).isZero();
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void periodicSelectionAndPreparationFailuresShareOneSafeWarningPerPass(boolean findings) throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        if (findings) {
            var selection = issue("selection");
            var preparation = issue("preparation");
            var healthy = issue("healthy");
            when(selection.severity()).thenThrow(new IllegalStateException(FAILURE));
            when(preparation.httpService()).thenThrow(new IllegalStateException("second failure"));
            when(map.issues()).thenReturn(List.of(selection, preparation, healthy));
        } else {
            var selection = exchange("selection");
            var preparation = exchange("preparation");
            var healthy = exchange("healthy");
            when(selection.request()).thenThrow(new IllegalStateException(FAILURE));
            when(preparation.httpService()).thenThrow(new IllegalStateException("second failure"));
            when(map.requestResponses()).thenReturn(List.of(selection, preparation, healthy));
        }
        configure(api);
        List<String> events = runTwoPasses(findings ? FindingsIndexReporter.class : SitemapIndexReporter.class,
                findings ? FindingsIndexReporter::pushNewIssuesOnly : SitemapIndexReporter::pushNewItemsOnly,
                findings ? FindingsIndexReporter::stop : SitemapIndexReporter::stop);
        String source = findings ? "Findings" : "Sitemap";
        String prefix = "[PeriodicExport] " + source + ": ";
        assertSafeFailure(events, prefix + "skipped 2 row(s)");
        assertThat(events).filteredOn(line -> line.startsWith("WARN:" + prefix)).hasSize(2);
        assertThat(events).noneMatch(line -> line.contains("second failure") || line.contains(prefix + "no new"));
        assertThat(events).filteredOn(line -> line.contains(prefix + "1 new")).hasSize(1);
        assertThat(Files.readAllLines(output(findings ? "findings" : "sitemap"))).hasSize(2)
                .anyMatch(line -> line.contains("healthy"));
        assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
    }

    @Test
    void failedIterationStillDiscardsPendingWorkWithoutRememberingItsKey() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        var first = issue("pending");
        when(api.siteMap()).thenReturn(map);
        List<AuditIssue> interrupted = new AbstractList<>() {
            @Override public AuditIssue get(int index) {
                if (index == 0) return first;
                throw new IllegalStateException(FAILURE);
            }
            @Override public int size() { return 2; }
        };
        when(map.issues()).thenReturn(interrupted).thenReturn(List.of(first));
        configure(api);
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(output("findings")).doesNotExist();
        assertThat(ExportStats.getSnapshotBuildAheadReservedPermits()).isZero();
        FindingsIndexReporter.pushNewIssuesOnly();
        FindingsIndexReporter.pushNewIssuesOnly();
        assertThat(Files.readString(output("findings"))).containsOnlyOnce("\"pending\"");
    }

    @Test
    void emptyAndMultiSliceBaselinesFinishWithoutRecordingDelivery() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var repeated = issue("repeated");
        var last = issue("last");
        var issues = new java.util.ArrayList<>(java.util.Collections.nCopies(301, repeated));
        issues.add(last);
        when(map.issues()).thenReturn(issues).thenReturn(List.of(last));
        var added = exchange("added");
        when(map.requestResponses()).thenReturn(List.of()).thenReturn(List.of(added));
        configure(api, new ConfigState.SnapshotOptions(List.of("new"), List.of("new")));
        List<String> progress = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> {
            if (message.startsWith("[StartupExport] Findings:")) progress.add(message);
        };
        Logger.registerListener(listener);
        try {
            captureBoth();
            javax.swing.SwingUtilities.invokeAndWait(() -> { });
            assertThat(progress).filteredOn(line -> line.contains("slice lane="))
                    .hasSize(2).satisfiesExactly(
                            first -> assertThat(first).contains("range=0-49"),
                            lastSlice -> assertThat(lastSlice).contains("range=300-301", "reason=complete"));
            assertThat(progress).anyMatch(line -> line.contains("baseline complete; checked=302"));
        } finally {
            Logger.unregisterListener(listener);
        }
        assertThat(StartupSnapshotCoordinator.startupStatus())
                .containsEntry(Lane.FINDINGS, Status.FINISHED).containsEntry(Lane.SITEMAP, Status.FINISHED);
        assertThat(ExportStats.getSnapshotLastRun(ExportStats.SNAPSHOT_FINDINGS)).isNull();
        assertThat(ExportStats.getSnapshotLastRun(ExportStats.SNAPSHOT_SITEMAP)).isNull();
        assertThat(ExportStats.getSnapshotBuildAheadReservedBytes()).isZero();
        FindingsIndexReporter.pushNewIssuesOnly();
        SitemapIndexReporter.pushNewItemsOnly();
        assertThat(output("findings")).doesNotExist();
        assertThat(Files.readString(output("sitemap"))).contains("example.invalid/added");
    }

    @Test
    void failedBaselineDoesNotPublishPartialKeysOrStartPolling() {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var broken = issue("broken");
        when(broken.detail()).thenThrow(new IllegalStateException(FAILURE));
        var initial = List.of(issue("first"), broken);
        when(map.issues()).thenReturn(initial);
        when(map.requestResponses()).thenReturn(failingList());
        configure(api, new ConfigState.SnapshotOptions(List.of("new"), List.of("new")));
        captureBoth();
        assertThat(StartupSnapshotCoordinator.startupStatus())
                .containsEntry(Lane.FINDINGS, Status.FAILED).containsEntry(Lane.SITEMAP, Status.FAILED);
        assertThat(LazySchedulers.peek(FindingsIndexReporter.class, "SCHEDULER")).isNull();
        assertThat(LazySchedulers.peek(SitemapIndexReporter.class, "SCHEDULER")).isNull();
        FindingsIndexReporter.pushNewIssuesOnly();
        SitemapIndexReporter.pushNewItemsOnly();
        assertThat(output("findings")).doesNotExist();
        assertThat(output("sitemap")).doesNotExist();
    }

    @Test
    void newOnlyRetriesListCopyAndCapturesAdditionsAfterTheListWasRead() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var retained = new java.util.ArrayList<HttpRequestResponse>();
        var first = exchange("first");
        var next = exchange("next");
        retained.add(first);
        when(first.annotations()).thenAnswer(call -> {
            if (retained.size() == 1) retained.add(next);
            return null;
        });
        when(map.requestResponses()).thenReturn(failingList()).thenReturn(retained);
        configure(api, new ConfigState.SnapshotOptions(List.of("new"), List.of()));
        captureBoth();
        assertThat(output("sitemap")).doesNotExist();
        assertThat(StartupSnapshotCoordinator.startupStatus()).containsEntry(Lane.SITEMAP, Status.FINISHED);
        SitemapIndexReporter.pushNewItemsOnly();
        assertThat(Files.readString(output("sitemap"))).contains("example.invalid/next")
                .doesNotContain("example.invalid/first");
    }

    @Test
    void enablingNewDuringExportBaselinesTheDisabledSourceAndHonorsScope() throws Exception {
        var api = mock(MontoyaApi.class);
        var map = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(map);
        var first = exchange("first");
        var second = exchange("second");
        var outside = exchange("outside");
        when(outside.request().url()).thenReturn("https://excluded.invalid/outside");
        when(map.requestResponses()).thenReturn(List.of(first)).thenReturn(List.of(first, second, outside));
        configure(api, new ConfigState.SnapshotOptions(List.of(), List.of()));
        captureBoth();
        var state = RuntimeConfig.getState();
        RuntimeConfig.updateState(new ConfigState.State(List.of("sitemap"), "custom",
                List.of(new ConfigState.ScopeEntry("example.invalid", ConfigState.Kind.STRING)),
                state.sinks(), state.settingsSub(), state.trafficToolTypes(),
                new ConfigState.SnapshotOptions(List.of("new"), List.of()), null));
        SitemapIndexReporter.refreshScheduleForCurrentState();
        assertThat(StartupSnapshotCoordinator.awaitIdle(RuntimeConfig.currentExportRunToken(), 5000)).isTrue();
        SitemapIndexReporter.pushNewItemsOnly();
        assertThat(Files.readString(output("sitemap"))).contains("example.invalid/second")
                .doesNotContain("example.invalid/first", "example.invalid/outside");
        RuntimeConfig.updateState(state);
        SitemapIndexReporter.refreshScheduleForCurrentState();
        SitemapIndexReporter.pushNewItemsOnly();
        org.mockito.Mockito.verify(map, org.mockito.Mockito.times(2)).requestResponses();
    }

    private static AuditIssue issue(String name) {
        var issue = mock(AuditIssue.class);
        var service = service();
        when(issue.name()).thenReturn(name);
        when(issue.severity()).thenReturn(AuditIssueSeverity.LOW);
        when(issue.baseUrl()).thenReturn("https://example.invalid/");
        when(issue.confidence()).thenReturn(AuditIssueConfidence.CERTAIN);
        when(issue.httpService()).thenReturn(service);
        return issue;
    }

    private static void captureBoth() {
        FindingsIndexReporter.pushSnapshotNow();
        FindingsIndexReporter.start();
        SitemapIndexReporter.pushSnapshotNow();
        SitemapIndexReporter.start();
        assertThat(StartupSnapshotCoordinator.awaitIdle(RuntimeConfig.currentExportRunToken(), 5000)).isTrue();
    }

    @Test
    void settingsFallbackDoesNotPreventNextScheduledChangedSnapshot() throws Exception {
        MontoyaApi api = mock(MontoyaApi.class);
        BurpSuite suite = mock(BurpSuite.class);
        when(api.burpSuite()).thenReturn(suite);
        when(suite.exportProjectOptionsAsJson()).thenThrow(new IllegalStateException(FAILURE))
                .thenReturn("{\"marker\":\"recovered-settings\"}");
        when(suite.exportUserOptionsAsJson()).thenReturn("{}");
        configure(api);
        List<String> events = runTwoPasses(SettingsIndexReporter.class,
                SettingsIndexReporter::pushSnapshotIfChanged, SettingsIndexReporter::stop);
        assertThat(Files.readString(output("settings"))).contains("recovered-settings");
        assertSafeFailure(events, "project options export unavailable");
        assertThat(events).anyMatch(line -> line.contains("Settings: pushed to Files"));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void failedSourceIterationDoesNotPreventNextScheduledSnapshot(boolean findings) throws Exception {
        MontoyaApi api = mock(MontoyaApi.class);
        SiteMap siteMap = mock(SiteMap.class);
        when(api.siteMap()).thenReturn(siteMap);
        if (findings) {
            AuditIssue issue = mock(AuditIssue.class);
            HttpService service = service();
            when(issue.name()).thenReturn("recovered-finding");
            when(issue.baseUrl()).thenReturn("https://example.invalid/recovered");
            when(issue.severity()).thenReturn(AuditIssueSeverity.HIGH);
            when(issue.confidence()).thenReturn(AuditIssueConfidence.CERTAIN);
            when(issue.httpService()).thenReturn(service);
            when(siteMap.issues()).thenReturn(failingList()).thenReturn(List.of(issue));
        } else {
            HttpRequestResponse exchange = exchange();
            when(siteMap.requestResponses()).thenReturn(failingList()).thenReturn(List.of(exchange));
        }
        configure(api);
        Class<?> owner = findings ? FindingsIndexReporter.class : SitemapIndexReporter.class;
        List<String> events = runTwoPasses(owner,
                findings ? FindingsIndexReporter::pushNewIssuesOnly : SitemapIndexReporter::pushNewItemsOnly,
                findings ? FindingsIndexReporter::stop : SitemapIndexReporter::stop);
        assertThat(Files.readString(output(findings ? "findings" : "sitemap")))
                .contains(findings ? "recovered-finding" : "https://example.invalid/recovered");
        assertSafeFailure(events, findings ? "Findings: push failed" : "Sitemap: push failed");
        assertThat(events).anyMatch(line -> line.contains(findings ? "Findings: 1 new issue" : "Sitemap: 1 new item"));
    }

    @Test
    void failedStatsCollectionDoesNotPreventNextScheduledSnapshot() throws Exception {
        configure(mock(MontoyaApi.class));
        AtomicInteger calls = new AtomicInteger();
        List<String> events = runTwoPasses(ExporterIndexStatsReporter.class, () -> {
            if (calls.getAndIncrement() == 0) {
                try (var metrics = mockStatic(SystemMetrics.class)) {
                    metrics.when(SystemMetrics::snapshot).thenThrow(new IllegalStateException(FAILURE));
                    Reflect.callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
                }
            } else {
                Reflect.callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
            }
        }, ExporterIndexStatsReporter::stop);
        assertThat(Files.readString(output("exporter"))).contains("stats_snapshot");
        assertSafeFailure(events, "Exporter stats: push failed");
    }

    @Test
    void repeatedSitemapAccessFailuresLogOnceAndPollingRecovers() throws Exception {
        MontoyaApi api = mock(MontoyaApi.class);
        SiteMap siteMap = mock(SiteMap.class);
        HttpRequestResponse exchange = exchange();
        when(api.siteMap()).thenReturn(siteMap);
        when(siteMap.requestResponses()).thenThrow(new IllegalStateException(FAILURE))
                .thenThrow(new IllegalStateException(FAILURE)).thenReturn(List.of(exchange));
        configure(api);
        List<String> events = runPasses(SitemapIndexReporter.class,
                SitemapIndexReporter::pushNewItemsOnly, SitemapIndexReporter::stop, 3);
        assertThat(Files.readString(output("sitemap"))).contains("https://example.invalid/recovered");
        assertSafeFailure(events, "siteMap().requestResponses() unavailable");
        assertThat(events.stream().filter(line -> line.startsWith("WARN:[Sitemap]"))).hasSize(1);
    }

    @Test
    void oldSitemapReadCannotPublishOrConsumeNewRunNotice() throws Exception {
        MontoyaApi oldApi = mock(MontoyaApi.class);
        SiteMap oldSiteMap = mock(SiteMap.class);
        when(oldApi.siteMap()).thenReturn(oldSiteMap);
        CountDownLatch reading = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        when(oldSiteMap.requestResponses()).thenAnswer(invocation -> {
            reading.countDown();
            if (!release.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("Fixture read timeout");
            throw new IllegalStateException("old-source-failure");
        });
        MontoyaApi currentApi = mock(MontoyaApi.class);
        SiteMap currentSiteMap = mock(SiteMap.class);
        when(currentApi.siteMap()).thenReturn(currentSiteMap);
        when(currentSiteMap.requestResponses()).thenThrow(new IllegalStateException("current-source-failure"));
        configure(oldApi);
        var oldToken = RuntimeConfig.currentExportRunToken();
        List<String> events = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> events.add(level + ":" + message);
        Logger.registerListener(listener);
        try (var worker = Executors.newSingleThreadExecutor()) {
            var old = worker.submit(() -> ExportRunContext.call(oldToken,
                    () -> Reflect.callStatic(SitemapIndexReporter.class, "safeSiteMapItems", oldApi)));
            try {
                assertThat(reading.await(5, TimeUnit.SECONDS)).isTrue();
                RuntimeConfig.setExportRunning(false);
                SitemapIndexReporter.stop();
                RuntimeConfig.setExportRunning(true);
                Reflect.callStatic(SitemapIndexReporter.class, "safeSiteMapItems", currentApi);
                release.countDown();
                old.get(5, TimeUnit.SECONDS);
                Reflect.callStatic(SitemapIndexReporter.class, "safeSiteMapItems", currentApi);
                javax.swing.SwingUtilities.invokeAndWait(() -> { });
                assertThat(events).noneMatch(line -> line.contains("old-source-failure"));
                assertThat(events.stream().filter(line -> line.contains("current-source-failure"))).hasSize(1);
                RuntimeConfig.setExportRunning(false);
                SitemapIndexReporter.stop();
                RuntimeConfig.setExportRunning(true);
                Reflect.callStatic(SitemapIndexReporter.class, "safeSiteMapItems", currentApi);
                javax.swing.SwingUtilities.invokeAndWait(() -> { });
                assertThat(events.stream().filter(line -> line.contains("current-source-failure"))).hasSize(2);
            } finally {
                release.countDown();
            }
        } finally {
            Logger.unregisterListener(listener);
        }
    }

    @Test
    void statsCollectionFailuresCoalesceAndSuccessReopensTheNotice() throws Exception {
        configure(mock(MontoyaApi.class));
        AtomicInteger calls = new AtomicInteger();
        List<String> events = runPasses(ExporterIndexStatsReporter.class, () -> {
            int pass = calls.getAndIncrement();
            if (pass == 2) {
                Reflect.callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
            } else {
                try (var metrics = mockStatic(SystemMetrics.class)) {
                    metrics.when(SystemMetrics::snapshot).thenThrow(new IllegalStateException(FAILURE));
                    Reflect.callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
                }
            }
        }, ExporterIndexStatsReporter::stop, 4);
        assertThat(Files.readString(output("exporter"))).contains("stats_snapshot");
        assertSafeFailure(events, "Exporter stats: push failed");
        assertThat(events.stream().filter(line -> line.contains("Exporter stats: push failed"))).hasSize(2);
    }

    @Test
    void ordinaryFileDeliveryFailureDoesNotAddDuplicateStatsWarning() throws Exception {
        configure(mock(MontoyaApi.class));
        List<String> events = runTwoPasses(ExporterIndexStatsReporter.class, () -> {
            // The file owner reports this false outcome; the stats owner must not repeat it.
            try (var client = mockStatic(SearchClientWrapper.class)) {
                client.when(() -> SearchClientWrapper.pushDocument(
                        org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.eq("exporter"), org.mockito.ArgumentMatchers.anyMap()))
                        .thenReturn(false);
                Reflect.callStatic(ExporterIndexStatsReporter.class, "pushPeriodicSnapshot");
                client.verify(() -> SearchClientWrapper.pushDocument(
                        org.mockito.ArgumentMatchers.anyString(), org.mockito.ArgumentMatchers.anyString(),
                        org.mockito.ArgumentMatchers.eq("exporter"), org.mockito.ArgumentMatchers.anyMap()));
            }
        }, ExporterIndexStatsReporter::stop);
        assertThat(events).noneMatch(line -> line.contains("Exporter stats: push failed"));
    }

    /** Uses the production holder and recurring run fence; only the test interval is shortened. */
    private static List<String> runTwoPasses(Class<?> owner, Runnable action, Runnable stop) throws Exception {
        return runPasses(owner, action, stop, 2);
    }

    private static List<String> runPasses(Class<?> owner, Runnable action, Runnable stop, int count) throws Exception {
        LazyScheduler scheduler = Reflect.getStatic(owner, "SCHEDULER", LazyScheduler.class);
        AtomicInteger passes = new AtomicInteger();
        CountDownLatch completed = new CountDownLatch(count);
        List<String> events = new CopyOnWriteArrayList<>();
        Logger.LogListener listener = (level, message) -> events.add(level + ":" + message);
        Logger.registerListener(listener);
        try {
            assertThat(scheduler.startRecurringForRun(RuntimeConfig.currentExportRunToken(), () -> {
                if (passes.getAndIncrement() >= count) return;
                try {
                    action.run();
                } finally {
                    completed.countDown();
                }
            }, 0, 10, TimeUnit.MILLISECONDS)).isTrue();
            assertThat(completed.await(8, TimeUnit.SECONDS)).isTrue();
            assertThat(scheduler.peek()).isNotNull();
            assertThat(scheduler.peek().isShutdown()).isFalse();
        } finally {
            stop.run();
            javax.swing.SwingUtilities.invokeAndWait(() -> { });
            Logger.unregisterListener(listener);
        }
        assertThat(LazySchedulers.peek(owner, "SCHEDULER")).isNull();
        return events;
    }

    private void configure(MontoyaApi api) {
        configure(api, ConfigState.DEFAULT_SNAPSHOT_OPTIONS);
    }

    private void configure(MontoyaApi api, ConfigState.SnapshotOptions options) {
        ExportReporterLifecycle.resetForTests();
        MontoyaApiProvider.set(api);
        RuntimeConfig.updateState(new ConfigState.State(
                List.of(ConfigKeys.SRC_SETTINGS, ConfigKeys.SRC_SITEMAP, ConfigKeys.SRC_FINDINGS, ConfigKeys.SRC_EXPORTER),
                ConfigKeys.SCOPE_ALL, List.of(),
                new ConfigState.Sinks(true, directory.toString(), false, true, false, "", "", "", false),
                ConfigState.DEFAULT_SETTINGS_SUB, ConfigState.DEFAULT_TRAFFIC_TOOL_TYPES,
                options, ConfigState.DEFAULT_EXPORTER_SUB_OPTIONS,
                ConfigState.DEFAULT_EXPORTER_STATS_INTERVAL_SECONDS, null));
        RuntimeConfig.setExportRunning(true);
        RuntimeConfig.setExportStarting(false);
    }

    private Path output(String index) {
        return directory.resolve("tool-burp-" + index + ".ndjson");
    }

    private static void assertSafeFailure(List<String> events, String context) {
        assertThat(events).anyMatch(line -> line.contains(context) && line.contains("Transient fixture failure"));
        assertThat(events).noneMatch(line -> line.contains("private-marker") || line.contains("\nforged-line"));
    }

    private static <T> List<T> failingList() {
        return new AbstractList<>() {
            @Override public T get(int index) { throw new IllegalStateException(FAILURE); }
            @Override public int size() { return 1; }
        };
    }

    private static HttpService service() {
        HttpService service = mock(HttpService.class);
        when(service.host()).thenReturn("example.invalid");
        when(service.port()).thenReturn(443);
        when(service.secure()).thenReturn(true);
        return service;
    }

    private static HttpRequestResponse exchange() {
        return exchange("recovered");
    }

    private static HttpRequestResponse exchange(String path) {
        byte[] raw = ("GET /" + path + " HTTP/1.1\r\nHost: example.invalid\r\n\r\n").getBytes(StandardCharsets.UTF_8);
        ByteArray bytes = mock(ByteArray.class);
        when(bytes.getBytes()).thenReturn(raw);
        when(bytes.length()).thenReturn(raw.length);
        HttpRequest request = mock(HttpRequest.class);
        when(request.url()).thenReturn("https://example.invalid/" + path);
        when(request.method()).thenReturn("GET");
        when(request.path()).thenReturn("/" + path);
        when(request.pathWithoutQuery()).thenReturn("/" + path);
        when(request.query()).thenReturn("");
        when(request.httpVersion()).thenReturn("HTTP/1.1");
        when(request.toByteArray()).thenReturn(bytes);
        HttpRequestResponse exchange = mock(HttpRequestResponse.class);
        HttpService service = service();
        when(exchange.request()).thenReturn(request);
        when(exchange.httpService()).thenReturn(service);
        return exchange;
    }
}
