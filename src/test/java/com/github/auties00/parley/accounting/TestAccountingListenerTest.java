package com.github.auties00.parley.accounting;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.core.LauncherConfig;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;
import org.junit.platform.launcher.listeners.SummaryGeneratingListener;
import org.junit.platform.launcher.listeners.TestExecutionSummary;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.platform.engine.discovery.DiscoverySelectors.selectClass;

/// Runs the classes of [AccountingFixtures] through a launcher of its own, with service-loaded listeners off so this
/// run leaves nothing in the build's accounting, and checks the listener's record against the fates the fixtures were
/// written with and against JUnit's `SummaryGeneratingListener`, a second count of the same run.
@DisplayName("The test accounting listener")
class TestAccountingListenerTest {
    private record Run(List<String[]> rows, TestExecutionSummary summary) {
        List<String[]> tests() {
            return rows.stream().filter(row -> !row[4].equals("container")).toList();
        }

        Map<String, Integer> outcomes() {
            var counts = new TreeMap<String, Integer>();
            for (var row : tests()) {
                counts.merge(row[5], 1, Integer::sum);
            }
            return counts;
        }
    }

    private static Run run(Path directory, Class<?>... classes) throws IOException {
        var accounting = new TestAccountingListener(directory);
        var summary = new SummaryGeneratingListener();
        var launcher = LauncherFactory.create(LauncherConfig.builder()
                .enableTestExecutionListenerAutoRegistration(false)
                .enableLauncherSessionListenerAutoRegistration(false)
                .enablePostDiscoveryFilterAutoRegistration(false)
                .build());
        var request = LauncherDiscoveryRequestBuilder.request();
        for (var type : classes) {
            request.selectors(selectClass(type));
        }
        launcher.execute(request.build(), new TestExecutionListener[]{accounting, summary});
        List<Path> files;
        try (var listing = Files.list(directory)) {
            files = listing.toList();
        }
        assertEquals(1, files.size(), "one finished session and no start marker left: " + files);
        assertTrue(files.getFirst().getFileName().toString().endsWith(".tsv"), files.toString());
        var rows = Files.readAllLines(files.getFirst()).stream().map(line -> line.split("\t", -1)).toList();
        for (var row : rows) {
            assertEquals(8, row.length, String.join("|", row));
        }
        assertEquals(accounting.lines(), Files.readAllLines(files.getFirst()));
        return new Run(rows, summary.getSummary());
    }

    @Test
    @DisplayName("records every planned test once, with the fate the fixture was written with")
    void handCounts(@TempDir Path directory) throws IOException {
        var run = run(directory, AccountingFixtures.Mixed.class, AccountingFixtures.BeforeAllFails.class,
                AccountingFixtures.BeforeAllAborts.class, AccountingFixtures.DisabledClass.class,
                AccountingFixtures.WithNested.class);
        assertEquals(18, run.tests().size());
        assertEquals(Map.of("passed", 6, "failed", 3, "aborted", 4, "skipped", 3, "blocked", 2), run.outcomes());
        assertEquals(20, run.rows().stream().map(row -> row[0]).distinct().count(), "each unique id once");
        var containers = run.rows().stream().filter(row -> row[4].equals("container"))
                .map(row -> row[2] + " " + row[5]).sorted().toList();
        assertEquals(List.of(AccountingFixtures.BeforeAllAborts.class.getName() + " aborted",
                AccountingFixtures.BeforeAllFails.class.getName() + " failed"), containers);
    }

    @Test
    @DisplayName("agrees with JUnit's own summary of the same run")
    void agreesWithSummary(@TempDir Path directory) throws IOException {
        var run = run(directory, AccountingFixtures.Mixed.class, AccountingFixtures.BeforeAllFails.class,
                AccountingFixtures.BeforeAllAborts.class, AccountingFixtures.DisabledClass.class,
                AccountingFixtures.WithNested.class);
        var summary = run.summary();
        var outcomes = run.outcomes();
        assertEquals(summary.getTestsFoundCount(), run.tests().size(), "found");
        assertEquals(summary.getTestsSucceededCount(), (long) outcomes.getOrDefault("passed", 0), "succeeded");
        assertEquals(summary.getTestsFailedCount(), (long) outcomes.getOrDefault("failed", 0), "failed");
        var neverStarted = run.tests().stream().filter(row -> row[6].equals("-1")).toList();
        var abortedUnstarted = neverStarted.stream().filter(row -> row[5].equals("aborted")).count();
        assertEquals(summary.getTestsAbortedCount(), outcomes.getOrDefault("aborted", 0) - abortedUnstarted,
                "aborted after starting");
        assertEquals(summary.getTestsSkippedCount(), (long) outcomes.getOrDefault("skipped", 0), "skipped");
        assertEquals(summary.getTestsFoundCount() - summary.getTestsStartedCount() - summary.getTestsSkippedCount(),
                outcomes.getOrDefault("blocked", 0) + abortedUnstarted, "never started and not skipped");
    }

    @Test
    @DisplayName("names the class, the reason and the kind of each test")
    void rowContents(@TempDir Path directory) throws IOException {
        var run = run(directory, AccountingFixtures.Mixed.class, AccountingFixtures.BeforeAllFails.class,
                AccountingFixtures.WithNested.class);
        var byName = new TreeMap<String, String[]>();
        for (var row : run.tests()) {
            byName.put(row[3], row);
        }
        var mixed = AccountingFixtures.Mixed.class.getName();
        var aborts = byName.get("aborts()");
        assertEquals(mixed, aborts[2]);
        assertEquals(AccountingFixtures.class.getName(), aborts[1], "the top-level class");
        assertTrue(aborts[7].contains("planned assumption"), aborts[7]);
        assertEquals("static", aborts[4]);
        var dynamic = byName.get("factory()[2]");
        assertEquals("dynamic", dynamic[4]);
        assertEquals("aborted", dynamic[5]);
        assertEquals(mixed, dynamic[2], "a dynamic test belongs to its factory's class");
        var blocked = run.tests().stream().filter(row -> row[5].equals("blocked")).toList();
        assertEquals(2, blocked.size());
        for (var row : blocked) {
            assertTrue(row[7].contains("planned container failure"), row[7]);
            assertEquals("-1", row[6], "a test that never started has no duration");
        }
        var inner = byName.get("inner()");
        assertEquals(AccountingFixtures.WithNested.Inner.class.getName(), inner[2]);
        assertEquals("passed", inner[5]);
        var failed = byName.get("fails()");
        assertTrue(failed[7].contains("planned failure"), failed[7]);
        assertTrue(Long.parseLong(failed[6]) >= 0, "a test that ran has a duration");
    }

    @Test
    @DisplayName("names a test with a URI source as surefire does, by its container's and its own display names")
    void uriSourced(@TempDir Path directory) throws IOException {
        var run = run(directory, AccountingFixtures.UriSourced.class);
        var byName = new TreeMap<String, String[]>();
        for (var row : run.tests()) {
            byName.put(row[3], row);
        }
        assertEquals(2, byName.size(), byName.keySet().toString());
        var seed = byName.get("seed one.bin");
        assertEquals("Seeds.target", seed[2], "surefire's class of a test whose source is a URI");
        assertEquals("Seeds.target", seed[1]);
        assertEquals("passed", seed[5]);
        var plain = byName.get("factory()[1][2]");
        assertEquals(AccountingFixtures.UriSourced.class.getName(), plain[2], "a test without a source of its own");
    }

    @Test
    @DisplayName("leaves a start marker behind when the session never ends")
    void unfinishedSession(@TempDir Path directory) throws IOException {
        var listener = new TestAccountingListener(directory);
        var plan = LauncherFactory.create(LauncherConfig.builder()
                        .enableTestExecutionListenerAutoRegistration(false)
                        .enableLauncherSessionListenerAutoRegistration(false)
                        .build())
                .discover(LauncherDiscoveryRequestBuilder.request()
                        .selectors(selectClass(AccountingFixtures.WithNested.class)).build());
        listener.testPlanExecutionStarted(plan);
        List<Path> files;
        try (var listing = Files.list(directory)) {
            files = listing.toList();
        }
        assertEquals(1, files.size(), files.toString());
        assertTrue(files.getFirst().getFileName().toString().endsWith(".started"), files.toString());
        assertEquals("planned\t2", Files.readString(files.getFirst()).strip());
    }
}
