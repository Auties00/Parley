package com.github.auties00.parley.harness.trace;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.opentest4j.TestAbortedException;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Stream;

/// The random traces of a subject that every build runs: `count` scenarios ([TraceSubject#randomScenario]), each from
/// its own seed mixed with the campaign seed `parley.fuzz.seed` ([FuzzInputs]), so a build replays the same scenarios
/// and a campaign explores new ones, and the count multiplied by `parley.fuzz.scale`.
///
/// For a subject that names calm operations ([TraceSubject#calmOperations()]), every [#CALM_EVERY]th scenario, the
/// first included, is calm ([Scenario#random(java.util.Random, TraceSubject, int,
/// boolean)]): a fixed share of the campaign where nothing is lost, repeated or cut, whatever the draws.
///
/// Each scenario is a test of the check `trace-<subject>`, counted by a [CaseLedger] that fails when the cases do not
/// add up. A failing scenario is shrunk ([TraceShrinker]) and written as a trace file ([TraceFiles]), whose path, with
/// the command that replays it, is printed and attached to the failure; the failure's message is the shrunk
/// failure's check and message, so a known-failure row can name it exactly.
public final class TraceCampaign {
    /// One scenario of a campaign in this many is calm.
    static final int CALM_EVERY = 4;

    private TraceCampaign() {
        throw new AssertionError("TraceCampaign cannot be instantiated");
    }

    /// {@return the tests of `count` random scenarios of a subject, and a last one that holds the account}
    ///
    /// @param subject  the subject
    /// @param baseSeed the subject's fixed seed; scenario `i` is drawn from `baseSeed + i` mixed with the campaign
    /// @param count    how many scenarios, before `parley.fuzz.scale`
    /// @param maxSteps the most steps of a scenario
    public static Stream<DynamicNode> cases(TraceSubject subject, long baseSeed, int count, int maxSteps) {
        return cases(subject, subject, baseSeed, count, maxSteps);
    }

    /// {@return the tests of `count` random scenarios of a subject ([TraceSubject#randomScenario]), each run once by
    /// `subject` and, when it fails, shrunk and replayed by `shrinking`, and a last one that holds the account}
    ///
    /// Two subjects let a campaign count what its scenarios reached on their first run alone, not on the many runs
    /// of a shrink: `shrinking` must judge by the same rules.
    ///
    /// @param subject   the subject of each scenario's first run
    /// @param shrinking the same subject, for the runs of a shrink and the replay of its result
    /// @param baseSeed  the subject's fixed seed; scenario `i` is drawn from `baseSeed + i` mixed with the campaign
    /// @param count     how many scenarios, before `parley.fuzz.scale`
    /// @param maxSteps  the most steps of a scenario
    public static Stream<DynamicNode> cases(TraceSubject subject, TraceSubject shrinking, long baseSeed, int count,
                                            int maxSteps) {
        var ledger = new CaseLedger("trace-" + subject.name());
        var tests = new ArrayList<DynamicNode>();
        var total = FuzzInputs.iterations(count);
        for (var index = 0; index < total; index++) {
            var seed = baseSeed + index;
            var calm = index % CALM_EVERY == 0 && !subject.calmOperations().isEmpty();
            tests.add(ledger.test("seed-" + seed, () -> {
                var scenario = subject.randomScenario(FuzzInputs.random(seed), maxSteps, calm);
                check(subject, shrinking, scenario, "scenario " + seed + " of campaign "
                        + FuzzInputs.campaignSeed());
            }));
        }
        tests.add(DynamicTest.dynamicTest("every scenario ran to a verdict", ledger::verify));
        return tests.stream();
    }

    /// Runs a scenario and fails, after shrinking it and writing its trace file, unless every rule held.
    ///
    /// @param subject  the subject
    /// @param scenario the scenario
    /// @param origin   where the scenario comes from, for the trace file
    /// @throws InterruptedException if the run is interrupted
    /// @throws java.io.IOException  if the trace file cannot be written
    /// @throws AssertionError       if the scenario fails
    public static void check(TraceSubject subject, Scenario scenario, String origin)
            throws InterruptedException, java.io.IOException {
        check(subject, subject, scenario, origin);
    }

    /// Runs a scenario with `subject` and fails, after shrinking it with `shrinking` and writing its trace file,
    /// unless every rule held.
    ///
    /// @param subject   the subject of the first run
    /// @param shrinking the same subject, for the runs of the shrink and the replay of its result
    /// @param scenario  the scenario
    /// @param origin    where the scenario comes from, for the trace file
    /// @throws InterruptedException if the run is interrupted
    /// @throws java.io.IOException  if the trace file cannot be written
    /// @throws AssertionError       if the scenario fails
    public static void check(TraceSubject subject, TraceSubject shrinking, Scenario scenario, String origin)
            throws InterruptedException, java.io.IOException {
        var result = TraceRunner.run(subject, scenario);
        requireSeeded(result);
        if (result.passed()) {
            requireSettled(result);
            return;
        }
        var failure = result.failure().orElseThrow();
        var watchdog = TraceRunner.isWatchdog(failure);
        var shrunk = TraceShrinker.shrink(shrinking, scenario, failure, TraceShrinker.DEFAULT_TIME,
                TraceRunner.DEFAULT_BUDGET);
        var notes = new ArrayList<>(List.of(origin, watchdog ? "not shrunk: every run of a hang waits out its whole "
                + "budget and leaves its thread behind" : "shrunk from " + scenario.steps().size() + " steps in "
                + shrunk.runs() + " runs" + (shrunk.complete() ? "" : ", stopped by its time")
                + (shrunk.reproduced() ? "" : "; the failure did not come back when run again, so the scenario is "
                + "the original")));
        // a hang is not run again for its log: the run that hung wrote one
        var log = watchdog ? result.log() : TraceRunner.run(shrinking, shrunk.scenario()).log();
        var file = TraceFiles.write(subject, shrunk.scenario(), shrunk.failure(), log, notes);
        System.out.println("trace of a failure written to " + file.toAbsolutePath());
        var error = new AssertionError(shrunk.failure().check() + ": " + shrunk.failure().message(),
                shrunk.failure().cause());
        error.addSuppressed(new Exception("trace written to " + file.toAbsolutePath() + "\n"
                + shrunk.scenario().toText(subject)));
        throw error;
    }

    /// Fails a run whose Parley draws did not come from its seed: the [TraceRandom] rewrite is missing, so the run
    /// tested a scenario no file can replay.
    ///
    /// @param result the run
    /// @throws AssertionError if the run was not seeded
    static void requireSeeded(TraceResult result) {
        if (!result.seeded()) {
            throw new AssertionError("trace.unseeded: Parley's random draws did not come from the trace's seed, so "
                    + "the run does not replay; the TraceRandom rewrite is not installed (the launcher session "
                    + "installs it, and needs -Djdk.attach.allowAttachSelf=true)");
        }
    }

    /// Aborts a passing run, visibly and with the reason, when a settle gave up waiting for another thread: its
    /// verdict holds for what ran, but the trace may not replay it.
    ///
    /// @param result the run, passed
    /// @throws TestAbortedException if a settle gave up
    static void requireSettled(TraceResult result) {
        if (result.unsettled() > 0) {
            throw new TestAbortedException("trace not exact: " + result.unsettled() + " settles gave up waiting "
                    + "for another thread, so the trace may not replay what ran (the log names them)");
        }
    }

    /// {@return the default per-run budget, for the subjects' own tests}
    public static Duration budget() {
        return TraceRunner.DEFAULT_BUDGET;
    }
}
