package com.github.auties00.parley.harness.trace.subjects;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.harness.trace.Delivery;
import com.github.auties00.parley.harness.trace.Impairment;
import com.github.auties00.parley.harness.trace.Scenario;
import com.github.auties00.parley.harness.trace.TraceFiles;
import com.github.auties00.parley.harness.trace.TraceRunner;
import com.github.auties00.parley.harness.trace.ice.RuleTally;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/// The relayed calls of eleven minutes on the production TURN timers ([IceSequenceSubject#turnLong()]). The TURN
/// refresher waits on real time, so each call is paced by real time and takes eleven real minutes: the campaign runs
/// only with `-Dparley.trace.realtime=true`, `-Dparley.trace.budgetSeconds=900` (each call's real-time budget) and
/// `-Djunit.jupiter.execution.timeout.testable.method.default=20m` (each case's), and otherwise reports one skipped
/// test in the place of the first call. The `turn-long` job of `ci.yml` runs the calls on every change, and the
/// `skips` job, which fails a test that every job skipped, fails the build when it did not.
/// `parley.trace.realtimeCalls` sets how many calls, 2 by default. Each call is a clean one, whose configuration (NATs,
/// side B's policy, nomination, trickle) comes from a seed mixed with `parley.fuzz.seed`, and is counted by a ledger;
/// a failing call is written as a trace file unshrunk, since every candidate of a shrink would take eleven more real
/// minutes.
@DisplayName("trace harness: long relayed ICE calls, paced by real time")
class IceTurnLongTraceTest {
    /// The real time one call may take: eleven minutes of call, the closes and the margin of a loaded host.
    private static final Duration BUDGET = Duration.ofMinutes(15);

    @TestFactory
    @Timeout(value = 4, unit = TimeUnit.HOURS)
    @DisplayName("keeps the TURN refresh and expiry rules over eleven minutes of relayed calls")
    Stream<DynamicNode> calls() {
        if (!Boolean.getBoolean("parley.trace.realtime")) {
            // a skipped test of its own, named as the first call is where the calls run, so the skips job of ci.yml
            // sees the skip and fails it in every build whose turn-long job did not run the calls
            return Stream.of(DynamicTest.dynamicTest("the long relayed calls", () -> Assumptions.abort("the long "
                    + "relayed calls take eleven real minutes each; run with -Dparley.trace.realtime=true "
                    + "-Dparley.trace.budgetSeconds=900 -Djunit.jupiter.execution.timeout.testable.method.default=20m")));
        }
        var tally = new RuleTally("trace-ice-turn-long-rules");
        var subject = IceSequenceSubject.turnLong(tally);
        var ledger = new CaseLedger("trace-" + subject.name());
        var tests = new ArrayList<DynamicNode>();
        var count = FuzzInputs.iterations(Integer.getInteger("parley.trace.realtimeCalls", 2));
        for (var index = 0; index < count; index++) {
            var seed = 0x1CE7_0000L + index;
            tests.add(ledger.test("seed-" + seed, () -> {
                // a clean call: a step that breaks the relayed path would end it before any refresh comes due
                var scenario = new Scenario(FuzzInputs.random(seed).nextLong(), Delivery.SCHEDULED, Impairment.NONE,
                        Impairment.NONE, List.of(new Scenario.Step(0, 0, 1_000)));
                var result = TraceRunner.run(subject, scenario, BUDGET);
                if (result.passed()) {
                    return;
                }
                var failure = result.failure().orElseThrow();
                var file = TraceFiles.write(subject, scenario, failure, result.log(), List.of("call " + seed
                        + " of campaign " + FuzzInputs.campaignSeed(), "not shrunk: every candidate would take "
                        + "eleven real minutes"));
                var error = new AssertionError(failure.check() + ": " + failure.message(), failure.cause());
                error.addSuppressed(new Exception("trace written to " + file.toAbsolutePath()));
                throw error;
            }));
        }
        tests.add(DynamicTest.dynamicTest("every call ran to a verdict", ledger::verify));
        // a clean relayed call cannot build these situations: the right password is forced (no 401 to an
        // authenticated request), nothing is lost (no retransmission, no lost consent, no failure before the PAC
        // timer), the roles never conflict, a relay-only side has a single candidate to compare, and no attacker
        // answers a check or forges one (IceSequenceTraceTest's forged-response scenarios judge both)
        var exempt = Set.of("turn.401-unchanged", "ice.retransmission", "consent.lost-credentials", "ice.pac",
                "ice.role-switch", "ice.candidates", "ice.forged-response", "ice.forged-request");
        tests.add(DynamicTest.dynamicTest("every rule judged something", () -> tally.verify(exempt)));
        return tests.stream();
    }
}
