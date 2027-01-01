package com.github.auties00.parley.harness.trace.subjects;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.harness.trace.Delivery;
import com.github.auties00.parley.harness.trace.Impairment;
import com.github.auties00.parley.harness.trace.Scenario;
import com.github.auties00.parley.harness.trace.TraceCampaign;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.net.MemoryNetworkStack;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;

/// The directed scenarios of [IceSequenceSubject]: each builds one situation a random campaign meets too rarely to
/// count on, so that every build judges the rule it exercises. A scenario's configuration comes from its seed
/// ([IceSequenceSubject.Config#of(long, boolean)]), so each is found by searching seeds from a fixed start for the
/// first whose configuration has what the situation needs; a scenario is a plain trace, written as a trace file when
/// it fails like any other.
final class IceSequenceDirected {
    /// How many seeds a search tries before it gives up.
    private static final int SEARCH = 100_000;

    private IceSequenceDirected() {
        throw new AssertionError("IceSequenceDirected cannot be instantiated");
    }

    /// One directed scenario.
    ///
    /// @param name   the case's name
    /// @param wanted what its configuration must have
    /// @param steps  its steps
    private record Directed(String name, Predicate<IceSequenceSubject.Config> wanted, List<Scenario.Step> steps) {
    }

    private static Scenario.Step step(String operation, int argument, int advanceMillis) {
        return new Scenario.Step(IceSequenceSubject.operationNames().indexOf(operation), argument, advanceMillis);
    }

    /// {@return steps that give each agent a remote candidate on each port of the Fetch bad port list from index
    /// `from` to `to`, exclusive, then let the agents check for three seconds}
    private static List<Scenario.Step> badPorts(int from, int to) {
        var steps = new ArrayList<Scenario.Step>();
        for (var index = from; index < to; index++) {
            steps.add(step("bad-port", index, 0));
        }
        steps.add(step("wait", 0, 3_000));
        return steps;
    }

    private static boolean lone(IceSequenceSubject.Config config) {
        return plain(config) && !config.servers() && config.natA() == null && config.natB() == null
                && config.badPorts().isEmpty();
    }

    private static boolean plain(IceSequenceSubject.Config config) {
        return config.roleA() == IceRole.CONTROLLING && config.roleB() == IceRole.CONTROLLED && !config.liteB()
                && !config.deferEnd() && config.mediaMillis() > 0;
    }

    private static List<Directed> all() {
        return List.of(
                // network K3 of the coverage maps: a polled handover must regather the relay a relay-only call uses
                new Directed("relay-only-handover", config -> plain(config) && config.servers()
                        && config.goodPassword() && config.policyA() == IceTransportPolicy.RELAY
                        && config.natA() == null && config.natB() == null,
                        List.of(step("wait", 0, 3_000), step("handover-a", 0, 1_000), step("wait", 0, 5_000))),
                new Directed("both-controlling", config -> config.roleA() == IceRole.CONTROLLING
                        && config.roleB() == IceRole.CONTROLLING && !config.servers() && config.natA() == null
                        && config.natB() == null && !config.deferEnd(),
                        List.of(step("wait", 0, 5_000))),
                new Directed("both-controlled", config -> config.roleA() == IceRole.CONTROLLED
                        && config.roleB() == IceRole.CONTROLLED && !config.servers() && config.natA() == null
                        && config.natB() == null && !config.deferEnd(),
                        List.of(step("wait", 0, 5_000))),
                new Directed("wrong-turn-password", config -> plain(config) && config.servers()
                        && !config.goodPassword(), List.of(step("wait", 0, 3_000))),
                // the permission refresh at four minutes is the first authenticated request after the stale nonce
                new Directed("stale-nonce", config -> plain(config) && config.servers() && config.goodPassword()
                        && config.policyA() == IceTransportPolicy.RELAY,
                        List.of(step("wait", 0, 3_000), step("turn-stale", 0, 65_535), step("wait", 0, 65_535),
                                step("wait", 0, 65_535), step("wait", 0, 65_535))),
                new Directed("long-outage", config -> plain(config) && !config.servers() && config.natA() == null
                        && config.natB() == null,
                        List.of(step("wait", 0, 3_000), step("outage-a", 0, 40_000), step("outage-a", 0, 5_000))),
                new Directed("nat-rebinding", config -> plain(config) && !config.servers()
                        && config.natA() == MemoryNetworkStack.NatType.PORT_RESTRICTED_CONE && config.natB() == null,
                        List.of(step("wait", 0, 3_000), step("rebind-a", 0, 1_000), step("wait", 0, 5_000))),
                // one host candidate each and a quarter of the list at a time, so the checklist of 100 pairs keeps
                // every pair a bogus candidate forms instead of dropping it as covered
                new Directed("fetch-bad-ports-1", IceSequenceDirected::lone, badPorts(0, 21)),
                new Directed("fetch-bad-ports-2", IceSequenceDirected::lone, badPorts(21, 42)),
                new Directed("fetch-bad-ports-3", IceSequenceDirected::lone, badPorts(42, 63)),
                new Directed("fetch-bad-ports-4", IceSequenceDirected::lone, badPorts(63, 83)),
                new Directed("restart-under-trickle", config -> plain(config) && config.trickleMillis() == 300
                        && config.natA() == null && config.natB() == null,
                        List.of(step("wait", 0, 3_000), step("restart-a", 0, 2_000), step("restart-b", 0, 2_000))),
                // an attacker answers the checks to a remote candidate with successes under the wrong key: from the
                // start, while the pairs are checked, on a relay-only side, and once the call runs
                new Directed("forged-response", config -> plain(config) && !config.servers() && config.natA() == null
                        && config.natB() == null && config.badPorts().isEmpty(),
                        List.of(step("forge", 2, 5_000), step("wait", 0, 5_000))),
                new Directed("forged-response-relayed", config -> plain(config) && config.servers()
                        && config.goodPassword() && config.policyA() == IceTransportPolicy.RELAY
                        && config.natA() == null && config.natB() == null,
                        List.of(step("forge", 2, 5_000), step("wait", 0, 5_000))),
                new Directed("forged-response-mid-call", config -> plain(config) && config.natA() == null
                        && config.natB() == MemoryNetworkStack.NatType.PORT_RESTRICTED_CONE && config.servers()
                        && config.goodPassword() && config.policyA() == IceTransportPolicy.ALL
                        && config.policyB() == IceTransportPolicy.ALL,
                        List.of(step("wait", 0, 3_000), step("forge", 2, 5_000), step("wait", 0, 5_000))),
                // the application turns the controlling agent controlled mid-call: its next check claims the new
                // role, and the conflict with the controlled peer resolves
                new Directed("role-change", config -> plain(config) && !config.servers() && config.natA() == null
                        && config.natB() == null && config.badPorts().isEmpty(),
                        List.of(step("wait", 0, 3_000), step("role-a", 0, 1_000), step("wait", 0, 5_000))));
    }

    /// {@return the directed scenarios of a subject as tests, and a last one that holds their account}
    ///
    /// @param subject the subject, reporting to the campaign's tally
    /// @param base    the first seed each search tries
    static List<DynamicNode> cases(IceSequenceSubject subject, long base) {
        var ledger = new CaseLedger("trace-" + subject.name() + "-directed");
        var tests = new ArrayList<DynamicNode>();
        for (var directed : all()) {
            var seed = find(base, directed.wanted());
            if (seed == null) {
                ledger.reject(directed.name(), "no seed among " + SEARCH + " from " + base + " has its configuration");
                continue;
            }
            var scenario = new Scenario(seed, Delivery.SCHEDULED, Impairment.NONE, Impairment.NONE, directed.steps());
            tests.add(ledger.test("directed-" + directed.name(), () -> TraceCampaign.check(subject, scenario,
                    "directed scenario " + directed.name() + ", seed " + seed)));
        }
        tests.add(DynamicTest.dynamicTest("every directed scenario ran to a verdict", ledger::verify));
        return tests;
    }

    private static Long find(long base, Predicate<IceSequenceSubject.Config> wanted) {
        for (var seed = base; seed < base + SEARCH; seed++) {
            if (wanted.test(IceSequenceSubject.Config.of(seed, false))) {
                return seed;
            }
        }
        return null;
    }
}
