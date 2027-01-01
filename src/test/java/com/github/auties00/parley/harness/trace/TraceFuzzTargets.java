package com.github.auties00.parley.harness.trace;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzSeeds;
import com.github.auties00.parley.harness.trace.subjects.IcePairSubject;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;

/// The structured fuzz targets: Jazzer mutates the bytes of a [Scenario] (`tools/fuzz/README.md`, structured fuzzing),
/// and each input runs as a trace of its subject ([TraceRunner]); a trace file's text is an input too, so a saved
/// failing trace replays through the target. A failure of the trace is a finding, named by its check. The fuzzing
/// JVM needs `-Djdk.attach.allowAttachSelf=true` for the seeded randomness ([TraceRandom]); without it, a run is
/// unseeded and a finding may not replay.
class TraceFuzzTargets {
    /// The real time one input may take, below the target's time budget in `targets.tsv`.
    private static final Duration BUDGET = Duration.ofSeconds(45);

    /// Runs a scenario of [IcePairSubject].
    @FuzzTest
    void icePair(byte[] data) throws Exception {
        trace(new IcePairSubject(), data, "IcePair");
    }

    /// Runs one input as a trace of a subject and records it in the target's run.
    static void trace(TraceSubject subject, byte[] data, String kind) throws Exception {
        var run = Fuzz.start();
        Scenario scenario;
        try {
            scenario = Scenario.decode(data, subject);
        } catch (IllegalArgumentException malformed) {
            // only the text of a trace file can fail to parse; bytes always describe a scenario
            run.inapplicable("not a trace of " + subject.name() + ": " + malformed.getMessage());
            return;
        }
        var result = TraceRunner.run(subject, scenario, BUDGET);
        if (result.failure().isPresent()) {
            var failure = result.failure().get();
            throw new AssertionError(failure.check() + ": " + failure.message() + "\n" + scenario.toText(subject),
                    failure.cause());
        }
        run.accept();
        run.output(kind);
    }

    /// {@return the seeds: scenarios over a clean path in each delivery mode, over a lossy one, with several sends of
    /// each agent, and with an outage consent outlasts}
    static FuzzSeeds seeds() {
        var subject = new IcePairSubject();
        var steps = List.of(new Scenario.Step(1, 99, 200), new Scenario.Step(2, 40, 200),
                new Scenario.Step(0, 0, 1_000));
        var seeds = new FuzzSeeds();
        for (var delivery : Delivery.values()) {
            seeds.add("icePair", "valid-IcePair-clean-" + delivery.name().toLowerCase(java.util.Locale.ROOT),
                    new Scenario(0x1CE0L + delivery.ordinal(), delivery, Impairment.NONE, Impairment.NONE, steps)
                            .encode());
        }
        var lossy = new Impairment(100, 20, 100, 40, 20, 10);
        seeds.add("icePair", "lossy.trace", new Scenario(0x1CE9L, Delivery.SCHEDULED, lossy, lossy, steps)
                .toText(subject).getBytes(StandardCharsets.UTF_8));
        // several sends of each agent on a clean path, so every send after the first is judged too
        var several = List.of(new Scenario.Step(1, 99, 200), new Scenario.Step(1, 10, 0),
                new Scenario.Step(2, 40, 200), new Scenario.Step(1, 70, 50), new Scenario.Step(2, 80, 0),
                new Scenario.Step(2, 1, 200), new Scenario.Step(0, 0, 1_000));
        seeds.add("icePair", "valid-IcePair-several-sends", new Scenario(0x1CEAL, Delivery.SCHEDULED,
                Impairment.NONE, Impairment.NONE, several).encode());
        // an outage of A's link for 10 s on a clean path, which consent outlasts (RFC 7675: 30 s)
        var outage = List.of(new Scenario.Step(1, 99, 200), new Scenario.Step(3, 0, 10_000),
                new Scenario.Step(3, 0, 1_000), new Scenario.Step(1, 50, 200), new Scenario.Step(2, 60, 200),
                new Scenario.Step(0, 0, 1_000));
        seeds.add("icePair", "valid-IcePair-outage-recovers", new Scenario(0x1CEBL, Delivery.SCHEDULED,
                Impairment.NONE, Impairment.NONE, outage).encode());
        return seeds;
    }
}
