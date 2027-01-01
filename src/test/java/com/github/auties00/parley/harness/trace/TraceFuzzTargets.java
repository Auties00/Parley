package com.github.auties00.parley.harness.trace;

import com.code_intelligence.jazzer.junit.FuzzTest;
import com.github.auties00.parley.fuzz.Fuzz;
import com.github.auties00.parley.fuzz.FuzzSeeds;
import com.github.auties00.parley.harness.trace.subjects.DtlsSrtpSubject;
import com.github.auties00.parley.harness.trace.subjects.IcePairSubject;
import com.github.auties00.parley.harness.trace.subjects.IceSequenceSubject;
import com.github.auties00.parley.peer.JsepSequenceSubject;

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

    /// Runs a scenario of [JsepSequenceSubject].
    @FuzzTest
    void jsepPair(byte[] data) throws Exception {
        trace(new JsepSequenceSubject(), data, "JsepPair");
    }

    /// Runs a scenario of [IceSequenceSubject#sequence()]: two ICE agents behind NATs, with or without a TURN server,
    /// through a sequence of network and API events, judged on the wire and by the API's liveness rules.
    @FuzzTest
    void iceSequence(byte[] data) throws Exception {
        trace(IceSequenceSubject.sequence(), data, "IceSequence");
    }

    /// Runs a scenario of [DtlsSrtpSubject].
    @FuzzTest
    void dtlsSrtp(byte[] data) throws Exception {
        trace(new DtlsSrtpSubject(), data, "DtlsSrtp");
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
        jsepSeeds(seeds);
        var sequence = IceSequenceSubject.sequence();
        var clean = List.of(new Scenario.Step(1, 99, 2_000), new Scenario.Step(2, 40, 5_000),
                new Scenario.Step(0, 0, 10_000));
        for (var delivery : Delivery.values()) {
            seeds.add("iceSequence", "valid-IceSequence-clean-" + delivery.name().toLowerCase(java.util.Locale.ROOT),
                    new Scenario(0x1CE50L + delivery.ordinal(), delivery, Impairment.NONE, Impairment.NONE, clean)
                            .encode());
        }
        // a restart, a handover and a role change on a delayed, duplicating path
        var eventful = List.of(new Scenario.Step(5, 0, 5_000), new Scenario.Step(9, 0, 5_000),
                new Scenario.Step(11, 0, 5_000), new Scenario.Step(1, 30, 10_000));
        var delayed = new Impairment(0, 40, 40, 200, 30, 20);
        seeds.add("iceSequence", "eventful.trace", new Scenario(0x1CE5EL, Delivery.SCHEDULED, delayed, delayed,
                eventful).toText(sequence).getBytes(StandardCharsets.UTF_8));
        dtlsSrtpSeeds(seeds);
        return seeds;
    }

    /// Adds the seeds of [JsepSequenceSubject]: a first exchange of two video tracks and a data channel, then a
    /// re-offer, as bytes; glare resolved by each side being polite, a rejected offer and a provisional answer, as trace
    /// texts. They carry no audio, whose answers reorder RED (NEW-jsep-1 of the known failures), so that a seed
    /// stays one every build must accept.
    private static void jsepSeeds(FuzzSeeds seeds) {
        var subject = new JsepSequenceSubject();
        var operations = subject.operations();
        java.util.function.Function<String, Integer> op = operations::indexOf;
        var basic = List.of(new Scenario.Step(op.apply("add-a"), 5, 0), new Scenario.Step(op.apply("add-a"), 5, 0),
                new Scenario.Step(op.apply("channel-a"), 0, 0), new Scenario.Step(op.apply("offer-a"), 2, 10),
                new Scenario.Step(op.apply("deliver-b"), 0, 10), new Scenario.Step(op.apply("deliver-a"), 0, 10),
                new Scenario.Step(op.apply("direction-b"), 0x20, 0), new Scenario.Step(op.apply("offer-b"), 0, 10),
                new Scenario.Step(op.apply("deliver-a"), 0, 10), new Scenario.Step(op.apply("deliver-b"), 0, 10));
        seeds.add("jsepPair", "valid-JsepPair-exchange",
                new Scenario(0x15E9L, Delivery.SCHEDULED, Impairment.NONE, Impairment.NONE, basic).encode());
        var glare = List.of(new Scenario.Step(op.apply("add-a"), 5, 0), new Scenario.Step(op.apply("add-b"), 5, 0),
                new Scenario.Step(op.apply("offer-a"), 0, 0), new Scenario.Step(op.apply("offer-b"), 0, 0),
                new Scenario.Step(op.apply("deliver-a"), 0, 0), new Scenario.Step(op.apply("deliver-b"), 0, 0),
                new Scenario.Step(op.apply("deliver-a"), 0, 0), new Scenario.Step(op.apply("deliver-b"), 0, 0));
        for (var seed = 0; seed < 2; seed++) {
            seeds.add("jsepPair", "glare-" + seed + ".trace", new Scenario(0x15EAL + seed, Delivery.SCHEDULED,
                    Impairment.NONE, Impairment.NONE, glare).toText(subject).getBytes(StandardCharsets.UTF_8));
        }
        var rejected = List.of(new Scenario.Step(op.apply("add-a"), 1, 0), new Scenario.Step(op.apply("offer-a"), 0, 0),
                new Scenario.Step(op.apply("deliver-b"), 2, 0), new Scenario.Step(op.apply("rollback-b"), 0, 0),
                new Scenario.Step(op.apply("deliver-a"), 0, 0), new Scenario.Step(op.apply("offer-a"), 1, 0),
                new Scenario.Step(op.apply("deliver-b"), 4, 0), new Scenario.Step(op.apply("deliver-a"), 0, 0),
                new Scenario.Step(op.apply("rollback-a"), 0, 0), new Scenario.Step(op.apply("answer-b"), 0, 0),
                new Scenario.Step(op.apply("deliver-a"), 0, 0));
        seeds.add("jsepPair", "rejected-and-provisional.trace", new Scenario(0x15ECL, Delivery.SCHEDULED,
                Impairment.NONE, Impairment.NONE, rejected).toText(subject).getBytes(StandardCharsets.UTF_8));
    }

    /// Adds the seeds of [DtlsSrtpSubject]: data and RTP both ways over a clean path in each delivery mode, and a
    /// lossy, reordering, duplicating path with a KeyUpdate, a rekey, a migration and a restart.
    private static void dtlsSrtpSeeds(FuzzSeeds seeds) {
        var subject = new DtlsSrtpSubject();
        var operations = subject.operations();
        var clean = List.of(new Scenario.Step(operations.indexOf("data-a"), 40, 50),
                new Scenario.Step(operations.indexOf("data-b"), 7, 50),
                new Scenario.Step(operations.indexOf("rtp-a"), 100, 20),
                new Scenario.Step(operations.indexOf("rtp-b"), 31, 20),
                new Scenario.Step(operations.indexOf("jump-a"), 255, 20),
                new Scenario.Step(operations.indexOf("jump-a"), 255, 20),
                new Scenario.Step(operations.indexOf("rtp-a"), 0, 1_000));
        for (var delivery : Delivery.values()) {
            seeds.add("dtlsSrtp", "valid-DtlsSrtp-clean-" + delivery.name().toLowerCase(java.util.Locale.ROOT),
                    new Scenario(0xD715_0000L + delivery.ordinal(), delivery, Impairment.NONE, Impairment.NONE,
                            clean).encode());
        }
        var lossy = new Impairment(100, 20, 100, 40, 20, 10);
        var busy = List.of(new Scenario.Step(operations.indexOf("data-a"), 40, 50),
                new Scenario.Step(operations.indexOf("rtp-b"), 31, 20),
                new Scenario.Step(operations.indexOf("key-update-a"), 1, 500),
                new Scenario.Step(operations.indexOf("data-b"), 9, 50),
                new Scenario.Step(operations.indexOf("rekey"), 0, 100),
                new Scenario.Step(operations.indexOf("rtp-a"), 3, 20),
                new Scenario.Step(operations.indexOf("migrate"), 2, 100),
                new Scenario.Step(operations.indexOf("data-a"), 1, 100),
                new Scenario.Step(operations.indexOf("retire"), 0, 100),
                new Scenario.Step(operations.indexOf("restart"), 0, 100),
                new Scenario.Step(operations.indexOf("rtp-a"), 5, 1_000));
        seeds.add("dtlsSrtp", "lossy.trace", new Scenario(0xD715_0009L, Delivery.SCHEDULED, lossy, lossy, busy)
                .toText(subject).getBytes(StandardCharsets.UTF_8));
    }
}
