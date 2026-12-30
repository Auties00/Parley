/// The trace harness: deterministic runs of Parley's components over a simulated network, whose scenarios a fuzzer
/// mutates, a failure of which is shrunk and saved as a file every build replays.
///
/// # The API
///
/// | Type | Role |
/// |---|---|
/// | [com.github.auties00.parley.harness.trace.TraceSubject] | what a trace runs: named operations, a run built on a context, and the rules its result keeps |
/// | [com.github.auties00.parley.harness.trace.Scenario] | one trace: seed, delivery, the impairment of each direction, the steps; as fuzz bytes, as the text of a trace file, and plainer candidates for shrinking |
/// | [com.github.auties00.parley.harness.trace.TraceContext] | what a run builds on: the deterministic scheduler and a runtime on it, datagram pairs, the network, the moves of the clock |
/// | [com.github.auties00.parley.harness.trace.TraceRunner] | runs a scenario of a subject, with a budget and the hang and deadlock checks |
/// | [com.github.auties00.parley.harness.trace.TraceCampaign] | the random scenarios every build runs, seeded from `parley.fuzz.seed`, counted by a ledger, shrunk and written on failure |
/// | [com.github.auties00.parley.harness.trace.TraceShrinker], [com.github.auties00.parley.harness.trace.TraceFiles], [com.github.auties00.parley.harness.trace.TraceReplays] | the plainest failing scenario, its trace file, and the replay of saved files |
/// | [com.github.auties00.parley.harness.trace.TraceRandom] | the seeded randomness of a trace's threads, behind every random call site of Parley's main classes |
///
/// A new subject implements [com.github.auties00.parley.harness.trace.TraceSubject], is listed in
/// [com.github.auties00.parley.harness.trace.TraceSubjects], gets a campaign test (as `subjects.IcePairTraceTest`)
/// and a structured fuzz target in [com.github.auties00.parley.harness.trace.TraceFuzzTargets] with a row of
/// `tools/fuzz/targets.tsv`.
///
/// # Determinism
///
/// A run is exact (the same scenario logs the same events, [com.github.auties00.parley.harness.trace.TraceLog#digest()])
/// when its delivery is [com.github.auties00.parley.harness.trace.Delivery#SCHEDULED] or
/// [com.github.auties00.parley.harness.trace.Delivery#INLINE], every settle finished
/// ([com.github.auties00.parley.harness.trace.TraceResult#replayable()]), and the components put their timers on
/// the context's runtime. The DTLS handshake also times out on real time, and the SCTP association keeps real-time
/// timers of its own, so a trace that drives them is exact only as long as real time does not matter. A blocking DTLS
/// handshake handles each datagram on its own thread: `subjects.DtlsSrtpSubject` makes every settle wait for it to
/// come to rest ([com.github.auties00.parley.harness.trace.TraceContext#quiet(String, java.util.function.BooleanSupplier)]),
/// so the clock never moves past a flight it has not answered yet. Its certificates are generated once per JVM, so
/// the handshake's key exchange and signatures, drawn from the trace's seed, still differ between JVMs in their bytes
/// though not in their sizes.
package com.github.auties00.parley.harness.trace;
