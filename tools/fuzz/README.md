# Fuzzing

Parley fuzzes every parser of bytes that arrive from the network with
[Jazzer](https://github.com/CodeIntelligenceTesting/jazzer) (Apache-2.0), the coverage-guided fuzzer for the JVM
built on LLVM's libFuzzer. A fuzz target is a JUnit `@FuzzTest` method taking a `byte[]`, in a class named
`*FuzzTargets` in the package of the parsers it reaches, so that it can call the package's own readers; Jazzer
instruments the `com.github.auties00.parley` classes and mutates inputs toward new coverage.

These are the raw parser targets, the first layer of the fuzzing. The structured fuzzing of scenarios (the network,
the clock and a sequence of API calls) is the second, on the trace harness (below).

## The contract

A target hands its input to Parley through the steps of a `FuzzRun` (test package `fuzz`). Each step names the one
checked exception its parser documents for bad input, its family (`StunFormatException`, `DtlsException`,
`RtpFormatException`, `RtcpFormatException`, `PayloadFormatException`, `SdpFormatException`, `MdnsFormatException`).
A rejection of that family is clean and the run goes on. Anything else that escapes the target is a finding:

- an unchecked exception, or an `Error` such as `OutOfMemoryError` or `StackOverflowError`;
- a checked exception of another family, or an `InterruptedException`;
- a rejection whose cause chain holds a failure no check of the input throws (`Fuzz.check`): an `Error`, a
  `NullPointerException`, a `ClassCastException`, an `ArrayStoreException`, a `NegativeArraySizeException`, an
  `ArithmeticException`, a `ConcurrentModificationException`, a `NoSuchElementException`, an `IllegalStateException`,
  an `IllegalMonitorStateException` or an `UnsupportedOperationException`. Parley reports bad input by explicit
  validation, and in a few places by a narrow catch of the bounds check of a byte or bit reader at the statement that
  raises it, so `IndexOutOfBoundsException` and `BufferUnderflowException` are the only internal exceptions a
  rejection may carry;
- a `DtlsException` with the `internal_error` alert, which is how the DTLS connection reports that its handshake
  failed internally: peer bytes alone must never cause one (RFC 5246 section 7.2.2);
- a fact of the output that does not hold (`FuzzRun.require`), each taken from outside Parley: an RFC rule, or a
  reading of the format written in the target independently of Parley (below);
- an input slower than the target's time budget (`targets.tsv`).

A parser that reports bad input by its result (`false`, an empty optional, a dropped frame) is rejected through
`FuzzRun.reject`, and one that never throws for its content (`DcepMessage.parse`, `SdpAttribute.parse`,
`SFrameContext.decrypt`, the DTLS record layer) has no family at all: any exception from it is a finding.

A parser of text that documents an `IllegalArgumentException` for malformed input (`IceCandidate.parse`) is accepted
only through `FuzzRun.documented` and a row of the test resource `fuzz-differences.tsv`, which gives the reason and
whether the owner approved it in writing. Until the owner approves a row, a replay skips the inputs it rejects, with
the reason (`-Dparley.fuzz.strict=true` makes them fail), and the fuzzing run of every push fails.

## What the targets check

| Target | Parsers | Facts from outside Parley |
|---|---|---|
| `StunFuzzTargets.message` | `StunMessage.decode`, the attribute decoders, `verifyIntegrity` | the RFC 5769 vectors decode and verify under their passwords; RFC 8489 section 5 (top bits, cookie, length a multiple of 4); the CRC-32 of `FINGERPRINT` (section 14.7), computed with `java.util.zip.CRC32` |
| `TurnFuzzTargets.channelData` | `ChannelData` over UDP, the TCP framing of the TURN client | RFC 8656 section 12 (channel range, length) and 12.5 (padding on a stream), RFC 8489 section 5 |
| `DtlsFuzzTargets.<message>12`, `<message>13` (22 targets) | the reader of each handshake message in the side that receives it, DTLS 1.2 and 1.3 | the genuine handshake completes; a handshake whose changed message enters the transcript never completes (RFC 5246 section 7.4.9, RFC 8446 section 4.4.4) |
| `DtlsFuzzTargets.records` | the record layer, DTLS 1.2 and the 1.3 unified header | an encrypted record is delivered at most once |
| `DtlsFuzzTargets.reassembler` | the handshake fragment reassembly | every released byte is a byte an offered fragment holds at that offset; messages released in sequence order (RFC 6347 section 4.2.2) |
| `RtpFuzzTargets.packet` | `RtpPacket.parse` with RFC 8285 and aliased layouts | an independent reading of RFC 3550 section 5.1 and RFC 8285 accepts exactly the same packets and reads the same fields, CSRCs, payload, padding and extension elements |
| `RtcpFuzzTargets.compound` | `RtcpPacket.parseCompound` and the parser of every packet type | RFC 3550 section 6.4: an accepted compound has version 2 and fitting lengths everywhere, one packet per header |
| `ExtensionFuzzTargets.extension`, `dependencyDescriptor` | the 15 header extension parsers, the dependency descriptor with its template structure across packets | the mandatory descriptor fields are the first three bytes (AV1 RTP specification, appendix A.8.2) |
| `FecFuzzTargets.repair`, `fecDecoder` | RED, ULPFEC, FlexFEC, RTX and FlexFEC retransmissions, the FEC decoder | RED blocks account for every byte (RFC 2198 section 3); RTX restores the OSN and the payload after it (RFC 4588 section 4); a recovered packet is RTP of the protected stream |
| `PayloadFuzzTargets.h264`, `h265`, `vp8`, `vp9`, `av1`, `genericVideo`, `audio` | every depacketizer, the `a=fmtp` parameters of its stream, G.711, `telephone-event`, comfort noise | a frame has the RTP timestamp of its packets; the events of RFC 4733 section 2.3 |
| `SdpFuzzTargets.description`, `attribute` | `SessionDescription.parse`, every typed attribute | an attribute value never throws |
| `IceFuzzTargets.candidate` | `IceCandidate.parse` | the component range of RFC 8445 section 5.1.2.1 |
| `DcepFuzzTargets.message` | `DcepMessage.parse` | the header fields and the UTF-8 label and protocol of RFC 8832 section 5.1 |
| `MdnsFuzzTargets.message` | `MdnsMessage.decode` | `OPCODE` and `RCODE` zero (RFC 6762 sections 18.3 and 18.11), header counts |
| `IceTcpFuzzTargets.tcpFrames` | the reader of an established ICE-TCP connection, the stream read in sizes the input chooses | every complete frame of an independent RFC 4571 section 2 reading reaches the receiver once, whole and in order, a trailing incomplete one never |
| `IceTcpFuzzTargets.tcpMux` | the first-frame reader of the shared ICE-TCP listening socket | a connection is handed to the agent, every byte readable in order, exactly when an independent reading (RFC 4571, RFC 8489 sections 5 and 14.3, the mux's documented 2048-byte limit) finds a binding request for its fragment; every other connection is closed |
| `TraceFuzzTargets.icePair` | two ICE agents over the trace harness's network (structured) | the rules of `IcePairSubject`: a clean path connects (RFC 8445 6.1.4), data arrives intact, closed agents send nothing |
| `TraceFuzzTargets.jsepPair` | two peer connections negotiating through a signaling channel the trace drives (structured): offers, answers, provisional answers, rollbacks, glare, replaced offers, ICE restarts and transceiver changes | the rules of `JsepSequenceSubject` and `JsepRules`, read on an independent SDP reading: RFC 3264 sections 6, 6.1, 8 and 8.3.2, RFC 8285 sections 5 and 7, RFC 8839 section 5.4, RFC 8842 sections 5.3 and 5.5, RFC 9143 sections 7.3, 7.5.3 and 9.1, RFC 9429 sections 4.2, 5.2.2, 5.3.1, 5.3.2, 5.4 to 5.7, the W3C negotiation-needed and signaling-state algorithms |
| `SFrameFuzzTargets.decrypt`, `header` | `SFrameContext.decrypt`, the RFC 9605 header codec | the RFC 9605 Appendix C.3 ciphertexts decrypt to its plaintext; a frame decrypts once; the header of section 4.3 read independently |

A DTLS handshake message target does not replace the message outright. It runs a whole handshake between a Parley
client and a Parley server, message by message on a deterministic scheduler, and changes one message of it: the
first input byte chooses the mode, even for a list of edits (an operation byte, `0` to end, then a two-byte offset, a
length byte and the bytes of an overwrite or an insertion) applied to the genuine message of this handshake, odd for a
raw body. The genuine message has new random values, keys and signatures every time, so an input without edits is the
genuine handshake, which must complete.

## Input sizes, budgets and seeds

`targets.tsv` gives for every target the largest input, which libFuzzer mutates up to (`-max_len`), the size of a
realistic input of its format and not a blanket cap; the seconds one input may take before it is a finding, in a replay
and while fuzzing (`-timeout`); and the parsers it covers. A new target needs a row, and the build fails without one.

Seeds are committed under `src/test/resources/<package>/<Class>Inputs/<method>/`, where Jazzer looks for them. Every
parser a target covers has a seed `valid-<Parser>...` that the target must accept with an output of that kind. They
come from the RFCs wherever the format has short examples (the STUN vectors of RFC 5769, the SFrame vectors of RFC
9605, the RTCP, RED, RTX, DCEP, mDNS and RTP layouts typed in from their RFCs, the SDP example of RFC 8866); otherwise
they are what Parley's own writers make, which is an input only. `FuzzSeedWriter` writes them:

```
mvn test -Dtest=FuzzSeedWriter -Dparley.fuzz.writeSeeds=true -Dsurefire.failIfNoSpecifiedTests=false
```

Every input of several packets separates them by the marker `FUZZ-PKT`, which `fuzz.py` gives libFuzzer as a
dictionary word, so that a mutation of one packet leaves the others intact.

## Structured fuzzing: the trace harness

A structured target mutates the description of a scenario rather than bytes of a format
(`test/.../harness/trace`): the seed of its randomness, how its links deliver (on the scheduler's thread, inside the
send, or on threads of their own), what each direction of the network does (loss, duplication, reordering, delay and
jitter, in thousandths and milliseconds) and up to 64 steps, each an operation of the subject, its argument and a move
of the virtual clock. Any bytes are a scenario, each byte one choice (`Scenario`). Each input runs as a trace
(`TraceRunner`): Parley's components on a `DeterministicScheduler`, over a `TraceDatagramPair` or a `TraceNetwork`
(`MemoryNetworkStack` with the links' decisions), with Parley's random draws seeded from the scenario (`TraceRandom`,
which needs `-Djdk.attach.allowAttachSelf=true`, as `fuzz.py` passes). A broken rule of the subject, a hang past the
budget, a deadlock or a receiver that throws is a finding.

Every build also runs 50 random scenarios of each subject (`TraceCampaign`), seeded from `parley.fuzz.seed` and scaled
by `parley.fuzz.scale` like the other fuzz tests; the nightly fuzz campaign runs them (`IcePairTraceTest`,
`JsepSequenceTraceTest`) with its own seed, so each night draws scenarios no earlier run saw. A subject draws its
random scenarios itself (`TraceSubject.randomScenario`): uniform steps by default, and, for the JSEP subject, uniform
steps mixed with sequences that reach what uniform steps reach rarely (a stop or an addition between two exchanges, a
track's streams changed between re-offers, a provisional answer, explicit glare, a replaced or rejected offer). A
failing scenario is shrunk to the plainest that fails the same check (`TraceShrinker`) and written as a trace file
under `target/trace/<subject>/`, whose comments name the failure and the command that replays it:

```
mvn test -Dtest=TraceReplayTest -Dparley.trace.replay=target/trace/ice-pair/<check>-<hash>.trace
```

Copied to `src/test/resources/trace-regressions/<subject>/`, a trace file is replayed by every build (`TraceReplayTest`),
and the text of a trace file is also an input of the subject's fuzz target.

The JSEP subject (`peer.JsepSequenceSubject`) goes on after a broken rule and reports every check its run broke as one
failure, named by the checks joined with `+`, so that a known broken rule does not hide a new one: shrinking keeps the
same set, and a new rule broken beside a known one is a failure of its own. A format rule names its symptom as well
(`jsep.answer-formats/audio/red`: the media and the codec where the order breaks), since a shrink keeps only the
check: a second reordering bug, shrunk under the bare check, came out as the known audio one. An exception out of a run,
of the harness or of Parley outside the calls the rules judge, joins the checks already broken as
`harness.exception/<class>`, so it never hides them. Its build test (`JsepSequenceTraceTest`) runs the 50 random
scenarios, then a directed scenario for each situation the rules are about, and fails when a rule judged nothing or a
situation was never reached, and when the random scenarios alone, counted on their first run and not on the runs of a
shrink, judged a rule or reached a situation in fewer than 2 of the 50; the counts are in
`target/harness/jsep-rules.tsv`. The JSEP subject leaves cost to the cost check: `CostLimitsTest` measures
`createOffer`, `createAnswer` and both `setLocalDescription`s (`local-offer`, `negotiation`) and holds them to their
per-unit baselines once the owner approves them.

A dynamic test is named in surefire's reports by its position (`scenarios()[12]`), which a new test before it moves.
The trace tests write the display name of each (`seed-367591436`, `jsep-pair/answer-red-order.trace`) beside that name
in `target/harness/dynamic-names/<class> <factory>.tsv` (`DynamicNames`), and a known failure names the test by its
display name.

## Replays in every build

`FuzzRegressionTest` replays every seed and every saved finding through its target, without Jazzer's agent, within the
target's time budget. A run counts what it planned, ran (accepted, rejected, failed) and skipped, and fails when these do
not add up or nothing ran. It also fails when a class declaring `@FuzzTest` is missing from its list, or a target from
`targets.tsv`.

A check a replay fails on because of a known bug is listed with the known bugs, with its exact symptom, and is
corrected together with the bug, never loosened.

## Running the fuzzers

`fuzz.py` needs Java 26 (`JAVA_HOME`), Maven and Python 3. It compiles the tests and runs Jazzer's standalone driver
on the test class path (`PARLEY_FUZZ_MAVEN` names another Maven command, such as a wrapper script):

```
python tools/fuzz/fuzz.py list
python tools/fuzz/fuzz.py run StunFuzzTargets.message --time 600
python tools/fuzz/fuzz.py budget --time 60 --select RtcpFuzzTargets,SdpFuzzTargets.description
python tools/fuzz/fuzz.py budget --time 60 --select shard=0/4
```

Each target keeps its corpus, its log and its findings under `target/fuzz/parley_<Class>_<method>/`; `budget` prints a
line per target and exits with 1 when one found something, tried no new input, or did not run for its time.

## Reproducing and saving a finding

1. Reproduce it: `python tools/fuzz/fuzz.py reproduce RtpFuzzTargets.packet crash-1234`.
2. Shrink it: `python tools/fuzz/fuzz.py minimize RtpFuzzTargets.packet crash-1234`.
3. Save it: `python tools/fuzz/fuzz.py save RtpFuzzTargets.packet target/fuzz/parley_RtpFuzzTargets_packet/minimized/crash-1234 --name padding-count-zero.bin`
   copies it to `src/test/resources/fuzz-regressions/<Class>/<method>/`, where every build replays it.
4. Fix the code so that explicit validation rejects the input, add a focused unit test next to the code, and run
   `FuzzRegressionTest`. Never catch the runtime exception the input raised to relabel it: `Fuzz.check` turns such a
   rejection back into a finding.

## The run of every push

`.github/workflows/fuzz.yml` fuzzes every target for 30 minutes on every push to `main`, the replay of its corpus not
counted, with no reduced run anywhere. `pipeline.py plan` spreads the targets over `FUZZ_SHARDS` machines (each fuzzing
two targets at a time, the longest first, each machine under the six hours of a job), the one parameter of the
schedule: it is planned with the projects that share the account's job pool, and until it is set the plan fails and
nothing is fuzzed. No run is cancelled by a newer push. Every machine starts from the corpus the earlier runs left and
gives back what it found; the last job merges the corpus, names the findings no build replays yet, and holds the run to
its plan: it fails unless every target was planned, fuzzed for its whole time and found nothing, and states how many
targets were planned, run, skipped and rejected.

With 46 targets of 30 minutes and the start, replay and pruning around each (about 35 minutes a target until a run
has measured them), a run is about 27 target-hours, or about 14 machine-hours at two targets a machine: at least 3
shards of about 5 hours (`pipeline.py plan --shards 2` refuses the 7 hours two would need), 4 of about 3.2, 6 of about
2.1 or 8 of about 1.5.
