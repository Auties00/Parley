"""Checks the allocation per operation of a JMH run against the recorded baseline.

Usage: python3 check-allocation.py <jmh results.json> <allocation-baseline.json> [--write]

The allocation per operation (gc.alloc.rate.norm, from -prof gc) does not depend on the machine's speed, so unlike the
times it can gate a change on a shared CI runner. A benchmark fails when it allocates more than its baseline by more
than TOLERANCE (relative) plus SLACK bytes; benchmarks whose allocation depends on thread timing only fail beyond a
wider tolerance: the data channel ones (SCTP's SACK timer and reader thread interleave with the measured path) beyond
TIMED_TOLERANCE, the loopback ones (ICE, RTCP feedback and pacing too), the contended session ones (two threads
sharing one session) and the idle one (it sleeps, so what it measures is what the idle threads and the harness
allocate meanwhile) beyond LOOSE_TOLERANCE. Benchmarks whose allocation is a fixed set of objects per operation, on
one thread with nothing timed, fail beyond STRICT_SLACK bytes with no relative tolerance, so one more small object per
packet is caught where ten percent would hide it. Benchmarks that allocate nothing per operation fail beyond ZERO_SLACK
bytes, so a single 24-byte object per operation, which STRICT_SLACK lets through, is caught. A benchmark that
allocates far less than its baseline fails too, below STALE_FRACTION of it (TIMED_STALE_FRACTION and LOOSE_STALE_FRACTION for the timed and loose ones) less SLACK
bytes: a baseline an optimization left behind lets the next change give the saving back unnoticed, so record the lower
figures with --write. A benchmark the run measured but the baseline lacks fails the check, so a new benchmark is gated
from its first run: record its figures with --write. A baseline the run did not measure is reported, since a filtered
run measures only some benchmarks. --write replaces the baseline with the run's figures.
"""
import json
import sys

TOLERANCE = 0.10
TIMED_TOLERANCE = 0.25
LOOSE_TOLERANCE = 0.50
SLACK = 64
TIMED_PREFIXES = ("com.github.auties00.parley.datachannel.",)
LOOSE_PREFIXES = ("com.github.auties00.parley.it.", "com.github.auties00.parley.rtp.session.ContendedReceiveBenchmark.",
                  "com.github.auties00.parley.rtp.session.RtpSessionContendedBenchmark.",
                  "com.github.auties00.parley.cc.IdleWakeUpBenchmark.")
STRICT_SLACK = 24
STRICT_PREFIXES = ("com.github.auties00.parley.rtp.session.ReceivePathBenchmark.",
                   "com.github.auties00.parley.peer.RawDeliveryBenchmark.",
                   "com.github.auties00.parley.media.FrameMetadataBenchmark.",
                   "com.github.auties00.parley.peer.FrameInfoBenchmark.",
                   "com.github.auties00.parley.cc.GccBenchmark.feedbackWithoutEscapeAnalysis",
                   "com.github.auties00.parley.cc.GccBenchmark.packetSentWithoutEscapeAnalysis",
                   "com.github.auties00.parley.rtp.session.UlpfecSendBenchmark.",
                   "com.github.auties00.parley.jitter.VideoAssemblyBenchmark.insertPacketWithoutEscapeAnalysis",
                   "com.github.auties00.parley.jitter.VideoAssemblyBenchmark.insertTimedPacketWithoutEscapeAnalysis",
                   "com.github.auties00.parley.jitter.JitterBenchmark.timedAudioInsertPollWithoutEscapeAnalysis",
                   "com.github.auties00.parley.event.RetainedEventsBenchmark.publish[",
                   "com.github.auties00.parley.rtp.session.ArrivalObserverBenchmark.",
                   "com.github.auties00.parley.dtls.DtlsReceiveBenchmark.",
                   "com.github.auties00.parley.turn.TurnStreamSendBenchmark.sendChannelData",
                   "com.github.auties00.parley.rtp.session.RelayLayersBenchmark.",
                   "com.github.auties00.parley.net.SwitchablePathBenchmark.",
                   "com.github.auties00.parley.transport.SrtpKeyingFeaturesBenchmark.protect[cipherSuite=AES_CM_",
                   "com.github.auties00.parley.transport.SrtpKeyingFeaturesBenchmark.protectUnprotect[cipherSuite=AES_CM_",
                   "com.github.auties00.parley.transport.SrtpRekeyBenchmark.protectUnprotect[cipherSuite=AES_CM_",
                   "com.github.auties00.parley.transport.SrtpUnkeyedSourceBenchmark.protectUnprotect[cipherSuite=AES_CM_",
                   "com.github.auties00.parley.rtp.session.ExtensionPointsBenchmark.",
                   "com.github.auties00.parley.rtp.session.LossRecoveryBenchmark.",
                   "com.github.auties00.parley.rtp.ExtensionLayoutBenchmark.",
                   "com.github.auties00.parley.rtp.extension.HeaderExtensionCodecBenchmark.",
                   "com.github.auties00.parley.rtp.rtcp.RtcpCustomBenchmark.",
                   "com.github.auties00.parley.rtp.session.RtcpCustomReportBenchmark.",
                   "com.github.auties00.parley.rtp.session.CustomCongestionControllerBenchmark.",
                   "com.github.auties00.parley.rtp.session.RembSendTimeBenchmark.",
                   "com.github.auties00.parley.jitter.CustomFormatPlayoutBenchmark.",
                   "com.github.auties00.parley.jitter.PlayoutPolicyBenchmark.",
                   "com.github.auties00.parley.payload.CustomPayloadBenchmark.parse[",
                   "com.github.auties00.parley.payload.CustomPayloadBenchmark.packetize[",
                   "com.github.auties00.parley.payload.CustomPayloadBenchmark.assemble[",
                   "com.github.auties00.parley.payload.CustomPayloadBenchmark.depacketize[format=customAudio]",
                   "com.github.auties00.parley.payload.CustomPayloadBenchmark.depacketize[format=opus16k]",
                   "com.github.auties00.parley.payload.CustomPayloadBenchmark.assembleWithoutEscapeAnalysis[",
                   "com.github.auties00.parley.payload.CustomPayloadBenchmark.depacketizeWithoutEscapeAnalysis[")
ZERO_SLACK = 1
ZERO_PREFIXES = ("com.github.auties00.parley.datachannel.SctpRtoBenchmark.observeAndUpdate",
                 "com.github.auties00.parley.net.DatagramDemuxBenchmark.",
                 "com.github.auties00.parley.cc.PacerBenchmark.audioInline",
                 "com.github.auties00.parley.cc.PacerBenchmark.audioThreaded",
                 "com.github.auties00.parley.rtp.session.CustomCongestionControllerBenchmark.bufferLevel",
                 "com.github.auties00.parley.sframe.SFrameBenchmark.decrypt[suite=AES_128_CTR_",
                 "com.github.auties00.parley.sframe.SFrameBenchmark.encrypt[suite=AES_128_CTR_",
                 "com.github.auties00.parley.sframe.SFrameBenchmark.roundTrip[suite=AES_128_CTR_",
                 "com.github.auties00.parley.sframe.SFrameCustomBenchmark.")
STALE_FRACTION = 0.70
TIMED_STALE_FRACTION = 0.60
LOOSE_STALE_FRACTION = 0.50


def tolerance_of(name):
    if name.startswith(ZERO_PREFIXES + STRICT_PREFIXES):
        return 0.0
    if name.startswith(LOOSE_PREFIXES):
        return LOOSE_TOLERANCE
    if name.startswith(TIMED_PREFIXES):
        return TIMED_TOLERANCE
    return TOLERANCE


def slack_of(name):
    if name.startswith(ZERO_PREFIXES):
        return ZERO_SLACK
    return STRICT_SLACK if name.startswith(STRICT_PREFIXES) else SLACK


def stale_fraction_of(name):
    if name.startswith(LOOSE_PREFIXES):
        return LOOSE_STALE_FRACTION
    if name.startswith(TIMED_PREFIXES):
        return TIMED_STALE_FRACTION
    return STALE_FRACTION


def key(result):
    params = result.get("params") or {}
    suffix = ",".join(f"{name}={params[name]}" for name in sorted(params))
    return result["benchmark"] + (f"[{suffix}]" if suffix else "")


def allocations(path):
    with open(path, encoding="utf8") as file:
        results = json.load(file)
    figures = {}
    for result in results:
        secondary = result.get("secondaryMetrics", {}).get("gc.alloc.rate.norm")
        if secondary is not None:
            figures[key(result)] = secondary["score"]
    return figures


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    run = allocations(sys.argv[1])
    if not run:
        raise SystemExit("no allocation figures in " + sys.argv[1] + "; was the run made with -prof gc?")
    if "--write" in sys.argv[3:]:
        with open(sys.argv[2], "w", encoding="utf8") as file:
            json.dump({name: round(value, 1) for name, value in sorted(run.items())}, file, indent=2)
            file.write("\n")
        print(f"wrote {len(run)} baselines to {sys.argv[2]}")
        return
    with open(sys.argv[2], encoding="utf8") as file:
        baseline = json.load(file)
    failures = []
    stale = []
    unrecorded = []
    for name, value in sorted(run.items()):
        expected = baseline.get(name)
        if expected is None:
            print(f"  MISSING  {name}: {value:.0f} B/op (no baseline)")
            unrecorded.append(name)
            continue
        limit = expected * (1 + tolerance_of(name)) + slack_of(name)
        floor = expected * stale_fraction_of(name) - SLACK
        status = "REGRESSED" if value > limit else "STALE" if value < floor else "OK"
        print(f"  {status:9} {name}: {value:.0f} B/op (baseline {expected:.0f}, limit {limit:.0f}, floor {floor:.0f})")
        if value > limit:
            failures.append(name)
        elif value < floor:
            stale.append(name)
    for name in sorted(set(baseline) - set(run)):
        print(f"  unmeasured {name} (baseline {baseline[name]:.0f})")
    problems = []
    if failures:
        problems.append(f"{len(failures)} benchmark(s) allocate more than their baseline: " + ", ".join(failures))
    if stale:
        problems.append(f"{len(stale)} benchmark(s) allocate far less than their baseline, which would hide a "
                        "regression back to it (record the lower figures with --write): " + ", ".join(stale))
    if unrecorded:
        problems.append(f"{len(unrecorded)} benchmark(s) have no baseline (record them with --write): "
                        + ", ".join(unrecorded))
    if problems:
        raise SystemExit("; ".join(problems))
    print(f"{len(run)} benchmarks within their allocation baseline")


if __name__ == "__main__":
    main()
