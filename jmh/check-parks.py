"""Checks the thread parks per operation of a JMH run against the recorded baseline.

Usage: python3 check-parks.py <jmh results.json> <park-baseline.json> [--write]

The parks per operation (parks.per.op, from -prof com.github.auties00.parley.jmh.ThreadParkProfiler) count the
hand-offs of an operation between threads: each costs a park of the thread that waits and of the carrier the woken
virtual thread ran on. They depend on how the threads interleave rather than on the machine's speed, so unlike the
times they can gate a change on a shared runner, within a wide margin: a benchmark fails when it parks more than its
baseline by more than TOLERANCE (relative) plus SLACK parks per operation, which one more hand-off per operation passes
and a pipeline of threads in place of the calls of one thread does not. A benchmark the run measured but the baseline
lacks fails the check; a baseline the run did not measure is reported. --write replaces the baseline with the run's
figures.

The benchmarks of a path that must hand no packet to another thread (TIGHT_PREFIXES: the relay path, both ways)
fail beyond TIGHT_SLACK parks per operation over their baseline, and beyond TIGHT_CEILING whatever their baseline:
the parks they record come from the threads that run beside the path, not from the path, so one more hand-off per
packet, a whole park per operation, fails them.
"""
import json
import sys

TOLERANCE = 0.50
SLACK = 0.75
TIGHT_SLACK = 0.35
TIGHT_CEILING = 0.95
TIGHT_PREFIXES = ("com.github.auties00.parley.datachannel.RelayPathBenchmark.",)


def limit_of(name, expected):
    if name.startswith(TIGHT_PREFIXES):
        return min(expected + TIGHT_SLACK, TIGHT_CEILING)
    return expected * (1 + TOLERANCE) + SLACK


def key(result):
    params = result.get("params") or {}
    suffix = ",".join(f"{name}={params[name]}" for name in sorted(params))
    return result["benchmark"] + (f"[{suffix}]" if suffix else "")


def parks(path):
    with open(path, encoding="utf8") as file:
        results = json.load(file)
    figures = {}
    for result in results:
        secondary = result.get("secondaryMetrics", {}).get("parks.per.op")
        if secondary is not None:
            figures[key(result)] = secondary["score"]
    return figures


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    run = parks(sys.argv[1])
    if not run:
        raise SystemExit("no park figures in " + sys.argv[1] + "; was the run made with -prof "
                         "com.github.auties00.parley.jmh.ThreadParkProfiler?")
    if "--write" in sys.argv[3:]:
        with open(sys.argv[2], "w", encoding="utf8") as file:
            json.dump({name: round(value, 2) for name, value in sorted(run.items())}, file, indent=2)
            file.write("\n")
        print(f"wrote {len(run)} baselines to {sys.argv[2]}")
        return
    with open(sys.argv[2], encoding="utf8") as file:
        baseline = json.load(file)
    failures = []
    unrecorded = []
    for name, value in sorted(run.items()):
        expected = baseline.get(name)
        if expected is None:
            print(f"  MISSING   {name}: {value:.2f} parks/op (no baseline)")
            unrecorded.append(name)
            continue
        limit = limit_of(name, expected)
        status = "REGRESSED" if value > limit else "OK"
        print(f"  {status:9} {name}: {value:.2f} parks/op (baseline {expected:.2f}, limit {limit:.2f})")
        if value > limit:
            failures.append(name)
    for name in sorted(set(baseline) - set(run)):
        print(f"  unmeasured {name} (baseline {baseline[name]:.2f})")
    problems = []
    if failures:
        problems.append(f"{len(failures)} benchmark(s) park more than their baseline: " + ", ".join(failures))
    if unrecorded:
        problems.append(f"{len(unrecorded)} benchmark(s) have no baseline (record them with --write): "
                        + ", ".join(unrecorded))
    if problems:
        raise SystemExit("; ".join(problems))
    print(f"{len(run)} benchmarks within their park baseline")


if __name__ == "__main__":
    main()
