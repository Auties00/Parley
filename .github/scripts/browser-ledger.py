#!/usr/bin/env python3
"""Checks the ledgers of the browser checks: every judgement a scenario planned has exactly one outcome.

Usage: browser-ledger.py check [--require <browser>[,<browser>...]] <directory>

The browser scenarios write target/browser-checks/<browser>.tsv (BrowserChecks): when a scenario starts, one
`planned` row per judgement it will make (the browser's report of what was negotiated, the quiesced counters, the
frames of a stream, what a stream cost on the wire), then one outcome row for each: `agreed`, `let through` (an
approved row of browser-differences.tsv let part of it through), `failed`, `skipped` or `not reached` (a failure
earlier in the scenario stopped it before this judgement). `difference` rows name each difference a scenario met and
count for no judgement. `compared` rows name each comparison a judgement made (one per counter pair of the quiesced
counters), their detail starting `agreed: ` or `failed: `; they count for no judgement, but a judgement with a failed
comparison cannot have agreed or been let through, and a comparison needs a planned judgement.

The check fails when a planned judgement has no outcome or more than one, when an outcome has no plan, when a row is
malformed, and when a browser --require names has no ledger or planned nothing, so a run in which a check silently
did not run, or the JVM died mid-scenario, cannot look complete. It prints, per browser, planned = agreed + let
through + failed + skipped + not reached.
"""
import argparse
import collections
import os
import sys

OUTCOMES = ("agreed", "let through", "failed", "skipped", "not reached")


def read(path, problems):
    """The rows of one ledger: (scenario, judgement, record, judge, detail)."""
    rows = []
    with open(path, encoding="utf-8") as file:
        for number, line in enumerate(file, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) != 5 or fields[2] not in ("planned", "difference", "compared") + OUTCOMES or (
                    fields[2] == "compared" and not fields[4].startswith(("agreed: ", "failed: "))):
                problems.append("%s:%d: a row is scenario, judgement, record, judge and detail: %s"
                                % (path, number, line[:200]))
                continue
            rows.append(fields)
    return rows


def check_ledger(browser, rows, problems):
    """Checks one browser's rows and returns its totals: planned, then each outcome."""
    planned = collections.Counter()
    outcomes = collections.defaultdict(list)
    comparisons = collections.defaultdict(collections.Counter)
    for scenario, judgement, record, _, detail in rows:
        if record == "difference":
            continue
        if record == "compared":
            comparisons[(scenario, judgement)][detail.split(":", 1)[0]] += 1
            continue
        if record == "planned":
            planned[(scenario, judgement)] += 1
        else:
            outcomes[(scenario, judgement)].append(record)
    for key, count in sorted(planned.items()):
        if count > 1:
            problems.append("%s: %s planned %s %d times" % (browser, key[0], key[1], count))
        made = outcomes.get(key, [])
        if not made:
            problems.append("%s: %s planned %s and recorded no outcome for it" % (browser, key[0], key[1]))
        elif len(made) > 1:
            problems.append("%s: %s recorded %d outcomes for %s: %s" % (browser, key[0], len(made), key[1],
                                                                     ", ".join(made)))
    for key in sorted(set(outcomes) - set(planned)):
        problems.append("%s: %s recorded %s for %s, which it never planned" % (browser, key[0],
                                                                             ", ".join(outcomes[key]), key[1]))
    for key, counts in sorted(comparisons.items()):
        if key not in planned:
            problems.append("%s: %s recorded comparisons for %s, which it never planned" % (browser, key[0], key[1]))
        elif counts["failed"] and any(made in ("agreed", "let through") for made in outcomes.get(key, [])):
            problems.append("%s: %s recorded %d failed comparisons for %s, whose outcome is %s"
                            % (browser, key[0], counts["failed"], key[1], ", ".join(outcomes[key])))
    totals = collections.Counter()
    for key in planned:
        made = outcomes.get(key, [])
        if len(made) == 1:
            totals[made[0]] += 1
    compared = collections.Counter()
    for counts in comparisons.values():
        compared.update(counts)
    return len(planned), totals, compared


def check(arguments):
    problems = []
    required = [name for name in (arguments.require or "").split(",") if name]
    ledgers = {}
    if os.path.isdir(arguments.directory):
        for name in sorted(os.listdir(arguments.directory)):
            if name.endswith(".tsv"):
                ledgers[name[:-4]] = read(os.path.join(arguments.directory, name), problems)
    for browser in required:
        if browser not in ledgers:
            problems.append("%s: no ledger in %s: no browser scenario planned a judgement" % (browser,
                                                                                             arguments.directory))
    for browser, rows in sorted(ledgers.items()):
        planned, totals, compared = check_ledger(browser, rows, problems)
        if browser in required and planned == 0:
            problems.append("%s: the ledger plans no judgement" % browser)
        made = sum(totals.values())
        print("%s: %d planned = %s%s; %d comparisons agreed, %d failed"
              % (browser, planned, " + ".join("%d %s" % (totals[outcome], outcome) for outcome in OUTCOMES),
                 "" if made == planned else ", %d without one outcome" % (planned - made), compared["agreed"],
                 compared["failed"]))
    for problem in problems:
        print("::error::%s" % problem if os.environ.get("GITHUB_ACTIONS") else "error: " + problem)
    target = os.environ.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as file:
            file.write("### Browser check ledgers\n\n")
            for problem in problems:
                file.write("- %s\n" % problem.replace("|", "\\|"))
            file.write("\n")
    if problems:
        sys.exit("browser ledgers: %d problem(s)" % len(problems))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    checking = commands.add_parser("check")
    checking.add_argument("--require")
    checking.add_argument("directory")
    arguments = parser.parse_args()
    {"check": check}[arguments.command](arguments)


if __name__ == "__main__":
    main()
