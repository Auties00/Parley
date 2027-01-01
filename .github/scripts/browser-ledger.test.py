"""Tests browser-ledger.py.

Usage: python3 .github/scripts/browser-ledger.test.py

The ledgers are written the way BrowserChecks writes them: a header line, then scenario, judgement, record, judge
and detail separated by tabs.
"""
import contextlib
import importlib.util
import io
import os
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("browser_ledger", os.path.join(HERE, "browser-ledger.py"))
LEDGER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(LEDGER)


def run(*arguments):
    """Runs the script with arguments; returns (exit code or message, standard output)."""
    saved_argv, saved_env = sys.argv, dict(os.environ)
    sys.argv = ["browser-ledger.py", *arguments]
    os.environ.pop("GITHUB_ACTIONS", None)
    os.environ.pop("GITHUB_STEP_SUMMARY", None)
    output = io.StringIO()
    code = 0
    try:
        with contextlib.redirect_stdout(output):
            LEDGER.main()
    except SystemExit as exit:
        code = exit.code if exit.code is not None else 0
    finally:
        sys.argv = saved_argv
        os.environ.clear()
        os.environ.update(saved_env)
    return code, output.getvalue()


def errors(output):
    return [line[len("error: "):] for line in output.splitlines() if line.startswith("error: ")]


def row(scenario, judgement, record, detail="-"):
    return "\t".join((scenario, judgement, record, "judge", detail)) + "\n"


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.directory)

    def ledger(self, browser, *rows):
        with open(os.path.join(self.directory, browser + ".tsv"), "w", encoding="utf-8", newline="\n") as file:
            file.write("# scenario\tjudgement\trecord\tjudge\tdetail\n")
            file.writelines(rows)

    def test_every_outcome_adds_up(self):
        self.ledger("chrome", row("call @1", "negotiated", "planned"), row("call @1", "counters", "planned"),
                    row("call @1", "-", "difference", "approved stats.x"), row("call @1", "negotiated", "let through"),
                    row("call @1", "counters", "failed"), row("frames @2", "frames VP8", "planned"),
                    row("frames @2", "frames VP8", "skipped"), row("dtls @3", "negotiated", "planned"),
                    row("dtls @3", "negotiated", "agreed"), row("x @4", "counters", "planned"),
                    row("x @4", "counters", "not reached"))
        code, output = run("check", "--require", "chrome", self.directory)
        self.assertEqual(0, code, output)
        self.assertIn("chrome: 5 planned = 1 agreed + 1 let through + 1 failed + 1 skipped + 1 not reached;", output)

    def test_planned_judgement_without_outcome_fails(self):
        self.ledger("firefox", row("call @1", "negotiated", "planned"), row("call @1", "counters", "planned"),
                    row("call @1", "negotiated", "agreed"))
        code, output = run("check", self.directory)
        self.assertNotEqual(0, code)
        self.assertEqual(["firefox: call @1 planned counters and recorded no outcome for it"], errors(output))
        self.assertIn("1 without one outcome", output)

    def test_two_outcomes_fail(self):
        self.ledger("chrome", row("a @1", "counters", "planned"), row("a @1", "counters", "agreed"),
                    row("a @1", "counters", "failed"))
        code, output = run("check", self.directory)
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)

    def test_unplanned_outcome_fails(self):
        self.ledger("chrome", row("a @1", "counters", "agreed"))
        code, output = run("check", self.directory)
        self.assertNotEqual(0, code)
        self.assertEqual(["chrome: a @1 recorded agreed for counters, which it never planned"], errors(output))

    def test_planned_twice_fails(self):
        self.ledger("chrome", row("a @1", "counters", "planned"), row("a @1", "counters", "planned"),
                    row("a @1", "counters", "agreed"))
        code, output = run("check", self.directory)
        self.assertNotEqual(0, code)
        self.assertEqual(["chrome: a @1 planned counters 2 times"], errors(output))

    def test_malformed_row_fails(self):
        self.ledger("chrome", "a\tb\tagreed-ish\tj\td\n")
        code, output = run("check", self.directory)
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)

    def test_required_browser_without_ledger_fails(self):
        self.ledger("chrome", row("a @1", "counters", "planned"), row("a @1", "counters", "agreed"))
        code, output = run("check", "--require", "chrome,firefox", self.directory)
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)
        self.assertIn("firefox: no ledger", errors(output)[0])

    def test_required_browser_that_planned_nothing_fails(self):
        self.ledger("chrome", row("a @1", "-", "difference", "approved x"))
        code, output = run("check", "--require", "chrome", self.directory)
        self.assertNotEqual(0, code)
        self.assertEqual(["chrome: the ledger plans no judgement"], errors(output))

    def test_comparisons_are_counted_apart(self):
        self.ledger("chrome", row("call @1", "counters", "planned"),
                    row("call @1", "counters", "compared", "agreed: messages Parley sent on channel chat: both 2"),
                    row("call @1", "counters", "compared", "failed: SSRC 1: the browser sent 3 packets more"),
                    row("call @1", "counters", "failed"))
        code, output = run("check", "--require", "chrome", self.directory)
        self.assertEqual(0, code, output)
        self.assertIn("chrome: 1 planned = 0 agreed + 0 let through + 1 failed + 0 skipped + 0 not reached; "
                      "1 comparisons agreed, 1 failed", output)

    def test_judgement_with_a_failed_comparison_cannot_agree(self):
        self.ledger("chrome", row("call @1", "counters", "planned"),
                    row("call @1", "counters", "compared", "failed: bytes Parley sent on channel chat"),
                    row("call @1", "counters", "agreed"))
        code, output = run("check", self.directory)
        self.assertNotEqual(0, code)
        self.assertEqual(["chrome: call @1 recorded 1 failed comparisons for counters, whose outcome is agreed"],
                         errors(output))

    def test_comparison_without_plan_fails(self):
        self.ledger("chrome", row("call @1", "counters", "compared", "agreed: x"))
        code, output = run("check", self.directory)
        self.assertNotEqual(0, code)
        self.assertEqual(["chrome: call @1 recorded comparisons for counters, which it never planned"],
                         errors(output))

    def test_comparison_without_verdict_is_malformed(self):
        self.ledger("chrome", row("call @1", "counters", "planned"), row("call @1", "counters", "compared", "x"),
                    row("call @1", "counters", "agreed"))
        code, output = run("check", self.directory)
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)

    def test_missing_directory_fails_only_when_required(self):
        missing = os.path.join(self.directory, "none")
        self.assertEqual(0, run("check", missing)[0])
        self.assertNotEqual(0, run("check", "--require", "safari", missing)[0])


if __name__ == "__main__":
    unittest.main()
