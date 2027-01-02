"""Tests test-accounting.py.

Usage: python3 .github/scripts/test-accounting.test.py

The data under testdata/accounting is a real run: surefire 3.5.2 and the accounting listener over
test/.../accounting/AccountingFixtures (one test of every fate, a container that fails and one that aborts, a
disabled class, a nested class, dynamic and parameterized tests), with the reports' properties and stack traces
removed. It holds what surefire really does with each fate (a container that aborts is reported as nothing), so the
cross-check is tested against surefire's behaviour, not against a model of it.
"""
import contextlib
import importlib.util
import io
import os
import re
import shutil
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("test_accounting", os.path.join(HERE, "test-accounting.py"))
ACCOUNTING = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ACCOUNTING)
DATA = os.path.join(HERE, "testdata", "accounting")
FIXTURES = "com.github.auties00.parley.accounting.AccountingFixtures"

# The classes of the captured run whose tests all passed or were skipped: 11 test cases, 2 skipped
CLEAN = ("AccountingFixtures$WithNested", "AccountingFixtures$WithNested$Inner", "AccountingFixtures$DisabledClass",
         "AccountingFixtures$BeforeAllAborts", "TestAccountingListenerTest", "FuzzInputsTest")
CLEAN_LOG = "[INFO] Results:\n[INFO] \n[WARNING] Tests run: 11, Failures: 0, Errors: 0, Skipped: 2\n"


def run(*arguments, env=None):
    """Runs the script with arguments; returns (exit code or message, standard output)."""
    saved_argv, saved_env = sys.argv, dict(os.environ)
    sys.argv = ["test-accounting.py", *arguments]
    os.environ.pop("GITHUB_ACTIONS", None)
    os.environ.pop("GITHUB_STEP_SUMMARY", None)
    os.environ.update(env or {})
    output = io.StringIO()
    code = 0
    try:
        with contextlib.redirect_stdout(output):
            ACCOUNTING.main()
    except SystemExit as exit:
        code = exit.code if exit.code is not None else 0
    finally:
        sys.argv = saved_argv
        os.environ.clear()
        os.environ.update(saved_env)
    return code, output.getvalue()


class Build:
    """A copy of the captured run in a temporary directory, to change before a check."""

    def __init__(self, directory, classes=None):
        self.reports = os.path.join(directory, "surefire-reports")
        self.accounting = os.path.join(directory, "test-accounting")
        self.log = os.path.join(directory, "maven.log")
        os.makedirs(self.reports)
        os.makedirs(self.accounting)
        for name in os.listdir(os.path.join(DATA, "surefire-reports")):
            if classes is None or any(name.endswith("." + cls + ".xml") for cls in classes):
                shutil.copy(os.path.join(DATA, "surefire-reports", name), self.reports)
        with open(os.path.join(DATA, "test-accounting", "session-fixtures.tsv"), encoding="utf-8") as file:
            rows = [line for line in file if classes is None or any(
                ("." + cls + "\t") in line.split("\t", 3)[2] + "\t" for cls in classes)]
        self.write_rows(rows)
        if classes is None:
            shutil.copy(os.path.join(DATA, "maven.log"), self.log)
        else:
            with open(self.log, "w", encoding="utf-8") as file:
                file.write(CLEAN_LOG)

    def write_rows(self, rows, name="session-fixtures.tsv"):
        with open(os.path.join(self.accounting, name), "w", encoding="utf-8", newline="\n") as file:
            file.writelines(rows)

    def rows(self):
        with open(os.path.join(self.accounting, "session-fixtures.tsv"), encoding="utf-8") as file:
            return file.readlines()

    def report(self, cls):
        return os.path.join(self.reports, "TEST-com.github.auties00.parley." + cls + ".xml")

    def edit_report(self, cls, change):
        path = self.report(cls)
        with open(path, encoding="utf-8") as file:
            text = file.read()
        changed = change(text)
        assert changed != text, "the edit changed nothing"
        with open(path, "w", encoding="utf-8", newline="\n") as file:
            file.write(changed)

    def check(self, *extra, log=True, env=None):
        arguments = ["check", "--job", "local", "--reports", self.reports, "--accounting", self.accounting]
        if log:
            arguments += ["--log", self.log]
        return run(*arguments, *extra, env=env)


def errors(output):
    return [line[len("error: "):] for line in output.splitlines() if line.startswith("error: ")]


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.directory)

    def build(self, classes=CLEAN):
        return Build(os.path.join(self.directory, "build"), classes)

    def test_clean_run_passes_and_names_every_skip(self):
        code, output = self.build().check()
        self.assertEqual(0, code, output)
        self.assertIn("planned 13, run 9 (passed 9, failed 0), skipped 4 (disabled 2, assumption 2), blocked 0, "
                      "rejected 0; surefire 11 test cases", output)
        # the two tests of the aborted container, which surefire reports as nothing at all, are named
        self.assertIn("aborted %s$BeforeAllAborts.first(): aborted container" % FIXTURES, output)
        self.assertIn("aborted %s$BeforeAllAborts.second(): aborted container" % FIXTURES, output)
        self.assertIn("skipped %s$DisabledClass.first(): planned class skip" % FIXTURES, output)

    def test_captured_run_reports_exactly_its_planned_failures(self):
        code, output = self.build(classes=None).check()
        self.assertNotEqual(0, code)
        self.assertEqual(sorted([
            "blocked %s$BeforeAllFails.first(): failed container AccountingFixtures$BeforeAllFails: "
            "java.lang.IllegalStateException: planned container failure" % FIXTURES,
            "blocked %s$BeforeAllFails.second(): failed container AccountingFixtures$BeforeAllFails: "
            "java.lang.IllegalStateException: planned container failure" % FIXTURES,
            "failed %s$BeforeAllFails.%s$BeforeAllFails: java.lang.IllegalStateException: planned container failure"
            % (FIXTURES, FIXTURES),
            "failed %s$Mixed.fails(): org.opentest4j.AssertionFailedError: planned failure" % FIXTURES,
            "failed %s$Mixed.throwsError(): java.lang.IllegalStateException: planned error" % FIXTURES,
            "failed %s$Mixed.values(int)[3]: org.opentest4j.AssertionFailedError: planned parameter failure ==> "
            "expected: <true> but was: <false>" % FIXTURES,
        ]), sorted(errors(output)))
        self.assertIn("planned 25, run 16 (passed 13, failed 3), skipped 7 (disabled 3, assumption 4), blocked 2", output)

    def test_execution_with_a_report_suffix_matches_its_class(self):
        # an execution with a reportNameSuffix (the pom's heap and exclusive-bind executions) names its test cases'
        # class "Class(suffix)" in a report of its own, while the accounting names the class
        build = self.build()
        source = build.report("fuzz.FuzzInputsTest")
        with open(source, encoding="utf-8") as file:
            text = file.read()
        suffixed = text.replace('classname="com.github.auties00.parley.fuzz.FuzzInputsTest"',
                                'classname="com.github.auties00.parley.fuzz.FuzzInputsTest(heap)"')
        self.assertNotEqual(text, suffixed)
        with open(source[:-len(".xml")] + "-heap.xml", "w", encoding="utf-8") as file:
            file.write(suffixed)
        build.write_rows([row for row in build.rows() if "\tcom.github.auties00.parley.fuzz.FuzzInputsTest\t" in row],
                         name="session-heap.tsv")
        code, output = build.check(log=False)
        self.assertEqual(0, code, output)
        self.assertIn("surefire 14 test cases", output)

    def test_flaky_failure_fails(self):
        build = self.build()
        build.edit_report("fuzz.FuzzInputsTest", lambda text: re.sub(
            r'(<testcase name="campaigns"[^>]*)/>',
            r'\1><flakyFailure message="planned flake" type="java.lang.AssertionError">'
            r'<stackTrace>java.lang.AssertionError: planned flake</stackTrace></flakyFailure></testcase>',
            text))
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertEqual(["flakyFailure com.github.auties00.parley.fuzz.FuzzInputsTest.campaigns: failed, then passed "
                          "when run again: planned flake"], errors(output))

    def test_rerun_error_fails(self):
        build = self.build()
        build.edit_report("fuzz.FuzzInputsTest", lambda text: re.sub(
            r'(<testcase name="campaigns"[^>]*)/>',
            r'\1><rerunError message="again" type="java.lang.IllegalStateException"/></testcase>', text))
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)
        self.assertIn("rerunError", errors(output)[0])

    def test_rerun_inside_a_test_fails_and_is_named(self):
        build = self.build()
        with open(os.path.join(build.accounting, "reruns-42.reruns"), "w", encoding="utf-8", newline="\n") as file:
            file.write("com.example.CodecTest\tparleyToFfmpeg\t[3] VP8 libvpx\tRTP: missed 2 packets\n")
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertEqual(["rerun inside the test com.example.CodecTest.parleyToFfmpeg [3] VP8 libvpx: RTP: missed 2 "
                          "packets"], errors(output))
        self.assertIn("reruns inside tests (1):\n  com.example.CodecTest.parleyToFfmpeg [3] VP8 libvpx: RTP: missed 2 "
                      "packets", output)
        # the clean run itself records none
        self.assertIn("rejected 0", output)

    def test_malformed_rerun_row_is_rejected(self):
        build = self.build()
        with open(os.path.join(build.accounting, "reruns-42.reruns"), "w", encoding="utf-8", newline="\n") as file:
            file.write("com.example.CodecTest\tparleyToFfmpeg\n")
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)
        self.assertIn("malformed rerun row", errors(output)[0])
        self.assertIn("rejected 1", output)

    def test_session_that_never_ended_fails(self):
        build = self.build()
        with open(os.path.join(build.accounting, "session-1-2-3.started"), "w", encoding="utf-8") as file:
            file.write("planned\t40\n")
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertEqual(["session session-1-2-3 started (planned\t40) and never ended: its JVM died or was killed"],
                         errors(output))
        self.assertIn("rejected 1", output)

    def test_reported_test_without_accounting_fails(self):
        build = self.build()
        build.write_rows([row for row in build.rows() if "\tcampaigns()\t" not in row])
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertEqual(["surefire reported passed com.github.auties00.parley.fuzz.FuzzInputsTest.campaigns 1 time(s) "
                          "more than the accounting holds"], errors(output))

    def test_planned_test_without_report_fails(self):
        # a test that ran but is in no report, as when a JVM dies after the test and before its report is written
        build = self.build()
        build.edit_report("fuzz.FuzzInputsTest", lambda text: re.sub(r'\s*<testcase name="campaigns"[^>]*/>', "", text)
                          .replace('tests="3"', 'tests="2"'))
        code, output = build.check(log=False)
        self.assertNotEqual(0, code)
        self.assertEqual(["the accounting holds passed com.github.auties00.parley.fuzz.FuzzInputsTest.campaigns 1 "
                          "time(s) more than surefire reported"], errors(output))

    FACTORY = ("[engine:junit-jupiter]/[class:com.github.auties00.parley.fuzz.FuzzInputsTest]/[test-factory:replay()]"
               "\tcom.github.auties00.parley.fuzz.FuzzInputsTest\tcom.github.auties00.parley.fuzz.FuzzInputsTest"
               "\treplay()\tcontainer\tfailed\t-1\tjava.lang.AssertionError: a check at the end of the factory\n")

    def test_failed_factory_is_one_case_named_after_it(self):
        # a test factory that fails itself (the watchdog's check at its end) is a container that surefire reports as
        # one failed test case named after the method, not as a class error with an empty name
        build = self.build()
        build.write_rows(build.rows() + [self.FACTORY])
        build.edit_report("fuzz.FuzzInputsTest", lambda text: text.replace(
            '<testcase name="campaigns"', '<testcase name="replay" classname="com.github.auties00.parley.fuzz.'
            'FuzzInputsTest" time="0.1"><failure message="a check at the end of the factory" type="java.lang.'
            'AssertionError">a check at the end of the factory</failure></testcase><testcase name="campaigns"', 1)
                          .replace('tests="3"', 'tests="4"').replace('failures="0"', 'failures="1"'))
        code, output = build.check(log=False)
        self.assertNotEqual(0, code)
        self.assertEqual([], [error for error in errors(output) if "more than" in error or "container" in error])
        self.assertTrue(any("FuzzInputsTest" in error and "replay" in error for error in errors(output)),
                        errors(output))

    def test_failed_factory_without_its_case_fails(self):
        build = self.build()
        build.write_rows(build.rows() + [self.FACTORY])
        code, output = build.check(log=False)
        self.assertNotEqual(0, code)
        self.assertIn("the accounting holds failed com.github.auties00.parley.fuzz.FuzzInputsTest.replay 1 time(s) "
                      "more than surefire reported", errors(output))

    def test_wrong_fate_fails(self):
        build = self.build()
        build.write_rows([row.replace("\tpassed\t", "\tfailed\t") if "\tcampaigns()\t" in row else row
                          for row in build.rows()])
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertIn("surefire reported passed com.github.auties00.parley.fuzz.FuzzInputsTest.campaigns 1 time(s) "
                      "more than the accounting holds", errors(output))
        self.assertIn("the accounting holds failed com.github.auties00.parley.fuzz.FuzzInputsTest.campaigns 1 time(s) "
                      "more than surefire reported", errors(output))

    def test_suite_counts_that_disagree_with_its_cases_fail(self):
        build = self.build()
        build.edit_report("fuzz.FuzzInputsTest", lambda text: text.replace('skipped="0"', 'skipped="1"', 1))
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertEqual(["TEST-com.github.auties00.parley.fuzz.FuzzInputsTest.xml declares skipped=1 but holds 0"],
                         errors(output))

    def test_log_totals_that_disagree_fail(self):
        build = self.build()
        with open(build.log, "w", encoding="utf-8") as file:
            file.write(CLEAN_LOG.replace("Tests run: 11", "Tests run: 12"))
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertEqual(["Maven log totals tests=12 over 1 execution(s), the reports 11"], errors(output))

    def test_log_sums_every_execution(self):
        build = self.build()
        with open(build.log, "w", encoding="utf-8") as file:
            file.write("[INFO] Results:\n[WARNING] Tests run: 7, Failures: 0, Errors: 0, Skipped: 2\n"
                       "[INFO] Tests run: 4, Failures: 0, Errors: 0, Skipped: 0, Time elapsed: 1 s -- in X\n"
                       "[INFO] Results:\n[INFO] Tests run: 4, Failures: 0, Errors: 0, Skipped: 0\n")
        code, output = build.check()
        self.assertEqual(0, code, output)

    TWO_EXECUTIONS = ("[INFO] --- surefire:3.5.2:test (default-test) @ parley ---\n"
                      "[INFO] Results:\n[WARNING] Tests run: 7, Failures: 0, Errors: 0, Skipped: 2\n"
                      "[INFO] --- surefire:3.5.2:test (heap) @ parley ---\n"
                      "[INFO] Results:\n[INFO] Tests run: 4, Failures: 0, Errors: 0, Skipped: 0\n")

    def test_every_named_execution_ran(self):
        build = self.build()
        with open(build.log, "w", encoding="utf-8") as file:
            file.write(self.TWO_EXECUTIONS)
        code, output = build.check("--executions", "default-test,heap")
        self.assertEqual(0, code, output)
        self.assertIn("execution heap: 4 test cases, 0 failures, 0 errors, 0 skipped", output)

    def test_an_execution_maven_never_reached_fails(self):
        # Maven stopped after a failed default-test: heap never started, and its tests are planned nowhere
        build = self.build()
        with open(build.log, "w", encoding="utf-8") as file:
            file.write(self.TWO_EXECUTIONS.split("[INFO] --- surefire:3.5.2:test (heap)")[0]
                       .replace("Tests run: 7", "Tests run: 11"))
        code, output = build.check("--executions", "default-test,heap")
        self.assertNotEqual(0, code)
        self.assertEqual(["Maven log: the surefire execution heap never started, so none of its tests was planned or "
                          "run (did Maven stop at a failed execution before it?)"], errors(output))

    def test_an_execution_without_a_summary_fails(self):
        build = self.build()
        with open(build.log, "w", encoding="utf-8") as file:
            file.write(self.TWO_EXECUTIONS.replace("[INFO] Results:\n[INFO] Tests run: 4, Failures: 0, Errors: 0, "
                                                   "Skipped: 0\n", "[INFO] BUILD FAILURE\n")
                       .replace("Tests run: 7", "Tests run: 11"))
        code, output = build.check("--executions", "default-test,heap")
        self.assertNotEqual(0, code)
        self.assertIn("execution heap started and wrote no summary", errors(output)[0])

    def test_log_without_a_summary_fails(self):
        build = self.build()
        with open(build.log, "w", encoding="utf-8") as file:
            file.write("[INFO] BUILD FAILURE\n")
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertIn("holds no surefire summary", errors(output)[0])

    def test_crashed_fork_fails(self):
        build = self.build()
        with open(build.log, "a", encoding="utf-8") as file:
            file.write("[ERROR] ExecutionException The forked VM terminated without properly saying goodbye. VM crash "
                       "or System.exit called?\n")
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)
        self.assertIn("The forked VM terminated", errors(output)[0])

    def test_flakes_in_the_log_fail(self):
        build = self.build()
        with open(build.log, "w", encoding="utf-8") as file:
            file.write(CLEAN_LOG.replace("Skipped: 2", "Skipped: 2, Flakes: 1"))
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertEqual(["Maven log: 1 flaky test(s) in one execution"], errors(output))

    def test_never_reported_test_fails(self):
        build = self.build()
        build.write_rows(["[engine:junit-jupiter]/[class:X]/[method:lost()]\tX\tX\tlost()\tstatic"
                                         "\tnot-run\t-1\t\n"], name="session-lost.tsv")
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertIn("planned and never reported: X.lost()", errors(output))

    def test_malformed_row_is_rejected(self):
        build = self.build()
        build.write_rows(["not\ta\trow\n"], name="session-bad.tsv")
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertIn("rejected 1", output)
        self.assertEqual(1, len(errors(output)), output)

    def test_missing_accounting_fails(self):
        build = self.build()
        shutil.rmtree(build.accounting)
        code, output = build.check()
        self.assertNotEqual(0, code)
        self.assertIn("no accounting directory", errors(output)[0])

    def test_outcomes_and_summary(self):
        build = self.build()
        out = os.path.join(self.directory, "outcomes.tsv")
        summary = os.path.join(self.directory, "summary.md")
        code, output = build.check("--out", out, env={"GITHUB_STEP_SUMMARY": summary})
        self.assertEqual(0, code, output)
        with open(out, encoding="utf-8") as file:
            rows = [line.rstrip("\n").split("\t") for line in file if not line.startswith("#")]
        self.assertEqual(13, len(rows))
        self.assertTrue(all(row[0] == "local" and len(row) == 6 for row in rows))
        self.assertIn(["local", FIXTURES + "$DisabledClass", "first()", "skipped", "-1", "planned class skip"], rows)
        with open(summary, encoding="utf-8") as file:
            text = file.read()
        self.assertIn("4 skipped test(s)", text)
        self.assertIn("| %s$BeforeAllAborts | first() | assumption |" % FIXTURES, text)

    def test_summary_is_cut_below_the_step_limit(self):
        # GitHub drops a step summary over 1 MiB whole; the accounting line must survive the cut
        build = self.build()
        summary = os.path.join(self.directory, "summary.md")
        saved = ACCOUNTING.SUMMARY_BYTES
        ACCOUNTING.SUMMARY_BYTES = 400
        try:
            code, output = build.check(env={"GITHUB_STEP_SUMMARY": summary})
        finally:
            ACCOUNTING.SUMMARY_BYTES = saved
        self.assertEqual(0, code, output)
        with open(summary, encoding="utf-8") as file:
            text = file.read()
        self.assertLessEqual(len(text.encode("utf-8")), 400)
        self.assertTrue(text.startswith("### Test accounting: local"), text)
        self.assertIn("planned", text)
        self.assertRegex(text, r"The summary is cut here: .* \(\d+ bytes left out\)")
        self.assertNotIn("| %s$BeforeAllAborts | first() | assumption |" % FIXTURES, text)

    def test_outcomes_after_the_executions_of_the_log(self):
        # every CI job passes both: the lines per execution must leave the tests to write intact
        build = self.build()
        with open(build.log, "w", encoding="utf-8") as file:
            file.write("[INFO] --- surefire:3.5.2:test (default-test) @ parley ---\n" + CLEAN_LOG)
        out = os.path.join(self.directory, "outcomes.tsv")
        code, output = build.check("--executions", "default-test", "--out", out)
        self.assertEqual(0, code, output)
        self.assertIn("execution default-test: 11 test cases", output)
        with open(out, encoding="utf-8") as file:
            rows = [line for line in file if not line.startswith("#")]
        self.assertEqual(13, len(rows))


def outcome(job, cls, name, fate, reason=""):
    return "\t".join((job, cls, name, fate, "1" if fate in ("passed", "failed") else "-1", reason)) + "\n"


class CoverTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.directory)

    def write(self, name, *rows):
        path = os.path.join(self.directory, name)
        with open(path, "w", encoding="utf-8") as file:
            file.write("# job\tclass\tname\toutcome\tmillis\treason\n")
            file.writelines(rows)
        return path

    def test_skipped_on_one_system_and_passed_on_another_passes(self):
        linux = self.write("linux.tsv", outcome("linux", "A", "t()", "passed"))
        mac = self.write("mac.tsv", outcome("mac", "A", "t()", "aborted", "not real-time"))
        code, output = run("cover", "--jobs", "linux,mac", linux, mac)
        self.assertEqual(0, code, output)

    def test_skipped_everywhere_fails(self):
        linux = self.write("linux.tsv", outcome("linux", "A", "t()", "aborted", "slow host"),
                           outcome("linux", "A", "u()", "passed"))
        mac = self.write("mac.tsv", outcome("mac", "A", "t()", "skipped", "disabled"))
        code, output = run("cover", "--jobs", "linux,mac", linux, mac)
        self.assertNotEqual(0, code)
        self.assertEqual(["skipped in every job that planned it (linux, mac): A.t(): disabled / slow host"],
                         errors(output))

    def test_a_test_that_failed_somewhere_ran(self):
        linux = self.write("linux.tsv", outcome("linux", "A", "t()", "failed", "boom"))
        mac = self.write("mac.tsv", outcome("mac", "A", "t()", "aborted", "slow host"))
        code, output = run("cover", "--jobs", "linux,mac", linux, mac)
        self.assertEqual(0, code, output)

    def test_approved_skip_passes(self):
        linux = self.write("linux.tsv", outcome("linux", "a.B", "t()", "aborted", "needs a device"))
        approved = os.path.join(self.directory, "approved.tsv")
        with open(approved, "w", encoding="utf-8") as file:
            file.write("# class\tname\treason\tapproval\na.*\tt*\tno runner has the device\towner, 2026-12-27\n")
        code, output = run("cover", "--jobs", "linux", "--approved", approved, linux)
        self.assertEqual(0, code, output)
        self.assertIn("approved, skipped in every job (linux): a.B.t(): no runner has the device", output)

    def differences(self, approved, *rows):
        path = os.path.join(self.directory, "differences.tsv")
        with open(path, "w", encoding="utf-8") as file:
            file.write("# id\tbrowser\ttests\tapproved\treason\n"
                       "codec.audio-red\tfirefox\topusRed\t%s\tno audio/red\n" % approved)
            file.writelines(row + "\n" for row in rows)
        return path

    def test_approved_browser_difference_skip_passes(self):
        cls = "com.github.auties00.parley.it.FirefoxInteropTest"
        firefox = self.write("firefox.tsv", outcome("firefox", cls, "opusRed(Offerer, TestInfo, TestReporter)[1]",
                                                    "aborted", "approved browser difference codec.audio-red "
                                                               "(firefox): no audio/red; reason"))
        code, output = run("cover", "--jobs", "firefox", "--differences", self.differences("yes"), firefox)
        self.assertEqual(0, code, output)
        self.assertIn("approved browser difference codec.audio-red, skipped in every job (firefox)", output)

    def test_unapproved_browser_difference_skip_fails(self):
        cls = "com.github.auties00.parley.it.FirefoxInteropTest"
        firefox = self.write("firefox.tsv", outcome("firefox", cls, "opusRed(Offerer, TestInfo, TestReporter)[1]",
                                                    "aborted", "firefox differs (no audio/red) through the row "
                                                               "codec.audio-red"))
        code, output = run("cover", "--jobs", "firefox", "--differences", self.differences("no"), firefox)
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)

    def test_browser_difference_skips_only_its_browser(self):
        cls = "com.github.auties00.parley.it.ChromeInteropTest"
        chrome = self.write("chrome.tsv", outcome("chrome", cls, "opusRed(Offerer, TestInfo, TestReporter)[1]",
                                                  "aborted", "approved browser difference codec.audio-red "
                                                             "(firefox): no audio/red"))
        code, output = run("cover", "--jobs", "chrome", "--differences", self.differences("yes"), chrome)
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)

    def test_approved_row_without_tests_covers_the_scenario_it_skipped(self):
        # The negotiation rows skip no method by name: BrowserDifferences.skip aborts the case itself
        cls = "com.github.auties00.parley.it.ChromeInteropTest"
        reason = ("approved browser difference negotiation.profile.AES128_CM_HMAC_SHA1_32 (chrome): no connection: "
                  "no ConnectionStateChanged event; Chrome leaves the profile off")
        jobs = [self.write("chrome-%s.tsv" % system, outcome("chrome-" + system, cls,
                                                             "negotiation(DtlsCase, TestInfo)[4]", "aborted", reason))
                for system in ("ubuntu-latest", "windows-latest")]
        differences = self.differences("yes", "negotiation.profile.AES128_CM_HMAC_SHA1_32\tchrome\t-\tyes\t"
                                              "Chrome leaves the profile off")
        code, output = run("cover", "--jobs", "chrome-ubuntu-latest,chrome-windows-latest", "--differences",
                           differences, *jobs)
        self.assertEqual(0, code, output)
        self.assertIn("approved browser difference negotiation.profile.AES128_CM_HMAC_SHA1_32, skipped in every job",
                      output)

    def test_skip_for_another_reason_is_not_covered_by_an_approved_row(self):
        cls = "com.github.auties00.parley.it.FirefoxInteropTest"
        firefox = self.write("firefox.tsv", outcome("firefox", cls, "opusRed(Offerer, TestInfo, TestReporter)[1]",
                                                    "aborted", "firefox is not configured"))
        code, output = run("cover", "--jobs", "firefox", "--differences", self.differences("yes"), firefox)
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)
        self.assertNotIn("approved browser difference codec.audio-red, skipped", output)

    def test_skip_naming_another_row_is_not_covered_by_the_method_glob(self):
        cls = "com.github.auties00.parley.it.FirefoxInteropTest"
        firefox = self.write("firefox.tsv", outcome("firefox", cls, "opusRed(Offerer, TestInfo, TestReporter)[1]",
                                                    "aborted", "approved browser difference codec.other "
                                                               "(firefox): something else"))
        code, output = run("cover", "--jobs", "firefox", "--differences", self.differences("yes"), firefox)
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)

    def test_one_unapproved_reason_among_the_jobs_is_not_covered(self):
        cls = "com.github.auties00.parley.it.FirefoxInteropTest"
        name = "opusRed(Offerer, TestInfo, TestReporter)[1]"
        approved = self.write("a.tsv", outcome("a", cls, name, "aborted", "approved browser difference "
                                                                          "codec.audio-red (firefox): no audio/red"))
        other = self.write("b.tsv", outcome("b", cls, name, "aborted", "firefox is not configured"))
        code, output = run("cover", "--jobs", "a,b", "--differences", self.differences("yes"), approved, other)
        self.assertNotEqual(0, code)
        self.assertEqual(1, len(errors(output)), output)

    def test_approved_row_without_approval_is_refused(self):
        linux = self.write("linux.tsv", outcome("linux", "a.B", "t()", "aborted"))
        approved = os.path.join(self.directory, "approved.tsv")
        with open(approved, "w", encoding="utf-8") as file:
            file.write("a.*\tt*\tno runner has the device\n")
        code, _ = run("cover", "--jobs", "linux", "--approved", approved, linux)
        self.assertIn("approval", str(code))

    def test_missing_job_fails(self):
        linux = self.write("linux.tsv", outcome("linux", "A", "t()", "passed"))
        code, output = run("cover", "--jobs", "linux,windows", linux)
        self.assertNotEqual(0, code)
        self.assertEqual(["no outcomes of job windows: it did not finish or did not upload them"], errors(output))

    def test_unnamed_job_fails(self):
        linux = self.write("linux.tsv", outcome("linux", "A", "t()", "passed"))
        extra = self.write("extra.tsv", outcome("extra", "A", "t()", "passed"))
        code, output = run("cover", "--jobs", "linux", linux, extra)
        self.assertNotEqual(0, code)
        self.assertEqual(["outcomes of job extra, which --jobs does not name"], errors(output))


class RoundsTest(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.directory)

    def write(self, name, *rows):
        path = os.path.join(self.directory, name)
        with open(path, "w", encoding="utf-8") as file:
            file.writelines(rows)
        return path

    def test_every_round_passed(self):
        one = self.write("round-1.tsv", outcome("c", "A", "t()", "passed"))
        two = self.write("round-2.tsv", outcome("c", "A", "t()", "passed"))
        code, output = run("rounds", one, two)
        self.assertEqual(0, code, output)
        self.assertIn("A.t()\tpassed 1ms\tpassed 1ms", output)

    def test_failure_in_one_round_fails(self):
        one = self.write("round-1.tsv", outcome("c", "A", "t()", "passed"))
        two = self.write("round-2.tsv", outcome("c", "A", "t()", "failed", "late by 40 ms"))
        code, output = run("rounds", one, two)
        self.assertNotEqual(0, code)
        self.assertEqual(["failed A.t() in round-2: late by 40 ms"], errors(output))

    def test_test_missing_from_a_round_fails(self):
        one = self.write("round-1.tsv", outcome("c", "A", "t()", "passed"))
        two = self.write("round-2.tsv", outcome("c", "A", "u()", "passed"))
        code, output = run("rounds", one, two)
        self.assertNotEqual(0, code)
        self.assertEqual(["absent A.t() in round-2: ", "absent A.u() in round-1: "], errors(output))

    def test_named_class_without_tests_fails(self):
        one = self.write("round-1.tsv", outcome("c", "a.A", "t()", "passed"), outcome("c", "a.B$C", "u()", "passed"))
        code, output = run("rounds", "--classes", "A,B", one)
        self.assertEqual(0, code, output)
        code, output = run("rounds", "--classes", "A,B,Missing", one)
        self.assertNotEqual(0, code)
        self.assertEqual(["no test of Missing in round-1: the class was not found or planned nothing"], errors(output))


if __name__ == "__main__":
    unittest.main()
