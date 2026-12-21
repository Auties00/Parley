"""Tests check-parks.py.

Usage: python3 check_parks_test.py
"""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("check_parks", os.path.join(HERE, "check-parks.py"))
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


def result(benchmark, parks, **params):
    return {"benchmark": benchmark, "params": {name: str(value) for name, value in params.items()} or None,
            "secondaryMetrics": {"parks.per.op": {"score": parks}}}


class CheckParksTest(unittest.TestCase):
    def check(self, run, baseline, *flags):
        with tempfile.TemporaryDirectory() as directory:
            run_path = os.path.join(directory, "run.json")
            baseline_path = os.path.join(directory, "baseline.json")
            with open(run_path, "w", encoding="utf8") as file:
                json.dump(run, file)
            with open(baseline_path, "w", encoding="utf8") as file:
                json.dump(baseline, file)
            arguments = sys.argv
            sys.argv = ["check-parks.py", run_path, baseline_path, *flags]
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    CHECK.main()
            finally:
                sys.argv = arguments
            with open(baseline_path, encoding="utf8") as file:
                return json.load(file)

    def test_within_baseline(self):
        self.check([result("a.B.c", 0.9, size=1000)], {"a.B.c[size=1000]": 0.4})

    def test_thread_pipeline_fails(self):
        # One small message crossing four threads parks about four times
        with self.assertRaises(SystemExit) as failure:
            self.check([result("a.B.c", 4.1, size=1000)], {"a.B.c[size=1000]": 0.4})
        self.assertIn("a.B.c[size=1000]", str(failure.exception.code))

    def test_tight_path_fails_a_hand_off_of_some_packets(self):
        # The relay path parks nothing of its own: a hand-off of half its packets fails it, which the generic
        # limit of a 0.0 baseline (0.75) would pass
        name = "com.github.auties00.parley.datachannel.RelayPathBenchmark.send"
        self.check([result(name, 0.3)], {name: 0.0})
        with self.assertRaises(SystemExit) as failure:
            self.check([result(name, 0.5)], {name: 0.0})
        self.assertIn(name, str(failure.exception.code))

    def test_tight_path_has_a_ceiling(self):
        name = "com.github.auties00.parley.datachannel.RelayPathBenchmark.receive"
        with self.assertRaises(SystemExit):
            self.check([result(name, 0.97)], {name: 0.9})

    def test_other_paths_keep_the_wide_limit(self):
        self.check([result("a.B.c", 0.7)], {"a.B.c": 0.0})

    def test_missing_baseline_fails(self):
        with self.assertRaises(SystemExit) as failure:
            self.check([result("a.B.c", 0.4), result("a.D.e", 1.0)], {"a.B.c": 0.4})
        self.assertIn("a.D.e", str(failure.exception.code))

    def test_unmeasured_baseline_passes(self):
        self.check([result("a.B.c", 0.4)], {"a.B.c": 0.4, "a.D.e": 2.0})

    def test_no_figures_fails(self):
        with self.assertRaises(SystemExit):
            self.check([{"benchmark": "a.B.c", "secondaryMetrics": {}}], {"a.B.c": 0.4})

    def test_write(self):
        self.assertEqual({"a.B.c": 0.43}, self.check([result("a.B.c", 0.4321)], {"a.B.c": 4.0}, "--write"))


if __name__ == "__main__":
    unittest.main()
