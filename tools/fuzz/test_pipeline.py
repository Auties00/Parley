#!/usr/bin/env python3
"""Tests of the planning and verifying steps of pipeline.py, which decide whether a fuzzing run is clean."""
import unittest
from unittest import mock

import pipeline


def row(result='ok', fuzzing=1800.0):
    return {'result': result, 'fuzzing': str(fuzzing), 'replay': '10'}


class PlanTest(unittest.TestCase):
    def test_refuses_without_a_shard_count(self):
        with self.assertRaises(SystemExit):
            pipeline.plan(['A.a', 'B.b'], {}, 1800, 2, None)

    def test_plans_every_target_once(self):
        targets = [f'T.t{i}' for i in range(9)]
        result = pipeline.plan(targets, {}, 1800, 2, 3)
        planned = [target for entry in result['shards'] for target in entry['targets']]
        self.assertEqual(sorted(planned), sorted(targets))
        self.assertTrue(all(entry['minutes'] <= pipeline.LONGEST_MINUTES for entry in result['shards']))

    def test_refuses_a_machine_past_the_job_limit(self):
        with self.assertRaises(SystemExit):
            pipeline.plan([f'T.t{i}' for i in range(40)], {}, 1800, 2, 1)


@mock.patch('fuzz.unapproved', lambda: [])
class VerifyTest(unittest.TestCase):
    plan = {'time': 1800, 'shards': [{'name': '01', 'targets': ['A.a', 'B.b']}]}

    def test_clean_run(self):
        _, clean = pipeline.verify(self.plan, {'A.a': row(), 'B.b': row()}, ['A.a', 'B.b'])
        self.assertTrue(clean)

    def test_a_target_not_planned_fails(self):
        _, clean = pipeline.verify(self.plan, {'A.a': row(), 'B.b': row()}, ['A.a', 'B.b', 'C.c'])
        self.assertFalse(clean)

    def test_a_target_not_measured_fails(self):
        lines, clean = pipeline.verify(self.plan, {'A.a': row()}, ['A.a', 'B.b'])
        self.assertFalse(clean)
        self.assertIn('planned 2, run 1 (clean 1, rejected 0), skipped 1.', lines)

    def test_a_short_run_fails(self):
        _, clean = pipeline.verify(self.plan, {'A.a': row(), 'B.b': row(fuzzing=1700)}, ['A.a', 'B.b'])
        self.assertFalse(clean)

    def test_a_finding_fails(self):
        _, clean = pipeline.verify(self.plan, {'A.a': row('1 findings (exit 1)'), 'B.b': row()}, ['A.a', 'B.b'])
        self.assertFalse(clean)

    def test_an_empty_plan_fails(self):
        _, clean = pipeline.verify({'time': 1800, 'shards': []}, {}, [])
        self.assertFalse(clean)

    def test_an_unapproved_difference_fails(self):
        with mock.patch('fuzz.unapproved', lambda: [('X:IllegalArgumentException', 'reason')]):
            _, clean = pipeline.verify(self.plan, {'A.a': row(), 'B.b': row()}, ['A.a', 'B.b'])
        self.assertFalse(clean)


if __name__ == '__main__':
    unittest.main()
