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


def report(*rows_, budget=None):
    """A shard's report: its rows by target and its budget line, by default what a finished budget writes."""
    table = [dict(target=target, **row) for target, row in rows_]
    return {'rows': table, 'budget': (len(table), len(table)) if budget is None else budget}


@mock.patch('fuzz.unapproved', lambda: [])
class VerifyTest(unittest.TestCase):
    plan = {'time': 1800, 'shards': [{'name': '01', 'targets': ['A.a', 'B.b']}]}
    two = {'time': 1800, 'shards': [{'name': '01', 'targets': ['A.a']}, {'name': '02', 'targets': ['B.b']}]}

    def test_clean_run(self):
        _, clean = pipeline.verify(self.plan, {'01': report(('A.a', row()), ('B.b', row()))}, ['A.a', 'B.b'])
        self.assertTrue(clean)

    def test_a_target_not_planned_fails(self):
        _, clean = pipeline.verify(self.plan, {'01': report(('A.a', row()), ('B.b', row()))}, ['A.a', 'B.b', 'C.c'])
        self.assertFalse(clean)

    def test_a_target_not_measured_fails(self):
        lines, clean = pipeline.verify(self.plan, {'01': report(('A.a', row()), budget=(2, 1))}, ['A.a', 'B.b'])
        self.assertFalse(clean)
        self.assertIn('planned 2, run 1 (clean 1, failed 0), skipped 1, rejected 0.', lines)

    def test_a_short_run_fails(self):
        _, clean = pipeline.verify(self.plan, {'01': report(('A.a', row()), ('B.b', row(fuzzing=1700)))},
                                   ['A.a', 'B.b'])
        self.assertFalse(clean)

    def test_a_finding_fails(self):
        lines, clean = pipeline.verify(self.plan, {'01': report(('A.a', row('1 findings (exit 1)')), ('B.b', row()))},
                                       ['A.a', 'B.b'])
        self.assertFalse(clean)
        self.assertIn('planned 2, run 2 (clean 1, failed 1), skipped 0, rejected 0.', lines)

    def test_an_empty_plan_fails(self):
        _, clean = pipeline.verify({'time': 1800, 'shards': []}, {}, [])
        self.assertFalse(clean)

    def test_an_unapproved_difference_fails(self):
        with mock.patch('fuzz.unapproved', lambda: [('X:IllegalArgumentException', 'reason')]):
            _, clean = pipeline.verify(self.plan, {'01': report(('A.a', row()), ('B.b', row()))}, ['A.a', 'B.b'])
        self.assertFalse(clean)

    def test_an_extra_row_fails(self):
        # a row of a target the shard never planned is not counted as run, whoever planned it
        lines, clean = pipeline.verify(self.two, {'01': report(('A.a', row()), ('B.b', row())),
                                                  '02': report(('B.b', row()))}, ['A.a', 'B.b'])
        self.assertFalse(clean)
        self.assertTrue(any('reported by shard 01, which did not plan it' in line for line in lines))

    def test_a_duplicated_row_fails(self):
        lines, clean = pipeline.verify(self.plan, {'01': report(('A.a', row()), ('A.a', row()), ('B.b', row()))},
                                       ['A.a', 'B.b'])
        self.assertFalse(clean)
        self.assertTrue(any('reported twice' in line for line in lines))

    def test_a_short_shard_fails(self):
        # the shard's budget says it ran both, its report holds one row: the records disagree
        lines, clean = pipeline.verify(self.plan, {'01': report(('A.a', row()), budget=(2, 2))}, ['A.a', 'B.b'])
        self.assertFalse(clean)
        self.assertTrue(any('its budget ran 2 targets, its report holds 1 rows' in line for line in lines))

    def test_a_budget_of_another_plan_fails(self):
        _, clean = pipeline.verify(self.plan, {'01': report(('A.a', row()), ('B.b', row()), budget=(3, 2))},
                                   ['A.a', 'B.b'])
        self.assertFalse(clean)

    def test_a_report_without_a_budget_line_fails(self):
        _, clean = pipeline.verify(self.plan, {'01': {'rows': report(('A.a', row()), ('B.b', row()))['rows'],
                                                      'budget': None}}, ['A.a', 'B.b'])
        self.assertFalse(clean)

    def test_a_target_planned_twice_is_rejected(self):
        twice = {'time': 1800, 'shards': [{'name': '01', 'targets': ['A.a', 'B.b']}, {'name': '02', 'targets': ['B.b']}]}
        lines, clean = pipeline.verify(twice, {'01': report(('A.a', row()), ('B.b', row())), '02': report()},
                                       ['A.a', 'B.b'])
        self.assertFalse(clean)
        self.assertIn('planned 3, run 2 (clean 2, failed 0), skipped 0, rejected 1.', lines)

    def test_a_stale_target_is_rejected(self):
        stale = {'time': 1800, 'shards': [{'name': '01', 'targets': ['A.a', 'Gone.g']}]}
        lines, clean = pipeline.verify(stale, {'01': report(('A.a', row()), budget=(2, 1))}, ['A.a'])
        self.assertFalse(clean)
        self.assertIn('planned 2, run 1 (clean 1, failed 0), skipped 0, rejected 1.', lines)


class ReportsTest(unittest.TestCase):
    def test_reads_the_budget_line_a_budget_writes(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            target = mock.Mock()
            target.name, target.max_len = 'A.a', 10
            result = {'target': target, 'findings': [], 'problem': '', 'code': 0, 'new': 5, 'added': 1, 'cov': 3,
                      'cov_start': 1, **{name: 0.0 for name in ('startup', 'replay', 'prune', 'fuzzing')},
                      **{name: 1 for name in ('corpus_files', 'corpus_bytes', 'largest', 'replayed')}}
            shard = Path(directory) / 'fuzz-shard-01'
            shard.mkdir()
            import fuzz
            fuzz.write_report([result], shard / 'report.tsv', 2)
            found = pipeline.reports(directory)
        self.assertEqual(list(found), ['01'])
        self.assertEqual(found['01']['budget'], (2, 1))
        self.assertEqual([row['target'] for row in found['01']['rows']], ['A.a'])

    def test_a_budget_reports_into_a_directory_not_made_yet(self):
        import tempfile
        from pathlib import Path
        import fuzz
        with tempfile.TemporaryDirectory() as directory:
            report_file = Path(directory) / 'target' / 'fuzz' / 'smoke-report.tsv'
            fuzz.write_report([], report_file, 3)
            self.assertEqual(report_file.read_text(encoding='utf-8').splitlines()[-1], '# planned 3, run 0')


class TrialTest(unittest.TestCase):
    """A trial (workflow_dispatch) names its machines and targets itself; a push reads only the repository variable."""

    def test_a_trial_plans_its_selection(self):
        result = pipeline.plan(['A.a', 'B.b'], {}, 60, 2, 1)
        result['selected'] = True
        self.assertEqual(sorted(result['shards'][0]['targets']), ['A.a', 'B.b'])
        with mock.patch('fuzz.unapproved', lambda: []):
            _, clean = pipeline.verify(result, {'01': report(('A.a', row(fuzzing=60)), ('B.b', row(fuzzing=60)))},
                                       ['A.a', 'B.b', 'C.c'])
        self.assertTrue(clean)

    def test_the_workflow_runs_nothing_until_the_shards_are_planned(self):
        from pathlib import Path
        text = (Path(__file__).resolve().parents[2] / '.github' / 'workflows' / 'fuzz.yml').read_text(encoding='utf-8')
        self.assertNotIn('FUZZ_SHARDS: \'\'', text, 'the shard count is a repository variable, not an empty env')
        self.assertIn("if: ${{ github.event_name == 'workflow_dispatch' || vars.FUZZ_SHARDS != '' }}", text)
        self.assertIn('SHARDS: ${{ inputs.shards || vars.FUZZ_SHARDS }}', text)
        self.assertRegex(text, r'(?m)^      shards:\n        description:')


class FuzzToolTest(unittest.TestCase):
    """The rules of fuzz.py that decide what a run reports."""

    @staticmethod
    def result(**changes):
        base = {'findings': [], 'problem': '', 'code': 0, 'new': 100, 'added': 0, 'cov': 211, 'cov_start': 211}
        base.update(changes)
        return base

    def test_a_saturated_target_without_history_passes(self):
        import fuzz
        self.assertEqual(fuzz.status(self.result()), '')

    def test_a_target_that_reached_nothing_fails_without_history(self):
        import fuzz
        self.assertIn('no instrumented code', fuzz.status(self.result(cov=0, cov_start=0)))

    def test_a_pruned_corpus_may_keep_the_seeds_the_merge_read(self):
        import fuzz
        # DcepFuzzTargets.message in run 53086578205: 40 inputs and 5 seeds merged into 42
        self.assertTrue(fuzz.keeps_pruned(0, 40, 5, 42))
        self.assertTrue(fuzz.keeps_pruned(0, 139, 16, 141))
        self.assertFalse(fuzz.keeps_pruned(0, 40, 5, 46))
        self.assertFalse(fuzz.keeps_pruned(0, 40, 5, 15))
        self.assertFalse(fuzz.keeps_pruned(0, 40, 5, 0))
        self.assertFalse(fuzz.keeps_pruned(1, 40, 5, 30))

    def test_a_target_below_its_usual_coverage_fails(self):
        import fuzz
        self.assertIn('usual is 400', fuzz.status(self.result(usual=400.0)))
        self.assertEqual(fuzz.status(self.result(usual=220.0)), '')

    def test_a_failed_fact_is_placed_at_the_target_that_states_it(self):
        import fuzz
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory) / 'parley_DcepFuzzTargets_message'
            (work / 'findings').mkdir(parents=True)
            (work / 'fuzz.log').write_text('== Java Exception: java.lang.AssertionError: strict UTF-8\n'
                                           '\tat com.github.auties00.parley.fuzz.FuzzRun.require(FuzzRun.java:166)\n'
                                           '\tat com.github.auties00.parley.datachannel.DcepFuzzTargets.message'
                                           '(DcepFuzzTargets.java:42)\n', encoding='utf-8')
            finding = work / 'findings' / 'crash-1'
            finding.write_bytes(b'x')
            _, where = fuzz.failure(finding)
        self.assertEqual(where, 'datachannel.DcepFuzzTargets.message(DcepFuzzTargets.java:42)')

    def test_finds_every_form_of_fuzz_test(self):
        import fuzz
        text = ('    /// a `@FuzzTest` in a comment is no target\n'
                '    @FuzzTest\n    void plain(byte[] data) {}\n'
                '    @FuzzTest(maxDuration = "1m")\n    public void argued(byte[] data) {}\n'
                '    @FuzzTest @Tag("x")\n    static void tagged(byte[] data) {}\n')
        self.assertEqual(fuzz.FUZZ_TEST.findall(text), ['plain', 'argued', 'tagged'])

    def test_the_committed_targets_have_no_orphaned_inputs(self):
        import fuzz
        self.assertEqual(fuzz.orphans(fuzz.discover()), [])


from pathlib import Path


if __name__ == '__main__':
    unittest.main()
