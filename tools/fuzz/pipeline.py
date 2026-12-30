#!/usr/bin/env python3
"""The parts of the fuzzing run of every push (.github/workflows/fuzz.yml) that are not fuzzing: which machine fuzzes
which target, the corpus one run leaves to the next, and whether every target was fuzzed.

Commands:
  plan --out FILE --shards N [--jobs J] [--time S] [--times FILE]... [--select SPEC]
        spreads every target over N machines, each fuzzing J targets at a time, the longest first, and writes the
        plan; fails when a machine would need more than the six hours GitHub gives a job, or when N is not given (the
        shard count is planned together with the other projects that share the job pool). The time of a target is
        what the last run measured, else what times.tsv holds
  unpack --corpus DIR --plan FILE --shard NAME
        puts the corpus of the targets of a shard where fuzz.py looks for it, and writes the list of them for --select
  collect --plan FILE --shard NAME --out DIR
        gathers what a shard leaves behind: the corpus, the measurements, the findings and the logs
  fetch --out DIR
        puts together what the earlier runs of the default branch left (the artifacts fuzz-corpus-<attempt>): every
        corpus no other one was made from. Needs gh, GITHUB_REPOSITORY and GH_TOKEN with actions: read
  merge --previous DIR --shards DIR --out DIR
        makes the corpus of the next run: of a target that was pruned, what the pruning kept; of one whose shard failed,
        what there was and what was found
  verify --plan FILE --shards DIR
        fails unless every target was planned, and every planned target was fuzzed for its whole time and found
        nothing: the run states how many targets it planned, ran (clean or failed), skipped and rejected, and fails
        when these, the rows of each machine's report and the budget line it wrote, do not agree
"""
import argparse
import csv
import hashlib
import io
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import fuzz

TIMES_FILE = Path(__file__).resolve().parent / 'times.tsv'
# The minutes a machine needs before it fuzzes and after it: the JDK, the build, the corpus, the upload.
OVERHEAD_MINUTES = 20
# What a target takes beside its measured times: writing its report.
MARGIN_SECONDS = 60
# The times of a target nothing was measured of: the start of its JVM, the replay of its corpus, the pruning.
UNKNOWN = {'startup': 30.0, 'replay': 60.0, 'prune': 120.0}
# GitHub ends a job after six hours; a machine is planned to end well before.
LONGEST_MINUTES = 330


def read_times(files):
    """Returns the seconds of start-up, replay and pruning by target; a later file wins over an earlier one."""
    times = {}
    for file in files:
        if Path(file).is_file():
            with open(file, encoding='utf-8', newline='') as source:
                for row in csv.DictReader((line for line in source if not line.startswith('#')), delimiter='\t'):
                    times[row['target']] = {name: float(row.get(name) or UNKNOWN[name]) for name in UNKNOWN}
    return times


def seconds(target, times, duration):
    return duration + MARGIN_SECONDS + sum(times.get(target, UNKNOWN).values())


def plan(targets, times, duration, jobs, shards):
    """Returns the plan of `shards` machines, each running `jobs` lanes, the longest targets first."""
    if not targets:
        sys.exit('no target to plan')
    if duration <= 0:
        sys.exit(f'{duration} s are no time to fuzz')
    if shards is None or shards <= 0:
        sys.exit('the shard count is not planned yet: it is set together with the projects that share the job pool'
                 ' (the repository variable FUZZ_SHARDS, read by .github/workflows/fuzz.yml)')
    lanes = shards * jobs
    chosen = [[] for _ in range(lanes)]
    loads = [0.0] * lanes
    for target in sorted(targets, key=lambda name: (-seconds(name, times, duration), name)):
        lane = loads.index(min(loads))
        chosen[lane].append(target)
        loads[lane] += seconds(target, times, duration)
    result = []
    for machine in range(shards):
        own = [target for index in range(machine * jobs, machine * jobs + jobs) for target in chosen[index]]
        own.sort(key=lambda name: (-seconds(name, times, duration), name))
        minutes = max(loads[machine * jobs:machine * jobs + jobs]) / 60 + OVERHEAD_MINUTES
        if minutes > LONGEST_MINUTES:
            sys.exit(f'{shards} machines of {jobs} lanes need {minutes:.0f} minutes each, more than the'
                     f' {LONGEST_MINUTES} a job is planned for: more shards are needed')
        if own:
            result.append({'name': f'{machine + 1:02}', 'minutes': round(minutes), 'targets': own})
    return {'time': duration, 'jobs': jobs, 'shards': result}


def shard(plan_file, name):
    chosen = [entry for entry in json.loads(Path(plan_file).read_text(encoding='utf-8'))['shards']
              if entry['name'] == name]
    if not chosen:
        sys.exit(f'the plan has no shard {name}')
    return chosen[0]


def by_name():
    return {target.name: target for target in fuzz.discover()}


def pack(directory, archive):
    with tarfile.open(archive, 'w:gz', compresslevel=6) as tar:
        for path in sorted(Path(directory).rglob('*')):
            if path.is_file():
                tar.add(path, path.relative_to(directory).as_posix())


def unpack(corpus, plan_file, name):
    entry, targets = shard(plan_file, name), by_name()
    archive = Path(corpus) / 'corpus.tar.gz' if corpus else None
    slugs = {targets[target].slug: targets[target] for target in entry['targets']}
    count = 0
    for target in slugs.values():
        (target.work / 'corpus').mkdir(parents=True, exist_ok=True)
    if archive and archive.is_file():
        with tarfile.open(archive) as tar:
            for member in tar:
                parts = member.name.split('/')
                if member.isfile() and len(parts) == 2 and parts[0] in slugs and '..' not in parts:
                    target = slugs[parts[0]]
                    if member.size <= target.max_len:
                        (target.work / 'corpus' / Path(parts[1]).name).write_bytes(tar.extractfile(member).read())
                        count += 1
    else:
        print('::warning title=Fuzzing::no corpus of an earlier run: every target starts from its seeds')
    fuzz.WORK.mkdir(parents=True, exist_ok=True)
    (fuzz.WORK / 'shard.txt').write_text('\n'.join(entry['targets']) + '\n', encoding='utf-8')
    print(f'{count} inputs for {len(slugs)} targets')


def collect(plan_file, name, out):
    entry, targets, out = shard(plan_file, name), by_name(), Path(out)
    corpora = out / 'corpora'
    for target in (targets[name] for name in entry['targets']):
        source = target.work / 'corpus'
        if source.is_dir():
            shutil.copytree(source, corpora / target.slug)
        if (target.work / 'findings').is_dir() and any((target.work / 'findings').iterdir()):
            shutil.copytree(target.work / 'findings', out / 'results' / target.slug / 'findings')
        for log in ('fuzz.log', 'prune.log', 'pruned'):
            if (target.work / log).is_file():
                (out / 'results' / target.slug).mkdir(parents=True, exist_ok=True)
                shutil.copyfile(target.work / log, out / 'results' / target.slug / log)
    corpora.mkdir(parents=True, exist_ok=True)
    pack(corpora, out / 'corpus.tar.gz')
    shutil.rmtree(corpora)
    if (fuzz.WORK / 'report.tsv').is_file():
        shutil.copyfile(fuzz.WORK / 'report.tsv', out / 'report.tsv')


def rows(shards):
    """Returns the measurements of all shards by target, for merging; a target two shards report keeps the last."""
    found = {}
    for reported in reports(shards).values():
        for row in reported['rows']:
            found[row['target']] = row
    return found


BUDGET_LINE = re.compile(r'^# planned (\d+), run (\d+)\s*$')


def reports(shards):
    """Returns what each shard reported, by shard name (the artifact fuzz-shard-<name>): its rows, in order, and the
    counts its budget wrote at the end of the report (`# planned N, run R`), or None when it wrote none."""
    found = {}
    for file in sorted(Path(shards).glob('*/report.tsv')):
        name = re.sub(r'^fuzz-shard-', '', file.parent.name)
        lines = file.read_text(encoding='utf-8').splitlines()
        budget = None
        for line in lines:
            match = BUDGET_LINE.match(line)
            if match:
                budget = (int(match.group(1)), int(match.group(2)))
        table = [line for line in lines if line and not line.startswith('#')]
        found[name] = {'rows': list(csv.DictReader(table, delimiter='\t')), 'budget': budget}
    return found


def add(archive, out, wanted):
    """Adds the inputs of the wanted targets of an archive under the names of their contents, so that none is lost."""
    if not Path(archive).is_file():
        return 0
    added = 0
    with tarfile.open(archive) as tar:
        for member in tar:
            parts = member.name.split('/')
            if member.isfile() and len(parts) == 2 and wanted(parts[0]):
                data = tar.extractfile(member).read()
                target = Path(out) / parts[0] / hashlib.sha1(data).hexdigest()
                target.parent.mkdir(parents=True, exist_ok=True)
                if not target.is_file():
                    target.write_bytes(data)
                    added += 1
    return added


def left_behind():
    """Returns the corpora of the default branch GitHub still has, the newest first, as (artifact id, run id). Only runs
    of that branch and of this repository count, so nothing a pull request or a fork made is ever taken."""
    repository, branch = os.environ['GITHUB_REPOSITORY'], os.environ.get('DEFAULT_BRANCH') or 'main'
    lines = subprocess.run(['gh', 'api', '--paginate', f'repos/{repository}/actions/artifacts?per_page=100', '--jq',
                            '.artifacts[] | select(.expired | not) | select(.workflow_run.head_repository_id =='
                            ' .workflow_run.repository_id) | [.created_at, .id, .workflow_run.id, .name,'
                            ' .workflow_run.head_branch] | @tsv'], check=True, capture_output=True, text=True).stdout
    found = [line.split('\t') for line in lines.splitlines()]
    return [(row[1], row[2]) for row in sorted(found, reverse=True)
            if re.fullmatch(r'fuzz-corpus-\d+', row[3]) and row[4] == branch]


def download(artifact):
    data = subprocess.run(['gh', 'api', f'repos/{os.environ["GITHUB_REPOSITORY"]}/actions/artifacts/{artifact}/zip'],
                          check=True, capture_output=True).stdout
    with zipfile.ZipFile(io.BytesIO(data)) as files:
        return {name: files.read(name) for name in files.namelist()}


def fetch(out):
    """Puts together every corpus no other one was made from. A download that fails ends the run: it would be lost."""
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    corpora = left_behind()
    known, made_from, taken, times, coverage = {artifact for artifact, _ in corpora}, set(), [], {}, {}
    staging = out / 'staging'
    staging.mkdir()
    for artifact, run in corpora:
        if artifact in made_from:
            continue
        files = download(artifact)
        (out / 'one').mkdir()
        for name in ('corpus.tar.gz', 'times.tsv'):
            (out / 'one' / name).write_bytes(files[name])
        add(out / 'one' / 'corpus.tar.gz', staging, lambda slug: re.fullmatch(r'\w[\w.-]*', slug))
        times = read_times([out / 'one' / 'times.tsv']) | times
        coverage = fuzz.usual_coverage(out / 'one' / 'times.tsv') | coverage
        shutil.rmtree(out / 'one')
        made_from |= set(files['made-from.txt'].decode().split()) | {artifact}
        taken.append(f'{artifact} (run {run})')
    pack(staging, out / 'corpus.tar.gz')
    shutil.rmtree(staging)
    write_times(out, times, coverage)
    (out / 'made-from.txt').write_text('\n'.join(sorted(made_from & known)) + '\n', encoding='utf-8')
    if not taken:
        print('::warning title=Fuzzing::no corpus of an earlier run: every target starts from its seeds')
    print(f'{len(taken)} of {len(corpora)} corpora taken: {", ".join(taken)}')


def write_times(out, times, coverage):
    lines = ['\t'.join(['target', *UNKNOWN, 'cov'])]
    lines += ['\t'.join([name, *(f'{times[name][key]:.1f}' for key in UNKNOWN), f'{coverage.get(name, "")}'])
              for name in sorted(times)]
    (Path(out) / 'times.tsv').write_text('\n'.join(lines) + '\n', encoding='utf-8')


def merge(previous, shards, out):
    targets, out = by_name(), Path(out)
    staging = out / 'staging'
    staging.mkdir(parents=True)
    slugs = {target.slug for target in targets.values()}
    pruned = {file.parent.name for file in Path(shards).glob('*/results/*/pruned')}
    kept = add(Path(previous) / 'corpus.tar.gz', staging, lambda slug: slug in slugs and slug not in pruned) \
        if previous else 0
    found = sum(add(archive, staging, lambda slug: slug in slugs)
                for archive in sorted(Path(shards).glob('*/corpus.tar.gz')))
    pack(staging, out / 'corpus.tar.gz')
    shutil.rmtree(staging)
    times = read_times([Path(previous) / 'times.tsv'] if previous else [])
    coverage = fuzz.usual_coverage(Path(previous) / 'times.tsv') if previous else {}
    for name, row in rows(shards).items():
        if float(row['fuzzing']) > 0:
            times[name] = {key: float(row.get(key) or UNKNOWN[key]) for key in UNKNOWN}
        if row['result'] == 'ok':
            coverage[name] = float(row['cov'])
    write_times(out, {name: value for name, value in times.items() if name in targets}, coverage)
    names = Path(previous) / 'made-from.txt' if previous else None
    (out / 'made-from.txt').write_text(names.read_text(encoding='utf-8') if names and names.is_file() else '',
                                       encoding='utf-8')
    print(f'corpus: {found} inputs of this run, {kept} kept for targets that were not pruned')


def verify(planned, reported, discovered):
    """Returns the lines of the page and whether the run is clean, from the plan, what each shard reported (as
    `reports` returns it) and the names of every target there is.

    The counts come from records made apart from each other, so they can disagree: the plan names what was planned
    and by which machine, each machine's report holds a row per target it fuzzed, and its budget line what that
    machine believed it planned and ran. A target is rejected when the plan cannot be fuzzed as written (planned twice,
    or no target of this commit), skipped when its machine left no row for it, and run otherwise, clean or failed."""
    names = [target for entry in planned['shards'] for target in entry['targets']]
    owner = {}
    bad = []
    rejected = []
    if not names or not planned['time'] > 0:
        bad.append(('the plan', 'it holds no target or no time: nothing was fuzzed'))
    for entry in planned['shards']:
        for target in entry['targets']:
            if target in owner:
                rejected.append(target)
                bad.append((target, f'planned twice, on {owner[target]} and {entry["name"]}'))
            elif target not in discovered:
                rejected.append(target)
                bad.append((target, 'planned, but no target of this commit'))
            else:
                owner[target] = entry['name']
    missing = [] if planned.get('selected') else sorted(set(discovered) - set(names))
    for name in missing:
        bad.append((name, 'not in the plan'))
    measured = {}
    for shard_name, report in sorted(reported.items()):
        entry = next((entry for entry in planned['shards'] if entry['name'] == shard_name), None)
        if entry is None:
            bad.append((f'shard {shard_name}', 'reported, but the plan has no such machine'))
            continue
        own = set(entry['targets'])
        for row in report['rows']:
            target = row['target']
            if target not in own:
                bad.append((target, f'reported by shard {shard_name}, which did not plan it'))
            elif target in measured:
                bad.append((target, f'reported twice'))
            else:
                measured[target] = (shard_name, row)
        if report['budget'] is None:
            bad.append((f'shard {shard_name}', 'its report holds no budget line: it did not finish'))
        else:
            budget_planned, budget_run = report['budget']
            if budget_planned != len(entry['targets']):
                bad.append((f'shard {shard_name}', f'its budget planned {budget_planned} targets, the plan'
                                                    f' {len(entry["targets"])}'))
            if budget_run != len(report['rows']):
                bad.append((f'shard {shard_name}', f'its budget ran {budget_run} targets, its report holds'
                                                    f' {len(report["rows"])} rows'))
    for target, (shard_name, _) in list(measured.items()):
        if owner.get(target) != shard_name:
            del measured[target]
    ran = skipped = failed = 0
    for name in owner:
        found = measured.get(name)
        if found is None:
            skipped += 1
            bad.append((name, 'not fuzzed: its machine failed, was cancelled or left no row'))
            continue
        ran += 1
        row = found[1]
        if row['result'] != 'ok':
            failed += 1
            bad.append((name, row['result']))
        elif not planned['time'] <= float(row['fuzzing']) < math.inf:
            failed += 1
            bad.append((name, f'fuzzed for {float(row["fuzzing"]):.0f} of {planned["time"]} s'))
    clean = ran - failed
    budget_ran = sum(report['budget'][1] for report in reported.values() if report['budget'])
    counts = (f'planned {len(names)}, run {ran} (clean {clean}, failed {failed}), skipped {skipped},'
              f' rejected {len(rejected)}')
    if len(names) != ran + skipped + len(rejected):
        bad.append(('the counts', f'{counts} do not add up'))
    if budget_ran != sum(len(report['rows']) for report in reported.values()):
        bad.append(('the counts', f'the budget lines ran {budget_ran} targets, the reports hold'
                                  f' {sum(len(report["rows"]) for report in reported.values())} rows'))
    rows_ = [row for _, row in measured.values()]
    hours = sum(float(row['fuzzing']) for row in rows_) / 3600
    replay = sum(float(row['replay']) for row in rows_) / 3600
    lines = [f'### Fuzzing: {clean} of {len(names)} targets clean', '', counts + '.', '',
             f'{hours:.1f} hours of new inputs, after {replay:.1f} hours of replay that do not count,'
             f' on {len(planned["shards"])} machines.', '']
    if planned.get('selected'):
        lines += [f'A trial of {len(names)} of the {len(discovered)} targets.', '']
    for name, reason in fuzz.unapproved():
        bad.append((name, f'accepted without the approval of the owner: {reason}'))
    if bad:
        lines += ['| Target | Result |', '|---|---|'] + [f'| `{name}` | {fuzz.plain(result)} |'
                                                         for name, result in bad] + ['']
    return lines, not bad


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('plan')
    p.add_argument('--out', required=True)
    p.add_argument('--shards', type=int)
    p.add_argument('--jobs', type=int, default=2)
    p.add_argument('--time', type=int, default=1800)
    p.add_argument('--times', action='append', default=[])
    p.add_argument('--select')
    p = commands.add_parser('unpack')
    p.add_argument('--corpus')
    p.add_argument('--plan', required=True)
    p.add_argument('--shard', required=True)
    p = commands.add_parser('collect')
    p.add_argument('--plan', required=True)
    p.add_argument('--shard', required=True)
    p.add_argument('--out', required=True)
    p = commands.add_parser('fetch')
    p.add_argument('--out', required=True)
    p = commands.add_parser('merge')
    p.add_argument('--previous')
    p.add_argument('--shards', required=True)
    p.add_argument('--out', required=True)
    p = commands.add_parser('verify')
    p.add_argument('--plan', required=True)
    p.add_argument('--shards', required=True)
    args = parser.parse_args()
    if args.command == 'plan':
        targets = [target.name for target in fuzz.select(fuzz.discover(), args.select)]
        result = plan(targets, read_times([TIMES_FILE, *args.times]), args.time, args.jobs, args.shards)
        result['selected'] = bool(args.select)
        Path(args.out).write_text(json.dumps(result, indent=1), encoding='utf-8')
        for entry in result['shards']:
            print(f'{entry["name"]}: {len(entry["targets"])} targets, {entry["minutes"]} minutes')
        print(f'{len(targets)} targets, {sum(entry["minutes"] for entry in result["shards"]) / 60:.1f} machine-hours')
        if os.environ.get('GITHUB_OUTPUT'):
            matrix = [{'name': entry['name']} for entry in result['shards']]
            with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as out:
                out.write(f'shards={json.dumps(matrix)}\n')
    elif args.command == 'unpack':
        unpack(args.corpus, args.plan, args.shard)
    elif args.command == 'collect':
        collect(args.plan, args.shard, args.out)
    elif args.command == 'fetch':
        fetch(args.out)
    elif args.command == 'merge':
        merge(args.previous, args.shards, args.out)
    elif args.command == 'verify':
        planned = json.loads(Path(args.plan).read_text(encoding='utf-8'))
        lines, clean = verify(planned, reports(args.shards), list(by_name()))
        print('\n'.join(lines))
        if os.environ.get('GITHUB_STEP_SUMMARY'):
            with open(os.environ['GITHUB_STEP_SUMMARY'], 'a', encoding='utf-8') as out:
                out.write('\n'.join(lines) + '\n')
        sys.exit(0 if clean else 1)


if __name__ == '__main__':
    main()
