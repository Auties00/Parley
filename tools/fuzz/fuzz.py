#!/usr/bin/env python3
"""Runs Parley's coverage-guided fuzz targets (Jazzer @FuzzTest methods) outside the normal build.

The targets are the @FuzzTest methods of the src/test/java/**/*FuzzTargets.java classes, one class per package of
parsers; tools/fuzz/targets.tsv gives each its largest input and its time budget. A normal Maven build replays their
seeds and saved findings as plain tests (FuzzRegressionTest); this script fuzzes them with Jazzer's standalone driver
on the test class path (see README.md next to it).

Commands:
  list [--select SPEC]                 prints the targets, as Class.method
  build [--online]                     compiles the tests and records the test class path
  run TARGET [--time S] [--no-build]   fuzzes one target; findings land in target/fuzz/<target>/findings
  budget [--time S] [--select SPEC]    fuzzes every selected target and prints a line for each; exits with 1 when a
                                       target found something, tried no new input or did not run for its time. S
                                       counts from the end of the replay of the corpus; --report FILE writes the
                                       measurements of the run as a table
  reproduce TARGET FILE...             runs inputs once through a target and prints what they throw
  minimize TARGET FILE                 shrinks a failing input with libFuzzer's -minimize_crash
  save TARGET FILE [--name NAME]       copies a (minimized) finding to src/test/resources/fuzz-regressions, where
                                       every build replays it
  summary DIR... [--unsaved]           names the findings under directories of a fuzzing run (target, exception,
                                       input), and in a GitHub workflow also on the page of the run; --unsaved leaves
                                       out the inputs saved under fuzz-regressions

SPEC is a comma-separated list of Class or Class.method, or shard=K/N (every Nth target from the Kth); a name starting
with @ reads the list from that file. Maven comes from PARLEY_FUZZ_MAVEN (a command line, such as a wrapper script)
or PATH, the JDK from JAVA_HOME (Java 26).
"""
import argparse
import concurrent.futures
import csv
import hashlib
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(os.environ['PARLEY_FUZZ_WORK']).resolve() if os.environ.get('PARLEY_FUZZ_WORK') else ROOT / 'target' / 'fuzz'
TEST_SOURCES = ROOT / 'src' / 'test' / 'java'
TEST_RESOURCES = ROOT / 'src' / 'test' / 'resources'
TARGETS_FILE = Path(__file__).resolve().parent / 'targets.tsv'
DIFFERENCES_FILE = TEST_RESOURCES / 'fuzz-differences.tsv'
CLASSPATH_FILE = ROOT / 'target' / 'fuzz.classpath'
DRIVER = 'com.code_intelligence.jazzer.Jazzer'
# The suite's own checkers stay out of the fuzzing JVM: the hang watchdog's JUnit extension (registered by extension
# autodetection, which junit-platform.properties turns on) would attach its lock-order agent to the JVM, which Jazzer
# instruments too, and the test accounting would count the fuzz runs as tests of the build
JVM_FLAGS = ['-XX:+EnableDynamicAgentLoading', '--add-modules', 'jdk.incubator.vector', '-XX:+UseSerialGC',
             '-Dsun.net.useExclusiveBind=false', '-Djunit.jupiter.extensions.autodetection.enabled=false',
             '-Dparley.lockorder=false', '-Dparley.watchdog.stranded=false', '-Dparley.test.accounting=off',
             # the structured targets seed Parley's randomness by rewriting its random call sites from an agent the
             # trace harness attaches to its own JVM (harness/trace/TraceRandomAgent)
             '-Djdk.attach.allowAttachSelf=true']
# Parley's classes, the targets with them; not the harness that judges them, nor the suite's own checkers. Jazzer
# splits a list option at the platform's path separator
INSTRUMENT = ['--instrumentation_includes=com.github.auties00.parley.**',
              '--instrumentation_excludes=' + os.pathsep.join(['com.github.auties00.parley.fuzz.**',
                                                               'com.github.auties00.parley.harness.**'])]
# The separator of the packets of an input (testkit FuzzBytes), a dictionary word for every target
MARKER_DICTIONARY = '"FUZZ-PKT"\n'
# libFuzzer's artifact prefixes; a slow-unit- artifact records an input slower than -report_slow_units, reported apart
FINDING_PREFIXES = ('crash-', 'timeout-', 'oom-', 'leak-')
# The seconds the replay of a corpus may take before the run of a target is given up and fails, and the seconds a
# process may go on after it was told to stop, beyond the timeout of the input it is running
MAX_REPLAY_SECONDS = 1800
STOP_GRACE_SECONDS = 60
# The size from which a corpus is pruned, and never to less than two fifths in one run
PRUNED_AT_ONCE = 40
# The share of its last coverage a target has to reach when nothing new was found
USUAL_COVERAGE = 0.8


def rows():
    """Returns the rows of targets.tsv by target: max_len, timeout, covers."""
    if rows.read is None:
        read = {}
        for line in TARGETS_FILE.read_text(encoding='utf-8').splitlines():
            if line and not line.startswith('#'):
                fields = line.split('\t')
                if len(fields) != 5:
                    sys.exit(f'{TARGETS_FILE}: a row needs 5 fields: {line}')
                read[fields[0]] = {'max_len': int(fields[1]), 'timeout': int(fields[2]), 'covers': fields[3]}
        rows.read = read
    return rows.read


rows.read = None


class Target:
    def __init__(self, package, cls, method):
        self.package, self.cls, self.method = package, cls, method
        row = rows().get(self.name)
        self.max_len = row['max_len'] if row else None
        self.timeout = row['timeout'] if row else None

    def __eq__(self, other):
        return isinstance(other, Target) and other.name == self.name

    def __hash__(self):
        return hash(self.name)

    @property
    def name(self):
        return f'{self.cls}.{self.method}'

    @property
    def qualified(self):
        return f'{self.package}.{self.cls}'

    @property
    def slug(self):
        return f'parley_{self.cls}_{self.method}'

    @property
    def inputs(self):
        return TEST_RESOURCES / self.package.replace('.', '/') / f'{self.cls}Inputs' / self.method

    @property
    def regressions(self):
        return TEST_RESOURCES / 'fuzz-regressions' / self.cls / self.method

    @property
    def work(self):
        return WORK / self.slug


# A @FuzzTest method in code (not in a comment): the annotation, with or without arguments, other annotations and
# modifiers, then the method. FuzzRegressionTest finds the same methods by reflection over the compiled tests, and
# both hold them to targets.tsv, so the two discoveries cannot disagree without a build failing
FUZZ_TEST = re.compile(r'^\s*@FuzzTest\b(?:\s*\([^)]*\))?\s*(?:@\w+(?:\([^)]*\))?\s*)*'
                       r'(?:(?:public|protected|private|static|final|synchronized)\s+)*void\s+(\w+)\s*\(', re.M)


def discover():
    found = []
    outside = []
    for source in sorted(TEST_SOURCES.rglob('*.java')):
        text = source.read_text(encoding='utf-8')
        methods = FUZZ_TEST.findall(text)
        if not methods:
            continue
        if not source.stem.endswith('FuzzTargets'):
            outside.append(f'{source.relative_to(ROOT).as_posix()} ({", ".join(methods)})')
            continue
        package = re.search(r'^package\s+([\w.]+);', text, re.M).group(1)
        for method in methods:
            found.append(Target(package, source.stem, method))
    if outside:
        sys.exit(f'@FuzzTest outside a *FuzzTargets class, which no replay or run would find: {"; ".join(outside)}')
    missing = [t.name for t in found if t.max_len is None]
    if missing:
        sys.exit(f'{TARGETS_FILE} gives no row for {", ".join(missing)}')
    extra = sorted(set(rows()) - {t.name for t in found})
    if extra:
        sys.exit(f'{TARGETS_FILE} has rows of no target: {", ".join(extra)}')
    return found


def select(targets, spec):
    if not spec:
        return list(targets)
    if spec.startswith('@'):
        spec = ','.join(line.strip() for line in Path(spec[1:]).read_text().splitlines()
                        if line.strip() and not line.startswith('#'))
    chosen = []
    for item in [part.strip() for part in spec.split(',') if part.strip()]:
        shard = re.fullmatch(r'shard=(\d+)/(\d+)', item)
        if shard:
            k, n = int(shard.group(1)), int(shard.group(2))
            matches = [t for i, t in enumerate(targets) if i % n == k % n]
        else:
            matches = [t for t in targets if t.name == item or t.cls == item]
        if not matches:
            sys.exit(f'no target matches {item}')
        chosen.extend(t for t in matches if t not in chosen)
    return chosen


def java():
    home = os.environ.get('JAVA_HOME')
    executable = 'java.exe' if os.name == 'nt' else 'java'
    return str(Path(home) / 'bin' / executable) if home else executable


def maven(arguments, online):
    prefix = shlex.split(os.environ['PARLEY_FUZZ_MAVEN']) if os.environ.get('PARLEY_FUZZ_MAVEN') \
        else ['mvn.cmd' if os.name == 'nt' else 'mvn']
    command = prefix + ['-B', '-ntp'] + ([] if online else ['-q', '-o']) + arguments
    print('+', ' '.join(command), flush=True)
    subprocess.run(command, cwd=ROOT, check=True)


def build(online=False):
    maven(['test-compile', 'org.apache.maven.plugins:maven-dependency-plugin:3.8.1:build-classpath',
           '-Dmdep.includeScope=test', f'-Dmdep.outputFile={CLASSPATH_FILE}'], online)


def classpath():
    if not CLASSPATH_FILE.is_file():
        sys.exit(f'{CLASSPATH_FILE} is missing: run "fuzz.py build" first')
    entries = [ROOT / 'target' / 'test-classes', ROOT / 'target' / 'classes']
    for entry in CLASSPATH_FILE.read_text(encoding='utf-8').strip().split(os.pathsep):
        if entry and Path(entry) not in entries:
            entries.append(Path(entry))
    return os.pathsep.join(str(entry) for entry in entries)


def command(target, arguments, memory=1024):
    return ([java()] + JVM_FLAGS + [f'-Xmx{memory}m', '-cp', classpath(), DRIVER,
            f'--target_class={target.qualified}', f'--target_method={target.method}'] + INSTRUMENT + arguments)


def for_children(line):
    """Gives Jazzer's options as system properties too: the processes libFuzzer merges in get those alone."""
    names = ('target_class', 'target_method', 'instrumentation_includes', 'instrumentation_excludes')
    return line[:1] + [f'-Djazzer.{option[2:]}' for option in line if option.startswith('--')
                       and option[2:].split('=')[0] in names] + line[1:]


def corpus_dirs(target):
    dirs = [target.work / 'corpus']
    for extra in (target.inputs, target.regressions):
        if extra.is_dir() and any(extra.iterdir()):
            dirs.append(extra)
    return dirs


RUNNING = set()
STOPPING = threading.Lock()


def start(line, **options):
    with STOPPING:
        process = subprocess.Popen(line, start_new_session=os.name != 'nt', **options)
        RUNNING.add(process)
    return process


def end(process):
    if os.name == 'nt':
        subprocess.run(['taskkill', '/F', '/T', '/PID', str(process.pid)], stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
        process.kill()
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def stop_all(*_):
    STOPPING.acquire(timeout=10)
    for process in list(RUNNING):
        if process.poll() is None:
            end(process)
    os._exit(143)


class Progress:
    """Follows the log of a running fuzzer: when it starts to replay its corpus and when it has replayed it."""

    def __init__(self, log):
        self.log, self.position, self.tail = log, 0, ''
        self.replaying = self.fuzzing = False

    def read(self):
        with open(self.log, 'rb') as source:
            source.seek(self.position)
            data = source.read()
        self.position += len(data)
        text = self.tail + data.decode('utf-8', errors='replace')
        self.replaying = self.replaying or 'INFO: seed corpus: ' in text or 'A corpus is not provided' in text
        self.fuzzing = self.fuzzing or re.search(r'^#\d+\s+INITED', text, re.M) is not None
        self.tail = text[text.rfind('\n') + 1:]


def measure(text):
    """Returns the inputs a log of libFuzzer counts: those of the corpus, the new ones, and the coverage around them."""
    inited = re.search(r'^#(\d+)\s+INITED(?: cov: (\d+))?', text, re.M)
    replayed = int(inited.group(1)) if inited else 0
    counts = [int(count) for count in re.findall(r'^#(\d+)\s', text, re.M)]
    counts += [int(count) for count in re.findall(r'stat::number_of_executed_units:\s*(\d+)', text)]
    coverage = [int(value) for value in re.findall(r' cov: (\d+)', text)]
    return {'replayed': replayed, 'new': max(counts, default=0) - replayed if inited else 0,
            'added': len(re.findall(r'^#\d+\s+NEW ', text, re.M)),
            'cov_start': int(inited.group(2) or 0) if inited else 0, 'cov': coverage[-1] if coverage else 0}


def fuzz(target, seconds, memory, keep_going=1):
    """Fuzzes a target for some seconds, counted from the end of the replay of its corpus, and returns what it measured."""
    corpus, findings = target.work / 'corpus', target.work / 'findings'
    corpus.mkdir(parents=True, exist_ok=True)
    findings.mkdir(parents=True, exist_ok=True)
    before = {path: path.stat().st_mtime_ns for path in findings.iterdir()}
    inputs = [path.stat().st_size for directory in corpus_dirs(target) for path in directory.iterdir()]
    stop = target.work / 'stop'
    stop.unlink(missing_ok=True)
    dictionary = target.work / 'marker.dict'
    dictionary.write_text(MARKER_DICTIONARY)
    # libFuzzer counts -max_total_time from its start, so a large corpus would use it up before the first new input;
    # it is told to stop by a file instead, and the bound on the whole run is given all the same
    longest = MAX_REPLAY_SECONDS + seconds + target.timeout + STOP_GRACE_SECONDS
    arguments = [str(path) for path in corpus_dirs(target)] + [
        f'-max_len={target.max_len}', f'-max_total_time={longest}', f'-stop_file={stop}',
        f'-timeout={target.timeout}', f'-rss_limit_mb={memory + 1024}', f'-artifact_prefix={findings}{os.sep}',
        f'-dict={dictionary}', '-print_final_stats=1', f'--keep_going={keep_going}',
        f'-report_slow_units={max(1, target.timeout // 10)}']
    log = target.work / 'fuzz.log'
    started = time.monotonic()
    replaying = fuzzing = None
    problem = ''
    with open(log, 'w', encoding='utf-8', errors='replace') as out:
        process = start(command(target, arguments, memory), stdout=out, stderr=subprocess.STDOUT)
        progress = Progress(log)
        try:
            while process.poll() is None:
                time.sleep(0.2)
                now = time.monotonic()
                progress.read()
                if replaying is None and progress.replaying:
                    replaying = now
                if fuzzing is None and progress.fuzzing:
                    fuzzing = now
                if fuzzing is None and now - started > MAX_REPLAY_SECONDS:
                    problem = f'the replay of the corpus did not finish in {MAX_REPLAY_SECONDS} s'
                elif fuzzing is not None and now - fuzzing >= seconds:
                    if not stop.exists():
                        stop.write_text('stop')
                    elif now - fuzzing > seconds + target.timeout + STOP_GRACE_SECONDS:
                        problem = 'the fuzzer did not stop'
                if problem:
                    end(process)
                    process.wait()
        finally:
            if process.poll() is None:
                end(process)
                process.wait()
            RUNNING.discard(process)
    ended = time.monotonic()
    stop.unlink(missing_ok=True)
    text = log.read_text(encoding='utf-8', errors='replace')
    created = sorted(path for path in findings.iterdir() if before.get(path) != path.stat().st_mtime_ns)
    fuzzed = ended - fuzzing if fuzzing else 0.0
    thrown = len(re.findall(r'^== Java Exception: |ERROR: libFuzzer: ', text, re.M))
    found = [path for path in created if path.name.startswith(FINDING_PREFIXES)]
    if not problem and thrown > 0 and not found:
        problem = f'{thrown} failures in the log without an input'
    elif not problem and process.returncode == 0 and not found and fuzzed < seconds:
        problem = f'fuzzed for {fuzzed:.0f} of {seconds} s'
    return {'target': target, 'prune': 0.0, 'code': process.returncode, 'problem': problem, 'log': log,
            'findings': found, 'slow': [path for path in created if path.name.startswith('slow-unit-')],
            'corpus_files': len(inputs), 'corpus_bytes': sum(inputs), 'largest': max(inputs, default=0),
            'startup': (replaying or ended) - started,
            'replay': (fuzzing or ended) - replaying if replaying else 0.0, 'fuzzing': fuzzed, **measure(text)}


def keeps_pruned(code, before, seeds, after):
    """Returns whether the pruning of a corpus of `before` inputs, which libFuzzer merged with the `seeds` inputs of the
    target's resource directory that Jazzer adds to every run, the merge included, may replace the corpus with its
    `after` inputs: the merge succeeded, kept something, no more than it read, and at least two fifths of the corpus."""
    return code == 0 and 0 < after <= before + seeds and after * 5 >= before * 2


def prune(target, memory):
    """Leaves in the corpus of a target only the inputs that add coverage, and returns the seconds it took."""
    corpus, kept, marker = target.work / 'corpus', target.work / 'corpus.pruned', target.work / 'pruned'
    marker.unlink(missing_ok=True)
    shutil.rmtree(kept, ignore_errors=True)
    if not corpus.is_dir() or sum(1 for _ in corpus.iterdir()) < PRUNED_AT_ONCE:
        return 0.0
    kept.mkdir()
    started = time.monotonic()
    before = sum(1 for _ in corpus.iterdir())
    arguments = [str(kept), str(corpus), '-merge=1', f'-max_len={target.max_len}', f'-timeout={target.timeout}',
                 f'-rss_limit_mb={memory + 1024}', f'-artifact_prefix={target.work}{os.sep}merge-']
    with open(target.work / 'prune.log', 'w', encoding='utf-8', errors='replace') as out:
        process = start(for_children(command(target, arguments, memory)), stdout=out, stderr=subprocess.STDOUT)
        try:
            code = process.wait(2 * MAX_REPLAY_SECONDS)
        except subprocess.TimeoutExpired:
            end(process)
            process.wait()
            code = 'timeout'
        RUNNING.discard(process)
    after = sum(1 for _ in kept.iterdir())
    seeds = sum(1 for path in target.inputs.iterdir() if path.is_file()) if target.inputs.is_dir() else 0
    if keeps_pruned(code, before, seeds, after):
        shutil.rmtree(corpus)
        kept.rename(corpus)
        marker.write_text(f'{before} inputs and {seeds} seeds before, {after} after\n')
    else:
        print(('::warning title=Fuzzing::' if os.environ.get('GITHUB_ACTIONS') else '')
              + f'{target.name}: the corpus was not pruned (exit {code}, {after} of {before} inputs and {seeds}'
                f' seeds)', flush=True)
        shutil.rmtree(kept, ignore_errors=True)
    return time.monotonic() - started


def status(result):
    """Returns why the run of a target fails, or an empty text when it passes."""
    if result['findings']:
        return f'{len(result["findings"])} findings (exit {result["code"]})'
    if result['problem']:
        return result['problem']
    if result['code'] != 0:
        return f'exit {result["code"]}'
    if result['new'] <= 0:
        # a run that only replays its corpus has not fuzzed: it must not look like one that found nothing
        return 'no new input tried'
    if result['added'] == 0 and result['cov'] <= result['cov_start']:
        # A target whose corpus already reaches everything it can adds nothing. With an earlier run to compare with,
        # it must have kept most of that run's coverage; without one (the first run, or after the corpus artifact
        # expired) nothing says what it should reach, and only a target that reached no instrumented code fails
        if 'usual' in result and result['cov'] < USUAL_COVERAGE * result['usual']:
            return f'the coverage stayed at {result["cov"]}, usual is {result["usual"]:.0f}'
        if 'usual' not in result and result['cov'] <= 0:
            return 'no instrumented code was reached, and no earlier run says what should be'
    return ''


def report(result):
    failed = status(result)
    slow = f' slow={len(result["slow"])}' if result['slow'] else ''
    rate = result['new'] / result['fuzzing'] if result['fuzzing'] else 0
    print(f'{result["target"].name:44} {"FAILED: " + failed if failed else "ok"} start={result["startup"]:.0f}s '
          f'replay={result["replay"]:.0f}s/{result["replayed"]} fuzz={result["fuzzing"]:.0f}s new={result["new"]} '
          f'({rate:.1f}/s) added={result["added"]} cov={result["cov_start"]}->{result["cov"]}{slow}', flush=True)
    for path in result['findings']:
        print(f'    {path}')
    if failed:
        print(f'    log: {result["log"]}')


MEASURES = ['startup', 'replay', 'prune', 'fuzzing', 'corpus_files', 'corpus_bytes', 'largest', 'replayed', 'new',
            'added', 'cov_start', 'cov']


def write_report(results, file, planned):
    """Writes the measurements of the targets run so far, and last the counts of the budget (`# planned N, run R`),
    which pipeline.py verify holds against the rows and the plan."""
    lines = ['\t'.join(['target', 'max_len', 'result'] + MEASURES)]
    for result in results:
        values = [f'{result[name]:.1f}' if isinstance(result[name], float) else str(result[name]) for name in MEASURES]
        lines.append('\t'.join([result['target'].name, str(result['target'].max_len), status(result) or 'ok'] + values))
    lines.append(f'# planned {planned}, run {len(results)}')
    # the budget writes its first report before any target ran, so before anything else made its directory
    Path(file).parent.mkdir(parents=True, exist_ok=True)
    Path(file).write_text('\n'.join(lines) + '\n', encoding='utf-8')


def usual_coverage(file):
    """Returns the coverage each target had when it was last fuzzed without a failure, from a times.tsv."""
    found = {}
    if file and Path(file).is_file():
        with open(file, encoding='utf-8', newline='') as source:
            for row in csv.DictReader((line for line in source if not line.startswith('#')), delimiter='\t'):
                if row.get('cov'):
                    found[row['target']] = float(row['cov'])
    return found


def unapproved():
    """Returns the documented exceptions the targets accept and the owner has not approved, each with its reason."""
    rows_ = [line.split('\t') for line in DIFFERENCES_FILE.read_text(encoding='utf-8').splitlines()
             if line and not line.startswith('#')]
    return [(name, reason) for name, approved, reason in rows_ if approved != 'yes']


def plain(text, length=200):
    """Returns a text the fuzzer may have written as one line of printable ASCII without a Markdown or HTML mark."""
    text = re.sub(r'[^ -~]+', ' ', text)
    text = re.sub(r'[`|<>]', "'", text).replace('##[', '#[').strip()
    return text if len(text) <= length else text[:length - 3] + '...'


def failure(finding):
    """Returns what a finding threw and where, from the log next to it."""
    kind = finding.name.split('-')[0]
    log = finding.parent.parent / 'fuzz.log'
    if not log.is_file():
        return kind, ''
    lines = log.read_text(encoding='utf-8', errors='replace').splitlines()
    for index, line in enumerate(lines):
        thrown = re.match(r'== Java Exception: (.*)', line)
        if thrown:
            frames = [match.group(1) for match in (re.match(r'\s+at (com\.github\.auties00\.parley\.\S+)', frame)
                                                   for frame in lines[index + 1:index + 60]) if match]
            # the first frame of the code under test, else of the target that states the failed fact (a harness
            # frame such as FuzzRun.require names no fact), else whatever frame there is
            own = [frame for frame in frames if '.fuzz.' not in frame and 'FuzzTargets' not in frame]
            stated = [frame for frame in frames if 'FuzzTargets' in frame]
            return thrown.group(1), (own or stated or frames or [''])[0].replace('com.github.auties00.parley.', '')
    for line in lines:
        error = re.search(r'ERROR: libFuzzer: (.*)', line)
        if error:
            return f'{kind}: {error.group(1)}', ''
    return kind, ''


def orphans(targets):
    """Returns the saved findings and seed directories that name no current target: a renamed or removed target's
    inputs, which no replay runs (FuzzRegressionTest fails on them too)."""
    names = {(target.cls, target.method) for target in targets}
    seeds = {(target.package.replace('.', '/'), target.cls, target.method) for target in targets}
    found = [path for path in (TEST_RESOURCES / 'fuzz-regressions').glob('*/*')
             if path.is_dir() and (path.parent.name, path.name) not in names]
    for path in TEST_RESOURCES.rglob('*Inputs'):
        if path.is_dir():
            package = path.parent.relative_to(TEST_RESOURCES).as_posix()
            found += [child for child in path.iterdir()
                      if child.is_dir() and (package, path.name[:-len('Inputs')], child.name) not in seeds]
    return sorted(found)


def saved_inputs():
    """Returns the hashes of the saved findings of current targets; a finding saved under a target that no longer
    exists is never replayed, so it does not count as saved."""
    names = {(target.cls, target.method) for target in discover()}
    return {hashlib.sha1(path.read_bytes()).hexdigest()
            for path in (TEST_RESOURCES / 'fuzz-regressions').glob('*/*/*')
            if path.is_file() and (path.parent.parent.name, path.parent.name) in names}


def collect(directories, saved=frozenset()):
    """Returns the findings under directories whose input is not a saved one, as (target, threw, where, input)."""
    found = []
    for directory in directories:
        for path in sorted(Path(directory).rglob('*')):
            if not path.is_file() or not path.name.startswith(FINDING_PREFIXES):
                continue
            if saved and hashlib.sha1(path.read_bytes()).hexdigest() in saved:
                continue
            slug = next((match for match in (re.fullmatch(r'parley_(\w+?)_(\w+)', part)
                                             for part in reversed(path.parts)) if match), None)
            name = f'{slug.group(1)}.{slug.group(2)}' if slug else 'unknown target'
            thrown, where = failure(path)
            found.append((name, plain(thrown), plain(where), plain(path.name)))
    return found


def summarize(directories, level, title, saved=frozenset()):
    found = collect(directories, saved)
    page = os.environ.get('GITHUB_STEP_SUMMARY')
    if not found:
        print('no findings')
        return
    lines = [f'### {title}: {len(found)}', '', '| Target | Threw | At | Input |', '|---|---|---|---|']
    lines += ['| ' + ' | '.join(f'`{cell}`' if cell else '' for cell in row) + ' |' for row in found]
    lines += ['', 'The inputs are in the artifacts of the run; `python tools/fuzz/fuzz.py reproduce TARGET INPUT` runs one'
              ' (tools/fuzz/README.md, Reproducing and saving a finding).', '']
    print('\n'.join(lines))
    if page:
        with open(page, 'a', encoding='utf-8') as out:
            out.write('\n'.join(lines) + '\n')
        for name, thrown, where, _ in found:
            message = f'{name}: {thrown}' + (f' at {where}' if where else '')
            print(f'::{level} title=Fuzzing finding::' + message.replace('%', '%25'))


def by_name(targets, name):
    matches = [t for t in targets if t.name == name or t.slug == name]
    if not matches:
        sys.exit(f'unknown target {name}; see "fuzz.py list"')
    return matches[0]


def main():
    signal.signal(signal.SIGTERM, stop_all)
    signal.signal(signal.SIGINT, stop_all)
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest='command', required=True)
    p = commands.add_parser('list')
    p.add_argument('--select')
    p = commands.add_parser('build')
    p.add_argument('--online', action='store_true')
    for name in ('run', 'budget'):
        p = commands.add_parser(name)
        if name == 'run':
            p.add_argument('target')
        else:
            p.add_argument('--select')
        p.add_argument('--time', type=int, default=60 if name == 'run' else 30,
                       help='seconds of fuzzing, counted from the end of the replay of the corpus')
        p.add_argument('--memory', type=int, default=1024, help='JVM heap in MiB')
        p.add_argument('--no-build', action='store_true')
        p.add_argument('--keep-going', type=int, default=1, metavar='N',
                       help='go on after a finding until N with different stack traces are found')
        p.add_argument('--jobs', type=int, default=1, help='targets fuzzed at the same time, each on a core of its own')
        p.add_argument('--report', metavar='FILE', help='write the measurements of each target as a table')
        p.add_argument('--usual', metavar='FILE', help='the times.tsv of the last corpus: a target whose coverage does'
                                                       ' not grow passes only if it is what it was')
        p.add_argument('--prune', action='store_true',
                       help='keep only the inputs that add coverage in the corpus of each target, after its fuzzing')
        p.add_argument('--online', action='store_true')
    p = commands.add_parser('reproduce')
    p.add_argument('target')
    p.add_argument('files', nargs='+')
    p = commands.add_parser('minimize')
    p.add_argument('target')
    p.add_argument('file')
    p.add_argument('--time', type=int, default=120)
    p = commands.add_parser('save')
    p.add_argument('target')
    p.add_argument('file')
    p.add_argument('--name')
    p = commands.add_parser('summary')
    p.add_argument('directories', nargs='+')
    p.add_argument('--level', choices=['error', 'warning'], default='error')
    p.add_argument('--title', default='Fuzzing findings')
    p.add_argument('--unsaved', action='store_true')
    args = parser.parse_args()
    if args.command == 'summary':
        summarize(args.directories, args.level, plain(args.title), saved_inputs() if args.unsaved else frozenset())
        return
    targets = discover()
    if args.command == 'list':
        for target in select(targets, args.select):
            print(target.name)
    elif args.command == 'build':
        build(args.online)
    elif args.command in ('run', 'budget'):
        chosen = [by_name(targets, args.target)] if args.command == 'run' else select(targets, args.select)
        if not args.no_build:
            build(args.online)
        usual = usual_coverage(args.usual)
        results = []
        if args.report:
            write_report(results, args.report, len(chosen))
        with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
            def work(target):
                result = fuzz(target, args.time, args.memory, args.keep_going)
                if target.name in usual:
                    result['usual'] = usual[target.name]
                result['prune'] = prune(target, args.memory) if args.prune else 0.0
                return result
            running = [pool.submit(work, target) for target in chosen]
            for finished in concurrent.futures.as_completed(running):
                report(finished.result())
                results.append(finished.result())
                if args.report:
                    write_report(results, args.report, len(chosen))
        failed = [r for r in results if status(r)]
        print(f'planned {len(chosen)}, run {len(results)}, clean {len(results) - len(failed)}, failed {len(failed)}')
        for name, reason in unapproved():
            print(f'accepted without the approval of the owner: {name}: {reason}')
        sys.exit(1 if failed or len(results) != len(chosen) else 0)
    elif args.command == 'reproduce':
        target = by_name(targets, args.target)
        target.work.mkdir(parents=True, exist_ok=True)
        absent = [file for file in args.files if not Path(file).is_file()]
        if absent:
            sys.exit(f'no such input: {", ".join(absent)}')
        result = subprocess.run(command(target, [str(Path(f).resolve()) for f in args.files]),
                                stderr=subprocess.PIPE, text=True, encoding='utf-8', errors='replace')
        print(result.stderr, end='', file=sys.stderr)
        ran = len(re.findall(r'^Executed .* in \d+ ms', result.stderr, re.M))
        print(f'planned {len(args.files)}, run to the end {ran}')
        sys.exit(result.returncode or (0 if ran == len(args.files) else 1))
    elif args.command == 'minimize':
        target = by_name(targets, args.target)
        output = target.work / 'minimized'
        output.mkdir(parents=True, exist_ok=True)
        result = subprocess.run(command(target, ['-minimize_crash=1', f'-max_total_time={args.time}',
                                                 f'-exact_artifact_path={output / Path(args.file).name}',
                                                 str(Path(args.file).resolve())]))
        print(f'minimized input: {output / Path(args.file).name}')
        sys.exit(0 if result.returncode in (0, 1) else result.returncode)
    elif args.command == 'save':
        target = by_name(targets, args.target)
        size = Path(args.file).stat().st_size
        if size > target.max_len:
            sys.exit(f'{args.file} has {size} bytes, more than the {target.max_len} of {target.name}')
        target.regressions.mkdir(parents=True, exist_ok=True)
        destination = target.regressions / (args.name or Path(args.file).name)
        shutil.copyfile(args.file, destination)
        print(f'saved {destination}')


if __name__ == '__main__':
    main()
