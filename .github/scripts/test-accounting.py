"""Accounts for every test a build planned: what ran, failed, was skipped and why, and whether the totals add up.

Usage:
  python3 test-accounting.py check --job JOB [--log FILE] [--executions ID,ID,...] [--reports DIR] [--accounting DIR]
                                   [--out FILE]
  python3 test-accounting.py cover --jobs JOB,JOB,... [--approved FILE] OUTCOMES...
  python3 test-accounting.py rounds [--classes NAME,NAME,...] OUTCOMES...

check reads three records of one build and fails unless they agree:
- the accounting the test JVMs wrote (target/test-accounting, test/.../accounting/TestAccountingListener): one row
  per planned test with its fate. Every planned test must have one (passed, failed, aborted, skipped or blocked; a
  not-run row is a test the launcher planned and never reported), every session that started must have ended (a
  .started file left behind is a JVM that died or was killed), and every row must parse, so that planned = run +
  skipped + blocked, run counting the tests that started. The totals that can disagree are those of the three records
  against each other, below.
- the surefire reports (target/surefire-reports/TEST-*.xml): each suite's counts must equal its test cases, every
  test case must match one accounting row of the same class, name and fate and every accounting row one test case,
  except the tests surefire leaves out (those under a container that aborted, which it reports as nothing at all, and
  those a failed container blocked, which it reports as one test case with an empty name). Any flakyFailure,
  flakyError, rerunFailure or rerunError fails: a test that failed and then passed is a failure. So does every row of
  the .reruns files beside the accounting (test/.../accounting/InTestReruns: class, method, display name, reason), the
  work a test repeated inside its own body, which surefire never sees; each is listed by name.
- the Maven log, when given: the totals of every surefire execution's summary must equal the reports', and a forked
  JVM that crashed or timed out fails. --executions names the surefire executions the build plans (default-test, heap,
  ...): each must have started and written its summary, since the tests of an execution Maven never reached (it stops
  at the first failed execution unless the build ignores test failures) would otherwise drop out of every total.
It lists every failed test, and every skipped test by name with its reason, on standard output and, on CI, in the
job summary. It fails when a test failed, too, so a build that ignored test failures to finish (the contention job)
fails here. --out writes one row per test (job, class, name, outcome, milliseconds, reason) for cover and rounds.

cover reads the outcome files of every job of a matrix and fails when a test was skipped (disabled or by an
assumption) in every job that planned it and passed in none, unless the approved file lists it (test class glob,
test name glob, the reason, the owner's approval); it also fails when the outcome file of a job --jobs names is
missing, since a missing job would make every test it ran look skipped elsewhere.

rounds reads the outcome files of the rounds of one job (the contention job) and prints, per test, its outcome and
duration in each round, failing when a test failed in any round, was missing from one, or when a test class --classes
names (a simple name) planned no test in a round.
"""
import argparse
import collections
import fnmatch
import glob
import os
import re
import sys
import xml.etree.ElementTree as ElementTree

PASSED, FAILED, ABORTED, SKIPPED, BLOCKED, NOT_RUN = "passed", "failed", "aborted", "skipped", "blocked", "not-run"
OUTCOMES = {PASSED, FAILED, ABORTED, SKIPPED, BLOCKED, NOT_RUN}
KINDS = {"static", "dynamic", "container"}
FLAKY_TAGS = ("flakyFailure", "flakyError", "rerunFailure", "rerunError")

# The summary of one surefire execution, after its "Results:" header; the per-class lines carry " -- in " instead
SUMMARY = re.compile(r"^\[(?:INFO|WARNING|ERROR)\] Tests run: (\d+), Failures: (\d+), Errors: (\d+), Skipped: (\d+)"
                     r"(?:, Flakes: (\d+))?\s*$")
FORK_FAILURES = (
    "The forked VM terminated without properly saying goodbye",
    "There was a timeout in the fork",
    "There was a timeout or other error in the fork",
    "ExecutionException The forked VM terminated",
    "Crashed tests:",
    "SurefireBooterForkException",
)

REPORT_SUFFIX = re.compile(r"\([^()]*\)$")
# The start of one surefire execution in the Maven log: "--- surefire:3.5.2:test (heap) @ parley ---"
EXECUTION = re.compile(r"^\[INFO\] --- (?:maven-)?surefire(?:-plugin)?:[^:\s]+:test \(([^)]+)\) @ ")

Row = collections.namedtuple("Row", "id top cls name kind outcome millis reason source")


class Problems:
    """The problems a command found; any one fails it."""

    def __init__(self):
        self.items = []

    def add(self, text):
        self.items.append(text)

    def __bool__(self):
        return bool(self.items)


def surefire_name(name):
    """Returns the name surefire gives a test JUnit reports as name: a method without parameters loses its "()"."""
    return name[:-2] if name.endswith("()") else name


def first_line(text):
    text = (text or "").strip()
    return text.splitlines()[0].strip() if text else ""


def read_accounting(directory, problems):
    """Returns the rows of every finished session under directory and the number of rows it rejected."""
    rows = []
    rejected = 0
    if not os.path.isdir(directory):
        problems.add("no accounting directory %s: the test JVMs wrote nothing (is the listener registered?)" % directory)
        return rows, rejected
    for started in sorted(glob.glob(os.path.join(directory, "*.started"))):
        planned = ""
        with open(started, encoding="utf-8") as file:
            planned = file.read().strip()
        problems.add("session %s started (%s) and never ended: its JVM died or was killed"
                     % (os.path.basename(started)[:-len(".started")], planned))
        rejected += 1
    sessions = sorted(glob.glob(os.path.join(directory, "*.tsv")))
    if not sessions and not rejected:
        problems.add("no accounting session under %s" % directory)
    for path in sessions:
        with open(path, encoding="utf-8") as file:
            for number, line in enumerate(file, 1):
                line = line.rstrip("\n")
                if not line:
                    continue
                fields = line.split("\t")
                if len(fields) != 8 or fields[4] not in KINDS or fields[5] not in OUTCOMES \
                        or not re.fullmatch(r"-?\d+", fields[6]):
                    problems.add("%s:%d: malformed accounting row: %s" % (os.path.basename(path), number, line[:200]))
                    rejected += 1
                    continue
                rows.append(Row(*fields[:6], int(fields[6]), fields[7], os.path.basename(path)))
    return rows, rejected


def read_reports(directory, problems):
    """Returns (cases, totals): cases lists (class, name, fate, message) of every test case of every report under
    directory, fate being passed, failed or skipped; totals the sum of the suites' counts."""
    cases = []
    totals = collections.Counter()
    paths = sorted(glob.glob(os.path.join(directory, "TEST-*.xml")))
    if not paths:
        problems.add("no surefire report under %s" % directory)
    for path in paths:
        try:
            suite = ElementTree.parse(path).getroot()
        except ElementTree.ParseError as error:
            problems.add("cannot parse %s: %s" % (os.path.basename(path), error))
            continue
        counted = collections.Counter()
        testcases = list(suite.iter("testcase"))
        for case in testcases:
            # an execution with a reportNameSuffix reports its classes as "Class(suffix)"
            cls = REPORT_SUFFIX.sub("", case.get("classname") or "")
            name = case.get("name") or ""
            for tag in FLAKY_TAGS:
                for element in case.findall(tag):
                    problems.add("%s %s.%s: failed, then passed when run again: %s"
                                 % (tag, cls, name, first_line(element.get("message") or element.findtext("stackTrace")
                                                                or element.text)))
            failure, error, skipped = case.find("failure"), case.find("error"), case.find("skipped")
            if failure is not None:
                counted["failures"] += 1
                cases.append((cls, name, FAILED, first_line(failure.get("message") or failure.text)))
            elif error is not None:
                counted["errors"] += 1
                cases.append((cls, name, FAILED, first_line(error.get("message") or error.text)))
            elif skipped is not None:
                counted["skipped"] += 1
                cases.append((cls, name, SKIPPED, first_line(skipped.get("message") or skipped.text)))
            else:
                cases.append((cls, name, PASSED, ""))
        counted["tests"] = len(testcases)
        for key in ("tests", "failures", "errors", "skipped"):
            declared = int(suite.get(key) or 0)
            if declared != counted[key]:
                problems.add("%s declares %s=%d but holds %d" % (os.path.basename(path), key, declared, counted[key]))
            totals[key] += counted[key]
        flakes = int(suite.get("flakes") or 0)
        if flakes:
            problems.add("%s declares %d flaky tests" % (os.path.basename(path), flakes))
    return cases, totals


def read_reruns(directory, problems):
    """Returns the rows (class, method, display name, reason) of every .reruns file under directory and the number of
    rows it rejected."""
    reruns = []
    rejected = 0
    for path in sorted(glob.glob(os.path.join(directory, "*.reruns"))):
        with open(path, encoding="utf-8") as file:
            for number, line in enumerate(file, 1):
                line = line.rstrip("\n")
                if not line:
                    continue
                fields = line.split("\t")
                if len(fields) != 4 or not all(fields):
                    problems.add("%s:%d: malformed rerun row: %s" % (os.path.basename(path), number, line[:200]))
                    rejected += 1
                    continue
                reruns.append(tuple(fields))
    return reruns, rejected


def fate_of(row):
    """Returns the fate surefire reports for an accounting row, or None when surefire reports none of its own."""
    if row.outcome in (PASSED, FAILED):
        return row.outcome
    if row.outcome == SKIPPED:
        return SKIPPED
    if row.outcome == ABORTED:
        # a test that started and aborted is a skipped test case; one under an aborted container is reported nowhere
        return SKIPPED if row.millis >= 0 else None
    return None


def method_container(row):
    """Returns whether a container row is a test factory or template method rather than a class."""
    return re.search(r"/\[(test-factory|test-template):[^\]]*\]$", row.id) is not None


def cross_check(rows, cases, problems):
    """Matches every test case of the reports to an accounting row and back."""
    expected = collections.Counter()
    for row in rows:
        if row.kind == "container":
            # a test factory or template that fails itself, after or outside its dynamic tests (a check of the
            # watchdog at its end), is one test case named after its method, as surefire reports it
            if row.outcome == FAILED and method_container(row):
                expected[(row.cls, surefire_name(row.name), FAILED)] += 1
            continue
        fate = fate_of(row)
        if fate is not None:
            expected[(row.cls, surefire_name(row.name), fate)] += 1
    failed_containers = collections.Counter(row.cls for row in rows if row.kind == "container" and row.outcome == FAILED
                                            and not method_container(row))
    reported = collections.Counter()
    container_errors = collections.Counter()
    for cls, name, fate, _ in cases:
        if name == "" and fate == FAILED:
            container_errors[cls] += 1
        else:
            reported[(cls, name, fate)] += 1
    for key in sorted((reported - expected).keys()):
        problems.add("surefire reported %s %s.%s %d time(s) more than the accounting holds"
                     % (key[2], key[0], key[1], (reported - expected)[key]))
    for key in sorted((expected - reported).keys()):
        problems.add("the accounting holds %s %s.%s %d time(s) more than surefire reported"
                     % (key[2], key[0], key[1], (expected - reported)[key]))
    for cls in sorted((container_errors - failed_containers).keys()):
        problems.add("surefire reported a container error of %s that the accounting does not hold" % cls)
    for cls in sorted((failed_containers - container_errors).keys()):
        problems.add("the accounting holds a failed container of %s that surefire did not report" % cls)


def read_log(path, totals, problems, expected=()):
    """Checks the summaries of a Maven log against the reports' totals and looks for crashed forks; returns the
    summary of each surefire execution, by id. Every execution `expected` names must have started and written its
    summary: Maven stops at the first execution that fails unless the build ignores test failures, and the tests of an
    execution that never ran are planned nowhere, so without this check they would drop out of every total."""
    sums = collections.Counter()
    executions = 0
    after_results = False
    current = None
    started = []
    by_execution = collections.OrderedDict()
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            line = line.rstrip("\r\n")
            execution = EXECUTION.match(line)
            if execution:
                current = execution.group(1)
                started.append(current)
                continue
            if re.match(r"^\[(?:INFO|WARNING|ERROR)\] Results:\s*$", line):
                after_results = True
                continue
            if any(marker in line for marker in FORK_FAILURES):
                problems.add("Maven log: %s" % line.strip()[:300])
            match = SUMMARY.match(line)
            if match and after_results:
                after_results = False
                executions += 1
                counts = tuple(int(match.group(index)) for index in range(1, 5))
                if current is not None:
                    by_execution[current] = counts
                for index, key in enumerate(("tests", "failures", "errors", "skipped"), 1):
                    sums[key] += int(match.group(index))
                if match.group(5) and int(match.group(5)):
                    problems.add("Maven log: %s flaky test(s) in one execution" % match.group(5))
    for name in expected:
        if name not in started:
            problems.add("Maven log: the surefire execution %s never started, so none of its tests was planned or run "
                         "(did Maven stop at a failed execution before it?)" % name)
        elif name not in by_execution:
            problems.add("Maven log: the surefire execution %s started and wrote no summary: it ran no test or did "
                         "not finish" % name)
    if executions == 0:
        problems.add("Maven log %s holds no surefire summary: no test execution finished" % path)
        return by_execution
    for key in ("tests", "failures", "errors", "skipped"):
        if sums[key] != totals[key]:
            problems.add("Maven log totals %s=%d over %d execution(s), the reports %d"
                         % (key, sums[key], executions, totals[key]))
    return by_execution


def summary_file():
    return os.environ.get("GITHUB_STEP_SUMMARY")


# GitHub drops the whole summary of a step that holds more than 1 MiB ("$GITHUB_STEP_SUMMARY upload aborted, supports
# content up to a size of 1024k"), so a summary is cut, at a line, below that
SUMMARY_BYTES = 1000 * 1024


def write_summary(target, text):
    """Appends text to the step summary at target, cut at a line with a note when the summary would pass
    SUMMARY_BYTES; the job log and the outcomes file keep every line."""
    used = os.path.getsize(target) if os.path.exists(target) else 0
    encoded = text.encode("utf-8")
    if used + len(encoded) > SUMMARY_BYTES:
        note = ("\n\n**The summary is cut here: a step summary holds at most 1 MiB. The job log and the uploaded "
                "outcomes hold every line (%d bytes left out).**\n\n")
        room = max(0, SUMMARY_BYTES - used - len((note % len(encoded)).encode("utf-8")))
        cut = encoded[:room]
        cut = cut[:cut.rfind(b"\n") + 1] if b"\n" in cut else b""
        text = cut.decode("utf-8", errors="ignore") + note % (len(encoded) - len(cut))
    with open(target, "a", encoding="utf-8") as file:
        file.write(text)


def escape(text):
    return text.replace("|", "\\|")


def check(arguments):
    problems = Problems()
    rows, rejected = read_accounting(arguments.accounting, problems)
    reruns, rejected_reruns = read_reruns(arguments.accounting, problems)
    rejected += rejected_reruns
    for cls, method, display, reason in reruns:
        problems.add("rerun inside the test %s.%s %s: %s" % (cls, method, display, reason))
    tests = [row for row in rows if row.kind != "container"]
    counts = collections.Counter(row.outcome for row in tests)
    planned = len(tests)
    run = counts[PASSED] + counts[FAILED]
    skipped = counts[SKIPPED] + counts[ABORTED]
    blocked = counts[BLOCKED]
    if counts[NOT_RUN]:
        for row in tests:
            if row.outcome == NOT_RUN:
                problems.add("planned and never reported: %s.%s" % (row.cls, row.name))
    cases, totals = read_reports(arguments.reports, problems)
    cross_check(rows, cases, problems)
    expected = [name for name in (arguments.executions or "").split(",") if name]
    by_execution = {}
    if arguments.log:
        by_execution = read_log(arguments.log, totals, problems, expected) or {}
    elif expected:
        problems.add("--executions needs --log: the executions are read from the Maven log")
    failed = [row for row in tests if row.outcome in (FAILED, BLOCKED)]
    failed += [row for row in rows if row.kind == "container" and row.outcome == FAILED]
    skips = sorted((row for row in tests if row.outcome in (SKIPPED, ABORTED)), key=lambda row: (row.cls, row.name))
    for row in failed:
        problems.add("%s %s.%s: %s" % (row.outcome, row.cls, row.name, row.reason))

    line = ("%s: planned %d, run %d (passed %d, failed %d), skipped %d (disabled %d, assumption %d), blocked %d, "
            "rejected %d; surefire %d test cases" % (arguments.job, planned, run, counts[PASSED], counts[FAILED],
                                                       skipped, counts[SKIPPED], counts[ABORTED], blocked, rejected,
                                                       totals["tests"]))
    print(line)
    for name, (cases_run, failures, errors, skipped_tests) in by_execution.items():
        print("  execution %s: %d test cases, %d failures, %d errors, %d skipped" % (name, cases_run, failures, errors,
                                                                                  skipped_tests))
    print("skipped tests (%d):" % len(skips))
    for row in skips:
        print("  %s %s.%s: %s" % (row.outcome, row.cls, row.name, row.reason))
    print("reruns inside tests (%d):" % len(reruns))
    for cls, method, display, reason in reruns:
        print("  %s.%s %s: %s" % (cls, method, display, reason))
    for problem in problems.items:
        print("::error::%s" % problem if os.environ.get("GITHUB_ACTIONS") else "error: " + problem)
    target = summary_file()
    if target:
        # reruns and problems before the skips, so a summary cut at the limit keeps them
        parts = ["### Test accounting: %s\n\n%s\n\n" % (arguments.job, line)]
        if reruns:
            parts.append("**%d rerun(s) inside tests:**\n\n" % len(reruns))
            for cls, method, display, reason in reruns:
                parts.append("- %s.%s %s: %s\n" % (escape(cls), escape(method), escape(display), escape(reason)))
            parts.append("\n")
        if problems:
            parts.append("**%d problem(s):**\n\n" % len(problems.items))
            for problem in problems.items:
                parts.append("- %s\n" % escape(problem))
            parts.append("\n")
        parts.append("<details><summary>%d skipped test(s)</summary>\n\n| class | test | kind | reason |\n|---|---|---|---|\n"
                     % len(skips))
        for row in skips:
            parts.append("| %s | %s | %s | %s |\n" % (escape(row.cls), escape(row.name),
                                                       "disabled" if row.outcome == SKIPPED else "assumption",
                                                       escape(row.reason)))
        parts.append("\n</details>\n\n")
        write_summary(target, "".join(parts))
    if arguments.out:
        os.makedirs(os.path.dirname(os.path.abspath(arguments.out)), exist_ok=True)
        with open(arguments.out, "w", encoding="utf-8", newline="\n") as file:
            file.write("# job\tclass\tname\toutcome\tmillis\treason\n")
            for row in tests:
                file.write("\t".join((arguments.job, row.cls, row.name, row.outcome, str(row.millis), row.reason))
                           + "\n")
    if problems:
        sys.exit("test accounting of %s: %d problem(s)" % (arguments.job, len(problems.items)))


def read_outcomes(path):
    rows = []
    with open(path, encoding="utf-8") as file:
        for line in file:
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) != 6 or fields[3] not in OUTCOMES:
                sys.exit("%s: malformed outcome row: %s" % (path, line[:200]))
            rows.append(fields)
    return rows


def read_approved(path):
    approved = []
    if not path:
        return approved
    with open(path, encoding="utf-8") as file:
        for number, line in enumerate(file, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) != 4 or not all(field.strip() for field in fields):
                sys.exit("%s:%d: an approved row is class glob, name glob, reason and approval: %s"
                         % (path, number, line))
            approved.append(fields)
    return approved


def read_differences(path):
    """The approved rows of a browser differences file: (browser, method glob or -, id, reason)."""
    rows = []
    if not path:
        return rows
    with open(path, encoding="utf-8") as file:
        for number, line in enumerate(file, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) != 5 or fields[3] not in ("yes", "no") or not all(field.strip() for field in fields):
                sys.exit("%s:%d: a difference row is id, browser, tests, approved (yes or no) and reason: %s"
                         % (path, number, line))
            if fields[3] == "yes":
                rows.append((fields[1], fields[2], fields[0], fields[4]))
    return rows


# The reason BrowserDifferences.skip gives a scenario an approved row skips: the row's id and the browser
DIFFERENCE_SKIP = re.compile(r"approved browser difference (\S+) \(([a-z]+)\)")


def difference_for(differences, cls, name, reasons):
    """The index of the approved difference row that skipped the browser scenario cls.name, or None.

    Every reason the scenario was skipped with must name an approved row by its id and browser, as
    BrowserDifferences.skip writes it, for the browser of the class; a row whose tests column is a glob must also
    match the method. A skip for any other reason is not approved by a row, whatever its method."""
    simple = cls.rsplit(".", 1)[-1]
    method = name.split("(", 1)[0]
    if not simple.endswith("InteropTest") or not reasons:
        return None
    browser = simple[:-len("InteropTest")].lower()
    found = None
    for reason in reasons:
        match = DIFFERENCE_SKIP.search(reason or "")
        if match is None or match.group(2) != browser:
            return None
        index = next((index for index, (row_browser, tests, row_id, _) in enumerate(differences)
                      if row_browser == browser and row_id == match.group(1)
                      and (tests == "-" or fnmatch.fnmatchcase(method, tests))), None)
        if index is None:
            return None
        found = index if found is None else found
    return found


def cover(arguments):
    expected = [job for job in arguments.jobs.split(",") if job]
    seen = collections.defaultdict(dict)
    jobs = set()
    for path in arguments.outcomes:
        for job, cls, name, outcome, _, reason in read_outcomes(path):
            jobs.add(job)
            seen[(cls, name)].setdefault(job, []).append((outcome, reason))
    problems = Problems()
    for job in expected:
        if job not in jobs:
            problems.add("no outcomes of job %s: it did not finish or did not upload them" % job)
    for job in sorted(jobs - set(expected)):
        problems.add("outcomes of job %s, which --jobs does not name" % job)
    approved = read_approved(arguments.approved)
    differences = read_differences(arguments.differences)
    used = set()
    used_differences = set()
    everywhere = 0
    for (cls, name), by_job in sorted(seen.items()):
        outcomes = [outcome for runs in by_job.values() for outcome, _ in runs]
        if any(outcome in (PASSED, FAILED, BLOCKED) for outcome in outcomes):
            continue
        everywhere += 1
        reasons = sorted({reason for runs in by_job.values() for _, reason in runs})
        match = next((index for index, row in enumerate(approved)
                      if fnmatch.fnmatchcase(cls, row[0]) and fnmatch.fnmatchcase(name, row[1])), None)
        if match is not None:
            used.add(match)
            print("approved, skipped in every job (%s): %s.%s: %s" % (", ".join(sorted(by_job)), cls, name,
                                                                        approved[match][2]))
            continue
        difference = difference_for(differences, cls, name,
                                    [reason for runs in by_job.values() for _, reason in runs])
        if difference is not None:
            used_differences.add(difference)
            print("approved browser difference %s, skipped in every job (%s): %s.%s: %s"
                  % (differences[difference][2], ", ".join(sorted(by_job)), cls, name, differences[difference][3]))
            continue
        problems.add("skipped in every job that planned it (%s): %s.%s: %s"
                     % (", ".join(sorted(by_job)), cls, name, " / ".join(reasons)))
    for index, row in enumerate(approved):
        if index not in used:
            print("approved row matched nothing, remove it: %s" % "\t".join(row))
    for index, row in enumerate(differences):
        if index not in used_differences and row[1] != "-":
            print("approved browser difference skipped no test: %s (%s)" % (row[2], row[0]))
    print("cover: %d job(s), %d test(s), %d skipped in every job, %d approved" % (len(jobs), len(seen), everywhere,
                                                                               len(used)))
    for problem in problems.items:
        print("::error::%s" % problem if os.environ.get("GITHUB_ACTIONS") else "error: " + problem)
    target = summary_file()
    if target:
        write_summary(target, "### Skip coverage over %s\n\n" % ", ".join(sorted(jobs))
                      + "".join("- %s\n" % escape(problem) for problem in problems.items) + "\n")
    if problems:
        sys.exit("skip coverage: %d problem(s)" % len(problems.items))


def rounds(arguments):
    table = collections.OrderedDict()
    names = []
    for path in arguments.outcomes:
        label = os.path.splitext(os.path.basename(path))[0]
        names.append(label)
        for _, cls, name, outcome, millis, reason in read_outcomes(path):
            table.setdefault((cls, name), {})[label] = (outcome, int(millis), reason)
    failed = []
    lines = []
    for (cls, name), by_round in table.items():
        cells = []
        for label in names:
            outcome, millis, reason = by_round.get(label, ("absent", -1, ""))
            cells.append("%s %dms" % (outcome, millis) if millis >= 0 else outcome)
            if outcome in (FAILED, BLOCKED, "absent"):
                failed.append("%s %s.%s in %s: %s" % (outcome, cls, name, label, reason))
        lines.append("%s.%s\t%s" % (cls, name, "\t".join(cells)))
    print("test\t" + "\t".join(names))
    for line in lines:
        print(line)
    for cls in [name for name in (arguments.classes or "").split(",") if name]:
        for label in names:
            if not any(key[0].rsplit(".", 1)[-1].split("$")[0] == cls and label in by_round
                       for key, by_round in table.items()):
                failed.append("no test of %s in %s: the class was not found or planned nothing" % (cls, label))
    for failure in failed:
        print("::error::%s" % failure if os.environ.get("GITHUB_ACTIONS") else "error: " + failure)
    target = summary_file()
    if target:
        with open(target, "a", encoding="utf-8") as file:
            file.write("### Rounds under contention\n\n| test | %s |\n|---|%s\n" % (" | ".join(names), "---|" * len(names)))
            for line in lines:
                file.write("| %s |\n" % " | ".join(escape(cell) for cell in line.split("\t")))
            file.write("\n")
    if failed:
        sys.exit("%d failure(s) over %d round(s)" % (len(failed), len(names)))


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    checking = commands.add_parser("check")
    checking.add_argument("--job", required=True)
    checking.add_argument("--log")
    checking.add_argument("--reports", default=os.path.join("target", "surefire-reports"))
    checking.add_argument("--accounting", default=os.path.join("target", "test-accounting"))
    checking.add_argument("--out")
    checking.add_argument("--executions", help="the surefire executions the build must have run, by id")
    covering = commands.add_parser("cover")
    covering.add_argument("--jobs", required=True)
    covering.add_argument("--approved")
    covering.add_argument("--differences")
    covering.add_argument("outcomes", nargs="+")
    rounding = commands.add_parser("rounds")
    rounding.add_argument("--classes")
    rounding.add_argument("outcomes", nargs="+")
    arguments = parser.parse_args()
    {"check": check, "cover": cover, "rounds": rounds}[arguments.command](arguments)


if __name__ == "__main__":
    main()
