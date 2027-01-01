package com.github.auties00.parley.harness;

import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.function.Executable;
import org.opentest4j.TestAbortedException;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/// The account of one harness check: every case it planned, and what became of each one.
///
/// A case is planned, then either rejected at planning time (it does not apply, with the reason) or run, and a run
/// case passed, failed or was skipped by an assumption. A case run again after a failure (surefire's rerun of failing
/// tests runs the factory again, which plans its cases again) keeps its first failure on record: one that then passes
/// is [Verdict#FLAKY], never a plain pass, and the report names it. [#verify()] fails when a planned case has no
/// outcome, when the verdicts do not add up to the planned cases, or when nothing ran to a verdict, so a check that
/// tested less than it planned, or nothing, can never look clean. It writes the account to
/// `target/harness/<check>.tsv` (the directory is the `parley.harness.dir` property when it is set): one line per
/// case, then the totals.
public final class CaseLedger {
    /// What became of a case.
    public enum Verdict {
        /// Planned, no outcome yet.
        PLANNED,
        /// Not applicable, decided at planning time.
        REJECTED,
        /// Ran and passed.
        PASSED,
        /// Ran and failed.
        FAILED,
        /// Failed, then passed when it ran again.
        FLAKY,
        /// Ran and was skipped by an assumption.
        SKIPPED
    }

    /// One case.
    private static final class Entry {
        /// The outcome.
        private Verdict verdict = Verdict.PLANNED;

        /// The reason of a rejection or skip, or the failure.
        private String detail = "";

        /// How many times the case ran.
        private int runs;

        /// Whether a run of the case failed.
        private boolean failedOnce;

        /// What the check reports about the case besides its verdict, such as the legitimate differences it relied
        /// on; empty when nothing.
        private String note = "";
    }

    /// The name of the check.
    private final String check;

    /// The cases, in planning order; guarded by this ledger.
    private final Map<String, Entry> entries = new LinkedHashMap<>();

    /// The lines written at the top of the report, after the column names: how the run was configured; guarded by
    /// this ledger.
    private final List<String> header = new ArrayList<>();

    /// Creates the ledger of a check.
    ///
    /// @param check the name of the check, which names its report
    public CaseLedger(String check) {
        this.check = check;
    }

    /// Plans a case and returns the dynamic test that runs it and records its outcome.
    ///
    /// @param id   the case identifier, unique within the check
    /// @param body the case
    /// @return the test
    public DynamicTest test(String id, Executable body) {
        plan(id);
        return DynamicTest.dynamicTest(id, () -> run(id, body));
    }

    /// Plans a case and rejects it: it does not apply.
    ///
    /// @param id     the case identifier
    /// @param reason why it does not apply
    public synchronized void reject(String id, String reason) {
        plan(id);
        var entry = entries.get(id);
        entry.verdict = Verdict.REJECTED;
        entry.detail = clean(reason);
    }

    /// Adds a line to the top of the report, such as the seeds a run planned per family, so a run that tested less
    /// than it should shows it in its account.
    ///
    /// @param line the line, without the leading `# `
    public synchronized void header(String line) {
        header.add(clean(line));
    }

    /// Records what the check reports about a planned case besides its verdict; it is written after the case's
    /// detail.
    ///
    /// @param id   the case identifier
    /// @param note the note
    public synchronized void annotate(String id, String note) {
        var entry = entries.get(id);
        if (entry == null) {
            throw new IllegalStateException(check + ": case " + id + " was never planned");
        }
        entry.note = clean(note);
    }

    /// Plans a case; planning it again, as a rerun does, keeps what is on record.
    ///
    /// @param id the case identifier
    public synchronized void plan(String id) {
        entries.putIfAbsent(id, new Entry());
    }

    /// Runs a planned case and records its outcome.
    ///
    /// @param id   the case identifier
    /// @param body the case
    /// @throws Throwable what the case threw
    public void run(String id, Executable body) throws Throwable {
        synchronized (this) {
            var entry = entries.get(id);
            if (entry == null) {
                throw new IllegalStateException(check + ": case " + id + " was never planned");
            }
            entry.runs++;
        }
        try {
            body.execute();
        } catch (TestAbortedException skipped) {
            record(id, Verdict.SKIPPED, String.valueOf(skipped.getMessage()));
            throw skipped;
        } catch (Throwable failure) {
            record(id, Verdict.FAILED, failure.getClass().getSimpleName() + ": " + failure.getMessage());
            throw failure;
        }
        record(id, Verdict.PASSED, "");
    }

    /// Records the outcome of a run.
    private synchronized void record(String id, Verdict verdict, String detail) {
        var entry = entries.get(id);
        if (verdict == Verdict.FAILED) {
            entry.failedOnce = true;
            entry.verdict = Verdict.FAILED;
            entry.detail = clean(detail);
        } else if (verdict == Verdict.PASSED && entry.failedOnce) {
            entry.verdict = Verdict.FLAKY;
            entry.detail = "passed on run " + entry.runs + " after: " + entry.detail;
        } else {
            entry.verdict = verdict;
            entry.detail = clean(detail);
        }
    }

    /// {@return a detail on one line of the report}
    private static String clean(String detail) {
        return detail == null ? "" : detail.replace('\t', ' ').replace('\r', ' ').replace('\n', ' ');
    }

    /// {@return how many cases have `verdict`}
    ///
    /// @param verdict the verdict
    public synchronized int count(Verdict verdict) {
        var count = 0;
        for (var entry : entries.values()) {
            if (entry.verdict == verdict) {
                count++;
            }
        }
        return count;
    }

    /// Writes the account and fails unless every planned case has an outcome, the verdicts add up to the planned
    /// cases and at least one case ran to a verdict.
    ///
    /// @throws AssertionError if the account does not hold
    public synchronized void verify() {
        var problems = new ArrayList<String>();
        for (var entry : entries.entrySet()) {
            if (entry.getValue().verdict == Verdict.PLANNED) {
                problems.add("case " + entry.getKey() + " was planned but has no outcome");
            }
        }
        var planned = entries.size();
        var passed = count(Verdict.PASSED);
        var failed = count(Verdict.FAILED);
        var flaky = count(Verdict.FLAKY);
        var skipped = count(Verdict.SKIPPED);
        var rejected = count(Verdict.REJECTED);
        var run = passed + failed + flaky + skipped;
        if (planned != run + rejected) {
            problems.add("planned " + planned + " is not run " + run + " plus rejected " + rejected);
        }
        if (passed + failed + flaky == 0) {
            problems.add("no case ran to a verdict");
        }
        var totals = "planned=" + planned + " run=" + run + " passed=" + passed + " failed=" + failed + " flaky="
                + flaky + " skipped=" + skipped + " rejected=" + rejected;
        write(totals);
        if (!problems.isEmpty()) {
            throw new AssertionError(check + " (" + totals + "): " + String.join("; ", problems));
        }
    }

    /// Writes the report.
    private void write(String totals) {
        var report = new StringBuilder("case\tverdict\tdetail\n");
        for (var line : header) {
            report.append("# ").append(line).append('\n');
        }
        for (var entry : entries.entrySet()) {
            var value = entry.getValue();
            var detail = value.note.isEmpty() ? value.detail
                    : value.detail.isEmpty() ? value.note : value.detail + "; " + value.note;
            report.append(entry.getKey()).append('\t').append(value.verdict).append('\t').append(detail)
                    .append('\n');
        }
        report.append("# ").append(check).append(' ').append(totals).append('\n');
        var directory = Path.of(System.getProperty("parley.harness.dir", "target/harness"));
        try {
            Files.createDirectories(directory);
            Files.writeString(directory.resolve(check + ".tsv"), report, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException("cannot write the account of " + check, exception);
        }
    }
}
