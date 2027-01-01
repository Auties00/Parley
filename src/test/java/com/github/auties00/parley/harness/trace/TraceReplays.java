package com.github.auties00.parley.harness.trace;

import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.stream.Stream;

/// The replays of saved traces: every `.trace` file under `src/test/resources/trace-regressions/<subject>/`, and the
/// file `-Dparley.trace.replay=<file>` names, each run once as its subject's trace and failing as it fails.
///
/// A saved trace is a failure found once, kept so that every build checks it stays fixed; a saved trace that fails
/// because of a known bug is listed with the known bugs, with its exact symptom.
public final class TraceReplays {
    private TraceReplays() {
        throw new AssertionError("TraceReplays cannot be instantiated");
    }

    /// {@return the replay tests of every subject's saved traces and of the named file, and a last test that holds
    /// the account}
    ///
    /// @throws IOException if a directory cannot be listed
    public static Stream<DynamicNode> replays() throws IOException {
        var ledger = new CaseLedger("trace-replay");
        var tests = new ArrayList<DynamicNode>();
        for (var subject : TraceSubjects.ALL) {
            for (var file : TraceFiles.saved(subject)) {
                tests.add(ledger.test(subject.name() + "/" + file.getFileName(), () -> replay(file)));
            }
        }
        var named = System.getProperty(TraceFiles.REPLAY_PROPERTY);
        if (named != null && !named.isBlank()) {
            var file = Path.of(named);
            tests.add(ledger.test("named/" + file.getFileName(), () -> replay(file)));
        }
        if (tests.isEmpty()) {
            // a rejection alone is no verdict, so the account fails: every subject keeps a saved trace
            ledger.reject("saved traces", "no trace is saved under " + TraceFiles.SAVED + " and none is named by -D"
                    + TraceFiles.REPLAY_PROPERTY);
        }
        tests.add(DynamicTest.dynamicTest("every saved trace ran to a verdict", ledger::verify));
        return tests.stream();
    }

    /// Replays one trace file, printing its log, and fails as the trace fails.
    ///
    /// @param file the file
    /// @throws Exception if the file cannot be read, names no known subject, or the trace fails
    public static void replay(Path file) throws Exception {
        var text = Files.readString(file, StandardCharsets.UTF_8);
        var name = TraceFiles.subjectName(text);
        var subject = TraceSubjects.named(name).orElseThrow(() -> new IllegalArgumentException(file
                + " names the subject " + name + ", which TraceSubjects does not list"));
        var result = TraceRunner.run(subject, Scenario.parse(text, subject));
        TraceCampaign.requireSeeded(result);
        System.out.println("replay of " + file + (result.replayable() ? "" : " (not exact: seeded="
                + result.seeded() + ", unsettled waits=" + result.unsettled() + ")") + ":\n" + result.log());
        if (result.failure().isPresent()) {
            var failure = result.failure().get();
            throw new AssertionError(failure.check() + ": " + failure.message(), failure.cause());
        }
        TraceCampaign.requireSettled(result);
    }
}
