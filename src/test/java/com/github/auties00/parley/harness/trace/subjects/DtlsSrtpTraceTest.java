package com.github.auties00.parley.harness.trace.subjects;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.harness.trace.TraceCampaign;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;
import org.opentest4j.TestAbortedException;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/// The random traces of a DTLS association with SRTP over adversarial paths that every build runs ([TraceCampaign],
/// [DtlsSrtpSubject]), and two checks of what the campaign's own scenarios judged, over the first run of each: every
/// rule judged at least its minimum, and few handshakes went untimed. The table of each rule's definition of right,
/// judgments, skipped verdicts and minimum is written to `target/harness/trace-dtls-srtp-rules.tsv`.
@DisplayName("trace harness: DTLS and SRTP over adversarial paths")
class DtlsSrtpTraceTest {
    /// The scenarios of a campaign, before `parley.fuzz.scale`.
    private static final int SCENARIOS = 50;

    /// The judgments a rule must reach in 50 scenarios, for the rules that only some scenarios reach; every other rule
    /// must judge something. A quarter of the scenarios are clean both ways (each direction is clean with probability
    /// 1/2), and a third run DTLS 1.2 alone: `close-answered` and `auth-clean` are judged in every clean scenario
    /// (once and twice), `key-update-12` in every DTLS 1.2 one, so in 50 scenarios each count falls below its minimum
    /// with a probability under 10^-4 (binomial tails of 50 draws at 1/4 and 1/3).
    private static final Map<String, Integer> MINIMUMS = Map.of(
            "dtls.close-answered", 3,
            "dtls.auth-clean", 6,
            "dtls.key-update-12", 4);

    /// The largest share of handshakes a campaign may leave untimed, because a settle gave up waiting for a thread:
    /// past it, a host too loaded for the settle's limit, or a product thread that never comes to rest, has turned
    /// off the timing rules.
    private static final double UNTIMED_CEILING = 0.10;

    @TestFactory
    @Timeout(value = 30, unit = TimeUnit.MINUTES)
    @DisplayName("keeps the DTLS and SRTP rules in 50 random scenarios, each mixed with parley.fuzz.seed")
    Stream<DynamicNode> scenarios() {
        var subject = new DtlsSrtpSubject();
        var total = FuzzInputs.iterations(SCENARIOS);
        return Stream.concat(TraceCampaign.cases(subject, 0xD715_0000L, SCENARIOS, 24), Stream.of(
                DynamicTest.dynamicTest("every rule judged at least its minimum", () -> rules(subject, total)),
                DynamicTest.dynamicTest("at most a tenth of the handshakes went untimed", () -> timed(subject))));
    }

    private static long minimum(String rule, int total) {
        var base = MINIMUMS.getOrDefault(rule, 1);
        return Math.max(1, (long) Math.ceil(base * (double) total / SCENARIOS));
    }

    private static void rules(DtlsSrtpSubject subject, int total) throws Exception {
        var judged = subject.judged();
        var skipped = subject.skipped();
        var table = new StringBuilder("rule\tsource\tjudged\tskipped\tminimum\n");
        var below = new ArrayList<String>();
        for (var entry : DtlsSrtpSubject.sources().entrySet()) {
            var rule = entry.getKey();
            var count = judged.get(rule);
            var least = minimum(rule, total);
            table.append(rule).append('\t').append(entry.getValue()).append('\t').append(count).append('\t')
                    .append(skipped.get(rule)).append('\t').append(least).append('\n');
            if (count < least) {
                below.add(rule + " judged " + count + " of at least " + least);
            }
        }
        var file = Path.of("target", "harness", "trace-dtls-srtp-rules.tsv");
        Files.createDirectories(file.getParent());
        Files.writeString(file, table, StandardCharsets.UTF_8);
        System.out.println("rules of dtls-srtp: judged " + judged + ", skipped " + skipped + ", table " + file);
        if (!below.isEmpty()) {
            throw new AssertionError("rules that judged less than their minimum in the campaign: " + below);
        }
    }

    private static void timed(DtlsSrtpSubject subject) {
        var timed = subject.judged().get("dtls.handshake-time");
        var untimed = subject.skipped().get("dtls.handshake-time");
        if (timed + untimed == 0) {
            throw new AssertionError("the campaign judged no handshake");
        }
        var share = untimed / (double) (timed + untimed);
        if (share <= UNTIMED_CEILING) {
            return;
        }
        var message = untimed + " of " + (timed + untimed) + " handshake verdicts went untimed, because a settle gave"
                + " up waiting for a thread, past the ceiling of " + (int) (UNTIMED_CEILING * 100) + "%";
        if (System.getenv("CI") != null) {
            throw new AssertionError("in CI: " + message);
        }
        throw new TestAbortedException(message);
    }
}
