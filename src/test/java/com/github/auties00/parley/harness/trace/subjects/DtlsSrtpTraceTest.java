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
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/// The random traces of a DTLS association with SRTP over adversarial paths that every build runs ([TraceCampaign],
/// [DtlsSrtpSubject]), and two checks of what the campaign's own scenarios judged, over the first run of each: every
/// rule judged at least its minimum, and the rules that may skip a verdict skipped few. The table of each rule's
/// definition of right, judgments, skipped verdicts and minimum is written to
/// `target/harness/trace-dtls-srtp-rules.tsv`.
@DisplayName("trace harness: DTLS and SRTP over adversarial paths")
class DtlsSrtpTraceTest {
    /// The scenarios of a campaign, before `parley.fuzz.scale`.
    private static final int SCENARIOS = 50;

    /// The judgments a rule must reach in 50 scenarios, for the rules that only some scenarios reach; every other rule
    /// must judge something. A quarter of the scenarios are clean both ways (each direction is clean with probability
    /// 1/2), and a third run DTLS 1.2 alone: `close-answered` and `auth-clean` are judged in every clean scenario
    /// (once and twice), `key-update-12` in every DTLS 1.2 one, so in 50 scenarios each count falls below its minimum
    /// with a probability under 10^-4 (binomial tails of 50 draws at 1/4 and 1/3). `srtp.rollover` is judged by every
    /// `wrap-a` or `wrap-b` step a keyed side takes: 2 of the 26 operations, so a scenario of 24 steps holds one with
    /// probability `1 - (24/26)^24`, above 0.85, and its side is keyed with probability above 1/2 (the handshake
    /// completes in all but the rare scenario, and a close or restart can take the keys away only for the steps after
    /// it); with at least 0.4 of the scenarios judging it, 50 scenarios judge it fewer than 8 times with a probability
    /// under 10^-4.
    private static final Map<String, Integer> MINIMUMS = Map.of(
            "dtls.close-answered", 3,
            "dtls.auth-clean", 6,
            "dtls.key-update-12", 4,
            "srtp.rollover", 8);

    /// The largest share of its verdicts a rule judged once per handshake may skip in a campaign: `handshake-time`
    /// skips the handshakes during which a settle gave up waiting for a thread, and past a tenth a host too loaded for
    /// the settle's limit, or a product thread that never comes to rest, has turned the timer rules off;
    /// `keys-derived` skips an association whose handshake it cannot read off the wire, which happens in none while
    /// the reading works.
    private static final Map<String, Double> SKIP_CEILINGS = Map.of(
            "dtls.handshake-time", 0.10,
            "dtls.keys-derived", 0.10);

    /// The timer rules judged per handshake message or fragment, which skip only the verdicts of a handshake that
    /// `handshake-time` leaves untimed, so its ceiling bounds theirs: a skip of theirs in a campaign in which no
    /// handshake went untimed is a failure.
    private static final List<String> UNTIMED_ONLY = List.of("dtls.retransmit-backoff",
            "dtls.retransmit-once");

    @TestFactory
    @Timeout(value = 30, unit = TimeUnit.MINUTES)
    @DisplayName("keeps the DTLS and SRTP rules in 50 random scenarios, each mixed with parley.fuzz.seed")
    Stream<DynamicNode> scenarios() {
        var subject = new DtlsSrtpSubject();
        var total = FuzzInputs.iterations(SCENARIOS);
        return Stream.concat(TraceCampaign.cases(subject, 0xD715_0000L, SCENARIOS, 24), Stream.of(
                DynamicTest.dynamicTest("every rule judged at least its minimum", () -> rules(subject, total)),
                DynamicTest.dynamicTest("the timer and key derivation rules skipped at most a tenth of the handshakes",
                        () -> skips(subject))));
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

    private static void skips(DtlsSrtpSubject subject) {
        var judged = subject.judged();
        var skipped = subject.skipped();
        for (var rule : UNTIMED_ONLY) {
            if (skipped.get(rule) > 0 && skipped.get("dtls.handshake-time") == 0) {
                throw new AssertionError(rule + " skipped " + skipped.get(rule) + " verdicts although no handshake"
                        + " went untimed");
            }
        }
        // each side puts at least one plaintext handshake fragment on the wire in every handshake it takes part in
        // (the ClientHello; the ServerHello, HelloVerifyRequest or HelloRetryRequest), and handshake-time judges each
        // side of each timed handshake once
        if (judged.get("dtls.retransmit-once") < judged.get("dtls.handshake-time")) {
            throw new AssertionError("dtls.retransmit-once judged " + judged.get("dtls.retransmit-once")
                    + " fragments in " + judged.get("dtls.handshake-time") + " timed handshake sides, at least one"
                    + " each");
        }
        var above = new ArrayList<String>();
        for (var rule : SKIP_CEILINGS.keySet().stream().sorted().toList()) {
            var done = judged.get(rule);
            var left = skipped.get(rule);
            if (done + left == 0) {
                throw new AssertionError("the campaign reached no verdict of " + rule);
            }
            var ceiling = SKIP_CEILINGS.get(rule);
            if (left / (double) (done + left) > ceiling) {
                above.add(rule + " skipped " + left + " of " + (done + left) + " verdicts, past the ceiling of "
                        + (int) Math.round(ceiling * 100) + "%");
            }
        }
        if (above.isEmpty()) {
            return;
        }
        var message = String.join("; ", above);
        if (System.getenv("CI") != null) {
            throw new AssertionError("in CI: " + message);
        }
        throw new TestAbortedException(message);
    }
}
