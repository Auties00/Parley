package com.github.auties00.parley.peer;

import com.github.auties00.parley.harness.CaseLedger;
import com.github.auties00.parley.harness.DynamicNames;
import com.github.auties00.parley.harness.trace.Scenario;
import com.github.auties00.parley.harness.trace.TraceCampaign;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.LongAdder;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// The JSEP sequences of two peer connections that every build runs ([JsepSequenceSubject]): 50 random ones
/// ([TraceCampaign], drawn by [JsepSequenceSubject#randomScenario]), then a directed scenario for each situation the
/// rules are about (glare resolved both ways, a rejected offer, a provisional answer, replaced offers, a stopped and
/// then recycled section, codec preferences, an ICE restart, an answerer that narrows the offered direction), and,
/// after them, the account of what their rules judged: every check of [JsepSequenceSubject#CHECKS] judged something
/// and every situation of [JsepSequenceSubject#SITUATIONS] was reached, and the random scenarios alone, counted on
/// their first run and not on the runs of a shrink, judged each check and reached each situation in at least
/// [#MIN_RANDOM_SHARE] of them, or the campaign, which runs with a new seed every night, tests less than it claims.
/// The counts are written to `target/harness/jsep-rules.tsv`, and the surefire name of every test beside its display
/// name ([DynamicNames]), which is how a known failure names it.
///
/// The directed scenarios use video where a scenario needs no audio, so that the known reordering of audio RED in
/// answers (NEW-jsep-1 of the known failures) does not fail scenarios that are about something else.
@DisplayName("trace harness: JSEP sequences")
class JsepSequenceTraceTest {
    /// The share of the random scenarios that must judge each check and reach each situation on their first run: 2
    /// of the 50. A generator that stops reaching a situation fails, while the nightly campaign's other seeds, which
    /// draw other scenarios, leave room: the counts of each run are in `target/harness/jsep-rules.tsv`.
    static final double MIN_RANDOM_SHARE = 2 / 50.0;

    @TestFactory
    @Timeout(value = 20, unit = TimeUnit.MINUTES)
    @DisplayName("keeps the RFC 3264, 8285, 9143 and 9429 rules in 50 random sequences, each mixed with parley.fuzz.seed")
    Stream<DynamicNode> scenarios() {
        Map<String, LongAdder> random = new ConcurrentHashMap<>();
        Map<String, LongAdder> directed = new ConcurrentHashMap<>();
        // shrinks run on a subject that counts nothing, so the counts are those of each scenario's first run
        var shrinking = new JsepSequenceSubject();
        var campaign = TraceCampaign.cases(new JsepSequenceSubject(random), shrinking, 0x15E9_0000L, 50, 40)
                .toList();
        var scenarios = campaign.size() - 1;
        var nodes = new ArrayList<DynamicNode>(campaign);
        nodes.addAll(directed(new JsepSequenceSubject(directed), shrinking).toList());
        nodes.add(DynamicTest.dynamicTest("every rule judged something and every situation was reached",
                () -> account(random, directed, scenarios)));
        return DynamicNames.recorded(JsepSequenceTraceTest.class, "scenarios", nodes);
    }

    /// The directed scenarios, by name: each a list of steps, `operation argument`.
    private static final Map<String, String> DIRECTED = new java.util.LinkedHashMap<>();

    static {
        // a video track in a stream (add 0x25) and a video transceiver (add 1), which addTrack would otherwise reuse:
        // an exchange; the transceiver stopped and offered again with port 0, the track re-offered with its a=msid;
        // a new video transceiver recycles the rejected slot
        DIRECTED.put("stop-and-recycle", "add-a 37, add-a 1, offer-a 0, deliver-b 0, deliver-a 0, stop-a 1, "
                + "offer-a 0, deliver-b 0, deliver-a 0, add-a 1, offer-a 0, deliver-b 0, deliver-a 0");
        DIRECTED.put("glare-explicit", "add-a 1, add-b 1, offer-a 0, offer-b 0, deliver-a 1, deliver-b 1, "
                + "deliver-a 0, deliver-b 0");
        DIRECTED.put("glare-implicit", "add-a 1, add-b 1, offer-a 0, offer-b 0, deliver-a 0, deliver-b 0, "
                + "deliver-a 0, deliver-b 0");
        DIRECTED.put("replaced-offers", "add-a 1, offer-a 0, add-a 3, offer-a 0, deliver-b 2, add-a 1, offer-a 0, "
                + "deliver-b 0, deliver-a 0");
        // B defers, rejects; A rolls back, offers an ICE restart; B answers provisionally, the rollbacks of the
        // provisional states are refused, then the final answer; both munge
        DIRECTED.put("rejected-provisional-restart", "add-a 1, channel-a 0, offer-a 0, deliver-b 2, rollback-b 0, "
                + "deliver-a 0, offer-a 3, deliver-b 4, deliver-a 0, rollback-a 0, rollback-b 1, answer-b 2, "
                + "deliver-a 0, restart-b 0");
        DIRECTED.put("codec-preferences", "add-a 1, codecs-a 16, add-b 1, offer-a 0, deliver-b 0, deliver-a 0, "
                + "codecs-b 32, direction-b 16, offer-b 0, deliver-a 0, deliver-b 0, direction-a 32, offer-a 0, "
                + "deliver-b 0, deliver-a 0, extensions-a 68, offer-a 0, deliver-b 0, deliver-a 0");
        // B's video transceiver, created by A's offer, answers recvonly; B sets it sendonly, inactive and recvonly
        // in turn and answers A's sendrecv re-offer each time, which it must narrow to its own direction; A's first
        // offer is created twice back to back, then replaced by another created twice
        DIRECTED.put("answer-directions", "add-a 1, offer-a 4, offer-a 4, deliver-b 0, deliver-a 0, direction-b 16, "
                + "offer-a 0, deliver-b 0, deliver-a 0, direction-b 48, offer-a 0, deliver-b 0, deliver-a 0, "
                + "direction-b 32, offer-a 0, deliver-b 0, deliver-a 0");
        DIRECTED.put("local-rollback-and-streams", "add-a 37, offer-a 0, rollback-a 0, streams-a 96, offer-a 2, "
                + "deliver-b 0, deliver-a 0, streams-a 16, offer-a 0, deliver-b 0, deliver-a 0");
    }

    /// {@return the tests of the directed scenarios, and a last one that holds their account}
    private static Stream<DynamicNode> directed(JsepSequenceSubject subject, JsepSequenceSubject shrinking) {
        var ledger = new CaseLedger("trace-jsep-pair-directed");
        var tests = new ArrayList<DynamicNode>();
        var seed = 0x15E9_D000L;
        for (var entry : DIRECTED.entrySet()) {
            var text = new StringBuilder("trace jsep-pair\nseed " + (seed++) + "\ndelivery SCHEDULED\nforward none\n"
                    + "backward none\n");
            for (var step : entry.getValue().split(",\\s*")) {
                text.append("step ").append(step.strip()).append(" 0\n");
            }
            var scenario = Scenario.parse(text.toString(), subject);
            tests.add(ledger.test(entry.getKey(), () -> TraceCampaign.check(subject, shrinking, scenario,
                    "directed scenario " + entry.getKey())));
        }
        tests.add(DynamicTest.dynamicTest("every directed scenario ran to a verdict", ledger::verify));
        return tests.stream();
    }

    /// Writes the account of what the rules judged and fails unless every check judged something and every
    /// situation was reached, and the random scenarios alone judged each in at least [#MIN_RANDOM_SHARE] of them.
    ///
    /// @param random    the counts of the random scenarios' first runs
    /// @param directed  the counts of the directed scenarios' first runs
    /// @param scenarios how many random scenarios there were
    private static void account(Map<String, LongAdder> random, Map<String, LongAdder> directed, int scenarios)
            throws java.io.IOException {
        var least = Math.max(1, (int) Math.ceil(scenarios * MIN_RANDOM_SHARE));
        var table = new StringBuilder("# what the JSEP sequence campaign judged, by check and situation: every "
                + "judgement, then the random and the directed scenarios that judged it; the random ones must be at "
                + "least " + least + " of " + scenarios + "\nkind\tname\tjudged\trandom scenarios\tdirected scenarios\n");
        var missing = new ArrayList<String>();
        var rare = new ArrayList<String>();
        var names = new ArrayList<Map.Entry<String, String>>();
        for (var check : JsepSequenceSubject.CHECKS) {
            names.add(Map.entry("check", check));
        }
        for (var situation : JsepSequenceSubject.SITUATIONS) {
            names.add(Map.entry("situation", "situation:" + situation));
        }
        for (var name : names) {
            var key = name.getValue();
            var judged = count(random, key) + count(directed, key);
            var randomRuns = count(random, JsepRules.RUNS + key);
            var directedRuns = count(directed, JsepRules.RUNS + key);
            var shown = key.startsWith("situation:") ? key.substring("situation:".length()) : key;
            table.append(name.getKey()).append('\t').append(shown).append('\t').append(judged).append('\t')
                    .append(randomRuns).append('\t').append(directedRuns).append('\n');
            if (judged == 0) {
                missing.add(name.getKey() + " " + shown);
            } else if (randomRuns < least) {
                rare.add(name.getKey() + " " + shown + " (" + randomRuns + ")");
            }
        }
        var file = Path.of(System.getProperty("parley.harness.dir", "target/harness"), "jsep-rules.tsv");
        Files.createDirectories(file.getParent());
        Files.writeString(file, table, StandardCharsets.UTF_8);
        assertTrue(missing.isEmpty(), () -> "the campaign judged nothing for " + missing + "; see " + file);
        assertTrue(rare.isEmpty(), () -> "fewer than " + least + " of the " + scenarios + " random scenarios judged "
                + rare + "; see " + file);
    }

    /// {@return the count of `key`, `0` when it was never counted}
    private static long count(Map<String, LongAdder> counts, String key) {
        var adder = counts.get(key);
        return adder == null ? 0 : adder.sum();
    }
}
