package com.github.auties00.parley.peer;

import com.github.auties00.parley.harness.CaseLedger;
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

/// The JSEP sequences of two peer connections that every build runs ([JsepSequenceSubject]): a directed scenario for
/// each situation the rules are about (glare resolved both ways, a rejected offer, a provisional answer, replaced
/// offers, a stopped and then recycled section, codec preferences, an ICE restart), then 50 random ones
/// ([TraceCampaign]), and, after them, the account of what their rules judged: every check of
/// [JsepSequenceSubject#CHECKS] judged something and every situation of [JsepSequenceSubject#SITUATIONS] was
/// reached, or the campaign tested less than it claims. The counts are written to `target/harness/jsep-rules.tsv`.
///
/// The directed scenarios use video where a scenario needs no audio, so that the known reordering of audio RED in
/// answers (NEW-jsep-1 of the known failures) does not fail scenarios that are about something else.
@DisplayName("trace harness: JSEP sequences")
class JsepSequenceTraceTest {
    @TestFactory
    @Timeout(value = 20, unit = TimeUnit.MINUTES)
    @DisplayName("keeps the RFC 3264, 8285, 9143 and 9429 rules in 50 random sequences, each mixed with parley.fuzz.seed")
    Stream<DynamicNode> scenarios() {
        Map<String, LongAdder> judged = new ConcurrentHashMap<>();
        var subject = new JsepSequenceSubject(judged);
        var account = DynamicTest.dynamicTest("every rule judged something and every situation was reached",
                () -> account(judged));
        return Stream.of(directed(subject), TraceCampaign.cases(subject, 0x15E9_0000L, 50, 40), Stream.of(account))
                .flatMap(stream -> stream);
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
        DIRECTED.put("local-rollback-and-streams", "add-a 37, offer-a 0, rollback-a 0, streams-a 96, offer-a 2, "
                + "deliver-b 0, deliver-a 0, streams-a 16, offer-a 0, deliver-b 0, deliver-a 0");
    }

    /// {@return the tests of the directed scenarios, and a last one that holds their account}
    private static Stream<DynamicNode> directed(JsepSequenceSubject subject) {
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
            tests.add(ledger.test(entry.getKey(), () -> TraceCampaign.check(subject, scenario,
                    "directed scenario " + entry.getKey())));
        }
        tests.add(DynamicTest.dynamicTest("every directed scenario ran to a verdict", ledger::verify));
        return tests.stream();
    }

    private static void account(Map<String, LongAdder> judged) throws java.io.IOException {
        var table = new StringBuilder("# what the JSEP sequence campaign judged, by check and situation\n"
                + "kind\tname\tjudged\n");
        var missing = new ArrayList<String>();
        for (var check : JsepSequenceSubject.CHECKS) {
            var count = judged.getOrDefault(check, new LongAdder()).sum();
            table.append("check\t").append(check).append('\t').append(count).append('\n');
            if (count == 0) {
                missing.add(check);
            }
        }
        for (var situation : JsepSequenceSubject.SITUATIONS) {
            var count = judged.getOrDefault("situation:" + situation, new LongAdder()).sum();
            table.append("situation\t").append(situation).append('\t').append(count).append('\n');
            if (count == 0) {
                missing.add("situation " + situation);
            }
        }
        var file = Path.of("target", "harness", "jsep-rules.tsv");
        Files.createDirectories(file.getParent());
        Files.writeString(file, table, StandardCharsets.UTF_8);
        assertTrue(missing.isEmpty(), () -> "the campaign judged nothing for " + missing + "; see " + file);
    }
}
