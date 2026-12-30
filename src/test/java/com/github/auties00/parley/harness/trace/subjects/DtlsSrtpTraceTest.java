package com.github.auties00.parley.harness.trace.subjects;

import com.github.auties00.parley.harness.trace.TraceCampaign;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.Timeout;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/// The random traces of a DTLS association with SRTP over adversarial paths that every build runs ([TraceCampaign],
/// [DtlsSrtpSubject]), and the table of what each rule judged, written to `target/harness/trace-dtls-srtp-rules.tsv`
/// after them: a rule that judged nothing in a whole campaign fails, since its scenarios never reached it.
@DisplayName("trace harness: DTLS and SRTP over adversarial paths")
class DtlsSrtpTraceTest {
    @TestFactory
    @Timeout(value = 30, unit = TimeUnit.MINUTES)
    @DisplayName("keeps the DTLS and SRTP rules in 50 random scenarios, each mixed with parley.fuzz.seed")
    Stream<DynamicNode> scenarios() {
        return Stream.concat(TraceCampaign.cases(new DtlsSrtpSubject(), 0xD715_0000L, 50, 24),
                Stream.of(DynamicTest.dynamicTest("every rule judged something", DtlsSrtpTraceTest::rules)));
    }

    private static void rules() throws Exception {
        var judged = DtlsSrtpSubject.judged();
        var table = new StringBuilder("rule\tjudged\n");
        judged.forEach((rule, count) -> table.append(rule).append('\t').append(count).append('\n'));
        var file = Path.of("target", "harness", "trace-dtls-srtp-rules.tsv");
        Files.createDirectories(file.getParent());
        Files.writeString(file, table, StandardCharsets.UTF_8);
        System.out.println("rules of dtls-srtp: " + judged + ", table " + file);
        var idle = judged.entrySet().stream().filter(entry -> entry.getValue() == 0).map(java.util.Map.Entry::getKey)
                .toList();
        if (!idle.isEmpty()) {
            throw new AssertionError("rules that judged nothing in the campaign: " + idle);
        }
    }
}
