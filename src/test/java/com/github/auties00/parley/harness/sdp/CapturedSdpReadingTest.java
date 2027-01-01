package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Reads the session descriptions real browsers wrote ([CapturedSdp]) and the examples of the RFCs ([RfcExamples])
/// with Parley and with the second reader ([SecondSdpReader]), and checks that both read every line Parley types the
/// same way ([SdpReadingDifferential]); checks the browsers' descriptions against the RFC grammar too, which tells a
/// browser's own deviation from a reader's.
///
/// A difference fails its case unless a row of `sdp-differences.tsv` covers it ([SdpDifferences]): of kind `BROWSER`
/// for a line a browser writes against its RFC, of an outcome's name for a reading difference. The run is accounted by
/// [CaseLedger] (`target/harness/sdp-captured.tsv`), and the harness writes what it compared, per attribute and
/// outcome, to `target/harness/sdp-comparisons.tsv`.
@DisplayName("Parley's reading of browser SDP")
class CapturedSdpReadingTest {
    private static final CaseLedger LEDGER = new CaseLedger("sdp-captured");

    /// What was compared, by attribute or line type, then outcome.
    private static final Map<String, Map<String, Integer>> COMPARED = new TreeMap<>();

    @AfterAll
    static void account() throws IOException {
        var table = new StringBuilder("subject\toutcome\tlines\n");
        synchronized (COMPARED) {
            for (var subject : COMPARED.entrySet()) {
                for (var outcome : subject.getValue().entrySet()) {
                    table.append(subject.getKey()).append('\t').append(outcome.getKey()).append('\t')
                            .append(outcome.getValue()).append('\n');
                }
            }
        }
        var directory = Path.of(System.getProperty("parley.harness.dir", "target/harness"));
        Files.createDirectories(directory);
        Files.writeString(directory.resolve("sdp-comparisons.tsv"), table, StandardCharsets.UTF_8);
        LEDGER.verify();
    }

    private static void count(SdpReadingDifferential.Comparison comparison) {
        synchronized (COMPARED) {
            COMPARED.computeIfAbsent(comparison.subject(), _ -> new TreeMap<>())
                    .merge(comparison.outcome().name(), 1, Integer::sum);
        }
    }

    @TestFactory
    @DisplayName("holds the captures its index lists, from Chrome and Firefox")
    Stream<DynamicTest> index() {
        var captures = CapturedSdp.load();
        var tests = new ArrayList<DynamicTest>();
        tests.add(LEDGER.test("index lists captures of chrome and firefox", () -> {
            assertTrue(captures.stream().anyMatch(capture -> capture.browser().equals("chrome")),
                    "no Chrome capture is committed");
            assertTrue(captures.stream().anyMatch(capture -> capture.browser().equals("firefox")),
                    "no Firefox capture is committed");
        }));
        for (var capture : captures) {
            tests.add(LEDGER.test("intact " + capture.file(), () -> assertTrue(capture.intact(),
                    capture.file() + " is missing or is not the bytes its index line records")));
        }
        return tests.stream();
    }

    @TestFactory
    @DisplayName("finds each browser description within the RFC grammar, or its deviation listed")
    Stream<DynamicTest> browserGrammar() {
        return CapturedSdp.load().stream().filter(capture -> capture.sdp() != null)
                .map(capture -> LEDGER.test("grammar " + capture.file(), () -> {
                    var differences = new ArrayList<SdpDifferences.Difference>();
                    for (var finding : SdpGrammar.load().checkDescription(capture.sdp())) {
                        var line = finding.line() == 0 ? "<description>" : finding.text();
                        var subject = finding.line() == 0 ? "description"
                                : line.startsWith("a=") ? SdpReadingDifferential.attributeName(line)
                                : line.substring(0, 1);
                        differences.add(new SdpDifferences.Difference("BROWSER", subject, line,
                                capture.browser() + " " + finding));
                    }
                    SdpDifferences.judge(capture.file(), differences);
                }));
    }

    @TestFactory
    @DisplayName("reads every typed line of a browser description as the second reader does")
    Stream<DynamicTest> captures() {
        return CapturedSdp.load().stream().filter(capture -> capture.sdp() != null)
                .map(capture -> LEDGER.test("reading " + capture.file(), () -> judge(capture.file(), capture.sdp())));
    }

    @TestFactory
    @DisplayName("reads every RFC example as the second reader does")
    Stream<DynamicTest> examples() {
        var tests = new ArrayList<DynamicTest>();
        var rules = SdpGrammar.load().attributeRules();
        for (var example : RfcExamples.load()) {
            if (example.rule().equals("session-description")) {
                tests.add(LEDGER.test("reading " + example.id(), () -> judge(example.id(), example.input())));
                continue;
            }
            var line = attributeLine(example, rules);
            if (line == null) {
                LEDGER.reject("reading " + example.id(), "not an attribute line Parley types");
                continue;
            }
            tests.add(LEDGER.test("reading " + example.id(), () -> {
                var comparison = new SdpReadingDifferential().compareAttribute(1, line,
                        SdpReadingDifferential.attributeName(line));
                count(comparison);
                judgeComparisons(example.id(), List.of(comparison));
            }));
        }
        return tests.stream();
    }

    /// {@return the `a=` line an example of an attribute rule stands for, or `null` for another rule}
    private static String attributeLine(RfcExamples.Example example, Map<String, SdpGrammar.AttributeRule> rules) {
        for (var rule : rules.values()) {
            if (!rule.module().equals(example.module()) || !rule.rule().equals(example.rule())) {
                continue;
            }
            if (!SecondSdpReader.TYPED.contains(rule.name())) {
                return null;
            }
            var text = example.input().strip();
            return switch (rule.form()) {
                case FULL -> "a=" + text;
                case VALUE -> "a=" + rule.name() + ":" + text;
                case LINE, LINE_CRLF -> text;
                case FLAG -> "a=" + rule.name();
            };
        }
        return null;
    }

    private static void judge(String what, String sdp) {
        var comparisons = new SdpReadingDifferential().compare(sdp);
        comparisons.forEach(CapturedSdpReadingTest::count);
        assertTrue(comparisons.size() > 1, what + ": no typed line was compared");
        judgeComparisons(what, comparisons);
    }

    private static void judgeComparisons(String what, List<SdpReadingDifferential.Comparison> comparisons) {
        var differences = new ArrayList<SdpDifferences.Difference>();
        for (var comparison : comparisons) {
            if (comparison.outcome().isDifference()) {
                differences.add(new SdpDifferences.Difference(comparison.outcome().name(), comparison.subject(),
                        comparison.line() == 0 ? "<description>" : comparison.text(), comparison.toString()));
            }
        }
        SdpDifferences.judge(what, differences);
    }
}
