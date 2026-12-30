package com.github.auties00.parley.harness.wire;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/// The judgement of a capture: tshark dissects its pcap, and every intent of its sidecar, every rule given and the
/// dissector's own complaints are checked against what tshark read.
///
/// The intents are read back from the sidecar file, as the capture wrote them before the dissection; the comparison
/// never consults Parley. Every comparison and every rule's verdict is written to `target/harness/wire-<capture>.tsv`
/// with the field, the judge (tshark and its version) and the outcome, so the table of what was compared, per unit,
/// field and rule, comes from what really ran.
public final class WireCheck {
    private WireCheck() {
        throw new AssertionError("WireCheck cannot be instantiated");
    }

    /// A rule over every unit of a capture: a protocol invariant whose definition comes from an RFC.
    public interface Rule {
        /// {@return the rule's name in reports, such as `dcep.ordered`}
        String id();

        /// {@return where the rule comes from: the RFC section}
        String source();

        /// Checks the units.
        ///
        /// @param units the units of the capture
        /// @return how many units the rule judged, and what does not hold
        Verdict check(List<WireDecode.Unit> units);
    }

    /// What a rule found.
    ///
    /// @param judged   how many units it judged; a rule that judged none tested nothing, which [#check] reports
    /// @param problems what does not hold, each naming its unit
    public record Verdict(int judged, List<String> problems) {
    }

    /// What a check found.
    ///
    /// @param frames      the frames tshark dissected
    /// @param units       the units of the frames
    /// @param comparisons the field comparisons made for the intents
    /// @param problems    everything that does not hold; empty when the capture is right
    /// @param table       the file of the table of what was compared
    public record Report(int frames, List<WireDecode.Unit> units, int comparisons, List<String> problems,
                         Path table) {
        /// Fails with every problem unless there is none.
        ///
        /// @throws AssertionError if a problem was found
        public void assertClean() {
            if (!problems.isEmpty()) {
                throw new AssertionError(problems.size() + " wire problems in " + frames + " frames:\n  "
                        + String.join("\n  ", problems));
            }
        }
    }

    /// Checks a closed capture.
    ///
    /// @param capture the capture, closed
    /// @param tshark  the dissector
    /// @param rules   the protocol rules
    /// @param allowed tshark expert messages that are legitimate in this capture, by message, each with its reason
    /// @param options more tshark options
    /// @return what the check found
    /// @throws IOException          if tshark or a file fails
    /// @throws InterruptedException if the wait for tshark is interrupted
    public static Report check(Capture capture, Tshark tshark, List<Rule> rules, Map<String, String> allowed,
                               List<String> options) throws IOException, InterruptedException {
        var frames = tshark.dissect(capture.pcap(), options);
        var units = WireDecode.units(frames);
        var problems = new ArrayList<String>(WireDecode.problems(frames, allowed.keySet()));
        var judge = "tshark " + tshark.version();
        var table = new StringBuilder("kind\tid\tunit\tfield\tjudge\tjudged\tmismatched\tsource\n");
        var comparisons = 0;
        if (frames.size() != capture.frames()) {
            problems.add("tshark read " + frames.size() + " frames of the " + capture.frames() + " written");
        }
        for (var line : Files.readAllLines(capture.sidecar(), StandardCharsets.UTF_8)) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            var intent = Intent.parse(line);
            var selected = select(units, intent);
            var count = selected.size();
            switch (intent.mode()) {
                case ONE -> {
                    if (count != 1) {
                        problems.add(intent.id() + ": selected " + count + " " + intent.unit() + " units where "
                                + intent.where() + ", expected exactly one (" + intent.source() + ")");
                    }
                }
                case EVERY -> {
                    if (count == 0) {
                        problems.add(intent.id() + ": selected no " + intent.unit() + " unit where " + intent.where()
                                + " (" + intent.source() + ")");
                    }
                }
                case COUNT -> {
                    if (count != intent.count()) {
                        problems.add(intent.id() + ": selected " + count + " " + intent.unit() + " units where "
                                + intent.where() + ", expected " + intent.count() + " (" + intent.source() + ")");
                    }
                }
            }
            table.append("intent\t").append(intent.id()).append('\t').append(intent.unit()).append("\t(selection)\t")
                    .append(judge).append('\t').append(count).append('\t').append(problemsCount(problems,
                            intent.id())).append('\t').append(intent.source()).append('\n');
            for (var expected : intent.expect().entrySet()) {
                var mismatched = 0;
                for (var unit : selected) {
                    comparisons++;
                    var actual = unit.all(field(expected.getKey()));
                    if (!holds(expected.getValue(), actual)) {
                        mismatched++;
                        problems.add(intent.id() + ": " + unit + " has " + expected.getKey() + " " + actual
                                + ", the intent is " + expected.getValue() + " (" + intent.source() + ")");
                    }
                }
                table.append("intent\t").append(intent.id()).append('\t').append(intent.unit()).append('\t')
                        .append(expected.getKey()).append('\t').append(judge).append('\t').append(selected.size())
                        .append('\t').append(mismatched).append('\t').append(intent.source()).append('\n');
            }
        }
        for (var rule : rules) {
            var verdict = rule.check(units);
            if (verdict.judged() == 0) {
                problems.add(rule.id() + ": judged no unit, so it tested nothing (" + rule.source() + ")");
            }
            verdict.problems().forEach(problem -> problems.add(rule.id() + ": " + problem + " (" + rule.source()
                    + ")"));
            table.append("rule\t").append(rule.id()).append("\t-\t-\t").append(judge).append('\t')
                    .append(verdict.judged()).append('\t').append(verdict.problems().size()).append('\t')
                    .append(rule.source()).append('\n');
        }
        table.append("frames\t").append(capture.name()).append("\t-\t-\t").append(judge).append('\t')
                .append(frames.size()).append('\t').append(WireDecode.problems(frames, allowed.keySet()).size())
                .append("\tmalformed packets and expert warnings\n");
        var directory = Path.of(System.getProperty("parley.harness.dir", "target/harness"));
        Files.createDirectories(directory);
        var file = directory.resolve("wire-" + capture.name() + ".tsv");
        Files.writeString(file, table, StandardCharsets.UTF_8);
        return new Report(frames.size(), units, comparisons, List.copyOf(problems), file);
    }

    private static long problemsCount(List<String> problems, String id) {
        return problems.stream().filter(problem -> problem.startsWith(id + ": selected")).count();
    }

    /// {@return the distinct units of an intent's kind that its selection matches, one per key}
    static List<WireDecode.Unit> select(List<WireDecode.Unit> units, Intent intent) {
        var byKey = new LinkedHashMap<String, WireDecode.Unit>();
        for (var unit : units) {
            if (!unit.kind().equals(intent.unit())) {
                continue;
            }
            var matches = true;
            for (var condition : intent.where().entrySet()) {
                if (!holds(condition.getValue(), unit.all(field(condition.getKey())))) {
                    matches = false;
                    break;
                }
            }
            if (matches) {
                byKey.putIfAbsent(WireDecode.key(unit), unit);
            }
        }
        return List.copyOf(byKey.values());
    }

    /// {@return the field a name of `where` or `expect` is about: the name up to a `#`, which lets one field carry
    /// several expectations (`stun.att.type#role`)}
    static String field(String name) {
        var hash = name.indexOf('#');
        return hash < 0 ? name : name.substring(0, hash);
    }

    /// {@return whether a field's values hold an expectation: `absent`, `has:V`, or the one value equal to `V`}
    static boolean holds(String expectation, List<String> actual) {
        if (expectation.equals("absent")) {
            return actual.isEmpty();
        }
        if (expectation.startsWith("has:")) {
            var wanted = expectation.substring(4);
            return actual.stream().anyMatch(value -> same(wanted, value));
        }
        var distinct = new LinkedHashSet<>(actual);
        return distinct.size() == 1 && same(expectation, distinct.iterator().next());
    }

    /// {@return whether two field values are the same: as numbers when both are, as bytes when both are
    /// colon-separated hexadecimal, as text otherwise}
    static boolean same(String expected, String actual) {
        var left = WireDecode.number(expected);
        var right = WireDecode.number(actual);
        if (left.isPresent() && right.isPresent()) {
            return left.get().longValue() == right.get().longValue();
        }
        if (isHexBytes(expected) && isHexBytes(actual)) {
            return expected.replace(":", "").toLowerCase(Locale.ROOT)
                    .equals(actual.replace(":", "").toLowerCase(Locale.ROOT));
        }
        return expected.equals(actual);
    }

    private static boolean isHexBytes(String text) {
        return text.matches("[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2})*");
    }

    /// {@return the colon-separated hexadecimal of bytes, as tshark writes `data.data`}
    ///
    /// @param bytes the bytes
    public static String hex(byte[] bytes) {
        var text = new StringBuilder();
        for (var index = 0; index < bytes.length; index++) {
            if (index > 0) {
                text.append(':');
            }
            text.append(String.format("%02x", bytes[index] & 0xFF));
        }
        return text.toString();
    }

    /// {@return a map of pairs, in order: `map("a", "1", "b", "2")`}
    ///
    /// @param pairs names and values, alternating
    public static Map<String, String> map(String... pairs) {
        if (pairs.length % 2 != 0) {
            throw new IllegalArgumentException("pairs of names and values");
        }
        var map = new LinkedHashMap<String, String>();
        for (var index = 0; index < pairs.length; index += 2) {
            map.put(pairs[index], pairs[index + 1]);
        }
        return map;
    }

    /// {@return the set of names of a map, for the problems that are allowed}
    static Set<String> names(Map<String, String> allowed) {
        return allowed.keySet();
    }
}
