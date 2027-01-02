package com.github.auties00.parley.harness.sdp;

import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.TreeMap;
import java.util.stream.Stream;

/// Mutates every line Parley types in the captured browser descriptions ([CapturedSdp]) and checks that Parley and
/// the second reader still read each mutant alike ([SdpReadingDifferential]): a deleted, inserted or replaced
/// character, swapped, dropped, duplicated or moved tokens, a changed letter case, a leading zero, a boundary number,
/// doubled or trailing blanks. Real lines are the seeds, so the mutants stay close to what peers send.
///
/// The mutants are drawn from a generator seeded by each line and by `parley.fuzz.seed` when it is set, [#MUTANTS]
/// per line unless `parley.sdp.mutants` says otherwise, so a run is reproducible. Differences are grouped by
/// attribute, outcome, mutation and the fields that differ; each group must be covered by a row of
/// `sdp-differences.tsv` ([SdpDifferences]). One case per attribute, accounted by [CaseLedger]
/// (`target/harness/sdp-mutations.tsv`).
@DisplayName("Parley's reading of mutated browser SDP")
class CapturedSdpMutationTest {
    /// The mutants per line by default.
    static final int MUTANTS = 24;

    private static final CaseLedger LEDGER = new CaseLedger("sdp-mutations");

    private static final List<String> ALPHABET = List.of(" ", "\t", ":", "/", ";", ",", "=", "~", "-", "_", ".", "+",
            "*", "0", "9", "A", "z", "\u00e9", "{", "|", "\"", "#");

    private static final List<String> NUMBERS = List.of("0", "1", "127", "128", "255", "256", "4095", "4096", "65535",
            "65536", "2147483647", "2147483648", "4294967295", "4294967296", "9223372036854775807",
            "9223372036854775808", "100000000000000000000");

    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// One mutation of a line.
    record Mutant(String operator, String line) {
    }

    @TestFactory
    @DisplayName("reads every mutant of a captured line as the second reader does")
    Stream<DynamicTest> mutants() {
        var count = Integer.getInteger("parley.sdp.mutants", MUTANTS);
        var seed = Long.getLong("parley.fuzz.seed", 0x5D9_A3E1L);
        var bySubject = new TreeMap<String, LinkedHashSet<String>>();
        for (var capture : CapturedSdp.load()) {
            if (capture.sdp() == null) {
                continue;
            }
            for (var line : capture.sdp().split("\r?\n")) {
                if (line.startsWith("a=")) {
                    var name = SdpReadingDifferential.attributeName(line);
                    if (SecondSdpReader.TYPED.contains(name)) {
                        bySubject.computeIfAbsent(name, _ -> new LinkedHashSet<>()).add(line);
                    }
                }
            }
        }
        var tests = new ArrayList<DynamicTest>();
        for (var entry : bySubject.entrySet()) {
            var subject = entry.getKey();
            var lines = List.copyOf(entry.getValue());
            tests.add(LEDGER.test("mutations of " + subject, () -> {
                var differential = new SdpReadingDifferential();
                var groups = new TreeMap<String, Map.Entry<Integer, String>>();
                var differences = new ArrayList<SdpDifferences.Difference>();
                for (var line : lines) {
                    // seed: the campaign seed (parley.fuzz.seed), mixed with each line so a line names its mutants
                    var random = new SplittableRandom(seed ^ line.hashCode());
                    for (var i = 0; i < count; i++) {
                        var mutant = mutate(line, random);
                        if (mutant == null || !SdpReadingDifferential.attributeName(mutant.line()).equals(subject)
                                || mutant.line().equals(line)) {
                            continue;
                        }
                        var comparison = differential.compareAttribute(1, mutant.line(), subject);
                        if (!comparison.outcome().isDifference()) {
                            continue;
                        }
                        var key = comparison.outcome() + " by " + mutant.operator()
                                + (comparison.outcome() == SdpReadingDifferential.Outcome.VALUE
                                ? " on " + fields(comparison.detail()) : "");
                        var known = groups.get(key);
                        groups.put(key, Map.entry(known == null ? 1 : known.getKey() + 1,
                                known == null ? mutant.line() : known.getValue()));
                        differences.add(new SdpDifferences.Difference(comparison.outcome().name(), subject,
                                mutant.line(), key));
                    }
                }
                try {
                    SdpDifferences.judge("mutations of " + subject, differences);
                } catch (AssertionError failure) {
                    var summary = new LinkedHashMap<String, String>();
                    groups.forEach((key, value) -> summary.put(key, value.getKey() + " mutants, e.g. "
                            + value.getValue()));
                    throw new AssertionError("mutations of " + subject + ": the readers disagree in "
                            + groups.size() + " ways: " + summary.keySet(), failure);
                }
            }));
        }
        if (tests.isEmpty()) {
            tests.add(LEDGER.test("mutations of captured lines", () -> {
                throw new AssertionError("no captured line to mutate: the capture index is empty");
            }));
        }
        return tests.stream();
    }

    /// {@return the names of the fields a VALUE detail lists, sorted}
    private static String fields(String detail) {
        var names = new ArrayList<String>();
        for (var part : detail.split("; ")) {
            var colon = part.indexOf(':');
            names.add(colon < 0 ? part : part.substring(0, colon));
        }
        return String.join(",", names);
    }

    /// {@return a mutant of `line` after its `a=<name>` prefix, or `null` when the operator does not apply}
    static Mutant mutate(String line, SplittableRandom random) {
        var colon = line.indexOf(':');
        var head = colon < 0 ? line : line.substring(0, colon + 1);
        var body = colon < 0 ? "" : line.substring(colon + 1);
        var operator = random.nextInt(12);
        var tokens = new ArrayList<>(List.of(body.split(" ", -1)));
        switch (operator) {
            case 0 -> {
                if (body.isEmpty()) {
                    return null;
                }
                var at = random.nextInt(body.length());
                return new Mutant("deleting a character", head + body.substring(0, at) + body.substring(at + 1));
            }
            case 1 -> {
                var at = random.nextInt(body.length() + 1);
                var c = ALPHABET.get(random.nextInt(ALPHABET.size()));
                return new Mutant("inserting '" + printable(c) + "'", head + body.substring(0, at) + c
                        + body.substring(at));
            }
            case 2 -> {
                if (body.isEmpty()) {
                    return null;
                }
                var at = random.nextInt(body.length());
                var c = ALPHABET.get(random.nextInt(ALPHABET.size()));
                return new Mutant("replacing a character by '" + printable(c) + "'", head + body.substring(0, at) + c
                        + body.substring(at + 1));
            }
            case 3 -> {
                if (tokens.size() < 2) {
                    return null;
                }
                var at = random.nextInt(tokens.size() - 1);
                var first = tokens.get(at);
                tokens.set(at, tokens.get(at + 1));
                tokens.set(at + 1, first);
                return new Mutant("swapping two tokens", head + String.join(" ", tokens));
            }
            case 4 -> {
                if (tokens.size() < 2) {
                    return null;
                }
                tokens.remove(random.nextInt(tokens.size()));
                return new Mutant("dropping a token", head + String.join(" ", tokens));
            }
            case 5 -> {
                var at = random.nextInt(tokens.size());
                tokens.add(at, tokens.get(at));
                return new Mutant("duplicating a token", head + String.join(" ", tokens));
            }
            case 6 -> {
                var letters = new ArrayList<Integer>();
                for (var i = 0; i < body.length(); i++) {
                    if (Character.isLetter(body.charAt(i)) && body.charAt(i) < 0x80) {
                        letters.add(i);
                    }
                }
                if (letters.isEmpty()) {
                    return null;
                }
                var at = letters.get(random.nextInt(letters.size()));
                var c = body.charAt(at);
                var flipped = Character.isUpperCase(c) ? Character.toLowerCase(c) : Character.toUpperCase(c);
                return new Mutant("changing a letter's case", head + body.substring(0, at) + flipped
                        + body.substring(at + 1));
            }
            case 7, 8 -> {
                var numbers = new ArrayList<int[]>();
                for (var i = 0; i < body.length(); ) {
                    if (!Character.isDigit(body.charAt(i))) {
                        i++;
                        continue;
                    }
                    var j = i;
                    while (j < body.length() && Character.isDigit(body.charAt(j))) {
                        j++;
                    }
                    numbers.add(new int[]{i, j});
                    i = j;
                }
                if (numbers.isEmpty()) {
                    return null;
                }
                var run = numbers.get(random.nextInt(numbers.size()));
                var replacement = operator == 7 ? "0" + body.substring(run[0], run[1])
                        : NUMBERS.get(random.nextInt(NUMBERS.size()));
                return new Mutant(operator == 7 ? "adding a leading zero" : "replacing a number by a boundary",
                        head + body.substring(0, run[0]) + replacement + body.substring(run[1]));
            }
            case 9 -> {
                var spaces = new ArrayList<Integer>();
                for (var i = 0; i < body.length(); i++) {
                    if (body.charAt(i) == ' ') {
                        spaces.add(i);
                    }
                }
                if (spaces.isEmpty()) {
                    return null;
                }
                var at = spaces.get(random.nextInt(spaces.size()));
                return new Mutant("doubling a space", head + body.substring(0, at) + " " + body.substring(at));
            }
            case 10 -> {
                return new Mutant("adding a trailing space", line + " ");
            }
            default -> {
                // a name and value pair moved ahead of an earlier one, as a candidate's tcptype before raddr
                if (tokens.size() < 4) {
                    return null;
                }
                var from = 2 + random.nextInt(tokens.size() - 3);
                var to = random.nextInt(from);
                var name = tokens.remove(from);
                var value = tokens.remove(from);
                tokens.add(to, value);
                tokens.add(to, name);
                return new Mutant("moving a pair of tokens earlier", head + String.join(" ", tokens));
            }
        }
    }

    private static String printable(String c) {
        return c.equals("\t") ? "\\t" : c;
    }
}
