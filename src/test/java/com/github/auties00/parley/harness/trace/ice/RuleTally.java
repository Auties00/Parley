package com.github.auties00.parley.harness.trace.ice;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/// The account of the rules a set of ICE traces applied: for each rule, its source, how many times it judged
/// something and how many times it was broken, summed over every run that reported to it.
///
/// [#verify(Set)] writes the account to `target/harness/<name>.tsv` (the `parley.harness.dir` property when set) and
/// fails when a rule judged nothing, so a rule that can never fire, because its subject never builds the situation
/// it judges, shows up as a failure rather than as a clean pass.
public final class RuleTally {
    private final String name;
    private final Map<String, long[]> counts = new TreeMap<>();
    private final Map<String, String> sources = new TreeMap<>();
    private int runs;

    /// Creates a tally.
    ///
    /// @param name the name of the report
    public RuleTally(String name) {
        this.name = name;
    }

    /// Declares a rule, so that one that never judges anything is reported.
    public synchronized void declare(String rule, String source) {
        sources.putIfAbsent(rule, source);
        counts.computeIfAbsent(rule, _ -> new long[2]);
    }

    /// Adds what one rule judged in one run.
    public synchronized void add(String rule, String source, long judged, long broken) {
        declare(rule, source);
        var count = counts.get(rule);
        count[0] += judged;
        count[1] += broken;
    }

    /// Adds the counts of one run's wire monitor.
    public synchronized void add(Map<IceWireMonitor.Rule, long[]> monitor) {
        monitor.forEach((rule, count) -> add(rule.id(), rule.source(), count[0], count[1]));
    }

    /// Counts one run.
    public synchronized void run() {
        runs++;
    }

    /// {@return how many times a rule judged something}
    public synchronized long judged(String rule) {
        var count = counts.get(rule);
        return count == null ? 0 : count[0];
    }

    /// {@return the account as text: one line per rule, then the runs}
    public synchronized String text() {
        var text = new StringBuilder("rule\tsource\tjudged\tbroken\n");
        counts.forEach((rule, count) -> text.append(rule).append('\t').append(sources.get(rule)).append('\t')
                .append(count[0]).append('\t').append(count[1]).append('\n'));
        text.append("runs\t\t").append(runs).append("\t\n");
        return text.toString();
    }

    /// Writes the account and fails when a rule judged nothing.
    ///
    /// @param exempt rules that may judge nothing, each with the reason in the caller
    /// @throws IOException    if the report cannot be written
    /// @throws AssertionError if a rule outside `exempt` judged nothing, or no run reported
    public synchronized void verify(Set<String> exempt) throws IOException {
        var directory = Path.of(System.getProperty("parley.harness.dir", "target/harness"));
        Files.createDirectories(directory);
        Files.writeString(directory.resolve(name + ".tsv"), text(), StandardCharsets.UTF_8);
        if (runs == 0) {
            throw new AssertionError(name + ": no run reported to the tally");
        }
        var silent = new ArrayList<String>();
        counts.forEach((rule, count) -> {
            if (count[0] == 0 && !exempt.contains(rule)) {
                silent.add(rule);
            }
        });
        if (!silent.isEmpty()) {
            throw new AssertionError(name + ": " + silent.size() + " rules judged nothing in " + runs + " runs: "
                    + silent + "\n" + text());
        }
    }

    /// {@return the rules declared}
    public synchronized List<String> rules() {
        return List.copyOf(counts.keySet());
    }
}
