package com.github.auties00.parley.stacks;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/// The table of what a stacks check compared and with which judge, written from the comparisons that ran rather than
/// from what the tests intend, so a property no case reached shows as missing.
///
/// A case calls [#compared(String, String, String)] once a comparison it made held, after its assertions: a comparison
/// that failed is not recorded, since the failure, with the assertion's message, is the case's own outcome in its
/// ledger, so the table of a failing run lists only what held. A comparison a case cannot make against a stack (the
/// stack does not report the value) is recorded with [#notCompared(String, String, String)] and its reason, as a row
/// whose judge starts with `NOT COMPARED`. [#missing(String, Set)] tells a case which of the comparisons it must make
/// it did not. [#write()] writes `target/harness/stacks-<check>-comparisons.tsv` (the directory is the
/// `parley.harness.dir` property when set): one row per property and judge, with the cases that reached it.
final class Comparisons {
    /// The judge prefix of a comparison that was not made.
    static final String NOT_COMPARED = "NOT COMPARED: ";

    private final String check;
    private final Map<String, List<String>> rows = new TreeMap<>();

    /// @param check the name of the check, which names the table
    Comparisons(String check) {
        this.check = check;
    }

    /// Records that `caseId` compared `property` with `judge`.
    ///
    /// @param caseId   the case
    /// @param property what was compared, such as `dcep.label`
    /// @param judge    what defined the right value, such as `pion: its DCEP decode` or `RFC 8832 6`
    synchronized void compared(String caseId, String property, String judge) {
        rows.computeIfAbsent(property + "\t" + judge, ignored -> new ArrayList<>()).add(caseId);
    }

    /// Records that `caseId` could not compare `property`, for `reason`.
    ///
    /// @param caseId   the case
    /// @param property what would have been compared
    /// @param reason   why it was not, such as `aiortc does not report its selected pair`
    synchronized void notCompared(String caseId, String property, String reason) {
        rows.computeIfAbsent(property + "\t" + NOT_COMPARED + reason, ignored -> new ArrayList<>()).add(caseId);
    }

    /// {@return the properties of `required` that `caseId` compared with no judge, in order}
    ///
    /// @param caseId   the case
    /// @param required the properties the case must compare
    synchronized List<String> missing(String caseId, Set<String> required) {
        var made = new java.util.HashSet<String>();
        for (var row : rows.entrySet()) {
            var cells = row.getKey().split("\t", 2);
            if (!cells[1].startsWith(NOT_COMPARED) && row.getValue().contains(caseId)) {
                made.add(cells[0]);
            }
        }
        return required.stream().filter(property -> !made.contains(property)).sorted().toList();
    }

    /// {@return how many distinct property and judge pairs were compared}
    synchronized int size() {
        return rows.size();
    }

    /// Writes the table.
    synchronized void write() {
        var text = new StringBuilder("property\tjudge\tcases\tcase list\n");
        for (var row : rows.entrySet()) {
            text.append(row.getKey()).append('\t').append(row.getValue().size()).append('\t')
                    .append(String.join(",", row.getValue())).append('\n');
        }
        var directory = Path.of(System.getProperty("parley.harness.dir", "target/harness"));
        try {
            Files.createDirectories(directory);
            Files.writeString(directory.resolve("stacks-" + check + "-comparisons.tsv"), text,
                    StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }
}
