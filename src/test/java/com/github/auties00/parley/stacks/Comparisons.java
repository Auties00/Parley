package com.github.auties00.parley.stacks;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/// The table of what a stacks check compared and with which judge, written from the comparisons that ran rather than
/// from what the tests intend, so a property no case reached shows as missing.
///
/// A case calls [#compared(String, String, String)] after each comparison it made (whatever its outcome: the failure
/// is the case's), and [#write()] writes `target/harness/stacks-<check>-comparisons.tsv` (the directory is the
/// `parley.harness.dir` property when set): one row per stack, property and judge, with the cases that reached it.
final class Comparisons {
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
