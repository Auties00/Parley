package com.github.auties00.parley.harness.sdp;

import org.opentest4j.TestAbortedException;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

/// The differences between Parley and the RFC grammar that the owner has been asked to accept as legitimate, from
/// `sdp-differences.tsv`. A row names the kind of difference (an outcome of [SdpReadingDifferential], `EMITTED` for
/// a line Parley writes, `BROWSER` for a line a browser writes), the attribute or line type, a regular expression the
/// whole line must match, whether the owner approved it, and the reason.
///
/// A difference that no row matches fails its check. One that only an unapproved row matches is skipped by name
/// locally, so it stays visible, and fails in CI (the `CI` environment variable), as the fuzz differences do; an
/// approved row passes it.
public final class SdpDifferences {
    private static volatile List<Row> rows;

    private SdpDifferences() {
    }

    /// One row.
    ///
    /// @param id       the identifier
    /// @param kind     the outcome or line kind it covers
    /// @param subject  the attribute name or line type
    /// @param line     the lines it covers
    /// @param approved whether the owner approved it in writing
    /// @param reason   why the difference is legitimate
    public record Row(String id, String kind, String subject, Pattern line, boolean approved, String reason) {
    }

    /// {@return every row}
    public static List<Row> rows() {
        var current = rows;
        if (current == null) {
            current = read();
            rows = current;
        }
        return current;
    }

    /// {@return the row covering a difference, if any}
    public static Optional<Row> match(String kind, String subject, String line) {
        for (var row : rows()) {
            if (row.kind().equals(kind) && row.subject().equals(subject) && row.line().matcher(line).matches()) {
                return Optional.of(row);
            }
        }
        return Optional.empty();
    }

    /// Judges a set of differences: returns normally when every one is covered by an approved row, skips the calling
    /// check locally when some are covered only by unapproved rows, and fails otherwise.
    ///
    /// @param what        the check, for the message
    /// @param differences each difference as its kind, subject, line and description
    /// @throws AssertionError       if a difference has no row, or in CI one has only an unapproved row
    /// @throws TestAbortedException if, locally, the only differences left have unapproved rows
    public static void judge(String what, List<Difference> differences) {
        var unlisted = new ArrayList<String>();
        var unapproved = new ArrayList<String>();
        for (var difference : differences) {
            var row = match(difference.kind(), difference.subject(), difference.line());
            if (row.isEmpty()) {
                unlisted.add(difference.description());
            } else if (!row.get().approved()) {
                unapproved.add(row.get().id() + ": " + difference.description());
            }
        }
        if (!unlisted.isEmpty()) {
            throw new AssertionError(what + ": " + unlisted.size() + " differences: " + String.join(" | ",
                    unlisted));
        }
        if (!unapproved.isEmpty()) {
            var message = what + ": differences the owner has not approved: " + String.join(" | ", unapproved);
            if (System.getenv("CI") != null) {
                throw new AssertionError(message);
            }
            throw new TestAbortedException("difference:unapproved " + message);
        }
    }

    /// One difference to judge.
    ///
    /// @param kind        the outcome or line kind
    /// @param subject     the attribute name or line type
    /// @param line        the line
    /// @param description the difference in words
    public record Difference(String kind, String subject, String line, String description) {
    }

    private static List<Row> read() {
        var path = "/com/github/auties00/parley/harness/sdp/sdp-differences.tsv";
        String text;
        try (InputStream input = SdpDifferences.class.getResourceAsStream(path)) {
            if (input == null) {
                throw new IllegalStateException("missing " + path);
            }
            text = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
        var result = new ArrayList<Row>();
        for (var line : text.split("\n")) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            var columns = line.strip().split("\t");
            if (columns.length != 6 || !columns[4].equals("yes") && !columns[4].equals("no")) {
                throw new IllegalStateException("malformed difference row: " + line);
            }
            result.add(new Row(columns[0], columns[1], columns[2], Pattern.compile(columns[3]),
                    columns[4].equals("yes"), columns[5]));
        }
        return List.copyOf(result);
    }
}
