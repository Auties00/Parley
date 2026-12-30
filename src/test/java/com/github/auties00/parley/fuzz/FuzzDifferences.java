package com.github.auties00.parley.fuzz;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/// The documented unchecked exceptions the fuzz targets accept as a rejection, from the test resource
/// `fuzz-differences.tsv`: one row per exception, with whether the owner approved it and the reason.
///
/// The contract of a target lets only a documented checked exception escape a parser. A parser of text that
/// documents an [IllegalArgumentException] for malformed input instead has a row here; a target accepts that
/// exception only through [FuzzRun#documented], which fails without the row, and every replay and fuzzing run names
/// the rows the owner has not approved.
public final class FuzzDifferences {
    /// The resource, at the root of the test resources.
    public static final String RESOURCE = "/fuzz-differences.tsv";

    private static Map<String, Row> rows;

    private FuzzDifferences() {
        throw new AssertionError("FuzzDifferences cannot be instantiated");
    }

    /// One row.
    ///
    /// @param id       the id a target names
    /// @param approved whether the owner approved it in writing
    /// @param reason   why the exception is accepted
    public record Row(String id, boolean approved, String reason) {
    }

    /// {@return every row, by id}
    public static synchronized Map<String, Row> rows() {
        if (rows == null) {
            var read = new LinkedHashMap<String, Row>();
            try (var reader = new BufferedReader(new InputStreamReader(Objects.requireNonNull(
                    FuzzDifferences.class.getResourceAsStream(RESOURCE), RESOURCE), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (line.isBlank() || line.startsWith("#")) {
                        continue;
                    }
                    var fields = line.split("\t", -1);
                    if (fields.length != 3 || !(fields[1].equals("yes") || fields[1].equals("no"))) {
                        throw new IllegalStateException(RESOURCE + ": malformed row " + line);
                    }
                    read.put(fields[0], new Row(fields[0], fields[1].equals("yes"), fields[2]));
                }
            } catch (IOException exception) {
                throw new UncheckedIOException(exception);
            }
            rows = Map.copyOf(read);
        }
        return rows;
    }

    /// Fails unless a row of `id` exists among `rows`.
    ///
    /// @param rows the rows, by id: [#rows()] for every target
    /// @param id   the row
    /// @throws AssertionError if there is none
    static void require(Map<String, Row> rows, String id) {
        if (!rows.containsKey(id)) {
            throw new AssertionError("no row " + id + " in " + RESOURCE + ": the exception is a finding");
        }
    }
}
