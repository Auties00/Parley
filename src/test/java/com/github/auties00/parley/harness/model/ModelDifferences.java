package com.github.auties00.parley.harness.model;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/// The legitimate differences between Parley and the models of the model checks, read from
/// `model-differences.tsv` next to this class.
///
/// A row is one difference a check may meet: a tolerance (a comparison that accepts a value within a bound, or a
/// decision the model takes from Parley) or a reading (which of two texts the model follows where the sources
/// disagree or say nothing). A check names the row each time it relies on it ([ModelTrace#differs(String)]), and a
/// seed that relied on a row whose status is not `approved` is not a pass: it is skipped locally and fails under
/// `parley.harness.strict`, naming the rows and how many decisions each settled. A row a check names that the file does
/// not list, or lists for another check or family, fails the seed: every difference the checks apply is in the file.
public final class ModelDifferences {
    /// The status of a row the owner approved in writing.
    public static final String APPROVED = "approved";

    /// The file, next to this class.
    private static final String RESOURCE = "model-differences.tsv";

    /// The rows, by id.
    private static final Map<String, Row> ROWS = load();

    private ModelDifferences() {
    }

    /// One row of the file.
    ///
    /// @param id     the row's id
    /// @param check  the check it belongs to
    /// @param family the families it applies to: `all`, one family, or a prefix ending in `*`
    /// @param kind   `tolerance` or `reading`
    /// @param status `approved`, or anything else (`proposed`) while the owner has not approved it
    public record Row(String id, String check, String family, String kind, String status) {
        /// {@return whether the owner approved the row}
        public boolean approved() {
            return APPROVED.equals(status);
        }

        /// {@return whether the row applies to `family` of `check`}
        boolean appliesTo(String check, String family) {
            if (!this.check.equals(check)) {
                return false;
            }
            if (this.family.equals("all")) {
                return true;
            }
            if (this.family.endsWith("*")) {
                return family.startsWith(this.family.substring(0, this.family.length() - 1));
            }
            return this.family.equals(family);
        }
    }

    /// {@return the row `id` of `check`, checked to apply to `family`}
    ///
    /// @throws AssertionError if the file lists no such row for that check and family
    static Row row(String id, String check, String family) {
        var row = ROWS.get(id);
        if (row == null || !row.appliesTo(check, family)) {
            throw new AssertionError(check + "/" + family + " relies on the difference " + id
                    + ", which model-differences.tsv does not list for it");
        }
        return row;
    }

    /// {@return the row `id`, which a seed already relied on}
    static Row rowOf(String id) {
        return ROWS.get(id);
    }

    private static Map<String, Row> load() {
        try (InputStream input = ModelDifferences.class.getResourceAsStream(RESOURCE)) {
            if (input == null) {
                throw new IllegalStateException("missing resource " + RESOURCE);
            }
            var rows = new LinkedHashMap<String, Row>();
            var lines = new String(input.readAllBytes(), StandardCharsets.UTF_8).split("\n");
            String[] columns = null;
            for (var raw : lines) {
                var line = raw.replace("\r", "");
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                var fields = line.split("\t", -1);
                if (columns == null) {
                    columns = fields;
                    continue;
                }
                var named = new LinkedHashMap<String, String>();
                for (var index = 0; index < columns.length; index++) {
                    named.put(columns[index], index < fields.length ? fields[index].strip() : "");
                }
                var row = new Row(named.get("row"), named.get("check"), named.get("family"), named.get("kind"),
                        named.get("status"));
                if (row.id() == null || row.id().isEmpty() || rows.putIfAbsent(row.id(), row) != null) {
                    throw new IllegalStateException(RESOURCE + ": a row without an id, or listed twice: " + line);
                }
                if (!"tolerance".equals(row.kind()) && !"reading".equals(row.kind())) {
                    throw new IllegalStateException(RESOURCE + ": row " + row.id() + " has kind " + row.kind());
                }
            }
            return rows;
        } catch (IOException exception) {
            throw new UncheckedIOException("cannot read " + RESOURCE, exception);
        }
    }
}
