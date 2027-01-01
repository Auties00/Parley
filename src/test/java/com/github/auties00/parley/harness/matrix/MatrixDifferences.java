package com.github.auties00.parley.harness.matrix;

import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.function.Executable;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.fail;

/// The legitimate differences of the matrix, read from `matrix-differences.tsv` beside this class: a case they
/// cover does not compare Parley with its judge.
///
/// A row the owner has not approved fails each case it covers with its reason, so the difference stays in sight
/// until the owner decides; an approved row rejects them at planning with the reason and the approval. Each case is
/// planned either way, so the account of its check counts it.
final class MatrixDifferences {
    private MatrixDifferences() {
    }

    /// One row.
    ///
    /// @param key      the row's name
    /// @param pattern  the case ids it covers
    /// @param judge    the judge Parley differs from
    /// @param reason   what differs and why it is legitimate
    /// @param approval the owner's written approval, or `-`
    record Row(String key, Pattern pattern, String judge, String reason, String approval) {
        boolean approved() {
            return !approval.isBlank() && !approval.equals("-");
        }
    }

    /// The rows.
    static final List<Row> ROWS = load();

    private static List<Row> load() {
        try (var stream = Objects.requireNonNull(MatrixDifferences.class.getResourceAsStream(
                "matrix-differences.tsv"), "matrix-differences.tsv")) {
            var rows = new ArrayList<Row>();
            for (var line : new String(stream.readAllBytes(), StandardCharsets.UTF_8).lines().toList()) {
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                var columns = line.split("\t", -1);
                if (columns.length != 6) {
                    throw new IllegalStateException("a row of matrix-differences.tsv has " + columns.length
                            + " columns, not 6: " + line);
                }
                rows.add(new Row(columns[0], Pattern.compile(columns[1]), columns[2], columns[3], columns[5]));
            }
            return List.copyOf(rows);
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
    }

    /// {@return the row that covers a case, if any}
    static Optional<Row> covering(String id) {
        return ROWS.stream().filter(row -> row.pattern().matcher(id).matches()).findFirst();
    }

    /// Plans a case: rejected or failing when a row covers it, else the test that runs `body`.
    ///
    /// @return the test, or empty when the case was rejected
    static Optional<DynamicTest> plan(CaseLedger ledger, String id, Executable body) {
        var row = covering(id);
        if (row.isEmpty()) {
            return Optional.of(ledger.test(id, body));
        }
        var difference = row.get();
        if (difference.approved()) {
            ledger.reject(id, "a legitimate difference from " + difference.judge() + " (" + difference.key()
                    + ", approved: " + difference.approval() + "): " + difference.reason());
            return Optional.empty();
        }
        return Optional.of(ledger.test(id, () -> fail(id + " differs from " + difference.judge() + " through the row "
                + difference.key() + " of matrix-differences.tsv, which the owner has not approved: "
                + difference.reason())));
    }
}
