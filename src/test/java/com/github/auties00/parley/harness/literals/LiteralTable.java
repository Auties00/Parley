package com.github.auties00.parley.harness.literals;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/// The literal table, `literals.tsv` beside this class: every RFC timer, wire value, documented default and documented
/// bound a check observes, with its source.
///
/// The table has seven tab-separated columns, `id`, `rule`, `value`, `unit`, `source`, `quote` and `check`; a line
/// starting with `#` and an empty line are skipped. A line that cannot be read becomes a rejected row: the table
/// keeps it, with the reason, so the run counts it instead of losing it.
public final class LiteralTable {
    /// The resource the table is read from.
    static final String RESOURCE = "literals.tsv";

    /// The single table of the test run, read once.
    private static volatile LiteralTable instance;

    private final List<LiteralRow> rows;
    private final List<Rejected> rejected;

    private LiteralTable(List<LiteralRow> rows, List<Rejected> rejected) {
        this.rows = List.copyOf(rows);
        this.rejected = List.copyOf(rejected);
    }

    /// {@return the table of the test run}
    public static LiteralTable load() {
        var table = instance;
        if (table == null) {
            synchronized (LiteralTable.class) {
                table = instance;
                if (table == null) {
                    table = read();
                    instance = table;
                }
            }
        }
        return table;
    }

    private static LiteralTable read() {
        var stream = LiteralTable.class.getResourceAsStream(RESOURCE);
        Objects.requireNonNull(stream, "the literal table " + RESOURCE + " is missing");
        var rows = new ArrayList<LiteralRow>();
        var rejected = new ArrayList<Rejected>();
        var ids = new LinkedHashMap<String, Integer>();
        try (var reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
            var number = 0;
            for (var line = reader.readLine(); line != null; line = reader.readLine()) {
                number++;
                if (line.isBlank() || line.startsWith("#")) {
                    continue;
                }
                var columns = line.split("\t", -1);
                if (columns.length != 7) {
                    rejected.add(new Rejected(number, columns.length > 0 ? columns[0] : "", "has " + columns.length
                            + " columns, not 7"));
                    continue;
                }
                try {
                    var row = new LiteralRow(number, columns[0].trim(), LiteralRow.Rule.parse(columns[1].trim()),
                            columns[2].trim(), LiteralRow.Unit.parse(columns[3].trim()), columns[4].trim(),
                            columns[5].trim(), columns[6].trim());
                    validate(row);
                    var previous = ids.putIfAbsent(row.id(), number);
                    if (previous != null) {
                        rejected.add(new Rejected(number, row.id(), "repeats the id of line " + previous));
                        continue;
                    }
                    rows.add(row);
                } catch (IllegalArgumentException exception) {
                    rejected.add(new Rejected(number, columns[0].trim(), exception.getMessage()));
                }
            }
        } catch (IOException exception) {
            throw new UncheckedIOException(exception);
        }
        return new LiteralTable(rows, rejected);
    }

    /// Throws for a row whose columns contradict each other.
    private static void validate(LiteralRow row) {
        if (row.id().isEmpty() || !row.id().matches("[a-z0-9]+(\\.[a-zA-Z0-9-]+)+")) {
            throw new IllegalArgumentException("the id " + row.id() + " is not a dotted lowercase name");
        }
        if (row.source().isEmpty() || !row.source().matches("(RFC \\d+|README|W3C|WHATWG|draft-|Javadoc).*")) {
            throw new IllegalArgumentException("the source " + row.source() + " names no RFC, specification or document");
        }
        if (row.quote().isEmpty()) {
            throw new IllegalArgumentException("no quote of the source");
        }
        if (!row.check().startsWith("com.github.auties00.parley.")) {
            throw new IllegalArgumentException("the check " + row.check() + " is not a Parley test class");
        }
        switch (row.rule()) {
            case SET, LIST -> {
                if (row.unit() != LiteralRow.Unit.TEXT) {
                    row.members().forEach(LiteralValues::parseDecimal);
                }
            }
            case WITHIN -> {
                var bounds = row.value().split("\\.\\.");
                if (bounds.length != 2) {
                    throw new IllegalArgumentException("a within literal is lo..hi");
                }
                LiteralValues.parseDecimal(bounds[0]);
                LiteralValues.parseDecimal(bounds[1]);
            }
            case CAP_REFUSE, CAP_DROP_OLDEST, CAP_REFUSE_WHOLE -> {
                if (row.longValue() < 2) {
                    throw new IllegalArgumentException("a cap is at least 2");
                }
            }
            default -> {
                if (row.unit() != LiteralRow.Unit.TEXT) {
                    LiteralValues.parseDecimal(row.value());
                }
            }
        }
    }

    /// {@return every row the table could read}
    public List<LiteralRow> rows() {
        return rows;
    }

    /// {@return the rows observed by the test class `check`, in table order}
    public List<LiteralRow> rows(Class<?> check) {
        var name = check.getName();
        var selected = new ArrayList<LiteralRow>();
        for (var row : rows) {
            if (row.check().equals(name)) {
                selected.add(row);
            }
        }
        return Collections.unmodifiableList(selected);
    }

    /// {@return every line the table could not read}
    public List<Rejected> rejected() {
        return rejected;
    }

    /// {@return the rejected lines whose first column names a row of `check`'s ids, or that name no id at all}
    public List<Rejected> rejected(Class<?> check, Map<String, ?> probes) {
        var selected = new ArrayList<Rejected>();
        for (var line : rejected) {
            if (probes.containsKey(line.id())) {
                selected.add(line);
            }
        }
        return selected;
    }

    /// A line of the table that could not be read.
    ///
    /// @param line   the line number
    /// @param id     its first column, possibly empty
    /// @param reason why it was rejected
    public record Rejected(int line, String id, String reason) {
    }
}
