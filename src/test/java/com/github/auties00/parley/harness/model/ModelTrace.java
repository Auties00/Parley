package com.github.auties00.parley.harness.model;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

/// The operations one seed of a model check ran, and the comparisons between Parley and the model.
///
/// A comparison is exact: the first difference throws a [ModelMismatch] naming the case (`check/family/seed=hex`),
/// the property, both values and the step. Its message holds nothing that changes between two runs of the same seed,
/// so a known difference is matched by its exact text, and the case id it opens with names the failure whatever
/// position surefire gives the case. A comparison that is not exact names the row of [ModelDifferences] it relies on
/// ([#differs(String)]), and the seed reports how many decisions each row settled.
public final class ModelTrace {
    /// The most operations kept in memory for the trace file.
    private static final int MAX_LINES = 20_000;

    private final String check;
    private final String family;
    private final String seed;
    private final List<String> lines = new ArrayList<>();
    /// The decisions each row of [ModelDifferences] settled in this seed, by row id.
    private final Map<String, Long> differences = new LinkedHashMap<>();
    /// The message of the first known divergence ([#diverged(String)]), or `null`.
    private String divergence;
    /// The known divergences recorded.
    private int divergences;
    private int steps;

    ModelTrace(String check, String family, String seed) {
        this.check = check;
        this.family = family;
        this.seed = seed;
    }

    /// Records the next operation.
    ///
    /// @param operation what the generator did, with its arguments
    public void op(String operation) {
        steps++;
        if (lines.size() < MAX_LINES) {
            lines.add(steps + "\t" + operation);
        }
    }

    /// {@return the operations recorded}
    public int steps() {
        return steps;
    }

    /// Fails unless Parley's value equals the model's.
    ///
    /// @param property what is compared
    /// @param model    the model's value
    /// @param parley   Parley's value
    /// @throws ModelMismatch if they differ
    public void same(String property, Object model, Object parley) {
        if (!Objects.equals(model, parley)) {
            throw mismatch(property + ": model " + model + ", Parley " + parley);
        }
    }

    /// Fails unless `condition` holds.
    ///
    /// @param condition the invariant
    /// @param property  what is checked
    /// @param detail    the values involved, read only when the invariant fails
    /// @throws ModelMismatch if it does not hold
    public void holds(boolean condition, String property, Supplier<String> detail) {
        if (!condition) {
            throw mismatch(property + ": " + detail.get());
        }
    }

    /// Records a difference the check recognised, by its exact symptom, as a rule Parley is known to break, and lets
    /// the seed go on: the check then takes Parley's state for what that rule set, so the rest of the seed is still
    /// compared with the model and a later difference of any other kind fails the seed as it would have. A seed that
    /// recorded one fails when it ends, with the message of the first such difference (the text a known-failure row
    /// matches), unless another difference failed it first; every such difference is counted in its report.
    ///
    /// @param what what differed, as [#same(String, Object, Object)] would have named it
    public void diverged(String what) {
        var message = mismatch(what).getMessage();
        if (divergence == null) {
            divergence = message;
        }
        divergences++;
        op("known divergence: " + what);
    }

    /// {@return the message of the first difference [#diverged(String)] recorded, or `null`}
    String divergence() {
        return divergence;
    }

    /// {@return how many differences [#diverged(String)] recorded}
    int divergences() {
        return divergences;
    }

    /// Records that one decision of this seed relied on the legitimate difference `row` of [ModelDifferences]: a
    /// comparison accepted a value the exact model would not have, a decision the model took from Parley, or a value
    /// a reading of the sources decided.
    ///
    /// @param row the row id
    /// @throws AssertionError if `model-differences.tsv` lists no such row for this check and family
    public void differs(String row) {
        ModelDifferences.row(row, check, family);
        differences.merge(row, 1L, Long::sum);
    }

    /// {@return the decisions each row settled in this seed, by row id, in the order first relied on}
    public Map<String, Long> differences() {
        return java.util.Collections.unmodifiableMap(new LinkedHashMap<>(differences));
    }

    /// {@return the rows this seed relied on, as `row=decisions` separated by commas, or an empty string}
    String differencesText() {
        var text = new StringBuilder();
        for (var entry : differences.entrySet()) {
            if (!text.isEmpty()) {
                text.append(", ");
            }
            text.append(entry.getKey()).append('=').append(entry.getValue());
        }
        return text.toString();
    }

    /// {@return the case id: `check/family/seed=hex`}
    public String caseId() {
        return check + "/" + family + "/seed=" + seed;
    }

    /// {@return a mismatch at the current step}
    ///
    /// @param what what differed
    public ModelMismatch mismatch(String what) {
        return new ModelMismatch(caseId() + " step " + steps + ": " + what + " (replay with -D"
                + ModelCheck.SEED_PROPERTY + "=" + seed + ")");
    }

    /// Writes the trace file of a failed seed.
    void write(String failure) {
        var directory = Path.of(System.getProperty("parley.harness.dir", "target/harness"), "model", check);
        var text = new StringBuilder("# ").append(caseId()).append('\n').append("# ")
                .append(failure.replace('\n', ' ')).append('\n');
        if (!differences.isEmpty()) {
            text.append("# differences relied on: ").append(differencesText()).append('\n');
        }
        for (var line : lines) {
            text.append(line).append('\n');
        }
        try {
            Files.createDirectories(directory);
            Files.writeString(directory.resolve(family + "-" + seed + ".trace"), text, StandardCharsets.UTF_8);
        } catch (IOException _) {
            // The failure itself is reported; a trace that cannot be written loses only the file
        }
    }
}
