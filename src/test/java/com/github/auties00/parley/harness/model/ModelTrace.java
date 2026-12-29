package com.github.auties00.parley.harness.model;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/// The operations one seed of a model check ran, and the comparisons between Parley and the model.
///
/// A comparison is exact: the first difference throws a [ModelMismatch] naming the property, both values, the step
/// and the seed. Its message holds nothing that changes between two runs of the same seed, so a known difference is
/// matched by its exact text.
public final class ModelTrace {
    /// The most operations kept in memory for the trace file.
    private static final int MAX_LINES = 20_000;

    private final String check;
    private final String family;
    private final String seed;
    private final List<String> lines = new ArrayList<>();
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

    /// {@return a mismatch at the current step}
    ///
    /// @param what what differed
    public ModelMismatch mismatch(String what) {
        return new ModelMismatch(check + "/" + family + " step " + steps + ": " + what + " (replay with -D"
                + ModelCheck.SEED_PROPERTY + "=" + seed + ")");
    }

    /// Writes the trace file of a failed seed.
    void write(String failure) {
        var directory = Path.of(System.getProperty("parley.harness.dir", "target/harness"), "model", check);
        var text = new StringBuilder("# ").append(check).append('/').append(family).append(" seed ").append(seed)
                .append('\n').append("# ").append(failure.replace('\n', ' ')).append('\n');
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
