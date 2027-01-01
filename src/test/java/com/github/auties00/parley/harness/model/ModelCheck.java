package com.github.auties00.parley.harness.model;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DynamicTest;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Stream;

/// One model check: a stateful component of Parley driven by a seeded generator next to an independent model of it,
/// written from the RFC or the documented contract, whose outputs, state and counters must equal Parley's exactly.
///
/// The cases of a check are seeds, grouped in families (a family is one generator: a configuration space and an
/// operation mix). Each seed is one case of the check's [CaseLedger], named `family/seed=hex`, so a run counts what it
/// planned, ran, skipped and rejected, and fails when the totals do not add up. A failing seed reports, first, its case
/// id `check/family/seed=hex`, then the difference and the step it happened at, and the property
/// `-Dparley.model.seed=<seed>` that replays it alone; it writes the whole operation trace to
/// `target/harness/model/<check>/<family>-<seed>.trace`. A difference the check recognises by its exact symptom as a
/// rule Parley is known to break does not end the seed ([ModelTrace#diverged(String)]): the seed goes on from Parley's
/// state, fails at its end with the first such difference, and fails at once, with its own message, on any other
/// difference, so a known bug never hides a new one behind it in the same seed.
///
/// A comparison that is not exact relies on a row of [ModelDifferences] (`model-differences.tsv`): a seed that relied
/// on a row the owner has not approved is skipped locally and fails under `parley.harness.strict` (the CI test jobs),
/// and the ledger notes, for every seed, the rows it relied on and how many decisions each settled. The check also
/// writes `target/harness/<check>-differences.tsv`, the seeds and decisions of each row over the run, so a row that
/// settles more than it used to shows.
///
/// The seeds of a family come from [FuzzInputs], so `parley.fuzz.seed` turns a run into a campaign over other seeds
/// and replaying a campaign seed gives the same cases. `parley.model.seeds` sets how many seeds each family runs
/// (default [#DEFAULT_SEEDS]) and `parley.model.scale` multiplies the operations of each seed; under
/// `parley.harness.strict` a run of fewer than [#MIN_STRICT_SEEDS] seeds per family, or one that replays a single
/// seed, fails its account, so a CI run can never test less than the design asks for. The ledger's header records the
/// seeds per family, the scale, the campaign seed and the replayed seed. The check also writes
/// `target/harness/<check>-compared.tsv`, the table of what each family compares and with which judge, from the rules
/// that really ran.
public final class ModelCheck {
    /// The system property that sets the seeds per family.
    public static final String SEEDS_PROPERTY = "parley.model.seeds";

    /// The system property that replays one seed of every family of every check.
    public static final String SEED_PROPERTY = "parley.model.seed";

    /// The system property that multiplies the operations of each seed.
    public static final String SCALE_PROPERTY = "parley.model.scale";

    /// The system property of the CI test jobs, under which an unapproved difference and a reduced run fail.
    public static final String STRICT_PROPERTY = "parley.harness.strict";

    /// The seeds each family runs by default: more than the 50 per push the design asks for.
    public static final int DEFAULT_SEEDS = 64;

    /// The fewest seeds per family a strict run accepts: the design's 50 per push.
    public static final int MIN_STRICT_SEEDS = 50;

    /// The account of the cases.
    private final CaseLedger ledger;

    /// The name of the check.
    private final String check;

    /// The rows of the comparison table: family, property, judge.
    private final List<String[]> compared = new ArrayList<>();

    /// For each row of [ModelDifferences] relied on in this run: the seeds that relied on it and their decisions;
    /// guarded by itself.
    private final Map<String, long[]> differences = new TreeMap<>();

    /// Creates a check.
    ///
    /// @param check the name of the check, which names its reports
    public ModelCheck(String check) {
        this.check = check;
        this.ledger = new CaseLedger(check);
        ledger.header("seeds per family=" + seeds() + " scale=" + Math.max(1, Integer.getInteger(SCALE_PROPERTY, 1))
                + " campaign seed=" + FuzzInputs.campaignSeed() + " replayed seed="
                + (replay() == null ? "none" : replay()) + " strict=" + strict());
    }

    /// Records that `family` compares `property` with the judge `judge`, for the comparison table.
    ///
    /// @param family   the family
    /// @param property what is compared
    /// @param judge    where the definition of right comes from (an RFC section, the documented contract)
    /// @return this check
    public ModelCheck compares(String family, String property, String judge) {
        synchronized (compared) {
            compared.add(new String[]{family, property, judge});
        }
        return this;
    }

    /// {@return the operations a seed runs: `base` times the scale}
    ///
    /// @param base the operations at scale 1
    public static int operations(int base) {
        var scale = Math.max(1, Integer.getInteger(SCALE_PROPERTY, 1));
        return (int) Math.min(Integer.MAX_VALUE, (long) base * scale);
    }

    /// {@return the seeds each family runs}
    public static int seeds() {
        return Math.max(1, Integer.getInteger(SEEDS_PROPERTY, DEFAULT_SEEDS));
    }

    /// {@return whether this is a strict run}
    static boolean strict() {
        return Boolean.getBoolean(STRICT_PROPERTY);
    }

    /// {@return the seed a run replays, or `null`}
    private static String replay() {
        var replay = System.getProperty(SEED_PROPERTY);
        return replay == null || replay.isBlank() ? null : replay.strip();
    }

    /// Plans the seeds of a family and returns their tests.
    ///
    /// @param family the family
    /// @param base   the fixed seed of the family, which [FuzzInputs] mixes with the campaign seed
    /// @param run    the body of one seed
    /// @return one test per seed
    public Stream<DynamicTest> family(String family, long base, SeedRun run) {
        var tests = new ArrayList<DynamicTest>();
        var replay = replay();
        if (replay != null) {
            tests.add(test(family, Long.parseUnsignedLong(replay, 16), run));
            return tests.stream();
        }
        var source = FuzzInputs.random(base);
        for (var index = 0; index < seeds(); index++) {
            tests.add(test(family, source.nextLong(), run));
        }
        return tests.stream();
    }

    /// Plans a case of a family that does not apply and rejects it with its reason.
    ///
    /// @param family the family
    /// @param id     the case
    /// @param reason why it does not apply
    public void reject(String family, String id, String reason) {
        ledger.reject(family + "/" + id, reason);
    }

    /// {@return the test of one seed}
    private DynamicTest test(String family, long seed, SeedRun run) {
        var hex = Long.toHexString(seed);
        var id = family + "/seed=" + hex;
        return ledger.test(id, () -> {
            var trace = new ModelTrace(check, family, hex);
            try {
                run.run(seed, trace);
            } catch (ModelMismatch mismatch) {
                trace.write(mismatch.getMessage());
                account(id, trace);
                throw mismatch;
            } catch (Throwable failure) {
                trace.write(failure.toString());
                account(id, trace);
                throw new AssertionError(trace.caseId() + ": " + failure.getClass().getSimpleName() + " at step "
                        + trace.steps() + " (replay with -D" + SEED_PROPERTY + "=" + hex + "): "
                        + failure.getMessage(), failure);
            }
            account(id, trace);
            if (trace.divergence() != null) {
                trace.write(trace.divergence());
                throw new ModelMismatch(trace.divergence());
            }
            var unapproved = new ArrayList<String>();
            for (var entry : trace.differences().entrySet()) {
                var row = ModelDifferences.row(entry.getKey(), check, family);
                if (!row.approved()) {
                    unapproved.add(entry.getKey() + " (" + row.kind() + ", " + row.status() + ", " + entry.getValue()
                            + (entry.getValue() == 1 ? " decision)" : " decisions)"));
                }
            }
            if (!unapproved.isEmpty()) {
                var reason = trace.caseId() + " agrees with the model only through differences the owner has not "
                        + "approved: " + String.join(", ", unapproved);
                if (strict()) {
                    throw new AssertionError(reason);
                }
                Assumptions.abort(reason);
            }
        });
    }

    /// Notes the differences a seed relied on in the ledger and in the run's totals.
    private void account(String id, ModelTrace trace) {
        var text = trace.differencesText();
        var note = new StringBuilder();
        if (trace.divergences() > 0) {
            note.append("known divergences ").append(trace.divergences());
        }
        if (!text.isEmpty()) {
            note.append(note.isEmpty() ? "" : "; ").append("differences ").append(text);
        }
        if (note.isEmpty()) {
            return;
        }
        ledger.annotate(id, note.toString());
        if (text.isEmpty()) {
            return;
        }
        synchronized (differences) {
            for (var entry : trace.differences().entrySet()) {
                var totals = differences.computeIfAbsent(entry.getKey(), _ -> new long[2]);
                totals[0]++;
                totals[1] += entry.getValue();
            }
        }
    }

    /// Writes the comparison table and the differences relied on, and verifies the account.
    ///
    /// @throws AssertionError if the account does not hold, or a strict run tested fewer seeds than it must
    public void verify() {
        var table = new StringBuilder("family\tproperty\tjudge\n");
        synchronized (compared) {
            for (var row : compared) {
                table.append(String.join("\t", row)).append('\n');
            }
        }
        var used = new StringBuilder("row\tkind\tstatus\tseeds\tdecisions\n");
        synchronized (differences) {
            for (var entry : differences.entrySet()) {
                var row = ModelDifferences.rowOf(entry.getKey());
                used.append(entry.getKey()).append('\t').append(row.kind()).append('\t').append(row.status())
                        .append('\t').append(entry.getValue()[0]).append('\t').append(entry.getValue()[1])
                        .append('\n');
            }
        }
        var directory = Path.of(System.getProperty("parley.harness.dir", "target/harness"));
        try {
            Files.createDirectories(directory);
            Files.writeString(directory.resolve(check + "-compared.tsv"), table, StandardCharsets.UTF_8);
            Files.writeString(directory.resolve(check + "-differences.tsv"), used, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException("cannot write the comparison table of " + check, exception);
        }
        var reduced = strict() && (seeds() < MIN_STRICT_SEEDS || replay() != null);
        if (reduced) {
            // The account is written either way, so the reduced run shows in it
            try {
                ledger.verify();
            } catch (AssertionError ignored) {
                // The reduced run is the failure reported
            }
            throw new AssertionError(check + ": a strict run must plan at least " + MIN_STRICT_SEEDS
                    + " seeds per family and replay none; this one planned " + seeds() + " per family"
                    + (replay() == null ? "" : " and replayed seed " + replay()));
        }
        ledger.verify();
    }

    /// The body of one seed.
    @FunctionalInterface
    public interface SeedRun {
        /// Runs the seed.
        ///
        /// @param seed  the seed of the case's random source
        /// @param trace where the operations are recorded and compared
        /// @throws Throwable a mismatch or a failure of the component
        void run(long seed, ModelTrace trace) throws Throwable;
    }

    /// {@return `name` lowercased, for case ids}
    static String lower(String name) {
        return name.toLowerCase(Locale.ROOT);
    }
}
