package com.github.auties00.parley.harness.model;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.DynamicTest;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

/// One model check: a stateful component of Parley driven by a seeded generator next to an independent model of it,
/// written from the RFC or the documented contract, whose outputs, state and counters must equal Parley's exactly.
///
/// The cases of a check are seeds, grouped in families (a family is one generator: a configuration space and an
/// operation mix). Each seed is one case of the check's [CaseLedger], so a run counts what it planned, ran, skipped
/// and rejected, and fails when the totals do not add up. A failing seed reports the first difference, the step it
/// happened at and the property `-Dparley.model.seed=<seed>` that replays it alone, and writes the whole operation
/// trace to `target/harness/model/<check>/<family>-<seed>.trace`.
///
/// The seeds of a family come from [FuzzInputs], so `parley.fuzz.seed` turns a run into a campaign over other seeds
/// and replaying a campaign seed gives the same cases. `parley.model.seeds` sets how many seeds each family runs
/// (default [#DEFAULT_SEEDS], at least 50 on every push), and `parley.model.scale` multiplies the operations of each
/// seed. The check also writes `target/harness/<check>-compared.tsv`, the table of what each family compares and with
/// which judge, from the rules that really ran.
public final class ModelCheck {
    /// The system property that sets the seeds per family.
    public static final String SEEDS_PROPERTY = "parley.model.seeds";

    /// The system property that replays one seed of every family of every check.
    public static final String SEED_PROPERTY = "parley.model.seed";

    /// The system property that multiplies the operations of each seed.
    public static final String SCALE_PROPERTY = "parley.model.scale";

    /// The seeds each family runs by default: more than the 50 per push the design asks for.
    public static final int DEFAULT_SEEDS = 64;

    /// The account of the cases.
    private final CaseLedger ledger;

    /// The name of the check.
    private final String check;

    /// The rows of the comparison table: family, property, judge.
    private final List<String[]> compared = new ArrayList<>();

    /// Creates a check.
    ///
    /// @param check the name of the check, which names its reports
    public ModelCheck(String check) {
        this.check = check;
        this.ledger = new CaseLedger(check);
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

    /// Plans the seeds of a family and returns their tests.
    ///
    /// @param family the family
    /// @param base   the fixed seed of the family, which [FuzzInputs] mixes with the campaign seed
    /// @param run    the body of one seed
    /// @return one test per seed
    public Stream<DynamicTest> family(String family, long base, SeedRun run) {
        var tests = new ArrayList<DynamicTest>();
        var replay = System.getProperty(SEED_PROPERTY);
        if (replay != null && !replay.isBlank()) {
            tests.add(test(family, Long.parseUnsignedLong(replay.strip(), 16), run));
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
                throw mismatch;
            } catch (Throwable failure) {
                trace.write(failure.toString());
                throw new AssertionError(failure.getClass().getSimpleName() + " at step " + trace.steps()
                        + " (replay with -D" + SEED_PROPERTY + "=" + hex + "): " + failure.getMessage(), failure);
            }
        });
    }

    /// Writes the comparison table and verifies the account.
    ///
    /// @throws AssertionError if the account does not hold
    public void verify() {
        var table = new StringBuilder("family\tproperty\tjudge\n");
        synchronized (compared) {
            for (var row : compared) {
                table.append(String.join("\t", row)).append('\n');
            }
        }
        var directory = Path.of(System.getProperty("parley.harness.dir", "target/harness"));
        try {
            Files.createDirectories(directory);
            Files.writeString(directory.resolve(check + "-compared.tsv"), table, StandardCharsets.UTF_8);
        } catch (IOException exception) {
            throw new UncheckedIOException("cannot write the comparison table of " + check, exception);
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
