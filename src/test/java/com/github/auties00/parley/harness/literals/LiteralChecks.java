package com.github.auties00.parley.harness.literals;

import org.junit.jupiter.api.DynamicContainer;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.DynamicTest;
import org.opentest4j.TestAbortedException;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// Turns the rows of the literal table a test class owns into dynamic tests, and accounts for every one of them.
///
/// A class declares a `@TestFactory Stream<DynamicNode> literals()` that returns [#of(Class, Probes)]. Each row
/// becomes one test, a cap row a container of four (cap - 1, cap, cap + 1 and ten times the cap). A row without a
/// probe and a probe without a row are failures of their own, never silent. The last test, `ledger`, counts what was
/// planned (the rows of the class), passed, failed, skipped (a probe that aborted, with its reason) and rejected
/// (a row without a probe, or a line of the table naming one of the class's probes that could not be read), fails
/// when the four do not add up to the plan or when anything was rejected, and writes the counts to
/// `target/harness/literals/<class>.tsv` (`parley.harness.out` moves the directory).
public final class LiteralChecks {
    /// The system property naming the directory the ledgers are written to.
    public static final String OUTPUT_PROPERTY = "parley.harness.out";

    private LiteralChecks() {
        throw new AssertionError("LiteralChecks cannot be instantiated");
    }

    /// {@return the dynamic tests of the rows `check` owns, ending with the ledger}
    ///
    /// @param check  the test class, which the rows name in their `check` column
    /// @param probes the probes of the class
    public static Stream<DynamicNode> of(Class<?> check, Probes probes) {
        var table = LiteralTable.load();
        var rows = table.rows(check);
        var byId = probes.byId();
        var ledger = new Ledger(check.getName(), rows.size());
        var nodes = new ArrayList<DynamicNode>();
        var owned = new HashSet<String>();
        for (var row : rows) {
            owned.add(row.id());
            var probe = byId.get(row.id());
            if (probe == null) {
                nodes.add(DynamicTest.dynamicTest(row.displayName(), () -> {
                    ledger.rejected.incrementAndGet();
                    ledger.notes.add(row.id() + "\trejected\tno probe observes it");
                    fail(row.id() + " (line " + row.line() + "): no probe observes this row");
                }));
            } else if (row.rule().isCap()) {
                nodes.add(capContainer(row, probe, ledger));
            } else {
                nodes.add(DynamicTest.dynamicTest(row.displayName(), () -> run(row, ledger, () -> {
                    if (!(probe instanceof Probes.ValueProbe value)) {
                        throw new AssertionError(row.id() + ": a value row has a cap probe");
                    }
                    LiteralValues.check(row, value.observe());
                })));
            }
        }
        for (var id : byId.keySet()) {
            if (!owned.contains(id)) {
                nodes.add(DynamicTest.dynamicTest("orphan probe " + id, () -> {
                    ledger.orphans.incrementAndGet();
                    fail(id + ": a probe with no row of " + check.getName() + " in " + LiteralTable.RESOURCE);
                }));
            }
        }
        var rejectedLines = table.rejected(check, byId);
        nodes.add(DynamicTest.dynamicTest("ledger", () -> {
            ledger.rejected.addAndGet(rejectedLines.size());
            for (var line : rejectedLines) {
                ledger.notes.add(line.id() + "\trejected\tline " + line.line() + ": " + line.reason());
            }
            ledger.write();
            var accounted = ledger.passed.get() + ledger.failed.get() + ledger.skipped.get() + ledger.rejected.get()
                    - rejectedLines.size();
            assertEquals(ledger.planned, accounted, () -> ledger.summary() + ": the outcomes do not add up to the plan");
            assertEquals(0, ledger.rejected.get(), () -> ledger.summary() + ": rejected rows " + ledger.notes);
            assertEquals(0, ledger.orphans.get(), () -> ledger.summary() + ": probes without a row");
            assertTrue(ledger.planned > 0, () -> check.getName() + " owns no row of " + LiteralTable.RESOURCE);
        }));
        return nodes.stream();
    }

    /// {@return the four tests of a cap row}
    private static DynamicNode capContainer(LiteralRow row, Object probe, Ledger ledger) {
        var cap = Math.toIntExact(row.longValue());
        var points = new int[]{cap - 1, cap, cap + 1, 10 * cap};
        var failures = new AtomicInteger();
        var aborted = new AtomicInteger();
        var done = new AtomicInteger();
        var tests = new ArrayList<DynamicTest>();
        for (var units : points) {
            tests.add(DynamicTest.dynamicTest(units + " units", () -> {
                try {
                    if (!(probe instanceof CapProbe capProbe)) {
                        throw new AssertionError(row.id() + ": a cap row has a value probe");
                    }
                    checkCap(row, cap, units, capProbe.drive(units));
                } catch (TestAbortedException exception) {
                    aborted.incrementAndGet();
                    throw exception;
                } catch (Throwable throwable) {
                    failures.incrementAndGet();
                    throw throwable;
                } finally {
                    if (done.incrementAndGet() == points.length) {
                        if (failures.get() > 0) {
                            ledger.failed.incrementAndGet();
                            ledger.notes.add(row.id() + "\tfailed\t" + failures.get() + " of " + points.length + " counts");
                        } else if (aborted.get() > 0) {
                            ledger.skipped.incrementAndGet();
                            ledger.notes.add(row.id() + "\tskipped\t" + aborted.get() + " of " + points.length + " counts");
                        } else {
                            ledger.passed.incrementAndGet();
                        }
                    }
                }
            }));
        }
        return DynamicContainer.dynamicContainer(row.displayName(), tests);
    }

    /// Fails unless `outcome` is what a cap of `cap` documents for `units` offered units.
    static void checkCap(LiteralRow row, long cap, long units, CapProbe.Outcome outcome) {
        var beyond = row.rule() == LiteralRow.Rule.CAP_REFUSE_WHOLE ? (units > cap ? units : 0) : Math.max(0, units - cap);
        var held = row.rule() == LiteralRow.Rule.CAP_REFUSE_WHOLE ? (units > cap ? 0 : units) : Math.min(units, cap);
        var context = row.id() + " (" + row.source() + ": \"" + row.quote() + "\"), " + units + " units, cap " + cap
                + ": observed " + outcome;
        switch (row.rule()) {
            case CAP_REFUSE, CAP_REFUSE_WHOLE -> {
                assertEquals(held, outcome.accepted(), () -> context + ": accepted");
                assertEquals(beyond, outcome.refused(), () -> context + ": refused");
            }
            case CAP_DROP_OLDEST -> {
                assertEquals(units, outcome.accepted(), () -> context + ": accepted");
                assertEquals(beyond, outcome.refused(), () -> context + ": dropped");
            }
            default -> throw new AssertionError(row.id() + " is no cap row");
        }
        assertTrue(outcome.retained() <= cap, () -> context + ": retains more than the cap");
        assertEquals(held, outcome.retained(), () -> context + ": retained");
    }

    private static void run(LiteralRow row, Ledger ledger, ThrowingRunnable body) throws Throwable {
        try {
            body.run();
            ledger.passed.incrementAndGet();
        } catch (TestAbortedException exception) {
            ledger.skipped.incrementAndGet();
            ledger.notes.add(row.id() + "\tskipped\t" + exception.getMessage());
            throw exception;
        } catch (Throwable throwable) {
            ledger.failed.incrementAndGet();
            ledger.notes.add(row.id() + "\tfailed\t" + String.valueOf(throwable.getMessage()).replace('\n', ' '));
            throw throwable;
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Throwable;
    }

    /// The counts of one class's rows.
    private static final class Ledger {
        private final String check;
        private final int planned;
        private final AtomicInteger passed = new AtomicInteger();
        private final AtomicInteger failed = new AtomicInteger();
        private final AtomicInteger skipped = new AtomicInteger();
        private final AtomicInteger rejected = new AtomicInteger();
        private final AtomicInteger orphans = new AtomicInteger();
        private final List<String> notes = java.util.Collections.synchronizedList(new ArrayList<>());

        private Ledger(String check, int planned) {
            this.check = check;
            this.planned = planned;
        }

        private String summary() {
            return check + ": planned " + planned + ", passed " + passed + ", failed " + failed + ", skipped "
                    + skipped + ", rejected " + rejected + ", orphan probes " + orphans;
        }

        private void write() throws IOException {
            var directory = Path.of(System.getProperty(OUTPUT_PROPERTY, "target/harness"), "literals");
            Files.createDirectories(directory);
            var text = new StringBuilder("planned\tpassed\tfailed\tskipped\trejected\torphans\n")
                    .append(planned).append('\t').append(passed).append('\t').append(failed).append('\t')
                    .append(skipped).append('\t').append(rejected).append('\t').append(orphans).append('\n');
            synchronized (notes) {
                for (var note : notes) {
                    text.append(note).append('\n');
                }
            }
            Files.writeString(directory.resolve(check + ".tsv"), text, StandardCharsets.UTF_8);
            System.out.println("[literals] " + summary());
        }
    }

    /// {@return the probes of a class by id, for the table test}
    static Map<String, Object> probesOf(Probes probes) {
        return probes.byId();
    }
}
