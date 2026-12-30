package com.github.auties00.parley.harness.cost;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.opentest4j.AssertionFailedError;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Tests the cost harness on code of known cost: the counter counts what the bytecode executes, the rule passes linear
/// cost and fails quadratic cost and cost that grows while the input does not, and a run that reports other steps
/// than planned is rejected.
@DisplayName("the cost harness")
class CostHarnessTest {
    private static CostCheck.Report measure(CostCase costCase) throws Exception {
        return CostCheck.measure(costCase);
    }

    @Test
    @DisplayName("counts one method entry and one loop iteration per element, exactly")
    void exactCount() throws Exception {
        var costCase = CostCase.of("loop", HarnessWorkloads.Loop.class, 1000, "loop");
        var report = measure(costCase);
        // a for loop of n iterations: the method's entry, and the backward branch closing each iteration
        assertEquals(1 + 1000, report.figure("loop", 1000, CostCheck.Counter.WORK));
        assertEquals(1 + 4000, report.figure("loop", 4000, CostCheck.Counter.WORK));
        assertEquals(1 + 16000, report.figure("loop", 16000, CostCheck.Counter.WORK));
        assertEquals(0, report.figure("loop", 16000, CostCheck.Counter.ALLOCATION));
    }

    @Test
    @DisplayName("instruments every class of the library and the subjects")
    void everyClass() throws Exception {
        var report = measure(CostCase.of("loop", HarnessWorkloads.Loop.class, 10, "loop"));
        var base = java.nio.file.Path.of(System.getProperty("basedir", System.getProperty("user.dir")));
        long classes;
        try (var files = java.nio.file.Files.walk(base.resolve("target/classes"))) {
            classes = files.map(file -> file.getFileName().toString())
                    .filter(name -> name.endsWith(".class") && !name.equals("module-info.class")
                            && !name.equals("package-info.class"))
                    .count();
        }
        try (var files = java.nio.file.Files.walk(base.resolve(
                "target/test-classes/com/github/auties00/parley/harness/cost/subject"))) {
            classes += files.filter(file -> file.toString().endsWith(".class")).count();
        }
        assertEquals(classes, report.instrumented());
    }

    @Test
    @DisplayName("passes linear work and linear allocation")
    void linearPasses() throws Exception {
        var costCase = CostCase.of("allocate", HarnessWorkloads.Allocate.class, 1000, "allocate");
        var report = measure(costCase);
        for (var counter : CostCheck.Counter.values()) {
            assertDoesNotThrow(() -> CostCheck.judge(report, costCase, "allocate", counter, 0, 1));
            assertDoesNotThrow(() -> CostCheck.judge(report, costCase, "allocate", counter, 1, 2));
        }
        // 16,000 arrays of 16 bytes: at least their bytes, and at most four times them with headers and padding
        var allocated = report.figure("allocate", 16000, CostCheck.Counter.ALLOCATION);
        assertTrue(allocated >= 16 * 16000L && allocated <= 64 * 16000L, allocated + " bytes");
    }

    @Test
    @DisplayName("fails quadratic work, naming the method whose work grew")
    void quadraticWorkFails() throws Exception {
        var costCase = CostCase.of("quadratic", HarnessWorkloads.Quadratic.class, 64, "quadratic");
        var report = measure(costCase);
        var failure = assertThrows(AssertionFailedError.class,
                () -> CostCheck.judge(report, costCase, "quadratic", CostCheck.Counter.WORK, 1, 2));
        assertTrue(failure.getMessage().contains("Subjects.loop(I)I"), failure.getMessage());
        // n * n iterations, 2n entries and outer iterations, and the outer method's entry
        assertEquals(1 + 2 * 1024 + 1024L * 1024, report.figure("quadratic", 1024, CostCheck.Counter.WORK));
    }

    @Test
    @DisplayName("fails quadratic allocation even when the work stays constant")
    void quadraticAllocationFails() throws Exception {
        var costCase = CostCase.of("allocate-quadratic", HarnessWorkloads.AllocateQuadratic.class, 256, "allocate");
        var report = measure(costCase);
        assertDoesNotThrow(() -> CostCheck.judge(report, costCase, "allocate", CostCheck.Counter.WORK, 1, 2));
        assertThrows(AssertionFailedError.class,
                () -> CostCheck.judge(report, costCase, "allocate", CostCheck.Counter.ALLOCATION, 1, 2));
    }

    @Test
    @DisplayName("fails work that grows while the input stays the same size")
    void fixedInputFails() throws Exception {
        var costCase = CostCase.of("fixed", HarnessWorkloads.Fixed.class, 1000, "loop");
        var report = measure(costCase);
        assertThrows(AssertionFailedError.class,
                () -> CostCheck.judge(report, costCase, "loop", CostCheck.Counter.WORK, 0, 1));
    }

    @Test
    @DisplayName("rejects a run that reports other steps than its case planned")
    void otherStepsRejected() {
        var costCase = CostCase.of("other", HarnessWorkloads.OtherStep.class, 1000, "loop");
        assertThrows(CostCheck.Rejected.class, () -> measure(costCase));
    }

    @Test
    @DisplayName("refuses sizes that do not grow by four")
    void sizesGrowByFour() {
        assertThrows(IllegalArgumentException.class, () -> new CostCase("bad", HarnessWorkloads.Loop.class,
                new int[]{10, 30}, java.util.List.of("loop")));
    }

    @Test
    @DisplayName("counts the JDK work of a quadratic made only of JDK calls, and fails it there alone")
    void jdkQuadraticFails() throws Exception {
        var costCase = CostCase.of("front-insert", HarnessWorkloads.FrontInsert.class, 64, "insert");
        var report = measure(costCase);
        // insertion i shifts the i elements already in the list (ArrayList is backed by an array)
        assertEquals(1024L * 1023 / 2, report.figure("insert", 1024, CostCheck.Counter.JDK_WORK));
        assertDoesNotThrow(() -> CostCheck.judge(report, costCase, "insert", CostCheck.Counter.WORK, 1, 2));
        var failure = assertThrows(AssertionFailedError.class,
                () -> CostCheck.judge(report, costCase, "insert", CostCheck.Counter.JDK_WORK, 1, 2));
        assertTrue(failure.getMessage().contains("Subjects.frontInsert(I)I"), failure.getMessage());
    }

    @Test
    @DisplayName("counts the JDK work of a quadratic made only of a bulk array method, which allocates nothing")
    void bulkJdkQuadraticFails() throws Exception {
        var costCase = CostCase.of("fill-quadratic", HarnessWorkloads.FillQuadratic.class, 64, "fill");
        var report = measure(costCase);
        // fill i visits the i slots of its range (Arrays.fill sets each element of the range)
        assertEquals(1024L * 1023 / 2, report.figure("fill", 1024, CostCheck.Counter.JDK_BULK));
        assertEquals(0, report.figure("fill", 1024, CostCheck.Counter.JDK_WORK));
        assertDoesNotThrow(() -> CostCheck.judge(report, costCase, "fill", CostCheck.Counter.WORK, 1, 2));
        assertDoesNotThrow(() -> CostCheck.judge(report, costCase, "fill", CostCheck.Counter.ALLOCATION, 1, 2));
        var failure = assertThrows(AssertionFailedError.class,
                () -> CostCheck.judge(report, costCase, "fill", CostCheck.Counter.JDK_BULK, 1, 2));
        assertTrue(failure.getMessage().contains("Subjects.fillQuadratic(I)I"), failure.getMessage());
    }

    @Test
    @DisplayName("counts the JDK work of linear bulk fills as linear, and passes them")
    void bulkJdkLinearPasses() throws Exception {
        var costCase = CostCase.of("fill-linear", HarnessWorkloads.FillLinear.class, 64, "fill");
        var report = measure(costCase);
        assertEquals(1024, report.figure("fill", 1024, CostCheck.Counter.JDK_BULK));
        assertDoesNotThrow(() -> CostCheck.judge(report, costCase, "fill", CostCheck.Counter.JDK_BULK, 1, 2));
    }

    @Test
    @DisplayName("counts no JDK work for appends at the end of a list, and passes them")
    void jdkLinearPasses() throws Exception {
        var costCase = CostCase.of("end-insert", HarnessWorkloads.EndInsert.class, 64, "insert");
        var report = measure(costCase);
        assertEquals(0, report.figure("insert", 1024, CostCheck.Counter.JDK_WORK));
        assertDoesNotThrow(() -> CostCheck.judge(report, costCase, "insert", CostCheck.Counter.JDK_WORK, 1, 2));
    }

    @Test
    @DisplayName("bounds a hostile step's work by a factor of an ordinary step's at the same size")
    void ceiling() throws Exception {
        var costCase = CostCase.of("ceiling", HarnessWorkloads.Ceiling.class, 4, "ordinary", "hostile")
                .withCeiling("hostile", "ordinary", 10, "a factor of this test");
        var report = measure(costCase);
        var ceiling = costCase.ceilings().getFirst();
        assertDoesNotThrow(() -> CostCheck.judgeCeiling(report, ceiling, 4));
        assertThrows(AssertionFailedError.class, () -> CostCheck.judgeCeiling(report, ceiling, 16));
    }
}
