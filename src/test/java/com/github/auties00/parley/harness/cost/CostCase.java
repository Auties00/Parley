package com.github.auties00.parley.harness.cost;

import java.util.Arrays;
import java.util.List;

/// One workload to measure: its name, the sizes it runs at and the steps it must report.
///
/// The sizes grow by four from one to the next (n, 4n, 16n), so the rule of [CostCheck] compares each step with the
/// one before it. The steps are declared here, before anything runs, so a run that reports fewer or other steps is
/// rejected instead of checking less than was planned.
///
/// @param id       the case's name in the report and the test names, without spaces
/// @param workload the [CostWorkload]; loaded by name in the measuring JVM
/// @param sizes    the sizes, each four times the one before
/// @param steps    the names of the steps the workload reports, in order
public record CostCase(String id, Class<? extends CostWorkload> workload, int[] sizes, List<String> steps) {
    public CostCase {
        if (id.isBlank() || id.contains(" ")) {
            throw new IllegalArgumentException("a case id has no spaces: " + id);
        }
        if (sizes.length < 2) {
            throw new IllegalArgumentException("a case needs at least two sizes");
        }
        for (var index = 1; index < sizes.length; index++) {
            if (sizes[index] != sizes[index - 1] * 4) {
                throw new IllegalArgumentException("sizes grow by four: " + Arrays.toString(sizes));
            }
        }
        sizes = sizes.clone();
        steps = List.copyOf(steps);
    }

    /// {@return a case at `n`, `4n` and `16n`}
    public static CostCase of(String id, Class<? extends CostWorkload> workload, int n, String... steps) {
        return new CostCase(id, workload, new int[]{n, 4 * n, 16 * n}, List.of(steps));
    }

    @Override
    public int[] sizes() {
        return sizes.clone();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof CostCase that && id.equals(that.id) && workload.equals(that.workload)
                && Arrays.equals(sizes, that.sizes) && steps.equals(that.steps);
    }

    @Override
    public int hashCode() {
        return id.hashCode();
    }

    @Override
    public String toString() {
        return id + Arrays.toString(sizes);
    }
}
