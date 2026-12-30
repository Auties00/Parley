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
/// @param ceilings the bounds of a step's work against another step's at the same size
public record CostCase(String id, Class<? extends CostWorkload> workload, int[] sizes, List<String> steps,
                       List<Ceiling> ceilings) {
    /// A bound of one step's work against another's: at every size, `step` may do at most `factor` times the work of
    /// `reference`, or `factor` times the size times it when `perSize` (a hostile packet of `size` blocks against
    /// one ordinary packet, for example).
    ///
    /// @param step      the step bounded, a hostile input
    /// @param reference the step it is bounded by, an ordinary input of the same kind
    /// @param factor    the most `step` may cost, in multiples of `reference`, per size unit when `perSize`
    /// @param perSize   whether the bound grows with the size
    /// @param source    where the factor comes from
    /// @param counter   the counter compared, `work` (ticks) or `allocated` (bytes)
    public record Ceiling(String step, String reference, double factor, boolean perSize, String source,
                          String counter) {
        /// A ceiling of the work counter.
        public Ceiling(String step, String reference, double factor, boolean perSize, String source) {
            this(step, reference, factor, perSize, source, "work");
        }

        /// Checks the counter.
        public Ceiling {
            if (!counter.equals("work") && !counter.equals("allocated")) {
                throw new IllegalArgumentException("a ceiling compares work or allocated: " + counter);
            }
        }

        /// {@return the most `step` may cost at `size`, in multiples of `reference`}
        public double limit(int size) {
            return perSize ? factor * size : factor;
        }
    }

    public CostCase(String id, Class<? extends CostWorkload> workload, int[] sizes, List<String> steps) {
        this(id, workload, sizes, steps, List.of());
    }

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
        ceilings = List.copyOf(ceilings);
        for (var ceiling : ceilings) {
            if (!steps.contains(ceiling.step()) || !steps.contains(ceiling.reference())) {
                throw new IllegalArgumentException("a ceiling names a step the case does not plan: " + ceiling);
            }
        }
    }

    /// {@return this case with one more ceiling, `factor` times `reference` at every size}
    public CostCase withCeiling(String step, String reference, double factor, String source) {
        return with(new Ceiling(step, reference, factor, false, source));
    }

    /// {@return this case with one more ceiling, `factor` times the size times `reference`}
    public CostCase withCeilingPerSize(String step, String reference, double factor, String source) {
        return with(new Ceiling(step, reference, factor, true, source));
    }

    /// {@return this case with one more ceiling of the bytes allocated, `factor` times `reference` at every size}
    public CostCase withAllocationCeiling(String step, String reference, double factor, String source) {
        return with(new Ceiling(step, reference, factor, false, source, "allocated"));
    }

    /// {@return this case with one more ceiling of the bytes allocated, `factor` times the size times `reference`}
    public CostCase withAllocationCeilingPerSize(String step, String reference, double factor, String source) {
        return with(new Ceiling(step, reference, factor, true, source, "allocated"));
    }

    private CostCase with(Ceiling ceiling) {
        var all = new java.util.ArrayList<>(ceilings);
        all.add(ceiling);
        return new CostCase(id, workload, sizes, steps, all);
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
                && Arrays.equals(sizes, that.sizes) && steps.equals(that.steps) && ceilings.equals(that.ceilings);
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
