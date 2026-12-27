package com.github.auties00.parley.harness.cost;

import java.util.List;

/// An operation whose cost is measured at several input sizes: [#prepare(int)] builds the input of one size, unmeasured,
/// and the steps it returns run in order, each measured on its own. An implementation has a public no-argument
/// constructor and is loaded by the [CountingLoader], so it calls the instrumented library.
public interface CostWorkload {
    /// {@return the input of `size` and the steps that use it}
    Run prepare(int size) throws Exception;

    /// What runs on one input.
    ///
    /// @param units the input's size in the unit its cost is linear in (sections, lines, packet bytes), counted from
    ///              the input that was built, not taken from the requested size
    /// @param steps the steps, measured one by one in this order
    /// @param close what releases the input after the steps, unmeasured
    record Run(long units, List<Step> steps, Action close) {
        public Run(long units, List<Step> steps) {
            this(units, steps, () -> {
            });
        }
    }

    /// One measured step.
    record Step(String name, Action action) {
    }

    /// A step's body.
    @FunctionalInterface
    interface Action {
        void run() throws Exception;
    }
}
