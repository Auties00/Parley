package com.github.auties00.parley.harness.cost;

import com.github.auties00.parley.harness.cost.subject.Subjects;

import java.util.List;

/// Workloads over the [Subjects] of known cost, which test the cost harness itself.
final class HarnessWorkloads {
    private HarnessWorkloads() {
        throw new AssertionError();
    }

    /// A loop of `size` iterations: linear work.
    public static final class Loop implements CostWorkload {
        @Override
        public Run prepare(int size) {
            return new Run(size, List.of(new Step("loop", () -> Subjects.loop(size))));
        }
    }

    /// `size` loops of `size` iterations: quadratic work in a linear input.
    public static final class Quadratic implements CostWorkload {
        @Override
        public Run prepare(int size) {
            return new Run(size, List.of(new Step("quadratic", () -> Subjects.quadratic(size))));
        }
    }

    /// `size` arrays of 16 bytes: linear allocation, and linear work.
    public static final class Allocate implements CostWorkload {
        @Override
        public Run prepare(int size) {
            return new Run(size, List.of(new Step("allocate", () -> Subjects.allocate(size, 16))));
        }
    }

    /// One array of `size * size / 64` bytes allocated in a loop of one iteration: quadratic allocation, constant
    /// work.
    public static final class AllocateQuadratic implements CostWorkload {
        @Override
        public Run prepare(int size) {
            return new Run(size, List.of(new Step("allocate", () -> Subjects.allocate(1, size * size / 64))));
        }
    }

    /// A loop whose input does not grow with the size: the units stay the same, so its work may not grow either.
    public static final class Fixed implements CostWorkload {
        @Override
        public Run prepare(int size) {
            return new Run(1000, List.of(new Step("loop", () -> Subjects.loop(size))));
        }
    }

    /// A workload that reports a step its case did not plan.
    public static final class OtherStep implements CostWorkload {
        @Override
        public Run prepare(int size) {
            return new Run(size, List.of(new Step("other", () -> Subjects.loop(size))));
        }
    }
}
