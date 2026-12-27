package com.github.auties00.parley.harness.cost.subject;

/// Code of known cost, instrumented like the library, against which the cost harness itself is tested.
public final class Subjects {
    /// Keeps the allocations of [#allocate(int, int)] reachable, so no compiler drops them.
    public static volatile Object sink;

    private Subjects() {
        throw new AssertionError();
    }

    /// Runs a loop of `iterations` empty iterations: one method entry and one backward branch per iteration.
    public static int loop(int iterations) {
        var sum = 0;
        for (var index = 0; index < iterations; index++) {
            sum += index;
        }
        return sum;
    }

    /// Calls [#loop(int)] `n` times with `n` iterations: quadratic work.
    public static int quadratic(int n) {
        var sum = 0;
        for (var index = 0; index < n; index++) {
            sum += loop(n);
        }
        return sum;
    }

    /// Allocates `count` byte arrays of `length` bytes each.
    public static void allocate(int count, int length) {
        for (var index = 0; index < count; index++) {
            sink = new byte[length];
        }
    }
}
