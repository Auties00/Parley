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

    /// Inserts `n` elements at the front of an `ArrayList`: linear work in this class, quadratic work in the JDK,
    /// which shifts the elements already there on every insertion.
    public static int frontInsert(int n) {
        var list = new java.util.ArrayList<Integer>(n);
        for (var index = 0; index < n; index++) {
            list.add(0, index);
        }
        return list.size();
    }

    /// Appends `n` elements at the end of an `ArrayList` through the positional `add`: linear in both.
    public static int endInsert(int n) {
        var list = new java.util.ArrayList<Integer>(n);
        for (var index = 0; index < n; index++) {
            list.add(list.size(), index);
        }
        return list.size();
    }

    /// Fills the first `i` slots of one array of `n` for every `i` below `n`: linear work in this class, quadratic work
    /// in `Arrays.fill`, and no allocation beyond the one array, the shape of a quadratic made only of a JDK bulk method
    /// the counter must still see.
    public static int fillQuadratic(int n) {
        var array = new byte[n];
        for (var index = 0; index < n; index++) {
            java.util.Arrays.fill(array, 0, index, (byte) index);
        }
        return array[0];
    }

    /// Fills one array of `n` once per `n / 64` slots, in blocks of 64: linear in both counters.
    public static int fillLinear(int n) {
        var array = new byte[n];
        for (var index = 0; index + 64 <= n; index += 64) {
            java.util.Arrays.fill(array, index, index + 64, (byte) index);
        }
        return array[0];
    }

    /// Allocates `count` byte arrays of `length` bytes each.
    public static void allocate(int count, int length) {
        for (var index = 0; index < count; index++) {
            sink = new byte[length];
        }
    }
}
