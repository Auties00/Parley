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

    /// Allocates `count` byte arrays of `length` bytes each.
    public static void allocate(int count, int length) {
        for (var index = 0; index < count; index++) {
            sink = new byte[length];
        }
    }
}
