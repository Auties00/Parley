package com.github.auties00.parley.harness.cost;

import java.util.Random;

/// The random source the [CountingLoader] gives the library in place of `ThreadLocalRandom.current()`: a generator of
/// a fixed seed for each thread, so a measured run draws the same values on every host and in every run.
///
/// The library draws SSRCs, ICE foundations and credentials, picture ids and RTP timestamp offsets at random, and
/// some of them are printed in a description, so their printed length changes the work and the allocation of a step
/// from one run to the next. With fixed draws the counters of a run depend on the code alone, as the per-unit
/// baselines require. The secure random draws are fixed by [CostProbe], which installs a provider of fixed draws
/// before any library class starts.
///
/// The class is loaded by the [CountingLoader], like [WorkCounter], and is not instrumented itself.
public final class FixedRandom {
    /// The seed of every thread's generator.
    static final long SEED = 0x5EED_C057L;

    private static final ThreadLocal<Random> RANDOM = ThreadLocal.withInitial(() -> new Random(SEED));

    private FixedRandom() {
        throw new AssertionError();
    }

    /// {@return the calling thread's generator of fixed draws}
    public static Random current() {
        return RANDOM.get();
    }
}
