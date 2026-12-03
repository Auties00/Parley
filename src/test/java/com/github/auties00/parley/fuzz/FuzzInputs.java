package com.github.auties00.parley.fuzz;

import java.util.Random;

/// The random sources of the fuzz tests, which feed generated and mutated input to the parsers and receive paths.
///
/// By default every test replays the inputs of its fixed seed, so a run on every push is reproducible. Two system
/// properties turn a run into a campaign that explores new inputs:
///
/// - `parley.fuzz.seed`, a `long` other than `0`, mixed into every fixed seed, so each value explores a different
///   input set; the scheduled CI job passes a new one every night and prints it, and passing the same value replays
///   a failure exactly.
/// - `parley.fuzz.scale`, a positive factor every iteration count is multiplied by.
public final class FuzzInputs {
    /// The system property that names the campaign seed.
    public static final String SEED_PROPERTY = "parley.fuzz.seed";

    /// The system property that names the iteration factor.
    public static final String SCALE_PROPERTY = "parley.fuzz.scale";

    /// The campaign seed, `0` to replay the fixed seeds.
    private static final long CAMPAIGN_SEED = Long.getLong(SEED_PROPERTY, 0L);

    /// The iteration factor, at least `1`.
    private static final int SCALE = Math.max(1, Integer.getInteger(SCALE_PROPERTY, 1));

    private FuzzInputs() {
        throw new AssertionError("FuzzInputs cannot be instantiated");
    }

    /// {@return the random source of a test whose fixed seed is `seed`: seeded with `seed` itself unless a campaign
    /// seed is set, with a mix of both otherwise}
    public static Random random(long seed) {
        return new Random(seed(seed, CAMPAIGN_SEED));
    }

    /// {@return the seed of a test whose fixed seed is `seed` in the campaign `campaign`; `seed` itself for campaign
    /// `0`}
    static long seed(long seed, long campaign) {
        return campaign == 0 ? seed : mix(seed ^ mix(campaign));
    }

    /// {@return `base` multiplied by the iteration factor, saturating at [Integer#MAX_VALUE]}
    public static int iterations(int base) {
        return (int) Math.min(Integer.MAX_VALUE, (long) base * SCALE);
    }

    /// {@return the campaign seed, `0` when the fixed seeds are replayed}
    public static long campaignSeed() {
        return CAMPAIGN_SEED;
    }

    /// The SplitMix64 finalizer: spreads every bit of the input over the output.
    private static long mix(long value) {
        var z = value + 0x9E3779B97F4A7C15L;
        z = (z ^ (z >>> 30)) * 0xBF58476D1CE4E5B9L;
        z = (z ^ (z >>> 27)) * 0x94D049BB133111EBL;
        return z ^ (z >>> 31);
    }
}
