package com.github.auties00.parley.cc;

/// The loss-based controller of GCC (draft-ietf-rmcat-gcc-02 section 6): raises the rate by 5% when less than 2% of
/// packets are lost, lowers it by `rate * (1 - 0.5 * loss)` when more than 10% are lost, and holds it in between.
///
/// Loss samples accumulate until they cover at least [#MIN_PACKETS] packets, so a feedback message about a handful of
/// packets cannot trigger a decrease on its own. A sample over the high threshold decreases the rate only once its
/// loss exceeds the threshold by [#SIGNIFICANCE] standard errors of a sample of its size; until then it keeps
/// accumulating. A sample of a few dozen packets on a path whose true loss sits inside the hold band exceeds 10% often
/// by chance alone, and since an increase needs a nearly loss-free sample, deciding on such samples would let the
/// chance decreases drive the rate to the floor. A decrease is applied at most once per [#DECREASE_INTERVAL_NANOS] plus
/// one round-trip time, the time the sender needs to see the effect of the previous one.
///
/// A packet that feedback reported lost and a later feedback reported received was late, not lost: its loss is taken
/// back from the sample still accumulating, or, when that sample was already evaluated, from the next one.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
final class LossBasedController {
    /// The loss fraction under which the rate increases.
    static final double LOW_LOSS = 0.02;

    /// The loss fraction over which the rate decreases.
    static final double HIGH_LOSS = 0.10;

    /// The increase factor of a low-loss sample.
    static final double INCREASE_FACTOR = 1.05;

    /// The fewest packets one loss sample must cover.
    static final int MIN_PACKETS = 20;

    /// The standard errors by which a sample's loss must exceed [#HIGH_LOSS] before it decreases the rate: about a 2%
    /// one-sided chance that a sample of a path losing exactly 10% decreases it.
    static final double SIGNIFICANCE = 2.0;

    /// The shortest spacing of two decreases, before the round-trip time is added.
    static final long DECREASE_INTERVAL_NANOS = 300_000_000L;

    /// The shortest spacing of two increases, so a burst of feedback cannot compound the 5% steps.
    static final long INCREASE_INTERVAL_NANOS = 200_000_000L;

    /// The floor the controller was created with.
    private final long configuredMinBitrateBps;
    /// The floor of the estimate: the configured one, or a ceiling set below it.
    private long minBitrateBps;
    private long maxBitrateBps;
    private long bitrateBps;
    private long pendingExpected;
    private long pendingLost;
    /// The losses taken back after the sample that counted them was evaluated, subtracted from the next losses; at
    /// most [#lastSampleLost].
    private long recoveredCredit;
    /// The losses the last evaluated sample counted.
    private long lastSampleLost;
    private double lastLossRatio;
    private long lastDecreaseNanos;
    private long lastIncreaseNanos;
    private boolean decreasedOnce;
    private boolean increasedOnce;

    /// Creates a controller starting at `startBitrateBps`.
    ///
    /// @param minBitrateBps   the floor
    /// @param startBitrateBps the initial rate
    /// @param maxBitrateBps   the ceiling
    LossBasedController(long minBitrateBps, long startBitrateBps, long maxBitrateBps) {
        this.configuredMinBitrateBps = minBitrateBps;
        this.minBitrateBps = minBitrateBps;
        this.maxBitrateBps = maxBitrateBps;
        this.bitrateBps = Math.clamp(startBitrateBps, minBitrateBps, maxBitrateBps);
    }

    /// Feeds a loss observation.
    ///
    /// @param expected the packets the observation covers
    /// @param lost     how many of them were lost
    /// @param rttNanos the round-trip time
    /// @param nowNanos the current time
    /// @return whether a complete sample was evaluated; `false` also while a sample over the high threshold is not yet
    ///         significant
    boolean onLoss(long expected, long lost, long rttNanos, long nowNanos) {
        if (expected <= 0) {
            return false;
        }
        pendingExpected += expected;
        var counted = Math.clamp(lost, 0, expected);
        var credit = Math.min(recoveredCredit, counted);
        recoveredCredit -= credit;
        pendingLost += counted - credit;
        if (pendingExpected < MIN_PACKETS) {
            return false;
        }
        lastLossRatio = (double) pendingLost / pendingExpected;
        var highLossExpected = pendingExpected * HIGH_LOSS;
        if (pendingLost > highLossExpected
                && pendingLost <= highLossExpected + SIGNIFICANCE * Math.sqrt(highLossExpected * (1 - HIGH_LOSS))) {
            return false;
        }
        lastSampleLost = pendingLost;
        pendingExpected = 0;
        pendingLost = 0;
        if (lastLossRatio < LOW_LOSS) {
            if (!increasedOnce || nowNanos - lastIncreaseNanos >= INCREASE_INTERVAL_NANOS) {
                bitrateBps = (long) (bitrateBps * INCREASE_FACTOR) + 1_000;
                lastIncreaseNanos = nowNanos;
                increasedOnce = true;
            }
        } else if (lastLossRatio > HIGH_LOSS) {
            if (!decreasedOnce || nowNanos - lastDecreaseNanos >= DECREASE_INTERVAL_NANOS + rttNanos) {
                bitrateBps = (long) (bitrateBps * (1 - 0.5 * lastLossRatio));
                lastDecreaseNanos = nowNanos;
                decreasedOnce = true;
            }
        }
        bitrateBps = Math.clamp(bitrateBps, minBitrateBps, maxBitrateBps);
        return true;
    }

    /// Takes back the losses of packets an earlier observation counted lost that later feedback reported received.
    ///
    /// @param packets the packets that arrived after they were reported lost
    void onRecovered(long packets) {
        if (packets <= 0) {
            return;
        }
        var fromPending = Math.min(packets, pendingLost);
        pendingLost -= fromPending;
        recoveredCredit = Math.min(lastSampleLost, recoveredCredit + packets - fromPending);
    }

    /// Caps the rate at `limitBps`: the loss-based estimate never exceeds the delay-based one.
    ///
    /// @param limitBps the cap
    void capAt(long limitBps) {
        bitrateBps = Math.clamp(Math.min(bitrateBps, limitBps), minBitrateBps, maxBitrateBps);
    }

    /// Changes the ceiling.
    ///
    /// @param maxBitrateBps the new ceiling
    void setMaxBitrate(long maxBitrateBps) {
        this.maxBitrateBps = maxBitrateBps;
        this.minBitrateBps = Math.min(configuredMinBitrateBps, maxBitrateBps);
        bitrateBps = Math.clamp(bitrateBps, minBitrateBps, maxBitrateBps);
    }

    /// Raises the rate to at least `bitrateBps`, as a successful probe does, unless the last sample showed heavy
    /// loss: a probe measures capacity, not whether the loss stopped.
    ///
    /// @param bitrateBps the floor to raise to
    void raiseTo(long bitrateBps) {
        if (lastLossRatio > HIGH_LOSS) {
            return;
        }
        this.bitrateBps = Math.clamp(Math.max(this.bitrateBps, bitrateBps), minBitrateBps, maxBitrateBps);
    }

    /// {@return the current loss-based rate, in bits per second}
    long estimate() {
        return bitrateBps;
    }

    /// {@return the loss fraction of the last complete sample, or of the sample still accumulating because its loss over
    /// the high threshold is not yet significant, `0` to `1`}
    double lossRatio() {
        return lastLossRatio;
    }
}
