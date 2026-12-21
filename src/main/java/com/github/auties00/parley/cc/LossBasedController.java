package com.github.auties00.parley.cc;

import java.time.Duration;
import java.util.Objects;

/// The loss-based controller of GCC (draft-ietf-rmcat-gcc-02 section 6): by default raises the rate by 5% when less
/// than 2% of packets are lost, lowers it by `rate * (1 - 0.5 * loss)` when more than 10% are lost, and holds it in
/// between; [Parameters] tunes the thresholds, steps and spacings.
///
/// Loss samples accumulate until they cover at least [Parameters#minPackets()] packets, so a feedback message about a
/// handful of packets cannot trigger a decrease on its own. A sample over the high threshold decreases the rate only
/// once its loss exceeds the threshold by [Parameters#significance()] standard errors of a sample of its size; until
/// then it keeps accumulating. A sample of a few dozen packets on a path whose true loss sits inside the hold band
/// exceeds 10% often by chance alone, and since an increase needs a nearly loss-free sample, deciding on such samples
/// would let the chance decreases drive the rate to the floor. A decrease is applied at most once per
/// [Parameters#decreaseInterval()] plus one round-trip time, the time the sender needs to see the effect of the
/// previous one.
///
/// A packet that feedback reported lost and a later feedback reported received was late, not lost: its loss is taken
/// back from the sample still accumulating, or, when that sample was already evaluated, from the next one.
///
/// A custom controller feeds it the loss of any source: feedback, receiver reports, or an external measurement told
/// through [CongestionSignal#onExternalLoss(long, long, long)].
///
/// # Threading
///
/// An instance is not safe for use by several threads at once: the estimator that owns it serializes its calls.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
public final class LossBasedController {
    private final double lowLoss;
    private final double highLoss;
    private final double increaseFactor;
    private final int minPackets;
    private final double significance;
    private final long decreaseIntervalNanos;
    private final long increaseIntervalNanos;
    /// The floor the controller was created with, or set by [#setBounds(long, long)].
    private long configuredMinBitrateBps;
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

    /// Creates a controller starting at `startBitrateBps`, with the settings of [Parameters#DEFAULT].
    ///
    /// @param minBitrateBps   the floor, in bits per second
    /// @param startBitrateBps the initial rate, clamped to the floor and the ceiling
    /// @param maxBitrateBps   the ceiling
    /// @throws IllegalArgumentException if `minBitrateBps` is not positive or `maxBitrateBps` is below it
    public LossBasedController(long minBitrateBps, long startBitrateBps, long maxBitrateBps) {
        this(minBitrateBps, startBitrateBps, maxBitrateBps, Parameters.DEFAULT);
    }

    /// Creates a controller starting at `startBitrateBps`, with the given settings.
    ///
    /// @param minBitrateBps   the floor, in bits per second
    /// @param startBitrateBps the initial rate, clamped to the floor and the ceiling
    /// @param maxBitrateBps   the ceiling
    /// @param parameters      the thresholds, steps and spacings
    /// @throws IllegalArgumentException if `minBitrateBps` is not positive or `maxBitrateBps` is below it
    public LossBasedController(long minBitrateBps, long startBitrateBps, long maxBitrateBps, Parameters parameters) {
        Objects.requireNonNull(parameters, "parameters");
        AimdRateController.checkBounds(minBitrateBps, maxBitrateBps);
        this.lowLoss = parameters.lowLoss();
        this.highLoss = parameters.highLoss();
        this.increaseFactor = parameters.increaseFactor();
        this.minPackets = parameters.minPackets();
        this.significance = parameters.significance();
        this.decreaseIntervalNanos = parameters.decreaseInterval().toNanos();
        this.increaseIntervalNanos = parameters.increaseInterval().toNanos();
        this.configuredMinBitrateBps = minBitrateBps;
        this.minBitrateBps = minBitrateBps;
        this.maxBitrateBps = maxBitrateBps;
        this.bitrateBps = Math.clamp(startBitrateBps, minBitrateBps, maxBitrateBps);
    }

    /// Feeds a loss observation.
    ///
    /// @param expected the packets the observation covers; an observation of none is ignored
    /// @param lost     how many of them were lost, clamped to `0..expected`
    /// @param rttNanos the round-trip time, which spaces decreases
    /// @param nowNanos the current time
    /// @return whether a complete sample was evaluated; `false` also while a sample over the high threshold is not yet
    ///         significant
    public boolean onLoss(long expected, long lost, long rttNanos, long nowNanos) {
        if (expected <= 0) {
            return false;
        }
        pendingExpected += expected;
        var counted = Math.clamp(lost, 0, expected);
        var credit = Math.min(recoveredCredit, counted);
        recoveredCredit -= credit;
        pendingLost += counted - credit;
        if (pendingExpected < minPackets) {
            return false;
        }
        lastLossRatio = (double) pendingLost / pendingExpected;
        var highLossExpected = pendingExpected * highLoss;
        if (pendingLost > highLossExpected
                && pendingLost <= highLossExpected + significance * Math.sqrt(highLossExpected * (1 - highLoss))) {
            return false;
        }
        lastSampleLost = pendingLost;
        pendingExpected = 0;
        pendingLost = 0;
        if (lastLossRatio < lowLoss) {
            if (!increasedOnce || nowNanos - lastIncreaseNanos >= increaseIntervalNanos) {
                bitrateBps = (long) (bitrateBps * increaseFactor) + 1_000;
                lastIncreaseNanos = nowNanos;
                increasedOnce = true;
            }
        } else if (lastLossRatio > highLoss) {
            if (!decreasedOnce || nowNanos - lastDecreaseNanos >= decreaseIntervalNanos + rttNanos) {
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
    /// @param packets the packets that arrived after they were reported lost; zero or fewer is ignored
    public void onRecovered(long packets) {
        if (packets <= 0) {
            return;
        }
        var fromPending = Math.min(packets, pendingLost);
        pendingLost -= fromPending;
        recoveredCredit = Math.min(lastSampleLost, recoveredCredit + packets - fromPending);
    }

    /// Caps the rate at `limitBps`: the loss-based estimate never exceeds the delay-based one.
    ///
    /// @param limitBps the cap, in bits per second; the floor still applies
    public void capAt(long limitBps) {
        bitrateBps = Math.clamp(Math.min(bitrateBps, limitBps), minBitrateBps, maxBitrateBps);
    }

    /// Changes the ceiling; a ceiling below the floor the controller was created with lowers the floor to it, and a
    /// later, higher ceiling restores that floor.
    ///
    /// @param maxBitrateBps the new ceiling, positive
    /// @throws IllegalArgumentException if `maxBitrateBps` is not positive
    public void setMaxBitrate(long maxBitrateBps) {
        if (maxBitrateBps <= 0) {
            throw new IllegalArgumentException("maxBitrateBps must be positive: " + maxBitrateBps);
        }
        this.maxBitrateBps = maxBitrateBps;
        this.minBitrateBps = Math.min(configuredMinBitrateBps, maxBitrateBps);
        bitrateBps = Math.clamp(bitrateBps, minBitrateBps, maxBitrateBps);
    }

    /// Changes the configured floor and the ceiling, as a reconfiguration does; the floor still drops to a ceiling
    /// below it.
    ///
    /// @param minBitrateBps the new configured floor
    /// @param maxBitrateBps the new ceiling
    void setBounds(long minBitrateBps, long maxBitrateBps) {
        this.configuredMinBitrateBps = minBitrateBps;
        setMaxBitrate(maxBitrateBps);
    }

    /// Raises the rate to at least `bitrateBps`, as a successful probe does, unless the last sample showed heavy
    /// loss: a probe measures capacity, not whether the loss stopped.
    ///
    /// @param bitrateBps the rate to raise to, in bits per second; the ceiling still applies
    public void raiseTo(long bitrateBps) {
        if (lastLossRatio > highLoss) {
            return;
        }
        this.bitrateBps = Math.clamp(Math.max(this.bitrateBps, bitrateBps), minBitrateBps, maxBitrateBps);
    }

    /// {@return the current loss-based rate, in bits per second}
    public long estimate() {
        return bitrateBps;
    }

    /// {@return the loss fraction of the last complete sample, or of the sample still accumulating because its loss over
    /// the high threshold is not yet significant, `0` to `1`}
    public double lossRatio() {
        return lastLossRatio;
    }

    /// The loss thresholds, steps and spacings of the controller, which a custom controller may tune: a
    /// satellite or radio path with a steady random loss raises the thresholds so that loss alone does not lower the
    /// rate, a game stream that would rather drop quality than lose packets lowers them. Every duration is at most
    /// one day.
    ///
    /// The estimators Parley builds in, the controller of [CongestionController#gcc(CongestionConfig)], the
    /// [Pacer] and [RembGenerator], run [#DEFAULT], which [CongestionConfig] does not change; a tuned record takes
    /// effect in a [CustomCongestionController] that runs the block itself.
    ///
    /// @param lowLoss          the loss fraction under which the rate increases, `0..1`; 0.02 by default
    /// @param highLoss         the loss fraction over which the rate decreases, at least `lowLoss` and at most `1`;
    ///                         0.10 by default
    /// @param increaseFactor   the factor a low-loss sample raises the rate by, `1..10`; 1.05 by default
    /// @param minPackets       the fewest packets one loss sample covers, positive; 20 by default
    /// @param significance     the standard errors by which a sample's loss must exceed `highLoss` before it decreases
    ///                         the rate, `0..100`; 2 by default, about a 2% one-sided chance that a sample of a path
    ///                         losing exactly `highLoss` decreases it
    /// @param decreaseInterval the shortest spacing of two decreases, before the round-trip time is added, zero or
    ///                         positive; 300 ms by default
    /// @param increaseInterval the shortest spacing of two increases, so a burst of feedback cannot compound the steps,
    ///                         zero or positive; 200 ms by default
    public record Parameters(double lowLoss, double highLoss, double increaseFactor, int minPackets,
                             double significance, Duration decreaseInterval, Duration increaseInterval) {
        /// The settings of draft-ietf-rmcat-gcc-02 section 6, with the sample size, significance and spacings of GCC.
        public static final Parameters DEFAULT = new Parameters(0.02, 0.10, 1.05, 20, 2.0, Duration.ofMillis(300),
                Duration.ofMillis(200));

        /// Validates the ranges.
        ///
        /// @throws IllegalArgumentException if a component is out of range
        public Parameters {
            GccParameters.within(lowLoss, 0, 1, "lowLoss");
            GccParameters.within(highLoss, lowLoss, 1, "highLoss");
            GccParameters.within(increaseFactor, 1, 10, "increaseFactor");
            if (minPackets < 1) {
                throw new IllegalArgumentException("minPackets must be positive: " + minPackets);
            }
            GccParameters.within(significance, 0, 100, "significance");
            GccParameters.notNegative(decreaseInterval, "decreaseInterval");
            GccParameters.notNegative(increaseInterval, "increaseInterval");
        }

        /// {@return a copy with another increase threshold}
        ///
        /// @param lowLoss the increase threshold, `0..1`, at most `highLoss`
        /// @throws IllegalArgumentException if `lowLoss` is out of range
        public Parameters withLowLoss(double lowLoss) {
            return new Parameters(lowLoss, highLoss, increaseFactor, minPackets, significance, decreaseInterval,
                    increaseInterval);
        }

        /// {@return a copy with another decrease threshold}
        ///
        /// @param highLoss the decrease threshold, at least `lowLoss` and at most `1`
        /// @throws IllegalArgumentException if `highLoss` is out of range
        public Parameters withHighLoss(double highLoss) {
            return new Parameters(lowLoss, highLoss, increaseFactor, minPackets, significance, decreaseInterval,
                    increaseInterval);
        }

        /// {@return a copy with another increase factor}
        ///
        /// @param increaseFactor the increase factor, `1..10`
        /// @throws IllegalArgumentException if `increaseFactor` is out of range
        public Parameters withIncreaseFactor(double increaseFactor) {
            return new Parameters(lowLoss, highLoss, increaseFactor, minPackets, significance, decreaseInterval,
                    increaseInterval);
        }

        /// {@return a copy with another sample size}
        ///
        /// @param minPackets the fewest packets of a sample, positive
        /// @throws IllegalArgumentException if `minPackets` is out of range
        public Parameters withMinPackets(int minPackets) {
            return new Parameters(lowLoss, highLoss, increaseFactor, minPackets, significance, decreaseInterval,
                    increaseInterval);
        }

        /// {@return a copy with another significance}
        ///
        /// @param significance the standard errors, `0..100`
        /// @throws IllegalArgumentException if `significance` is out of range
        public Parameters withSignificance(double significance) {
            return new Parameters(lowLoss, highLoss, increaseFactor, minPackets, significance, decreaseInterval,
                    increaseInterval);
        }

        /// {@return a copy with another decrease spacing}
        ///
        /// @param decreaseInterval the shortest spacing of two decreases, zero or positive
        /// @throws IllegalArgumentException if `decreaseInterval` is out of range
        public Parameters withDecreaseInterval(Duration decreaseInterval) {
            return new Parameters(lowLoss, highLoss, increaseFactor, minPackets, significance, decreaseInterval,
                    increaseInterval);
        }

        /// {@return a copy with another increase spacing}
        ///
        /// @param increaseInterval the shortest spacing of two increases, zero or positive
        /// @throws IllegalArgumentException if `increaseInterval` is out of range
        public Parameters withIncreaseInterval(Duration increaseInterval) {
            return new Parameters(lowLoss, highLoss, increaseFactor, minPackets, significance, decreaseInterval,
                    increaseInterval);
        }
    }
}
