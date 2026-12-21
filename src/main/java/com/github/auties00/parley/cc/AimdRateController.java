package com.github.auties00.parley.cc;

import java.util.Objects;
import java.util.OptionalLong;

/// The additive-increase, multiplicative-decrease rate controller of GCC's delay-based estimator.
///
/// The detector's signal moves a three-state machine: [BandwidthUsage#OVERUSING] decreases, [BandwidthUsage#NORMAL]
/// increases, [BandwidthUsage#UNDERUSING] holds. An increase is multiplicative (8% per second by default) while the
/// rate is far from the estimated link capacity, and additive (about one packet per response time) once it is close; a
/// decrease sets the rate to [Parameters#beta()] times the acknowledged throughput and updates the link capacity
/// estimate from that throughput.
///
/// It is the delay-based half of [CongestionController#gcc(CongestionConfig)] and of [RembGenerator], and a custom
/// controller can drive it from any detector that yields a [BandwidthUsage].
///
/// # Threading
///
/// An instance is not safe for use by several threads at once: the estimator that owns it serializes its calls.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
public final class AimdRateController {
    /// The assumed RTP packet size of the additive increase, in bits.
    private static final double PACKET_SIZE_BITS = 1200 * 8;

    /// The increase is capped at this multiple of the acknowledged throughput (plus [#THROUGHPUT_MARGIN_BPS]), so the
    /// estimate cannot run away from what the link actually delivered.
    private static final double THROUGHPUT_LIMIT_FACTOR = 1.5;

    private static final long THROUGHPUT_MARGIN_BPS = 10_000;

    /// The smoothing of the link capacity estimate.
    private static final double CAPACITY_ALPHA = 0.05;

    private enum State {
        HOLD, INCREASE, DECREASE
    }

    private final double beta;
    private final double multiplicativeIncrease;
    private final long minAdditiveIncreaseBps;
    /// The floor the controller was created with, or set by [#setBounds(long, long)].
    private long configuredMinBitrateBps;
    /// The floor of the estimate: the configured one, or a ceiling set below it.
    private long minBitrateBps;
    private long maxBitrateBps;
    private long currentBitrateBps;
    private State state;
    private long lastChangeNanos;
    private boolean changed;
    private long lastDecreaseNanos;
    private boolean decreased;
    private double capacityEstimateKbps;
    private double capacityVariance;
    private boolean capacityKnown;

    /// Creates a controller starting at `startBitrateBps`, with the rates of [Parameters#DEFAULT].
    ///
    /// @param minBitrateBps   the floor of the estimate, in bits per second
    /// @param startBitrateBps the initial estimate, clamped to the floor and the ceiling
    /// @param maxBitrateBps   the ceiling of the estimate
    /// @throws IllegalArgumentException if `minBitrateBps` is not positive or `maxBitrateBps` is below it
    public AimdRateController(long minBitrateBps, long startBitrateBps, long maxBitrateBps) {
        this(minBitrateBps, startBitrateBps, maxBitrateBps, Parameters.DEFAULT);
    }

    /// Creates a controller starting at `startBitrateBps`, with the given rates.
    ///
    /// @param minBitrateBps   the floor of the estimate, in bits per second
    /// @param startBitrateBps the initial estimate, clamped to the floor and the ceiling
    /// @param maxBitrateBps   the ceiling of the estimate
    /// @param parameters      the decrease and increase rates
    /// @throws IllegalArgumentException if `minBitrateBps` is not positive or `maxBitrateBps` is below it
    public AimdRateController(long minBitrateBps, long startBitrateBps, long maxBitrateBps, Parameters parameters) {
        Objects.requireNonNull(parameters, "parameters");
        checkBounds(minBitrateBps, maxBitrateBps);
        this.beta = parameters.beta();
        this.multiplicativeIncrease = parameters.multiplicativeIncrease();
        this.minAdditiveIncreaseBps = parameters.minAdditiveIncreaseBps();
        this.configuredMinBitrateBps = minBitrateBps;
        this.minBitrateBps = minBitrateBps;
        this.maxBitrateBps = maxBitrateBps;
        this.currentBitrateBps = Math.clamp(startBitrateBps, minBitrateBps, maxBitrateBps);
        this.state = State.INCREASE;
        this.capacityVariance = 0.4;
    }

    /// Applies one detector signal with the throughput the path delivered.
    ///
    /// @param usage           the detector state
    /// @param ackedBitrateBps the throughput the receiver acknowledged (or, on the receiving side, the incoming rate),
    ///                        in bits per second, zero or positive: a decrease starts from it and an increase never
    ///                        runs far above it
    /// @param rttNanos        the round-trip time, which sizes the additive increase and spaces decreases
    /// @param nowNanos        the current time
    /// @return the new estimate, in bits per second
    /// @throws IllegalArgumentException if `ackedBitrateBps` is negative
    public long update(BandwidthUsage usage, long ackedBitrateBps, long rttNanos, long nowNanos) {
        Objects.requireNonNull(usage, "usage");
        if (ackedBitrateBps < 0) {
            throw new IllegalArgumentException("ackedBitrateBps must not be negative: " + ackedBitrateBps);
        }
        return apply(usage, true, ackedBitrateBps, rttNanos, nowNanos);
    }

    /// Applies one detector signal without a throughput measurement: a decrease then starts from the current
    /// estimate, and an increase is not capped by what the path delivered.
    ///
    /// @param usage    the detector state
    /// @param rttNanos the round-trip time, which sizes the additive increase and spaces decreases
    /// @param nowNanos the current time
    /// @return the new estimate, in bits per second
    public long update(BandwidthUsage usage, long rttNanos, long nowNanos) {
        Objects.requireNonNull(usage, "usage");
        return apply(usage, false, 0, rttNanos, nowNanos);
    }

    /// Applies one detector signal, with the acknowledged throughput when the estimator has one.
    ///
    /// @param ackedBitrateBps the throughput, if known
    long update(BandwidthUsage usage, OptionalLong ackedBitrateBps, long rttNanos, long nowNanos) {
        return ackedBitrateBps.isPresent() ? update(usage, ackedBitrateBps.getAsLong(), rttNanos, nowNanos)
                : update(usage, rttNanos, nowNanos);
    }

    /// Applies one detector signal.
    ///
    /// @param acked           whether `ackedBitrateBps` holds a measurement
    /// @param ackedBitrateBps the measured throughput, when `acked`
    private long apply(BandwidthUsage usage, boolean acked, long ackedBitrateBps, long rttNanos, long nowNanos) {
        if (!changed) {
            changed = true;
            lastChangeNanos = nowNanos;
        }
        state = switch (usage) {
            case NORMAL -> state == State.HOLD ? State.INCREASE : state == State.DECREASE ? State.HOLD : state;
            case OVERUSING -> state != State.DECREASE ? State.DECREASE : state;
            case UNDERUSING -> State.HOLD;
        };
        var newBitrate = currentBitrateBps;
        switch (state) {
            case HOLD -> {
            }
            case INCREASE -> {
                if (acked && capacityKnown
                        && ackedBitrateBps / 1000.0 > capacityEstimateKbps + 3 * capacityStdKbps()) {
                    capacityKnown = false;
                }
                var elapsedNanos = Math.min(nowNanos - lastChangeNanos, 1_000_000_000L);
                if (capacityKnown) {
                    newBitrate += additiveIncrease(rttNanos, elapsedNanos);
                } else {
                    newBitrate += multiplicativeIncrease(elapsedNanos);
                }
                if (acked) {
                    var limit = (long) (THROUGHPUT_LIMIT_FACTOR * ackedBitrateBps) + THROUGHPUT_MARGIN_BPS;
                    if (newBitrate > limit) {
                        newBitrate = Math.max(currentBitrateBps, limit);
                    }
                }
                lastChangeNanos = nowNanos;
            }
            case DECREASE -> {
                if (canReduceFurther(acked, ackedBitrateBps, rttNanos, nowNanos)) {
                    var base = acked ? ackedBitrateBps : currentBitrateBps;
                    newBitrate = (long) (beta * base);
                    if (newBitrate > currentBitrateBps && capacityKnown) {
                        newBitrate = (long) (beta * capacityEstimateKbps * 1000);
                    }
                    newBitrate = Math.min(newBitrate, currentBitrateBps);
                    if (acked) {
                        updateCapacity(ackedBitrateBps);
                    }
                    lastDecreaseNanos = nowNanos;
                    decreased = true;
                }
                state = State.HOLD;
                lastChangeNanos = nowNanos;
            }
        }
        currentBitrateBps = Math.clamp(newBitrate, minBitrateBps, maxBitrateBps);
        return currentBitrateBps;
    }

    /// Forces the estimate, as a probe result or a REMB does; the state machine is unchanged.
    ///
    /// @param bitrateBps the new estimate, clamped to the floor and the ceiling
    /// @param nowNanos   the current time
    public void setEstimate(long bitrateBps, long nowNanos) {
        currentBitrateBps = Math.clamp(bitrateBps, minBitrateBps, maxBitrateBps);
        lastChangeNanos = nowNanos;
        changed = true;
    }

    /// Changes the ceiling of the estimate; a ceiling below the floor the controller was created with lowers the
    /// floor to it, and a later, higher ceiling restores that floor.
    ///
    /// @param maxBitrateBps the new ceiling, positive
    /// @throws IllegalArgumentException if `maxBitrateBps` is not positive
    public void setMaxBitrate(long maxBitrateBps) {
        if (maxBitrateBps <= 0) {
            throw new IllegalArgumentException("maxBitrateBps must be positive: " + maxBitrateBps);
        }
        this.maxBitrateBps = maxBitrateBps;
        this.minBitrateBps = Math.min(configuredMinBitrateBps, maxBitrateBps);
        currentBitrateBps = Math.clamp(currentBitrateBps, minBitrateBps, maxBitrateBps);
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

    /// {@return the current estimate, in bits per second}
    public long estimate() {
        return currentBitrateBps;
    }

    /// {@return the link capacity estimate, in bits per second, if a decrease has produced one}
    public OptionalLong linkCapacity() {
        return capacityKnown ? OptionalLong.of((long) (capacityEstimateKbps * 1000)) : OptionalLong.empty();
    }

    /// {@return whether the controller is in the multiplicative (far from capacity) increase regime}
    public boolean multiplicativeRegime() {
        return !capacityKnown;
    }

    /// Checks the bounds of a new controller.
    static void checkBounds(long minBitrateBps, long maxBitrateBps) {
        if (minBitrateBps <= 0) {
            throw new IllegalArgumentException("minBitrateBps must be positive: " + minBitrateBps);
        }
        if (maxBitrateBps < minBitrateBps) {
            throw new IllegalArgumentException("maxBitrateBps must be at least minBitrateBps: " + maxBitrateBps
                    + " < " + minBitrateBps);
        }
    }

    private boolean canReduceFurther(boolean acked, long ackedBitrateBps, long rttNanos, long nowNanos) {
        if (!decreased) {
            return true;
        }
        var interval = Math.clamp(rttNanos, 10_000_000L, 200_000_000L);
        if (nowNanos - lastDecreaseNanos >= interval) {
            return true;
        }
        return acked && currentBitrateBps / 2 > ackedBitrateBps;
    }

    private long multiplicativeIncrease(long elapsedNanos) {
        var alpha = Math.pow(multiplicativeIncrease, elapsedNanos / 1e9);
        return Math.max((long) (currentBitrateBps * (alpha - 1)), 1_000L * elapsedNanos / 1_000_000_000L);
    }

    private long additiveIncrease(long rttNanos, long elapsedNanos) {
        var bitsPerFrame = currentBitrateBps / 30.0;
        var packetsPerFrame = Math.ceil(bitsPerFrame / PACKET_SIZE_BITS);
        var packetSizeBits = bitsPerFrame / Math.max(packetsPerFrame, 1);
        var responseTimeSeconds = (rttNanos + 100_000_000L) / 1e9;
        var perSecond = Math.max(minAdditiveIncreaseBps, packetSizeBits / responseTimeSeconds);
        return (long) (perSecond * elapsedNanos / 1e9);
    }

    private void updateCapacity(long ackedBitrateBps) {
        var sampleKbps = ackedBitrateBps / 1000.0;
        if (!capacityKnown) {
            capacityEstimateKbps = sampleKbps;
            capacityKnown = true;
        } else {
            if (sampleKbps < capacityEstimateKbps - 3 * capacityStdKbps()) {
                capacityEstimateKbps = sampleKbps;
            } else {
                capacityEstimateKbps = (1 - CAPACITY_ALPHA) * capacityEstimateKbps + CAPACITY_ALPHA * sampleKbps;
            }
        }
        var normalization = Math.max(capacityEstimateKbps, 1.0);
        var error = capacityEstimateKbps - sampleKbps;
        capacityVariance = (1 - CAPACITY_ALPHA) * capacityVariance + CAPACITY_ALPHA * error * error / normalization;
        capacityVariance = Math.clamp(capacityVariance, 0.4, 2.5);
    }

    private double capacityStdKbps() {
        return Math.sqrt(capacityVariance * capacityEstimateKbps);
    }

    /// The decrease and increase rates of the controller, which a custom controller may tune: a gentler decrease
    /// holds more of the rate on a path whose delay spikes are not congestion, a faster increase reaches a known
    /// capacity sooner after a drop.
    ///
    /// The estimators Parley builds in, the controller of [CongestionController#gcc(CongestionConfig)], the
    /// [Pacer] and [RembGenerator], run [#DEFAULT], which [CongestionConfig] does not change; a tuned record takes
    /// effect in a [CustomCongestionController] that runs the block itself.
    ///
    /// @param beta                   the multiplicative decrease factor of section 5.5, above `0` and below `1`; 0.85
    ///                               by default
    /// @param multiplicativeIncrease the multiplicative increase per second far from the link capacity, `eta` of
    ///                               section 5.5, above `1` and at most `10`; 1.08 by default
    /// @param minAdditiveIncreaseBps the smallest additive increase per second near the link capacity, in bits per
    ///                               second, zero or positive; 4,000 by default
    public record Parameters(double beta, double multiplicativeIncrease, long minAdditiveIncreaseBps) {
        /// The rates of draft-ietf-rmcat-gcc-02 section 5.5.
        public static final Parameters DEFAULT = new Parameters(0.85, 1.08, 4_000);

        /// Validates the ranges.
        ///
        /// @throws IllegalArgumentException if a component is out of range
        public Parameters {
            if (!(beta > 0 && beta < 1)) {
                throw new IllegalArgumentException("beta must be above 0 and below 1: " + beta);
            }
            GccParameters.above(multiplicativeIncrease, 1, 10, "multiplicativeIncrease");
            if (minAdditiveIncreaseBps < 0) {
                throw new IllegalArgumentException("minAdditiveIncreaseBps cannot be negative: "
                        + minAdditiveIncreaseBps);
            }
        }

        /// {@return a copy with another decrease factor}
        ///
        /// @param beta the decrease factor, above `0` and below `1`
        /// @throws IllegalArgumentException if `beta` is out of range
        public Parameters withBeta(double beta) {
            return new Parameters(beta, multiplicativeIncrease, minAdditiveIncreaseBps);
        }

        /// {@return a copy with another multiplicative increase}
        ///
        /// @param multiplicativeIncrease the increase per second, above `1` and at most `10`
        /// @throws IllegalArgumentException if `multiplicativeIncrease` is out of range
        public Parameters withMultiplicativeIncrease(double multiplicativeIncrease) {
            return new Parameters(beta, multiplicativeIncrease, minAdditiveIncreaseBps);
        }

        /// {@return a copy with another smallest additive increase}
        ///
        /// @param minAdditiveIncreaseBps the smallest additive increase per second, zero or positive
        /// @throws IllegalArgumentException if `minAdditiveIncreaseBps` is out of range
        public Parameters withMinAdditiveIncreaseBps(long minAdditiveIncreaseBps) {
            return new Parameters(beta, multiplicativeIncrease, minAdditiveIncreaseBps);
        }
    }
}
