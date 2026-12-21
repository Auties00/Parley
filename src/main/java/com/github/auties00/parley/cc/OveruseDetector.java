package com.github.auties00.parley.cc;

import java.time.Duration;
import java.util.Objects;

/// The over-use detector of GCC: compares the delay-gradient estimate against an adaptive threshold and signals
/// [BandwidthUsage#OVERUSING] only once the estimate has stayed above it for [Parameters#overuseTime()] over more
/// than one sample.
///
/// The threshold `del_var_th` follows the estimate with gain [Parameters#kUp()] when the estimate is above it and
/// [Parameters#kDown()] below, clamped by default to `[6, 600]` ms, which keeps GCC from starving against loss-based
/// TCP flows (section 5.4 of the draft).
///
/// A [TrendlineEstimator] holds one; an estimator with a delay filter of its own feeds one directly.
///
/// # Threading
///
/// An instance is not safe for use by several threads at once: the estimator that owns it serializes its calls.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
public final class OveruseDetector {
    private final double kUp;
    private final double kDown;
    private final double minThresholdMs;
    private final double maxThresholdMs;
    private final double maxAdaptOffsetMs;
    private final double overuseTimeMs;

    /// The longest step of one threshold update, so one late sample cannot swing the threshold.
    private static final long MAX_TIME_DELTA_NANOS = 100_000_000L;

    private double thresholdMs;
    private long lastUpdateNanos;
    private boolean updated;
    private double timeOverUsingMs;
    private int overuseCounter;
    private double previousTrend;
    private BandwidthUsage state;

    /// Creates a detector in the [BandwidthUsage#NORMAL] state with the gains and bounds of [Parameters#DEFAULT].
    public OveruseDetector() {
        this(Parameters.DEFAULT);
    }

    /// Creates a detector in the [BandwidthUsage#NORMAL] state with the given gains and bounds, at their initial
    /// threshold.
    ///
    /// @param parameters the gains and bounds
    public OveruseDetector(Parameters parameters) {
        Objects.requireNonNull(parameters, "parameters");
        this.kUp = parameters.kUp();
        this.kDown = parameters.kDown();
        this.minThresholdMs = parameters.minThresholdMs();
        this.maxThresholdMs = parameters.maxThresholdMs();
        this.maxAdaptOffsetMs = parameters.maxAdaptOffsetMs();
        this.overuseTimeMs = parameters.overuseTime().toNanos() / 1e6;
        this.thresholdMs = parameters.initialThresholdMs();
        this.timeOverUsingMs = -1;
        this.state = BandwidthUsage.NORMAL;
    }

    /// Feeds one modified trend sample.
    ///
    /// @param modifiedTrend the delay gradient estimate compared with the threshold, in milliseconds: for a trendline,
    ///                      the slope scaled by the sample count and threshold gain
    /// @param trend         the raw gradient, which must not have fallen since the previous sample for over-use to be
    ///                      signalled
    /// @param sampleDeltaMs the send-time spacing of the groups that produced the sample, in milliseconds, which
    ///                      measures how long the estimate stayed over the threshold
    /// @param nowNanos      the arrival time of the sample, which paces the threshold's adaptation
    /// @return the detector state after the sample
    public BandwidthUsage detect(double modifiedTrend, double trend, double sampleDeltaMs, long nowNanos) {
        if (modifiedTrend > thresholdMs) {
            if (timeOverUsingMs == -1) {
                timeOverUsingMs = sampleDeltaMs / 2;
            } else {
                timeOverUsingMs += sampleDeltaMs;
            }
            overuseCounter++;
            if (timeOverUsingMs > overuseTimeMs && overuseCounter > 1 && trend >= previousTrend) {
                timeOverUsingMs = 0;
                overuseCounter = 0;
                state = BandwidthUsage.OVERUSING;
            }
        } else if (modifiedTrend < -thresholdMs) {
            timeOverUsingMs = -1;
            overuseCounter = 0;
            state = BandwidthUsage.UNDERUSING;
        } else {
            timeOverUsingMs = -1;
            overuseCounter = 0;
            state = BandwidthUsage.NORMAL;
        }
        previousTrend = trend;
        updateThreshold(modifiedTrend, nowNanos);
        return state;
    }

    /// {@return the detector state after the last sample, [BandwidthUsage#NORMAL] before any}
    public BandwidthUsage state() {
        return state;
    }

    /// {@return the current adaptive threshold, in milliseconds, within [Parameters#minThresholdMs()] and
    /// [Parameters#maxThresholdMs()]}
    public double thresholdMs() {
        return thresholdMs;
    }

    private void updateThreshold(double modifiedTrend, long nowNanos) {
        if (!updated) {
            updated = true;
            lastUpdateNanos = nowNanos;
        }
        var magnitude = Math.abs(modifiedTrend);
        if (magnitude > thresholdMs + maxAdaptOffsetMs) {
            lastUpdateNanos = nowNanos;
            return;
        }
        var gain = magnitude < thresholdMs ? kDown : kUp;
        var deltaMs = Math.min(Math.max(nowNanos - lastUpdateNanos, 0), MAX_TIME_DELTA_NANOS) / 1e6;
        thresholdMs += gain * (magnitude - thresholdMs) * deltaMs;
        thresholdMs = Math.clamp(thresholdMs, minThresholdMs, maxThresholdMs);
        lastUpdateNanos = nowNanos;
    }

    /// The gains and bounds of the adaptive threshold, which a custom controller may tune: a path shared with
    /// loss-based flows may let the threshold rise faster, and a jittery wireless or satellite link may ask for a
    /// longer over-use time, so its noise does not read as congestion.
    ///
    /// The estimators Parley builds in, the controller of [CongestionController#gcc(CongestionConfig)], the
    /// [Pacer] and [RembGenerator], run [#DEFAULT], which [CongestionConfig] does not change; a tuned record takes
    /// effect in a [CustomCongestionController] that runs the block itself.
    ///
    /// @param kUp                the threshold gain while the estimate is above the threshold, `0..1`; 0.0087 by
    ///                           default
    /// @param kDown              the threshold gain while the estimate is below the threshold, `0..1`; 0.039 by default
    /// @param initialThresholdMs the initial threshold, in milliseconds, within the clamp; 12.5 by default
    /// @param minThresholdMs     the lower clamp of the threshold, in milliseconds, positive; 6 by default
    /// @param maxThresholdMs     the upper clamp of the threshold, in milliseconds, at least the lower one and at most
    ///                           1,000,000; 600 by default
    /// @param maxAdaptOffsetMs   how far above the threshold an estimate may lie and still adapt it, in milliseconds,
    ///                           zero or positive (beyond it the estimate is a spike, not a trend); 15 by default
    /// @param overuseTime        how long the estimate must stay above the threshold before over-use is signalled, zero
    ///                           or positive, at most one day; 10 ms by default
    public record Parameters(double kUp, double kDown, double initialThresholdMs, double minThresholdMs,
                             double maxThresholdMs, double maxAdaptOffsetMs, Duration overuseTime) {
        /// The gains and bounds of draft-ietf-rmcat-gcc-02 section 5.4.
        public static final Parameters DEFAULT = new Parameters(0.0087, 0.039, 12.5, 6, 600, 15, Duration.ofMillis(10));

        /// The largest threshold, clamp or offset, in milliseconds.
        private static final double MAX_MS = 1_000_000;

        /// Validates the ranges.
        ///
        /// @throws IllegalArgumentException if a component is out of range
        public Parameters {
            GccParameters.within(kUp, 0, 1, "kUp");
            GccParameters.within(kDown, 0, 1, "kDown");
            GccParameters.above(minThresholdMs, 0, MAX_MS, "minThresholdMs");
            GccParameters.within(maxThresholdMs, minThresholdMs, MAX_MS, "maxThresholdMs");
            GccParameters.within(initialThresholdMs, minThresholdMs, maxThresholdMs, "initialThresholdMs");
            GccParameters.within(maxAdaptOffsetMs, 0, MAX_MS, "maxAdaptOffsetMs");
            GccParameters.notNegative(overuseTime, "overuseTime");
        }

        /// {@return a copy with another gain above the threshold}
        ///
        /// @param kUp the gain above the threshold, `0..1`
        /// @throws IllegalArgumentException if `kUp` is out of range
        public Parameters withKUp(double kUp) {
            return new Parameters(kUp, kDown, initialThresholdMs, minThresholdMs, maxThresholdMs, maxAdaptOffsetMs,
                    overuseTime);
        }

        /// {@return a copy with another gain below the threshold}
        ///
        /// @param kDown the gain below the threshold, `0..1`
        /// @throws IllegalArgumentException if `kDown` is out of range
        public Parameters withKDown(double kDown) {
            return new Parameters(kUp, kDown, initialThresholdMs, minThresholdMs, maxThresholdMs, maxAdaptOffsetMs,
                    overuseTime);
        }

        /// {@return a copy with another initial threshold}
        ///
        /// @param initialThresholdMs the initial threshold, in milliseconds, within the clamp
        /// @throws IllegalArgumentException if `initialThresholdMs` is out of range
        public Parameters withInitialThresholdMs(double initialThresholdMs) {
            return new Parameters(kUp, kDown, initialThresholdMs, minThresholdMs, maxThresholdMs, maxAdaptOffsetMs,
                    overuseTime);
        }

        /// {@return a copy with another lower clamp}
        ///
        /// @param minThresholdMs the lower clamp, in milliseconds, positive
        /// @throws IllegalArgumentException if `minThresholdMs` is out of range
        public Parameters withMinThresholdMs(double minThresholdMs) {
            return new Parameters(kUp, kDown, initialThresholdMs, minThresholdMs, maxThresholdMs, maxAdaptOffsetMs,
                    overuseTime);
        }

        /// {@return a copy with another upper clamp}
        ///
        /// @param maxThresholdMs the upper clamp, in milliseconds, at least the lower one
        /// @throws IllegalArgumentException if `maxThresholdMs` is out of range
        public Parameters withMaxThresholdMs(double maxThresholdMs) {
            return new Parameters(kUp, kDown, initialThresholdMs, minThresholdMs, maxThresholdMs, maxAdaptOffsetMs,
                    overuseTime);
        }

        /// {@return a copy with another largest adapting offset}
        ///
        /// @param maxAdaptOffsetMs the largest offset that adapts the threshold, in milliseconds
        /// @throws IllegalArgumentException if `maxAdaptOffsetMs` is out of range
        public Parameters withMaxAdaptOffsetMs(double maxAdaptOffsetMs) {
            return new Parameters(kUp, kDown, initialThresholdMs, minThresholdMs, maxThresholdMs, maxAdaptOffsetMs,
                    overuseTime);
        }

        /// {@return a copy with another over-use time}
        ///
        /// @param overuseTime the over-use time, zero or positive
        /// @throws IllegalArgumentException if `overuseTime` is out of range
        public Parameters withOveruseTime(Duration overuseTime) {
            return new Parameters(kUp, kDown, initialThresholdMs, minThresholdMs, maxThresholdMs, maxAdaptOffsetMs,
                    overuseTime);
        }
    }
}
