package com.github.auties00.parley.cc;

import java.util.Objects;

/// The delay-gradient filter of GCC: accumulates the inter-group delay variation, smooths it exponentially, and
/// estimates its slope over the last [Parameters#windowSize()] samples by least-squares linear regression. The slope,
/// scaled by the number of samples and [Parameters#thresholdGain()], feeds the estimator's own [OveruseDetector],
/// whose state each sample returns.
///
/// An estimator that filters the delay variation its own way (a Kalman filter, a learned model) drives an
/// [OveruseDetector] directly instead.
///
/// # Threading
///
/// An instance is not safe for use by several threads at once: the estimator that owns it serializes its calls. A
/// sample costs no allocation.
///
/// @implNote This implementation uses the trendline (linear regression) filter that replaced the Kalman filter of
/// draft-ietf-rmcat-gcc-02 section 5.3 in the deployed algorithm; it reacts to the same gradient with less tuning.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
public final class TrendlineEstimator {
    /// The sample count after which the slope is no longer scaled up further.
    private static final int MAX_DELTAS = 60;

    private final double[] times;
    private final double[] delays;
    private final OveruseDetector detector;
    private final double smoothing;
    private final double thresholdGain;
    private int count;
    private int next;
    private long firstArrivalNanos;
    private double accumulatedDelayMs;
    private double smoothedDelayMs;
    private int numDeltas;
    private double trend;
    private double modifiedTrend;

    /// Creates an empty estimator with the settings of [Parameters#DEFAULT], its detector at its initial threshold.
    public TrendlineEstimator() {
        this(Parameters.DEFAULT);
    }

    /// Creates an empty estimator with the given settings, its detector at its initial threshold.
    ///
    /// @param parameters the settings
    public TrendlineEstimator(Parameters parameters) {
        Objects.requireNonNull(parameters, "parameters");
        this.times = new double[parameters.windowSize()];
        this.delays = new double[parameters.windowSize()];
        this.smoothing = parameters.smoothing();
        this.thresholdGain = parameters.thresholdGain();
        this.detector = new OveruseDetector(parameters.detector());
        this.firstArrivalNanos = Long.MIN_VALUE;
    }

    /// Feeds the deltas of the two groups the last packet `interArrival` took compared, as
    /// [#update(long, long, long)] does; call it after [InterArrival#onPacket(long, long, int)] returned `true`.
    ///
    /// @param interArrival the grouping whose last comparison is the sample
    /// @return the detector state after the sample
    public BandwidthUsage update(InterArrival interArrival) {
        return update(interArrival.sendDeltaNanos(), interArrival.arrivalDeltaNanos(),
                interArrival.groupArrivalNanos());
    }

    /// Feeds one pair of group deltas.
    ///
    /// @param sendDeltaNanos    the departure spacing of the two groups
    /// @param arrivalDeltaNanos the arrival spacing of the two groups
    /// @param arrivalNanos      the arrival time of the newer group, on the clock of the arrival times
    /// @return the detector state after the sample
    public BandwidthUsage update(long sendDeltaNanos, long arrivalDeltaNanos, long arrivalNanos) {
        if (firstArrivalNanos == Long.MIN_VALUE) {
            firstArrivalNanos = arrivalNanos;
        }
        var deltaMs = (arrivalDeltaNanos - sendDeltaNanos) / 1e6;
        numDeltas = Math.min(numDeltas + 1, 1000);
        accumulatedDelayMs += deltaMs;
        smoothedDelayMs = smoothing * smoothedDelayMs + (1 - smoothing) * accumulatedDelayMs;
        times[next] = (arrivalNanos - firstArrivalNanos) / 1e6;
        delays[next] = smoothedDelayMs;
        next = (next + 1) % times.length;
        if (count < times.length) {
            count++;
        }
        if (count == times.length) {
            var slope = slope();
            if (!Double.isNaN(slope)) {
                trend = slope;
            }
        }
        modifiedTrend = Math.min(numDeltas, MAX_DELTAS) * trend * thresholdGain;
        return detector.detect(modifiedTrend, trend, sendDeltaNanos / 1e6, arrivalNanos);
    }

    /// {@return the detector state after the last sample, [BandwidthUsage#NORMAL] before any}
    public BandwidthUsage state() {
        return detector.state();
    }

    /// {@return the last estimated slope of the smoothed delay, in milliseconds per millisecond; `0` until the window
    /// filled}
    public double trend() {
        return trend;
    }

    /// {@return the last slope scaled by the sample count and [Parameters#thresholdGain()], the value compared with
    /// the detector's threshold, in milliseconds}
    public double modifiedTrend() {
        return modifiedTrend;
    }

    /// {@return the detector's adaptive threshold, in milliseconds}
    public double thresholdMs() {
        return detector.thresholdMs();
    }

    /// {@return the least-squares slope of the window, or NaN when every sample has the same time}
    private double slope() {
        double sumX = 0;
        double sumY = 0;
        for (var index = 0; index < count; index++) {
            sumX += times[index];
            sumY += delays[index];
        }
        var meanX = sumX / count;
        var meanY = sumY / count;
        double numerator = 0;
        double denominator = 0;
        for (var index = 0; index < count; index++) {
            var dx = times[index] - meanX;
            numerator += dx * (delays[index] - meanY);
            denominator += dx * dx;
        }
        if (denominator == 0) {
            return Double.NaN;
        }
        return numerator / denominator;
    }

    /// The filter settings and the detector of a trendline estimator, which a custom controller may tune: a
    /// longer window or heavier smoothing steadies a jittery path at the cost of a slower reaction, a lower gain
    /// makes the estimate less eager to signal over-use.
    ///
    /// The estimators Parley builds in, the controller of [CongestionController#gcc(CongestionConfig)], the
    /// [Pacer] and [RembGenerator], run [#DEFAULT], which [CongestionConfig] does not change; a tuned record takes
    /// effect in a [CustomCongestionController] that runs the block itself.
    ///
    /// @param windowSize    the number of samples the regression spans, `2..1000`; 20 by default
    /// @param smoothing     the exponential smoothing coefficient of the accumulated delay, `0..0.999`; 0.9 by default
    /// @param thresholdGain the gain applied to the slope before it is compared with the threshold, above `0` and at
    ///                      most `1000`; 4 by default
    /// @param detector      the gains and bounds of the estimator's [OveruseDetector]
    public record Parameters(int windowSize, double smoothing, double thresholdGain,
                             OveruseDetector.Parameters detector) {
        /// The settings GCC uses: 20 samples, 0.9 smoothing, a gain of 4, the default detector.
        public static final Parameters DEFAULT = new Parameters(20, 0.9, 4.0, OveruseDetector.Parameters.DEFAULT);

        /// Validates the ranges.
        ///
        /// @throws IllegalArgumentException if a component is out of range
        public Parameters {
            if (windowSize < 2 || windowSize > 1000) {
                throw new IllegalArgumentException("windowSize must be in 2..1000: " + windowSize);
            }
            GccParameters.within(smoothing, 0, 0.999, "smoothing");
            GccParameters.above(thresholdGain, 0, 1000, "thresholdGain");
            Objects.requireNonNull(detector, "detector");
        }

        /// {@return a copy with another regression window}
        ///
        /// @param windowSize the samples the regression spans, `2..1000`
        /// @throws IllegalArgumentException if `windowSize` is out of range
        public Parameters withWindowSize(int windowSize) {
            return new Parameters(windowSize, smoothing, thresholdGain, detector);
        }

        /// {@return a copy with another smoothing coefficient}
        ///
        /// @param smoothing the smoothing coefficient, `0..0.999`
        /// @throws IllegalArgumentException if `smoothing` is out of range
        public Parameters withSmoothing(double smoothing) {
            return new Parameters(windowSize, smoothing, thresholdGain, detector);
        }

        /// {@return a copy with another slope gain}
        ///
        /// @param thresholdGain the slope gain, above `0` and at most `1000`
        /// @throws IllegalArgumentException if `thresholdGain` is out of range
        public Parameters withThresholdGain(double thresholdGain) {
            return new Parameters(windowSize, smoothing, thresholdGain, detector);
        }

        /// {@return a copy with another detector}
        ///
        /// @param detector the gains and bounds of the detector
        public Parameters withDetector(OveruseDetector.Parameters detector) {
            return new Parameters(windowSize, smoothing, thresholdGain, detector);
        }
    }
}
