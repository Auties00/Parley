package com.github.auties00.parley.cc;

import java.time.Duration;
import java.util.Objects;
import java.util.OptionalLong;

/// Detects application-limited regions: periods in which the sender sends clearly less than the target rate because
/// the application has nothing more to send, so feedback says nothing about the link above the sent rate.
///
/// A budget accrues at [Parameters#bandwidthUsageRatio()] of the target rate over a [Parameters#window()] window and
/// every sent byte spends from it. The region starts when more than [Parameters#startBudgetRatio()] of the window's
/// budget is unspent and ends when less than [Parameters#stopBudgetRatio()] is.
///
/// A [Pacer] runs one for [CongestionController#gcc(CongestionConfig)], whose periodic probes wait for an
/// application-limited region; a custom controller that probes the same way runs its own from the sizes and times of
/// the packets it is told were sent.
///
/// # Threading
///
/// An instance is not safe for use by several threads at once: the estimator that owns it serializes its calls.
public final class AlrDetector {
    private final double bandwidthUsageRatio;
    private final double startBudgetRatio;
    private final double stopBudgetRatio;
    private final long windowNanos;
    private long targetBitrateBps;
    private double bytesRemaining;
    private long lastNanos;
    private boolean started;
    private long alrStartNanos;
    private boolean inAlr;

    /// Creates a detector for a target rate, with the settings of [Parameters#DEFAULT].
    ///
    /// @param targetBitrateBps the initial target rate, in bits per second, non-negative
    /// @throws IllegalArgumentException if `targetBitrateBps` is negative
    public AlrDetector(long targetBitrateBps) {
        this(targetBitrateBps, Parameters.DEFAULT);
    }

    /// Creates a detector for a target rate, with the given settings.
    ///
    /// @param targetBitrateBps the initial target rate, in bits per second, non-negative
    /// @param parameters       the budget and the thresholds
    /// @throws IllegalArgumentException if `targetBitrateBps` is negative
    public AlrDetector(long targetBitrateBps, Parameters parameters) {
        Objects.requireNonNull(parameters, "parameters");
        checkTarget(targetBitrateBps);
        this.bandwidthUsageRatio = parameters.bandwidthUsageRatio();
        this.startBudgetRatio = parameters.startBudgetRatio();
        this.stopBudgetRatio = parameters.stopBudgetRatio();
        this.windowNanos = parameters.window().toNanos();
        this.targetBitrateBps = targetBitrateBps;
    }

    /// Changes the target rate.
    ///
    /// @param targetBitrateBps the new target rate, in bits per second, non-negative
    /// @throws IllegalArgumentException if `targetBitrateBps` is negative
    public void setTargetBitrate(long targetBitrateBps) {
        checkTarget(targetBitrateBps);
        this.targetBitrateBps = targetBitrateBps;
    }

    /// Records `bytes` sent at `nowNanos`; zero bytes only advances time.
    ///
    /// @param bytes    the bytes sent
    /// @param nowNanos the current time; a time before the previous one counts as no time passed
    public void onBytesSent(long bytes, long nowNanos) {
        if (!started) {
            started = true;
            lastNanos = nowNanos;
        }
        var maxBytes = maxBytes();
        var elapsed = Math.max(0, nowNanos - lastNanos);
        lastNanos = nowNanos;
        bytesRemaining = Math.min(bytesRemaining + bandwidthUsageRatio * targetBitrateBps * elapsed / 8e9, maxBytes);
        bytesRemaining = Math.max(bytesRemaining - bytes, -maxBytes);
        var ratio = maxBytes <= 0 ? 0 : bytesRemaining / maxBytes;
        if (!inAlr && ratio > startBudgetRatio) {
            inAlr = true;
            alrStartNanos = nowNanos;
        } else if (inAlr && ratio < stopBudgetRatio) {
            inAlr = false;
        }
    }

    /// {@return whether the sender is in an application-limited region, which only sent bytes or a new target rate
    /// end}
    public boolean inAlr() {
        return inAlr;
    }

    /// {@return when the current application-limited region started, empty outside one}
    public OptionalLong alrStartNanos() {
        return inAlr ? OptionalLong.of(alrStartNanos) : OptionalLong.empty();
    }

    private static void checkTarget(long targetBitrateBps) {
        if (targetBitrateBps < 0) {
            throw new IllegalArgumentException("targetBitrateBps must not be negative: " + targetBitrateBps);
        }
    }

    private double maxBytes() {
        return bandwidthUsageRatio * targetBitrateBps * windowNanos / 8e9;
    }

    /// The budget and the thresholds of the detector, which a custom controller may tune: an application that
    /// sends in bursts, such as a game or screen share, widens the window so its pauses do not read as idle.
    ///
    /// The estimators Parley builds in, the controller of [CongestionController#gcc(CongestionConfig)], the
    /// [Pacer] and [RembGenerator], run [#DEFAULT], which [CongestionConfig] does not change; a tuned record takes
    /// effect in a [CustomCongestionController] that runs the block itself.
    ///
    /// @param bandwidthUsageRatio the fraction of the target rate the budget accrues at, above `0` and at most `1`;
    ///                            0.65 by default
    /// @param startBudgetRatio    the unspent budget fraction that starts a region, above `stopBudgetRatio` and at most
    ///                            `1`; 0.80 by default
    /// @param stopBudgetRatio     the unspent budget fraction that ends a region, `0..1`; 0.50 by default
    /// @param window              the budget window, positive, at most one day; 500 ms by default
    public record Parameters(double bandwidthUsageRatio, double startBudgetRatio, double stopBudgetRatio,
                             Duration window) {
        /// The settings GCC uses: 65% of the target over 500 ms, a region from 80% unspent to 50%.
        public static final Parameters DEFAULT = new Parameters(0.65, 0.80, 0.50, Duration.ofMillis(500));

        /// Validates the ranges.
        ///
        /// @throws IllegalArgumentException if a component is out of range
        public Parameters {
            GccParameters.above(bandwidthUsageRatio, 0, 1, "bandwidthUsageRatio");
            GccParameters.within(stopBudgetRatio, 0, 1, "stopBudgetRatio");
            GccParameters.above(startBudgetRatio, stopBudgetRatio, 1, "startBudgetRatio");
            GccParameters.positive(window, "window");
        }

        /// {@return a copy with another accrual fraction}
        ///
        /// @param bandwidthUsageRatio the accrual fraction, above `0` and at most `1`
        /// @throws IllegalArgumentException if `bandwidthUsageRatio` is out of range
        public Parameters withBandwidthUsageRatio(double bandwidthUsageRatio) {
            return new Parameters(bandwidthUsageRatio, startBudgetRatio, stopBudgetRatio, window);
        }

        /// {@return a copy with another start fraction}
        ///
        /// @param startBudgetRatio the fraction that starts a region, above `stopBudgetRatio` and at most `1`
        /// @throws IllegalArgumentException if `startBudgetRatio` is out of range
        public Parameters withStartBudgetRatio(double startBudgetRatio) {
            return new Parameters(bandwidthUsageRatio, startBudgetRatio, stopBudgetRatio, window);
        }

        /// {@return a copy with another stop fraction}
        ///
        /// @param stopBudgetRatio the fraction that ends a region, `0..1`
        /// @throws IllegalArgumentException if `stopBudgetRatio` is out of range
        public Parameters withStopBudgetRatio(double stopBudgetRatio) {
            return new Parameters(bandwidthUsageRatio, startBudgetRatio, stopBudgetRatio, window);
        }

        /// {@return a copy with another budget window}
        ///
        /// @param window the budget window, positive
        /// @throws IllegalArgumentException if `window` is out of range
        public Parameters withWindow(Duration window) {
            return new Parameters(bandwidthUsageRatio, startBudgetRatio, stopBudgetRatio, window);
        }
    }
}
