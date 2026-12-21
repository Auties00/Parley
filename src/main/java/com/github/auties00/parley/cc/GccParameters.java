package com.github.auties00.parley.cc;

import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.Objects;

/// The range checks of the parameter records of the GCC building blocks.
final class GccParameters {
    private GccParameters() {
    }

    /// Checks a duration is positive and at most one day.
    static void positive(Duration value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isNegative() || value.isZero()) {
            throw new IllegalArgumentException(name + " must be positive: " + value);
        }
        Timeouts.checkSetting(value, name);
    }

    /// Checks a duration is zero or positive and at most one day.
    static void notNegative(Duration value, String name) {
        Objects.requireNonNull(value, name);
        if (value.isNegative()) {
            throw new IllegalArgumentException(name + " cannot be negative: " + value);
        }
        Timeouts.checkSetting(value, name);
    }

    /// Checks a number is finite and within `min..max`.
    static void within(double value, double min, double max, String name) {
        if (!(value >= min && value <= max)) {
            throw new IllegalArgumentException(name + " must be in " + min + ".." + max + ": " + value);
        }
    }

    /// Checks a number is finite and above `min`, and at most `max`.
    static void above(double value, double min, double max, String name) {
        if (!(value > min && value <= max)) {
            throw new IllegalArgumentException(name + " must be above " + min + " and at most " + max + ": "
                    + value);
        }
    }
}
