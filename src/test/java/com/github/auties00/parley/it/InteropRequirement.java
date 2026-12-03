package com.github.auties00.parley.it;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Assumptions;

import java.util.Locale;
import java.util.Optional;

/// Decides whether an interop scenario whose environment is missing (no browser configured, a codec the browser does
/// not advertise, no address for the TURN server) skips itself or fails.
///
/// A developer run skips: the scenarios need a browser most machines do not have. A run with the system property
/// `parley.interop.required` or the environment variable `PARLEY_INTEROP_REQUIRED` set to `true`, which the gating
/// CI jobs make, fails instead, so a browser the job did not configure, or one that stopped advertising a codec,
/// fails the job rather than turning every scenario into a skip.
final class InteropRequirement {
    private InteropRequirement() {
    }

    /// {@return whether this run requires every interop scenario to run}
    static boolean required() {
        return Optional.ofNullable(System.getProperty("parley.interop.required"))
                .or(() -> Optional.ofNullable(System.getenv("PARLEY_INTEROP_REQUIRED")))
                .map(value -> value.strip().toLowerCase(Locale.ROOT))
                .filter("true"::equals)
                .isPresent();
    }

    /// Skips the scenario unless `condition` holds, or fails it when this run [requires][#required()] it to run.
    static void require(boolean condition, String message) {
        require(required(), condition, message);
    }

    /// Skips the scenario unless `condition` holds, or fails it when this run [requires][#required()] it to run and
    /// `expected` says the browser under test must meet it: a feature one browser lacks by design skips there even in
    /// a required run.
    static void requireWhere(boolean expected, boolean condition, String message) {
        require(required() && expected, condition, message);
    }

    /// Skips the scenario unless `condition` holds, or fails it when `required`.
    static void require(boolean required, boolean condition, String message) {
        if (required) {
            Assertions.assertTrue(condition, message + " (parley.interop.required is set, so this fails)");
        } else {
            Assumptions.assumeTrue(condition, message);
        }
    }
}
