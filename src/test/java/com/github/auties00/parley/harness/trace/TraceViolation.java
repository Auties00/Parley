package com.github.auties00.parley.harness.trace;

/// A rule a trace broke: the failure a [TraceSubject] reports, named by the check it belongs to, so that shrinking
/// keeps the same failure and a saved trace says which rule it breaks.
public final class TraceViolation extends AssertionError {
    /// The check, such as `ice.close-quiet`; stable, since saved traces and known-failure rows name it.
    private final String check;

    /// Creates a violation.
    ///
    /// @param check   the check, such as `ice.close-quiet`
    /// @param message what does not hold, and the rule and its source (an RFC section, a W3C step, a documented
    ///                contract)
    public TraceViolation(String check, String message) {
        super(check + ": " + message);
        this.check = check;
    }

    /// {@return the check}
    public String check() {
        return check;
    }

    /// Fails with a violation of `check` unless `condition` holds.
    ///
    /// @param condition the rule
    /// @param check     the check
    /// @param message   what does not hold
    /// @throws TraceViolation if `condition` is false
    public static void require(boolean condition, String check, java.util.function.Supplier<String> message) {
        if (!condition) {
            throw new TraceViolation(check, message.get());
        }
    }
}
