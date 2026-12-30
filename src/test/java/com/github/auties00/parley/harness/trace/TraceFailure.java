package com.github.auties00.parley.harness.trace;

/// How a run failed.
///
/// The check names the failure for shrinking and for known-failure rows: the check of a [TraceViolation];
/// `watchdog.hang` for a run past its budget and `watchdog.deadlock` for one whose threads deadlocked, as the hang
/// watchdog names them; `trace.receiver-threw` for a receiver that threw; otherwise `exception:` and the class of what
/// the run threw.
///
/// @param check   the check
/// @param message what happened
/// @param cause   what the run threw, or `null` for a hang
public record TraceFailure(String check, String message, Throwable cause) {
    /// {@return the failure a run's throwable stands for}
    static TraceFailure of(Throwable thrown) {
        if (thrown instanceof TraceViolation violation) {
            return new TraceFailure(violation.check(), violation.getMessage(), violation);
        }
        return new TraceFailure("exception:" + thrown.getClass().getName(), String.valueOf(thrown), thrown);
    }

    @Override
    public String toString() {
        return check + " (" + message + ")";
    }
}
