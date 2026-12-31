package com.github.auties00.parley.harness.trace;

import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

/// A rule a trace broke: the failure a [TraceSubject] reports, named by the check it belongs to, so that shrinking
/// keeps the same failure and a saved trace says which rule it breaks.
///
/// A subject that judges several rules in one run reports the first one broken as the check and every one broken as
/// [#broken()], so that shrinking keeps a scenario only while it breaks the same rules: a candidate that keeps the
/// first rule but loses another would hide the second failure behind the first.
public final class TraceViolation extends AssertionError {
    /// The check, such as `ice.close-quiet`; stable, since saved traces and known-failure rows name it.
    private final String check;

    /// Every rule the run broke, the check among them.
    private final Set<String> broken;

    /// Creates a violation of one rule.
    ///
    /// @param check   the check, such as `ice.close-quiet`
    /// @param message what does not hold, and the rule and its source (an RFC section, a W3C step, a documented
    ///                contract)
    public TraceViolation(String check, String message) {
        this(check, message, Set.of(check));
    }

    /// Creates a violation of a run that broke several rules.
    ///
    /// @param check   the first rule broken, such as `ice.close-quiet`
    /// @param message what does not hold of it, with the rule and its source
    /// @param broken  every rule the run broke; the check is added when missing
    public TraceViolation(String check, String message, Set<String> broken) {
        super(check + ": " + message);
        this.check = check;
        var all = new TreeSet<>(broken);
        all.add(check);
        this.broken = Collections.unmodifiableSortedSet(all);
    }

    /// {@return the check}
    public String check() {
        return check;
    }

    /// {@return every rule the run broke, in order of name, the check among them}
    public Set<String> broken() {
        return broken;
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
