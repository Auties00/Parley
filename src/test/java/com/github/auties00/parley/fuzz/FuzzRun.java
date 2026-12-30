package com.github.auties00.parley.fuzz;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

/// What one input did to one fuzz target: the steps it ran, the steps that accepted it, the outputs it produced and
/// the rejections, each with its reason.
///
/// A step hands the input to one Parley entry point and names the checked exception the entry point documents for
/// bad input (its family). The step's outcome is one of three:
///
/// - it returns: the input is accepted by that step;
/// - it throws an exception of its family whose cause chain holds no internal failure ([Fuzz#check]): the input is
///   rejected, and the target goes on or stops as it sees fit;
/// - it throws anything else (an unchecked exception, an [Error], a checked exception of another family, a
///   rejection that hides an internal failure): the exception escapes the target, and is a finding.
///
/// A target states the facts an output must hold through [#require(boolean, Supplier)], whose failure is a finding
/// too. An output is named by its kind (the parser or message that produced it), so a replay can require that a seed
/// named `valid-<Kind>` gave an output of that kind.
public final class FuzzRun {
    /// A step: a call of a Parley entry point that may throw.
    @FunctionalInterface
    public interface Step {
        /// Runs the step.
        ///
        /// @throws Exception what the entry point throws
        void run() throws Exception;
    }

    /// A step that returns a value.
    ///
    /// @param <T> the value
    @FunctionalInterface
    public interface ValueStep<T> {
        /// Runs the step.
        ///
        /// @return the value
        /// @throws Exception what the entry point throws
        T get() throws Exception;
    }

    private final String target;
    private final Map<String, Integer> steps = new LinkedHashMap<>();
    private final Map<String, Integer> outputs = new LinkedHashMap<>();
    private final List<String> rejections = new ArrayList<>();
    private final List<String> differences = new ArrayList<>();
    private final Map<String, FuzzDifferences.Row> differenceRows;
    private int accepted;
    private String inapplicable;

    FuzzRun(String target) {
        this(target, FuzzDifferences.rows());
    }

    /// A run that looks the rows of [#documented] up in `differenceRows` instead of `fuzz-differences.tsv`, so the
    /// harness's own tests can judge a documented rejection while the table has no row.
    FuzzRun(String target, Map<String, FuzzDifferences.Row> differenceRows) {
        this.target = target;
        this.differenceRows = differenceRows;
    }

    /// {@return the name of the target, `Class.method`}
    public String target() {
        return target;
    }

    /// Runs a step whose only documented failure for bad input is `family`.
    ///
    /// @param name   the step, for messages
    /// @param family the checked exception the entry point documents for bad input
    /// @param step   the step
    /// @return whether the step accepted the input
    /// @throws Exception what escapes the step and is a finding: anything but a clean rejection of `family`
    public boolean step(String name, Class<? extends Exception> family, Step step) throws Exception {
        return value(name, family, () -> {
            step.run();
            return Boolean.TRUE;
        }).isPresent();
    }

    /// Runs a step that returns a value, whose only documented failure for bad input is `family`.
    ///
    /// @param name   the step, for messages
    /// @param family the checked exception the entry point documents for bad input
    /// @param step   the step
    /// @param <T>    the value
    /// @return the value, or empty when the step rejected the input (or returned `null`)
    /// @throws Exception what escapes the step and is a finding: anything but a clean rejection of `family`
    public <T> Optional<T> value(String name, Class<? extends Exception> family, ValueStep<T> step) throws Exception {
        steps.merge(name, 1, Integer::sum);
        try {
            var value = step.get();
            accepted++;
            return Optional.ofNullable(value);
        } catch (Exception exception) {
            if (!(exception instanceof InterruptedException) && family.isInstance(exception)) {
                Fuzz.check(target + ": " + name, exception);
                rejections.add(name + ": " + exception);
                return Optional.empty();
            }
            throw exception;
        }
    }

    /// Runs a step whose entry point documents an unchecked exception for bad input, which is accepted as a
    /// rejection only through a row of `fuzz-differences.tsv` ([FuzzDifferences]), and only when neither the
    /// exception nor any of its causes is an internal failure ([Fuzz#checkCaught]).
    ///
    /// @param name       the step, for messages
    /// @param difference the id of the row that names the documented exception
    /// @param documented the unchecked exception the entry point documents for bad input
    /// @param step       the step
    /// @param <T>        the value
    /// @return the value, or empty when the step rejected the input
    /// @throws Exception what escapes the step and is a finding
    public <T> Optional<T> documented(String name, String difference, Class<? extends RuntimeException> documented,
                                      ValueStep<T> step) throws Exception {
        FuzzDifferences.require(differenceRows, difference);
        steps.merge(name, 1, Integer::sum);
        try {
            var value = step.get();
            accepted++;
            return Optional.ofNullable(value);
        } catch (RuntimeException exception) {
            if (exception.getClass() != documented && !documentedSubclass(exception, documented)) {
                throw exception;
            }
            // the documented exception itself is vetted too, not only its causes: an IllegalArgumentException a JDK
            // method throws on arguments of Parley's making is the same class as the documented one
            Fuzz.check(target + ": " + name, exception);
            Fuzz.checkCaught(target + ": " + name, exception);
            rejections.add(name + ": " + exception);
            if (!differences.contains(difference)) {
                differences.add(difference);
            }
            return Optional.empty();
        }
    }

    /// {@return whether `exception` is a subclass of `documented` the JDK throws for malformed text}
    private static boolean documentedSubclass(RuntimeException exception, Class<? extends RuntimeException> documented) {
        // Integer.parseInt and its kin report a malformed number as a NumberFormatException, an IllegalArgumentException
        return documented == IllegalArgumentException.class && exception instanceof NumberFormatException;
    }

    /// Records that a parser reporting bad input by its result (`false`, an empty optional, a dropped frame) rejected
    /// the input.
    ///
    /// @param reason the step and what the parser said
    public void reject(String reason) {
        rejections.add(reason);
    }

    /// Records that a parser reporting bad input by its result accepted the input.
    public void accept() {
        accepted++;
    }

    /// Records an output of a kind: what an accepted input produced.
    ///
    /// @param kind the parser or message that produced it, as a `valid-<Kind>` seed names it
    public void output(String kind) {
        outputs.merge(kind, 1, Integer::sum);
    }

    /// Fails the target, as a finding, when a fact an output must hold does not.
    ///
    /// @param condition the fact
    /// @param message   what does not hold, and the rule it breaks
    /// @throws AssertionError if `condition` is false
    public void require(boolean condition, Supplier<String> message) {
        if (!condition) {
            throw new AssertionError(target + ": " + message.get());
        }
    }

    /// Marks the input as one the target does not apply to (it breaks a precondition of the entry point that no
    /// network input can break, such as a line break inside one SDP attribute), so it neither passes nor fails.
    ///
    /// @param reason why the target does not apply
    public void inapplicable(String reason) {
        if (inapplicable == null) {
            inapplicable = reason;
        }
    }

    /// {@return why the target did not apply to the input, or empty when it did}
    public Optional<String> inapplicableReason() {
        return Optional.ofNullable(inapplicable);
    }

    /// {@return whether every step accepted the input and the target applied to it}
    public boolean fullyAccepted() {
        return inapplicable == null && rejections.isEmpty() && accepted > 0;
    }

    /// {@return the steps that accepted the input}
    public int accepted() {
        return accepted;
    }

    /// {@return how many times each step ran}
    public Map<String, Integer> steps() {
        return Map.copyOf(steps);
    }

    /// {@return the outputs by kind}
    public Map<String, Integer> outputs() {
        return Map.copyOf(outputs);
    }

    /// {@return the rejections, each with its step and exception}
    public List<String> rejections() {
        return List.copyOf(rejections);
    }

    /// {@return the rows of `fuzz-differences.tsv` a rejection used}
    public List<String> differences() {
        return List.copyOf(differences);
    }

    @Override
    public String toString() {
        if (inapplicable != null) {
            return target + ": does not apply (" + inapplicable + ")";
        }
        return target + ": " + accepted + " steps accepted, outputs " + outputs + ", rejected " + rejections;
    }
}
