package com.github.auties00.parley.harness.trace;

import java.util.List;

/// What a trace runs: the Parley components a scenario's steps drive, and the rules their result must keep.
///
/// A subject is a description without state; each run of a scenario gets a [Run] of its own from
/// [#start(TraceContext)], built on the context's runtime, links and network. The runner then applies the scenario's
/// steps, each an operation of [#operations()] with its argument and followed by a move of the clock, calls
/// [Run#check()], and closes the run. A rule that does not hold is a [TraceViolation] naming its check; any other
/// exception or error out of a run is a failure too, named after its class.
///
/// Every rule takes its definition of right from outside Parley: an RFC, a W3C algorithm, a documented contract, or
/// an independent model. A subject never compares Parley with its own constants or its own decoding.
///
/// {@snippet lang = java :
/// final class EchoSubject implements TraceSubject {
///     public String name() { return "echo"; }
///     public List<String> operations() { return List.of("send", "wait"); }
///     public Run start(TraceContext context) throws Exception {
///         var pair = context.pair();
///         // ... build the components on pair.a(), pair.b() and context.runtime() ...
///         return new Run() {
///             public void apply(int operation, int argument) throws Exception { ... }
///             public void check() { TraceViolation.require(..., "echo.once", () -> "..."); }
///             public void close() { ... }
///         };
///     }
/// }
/// }
public interface TraceSubject {
    /// {@return the subject's name: the first line of its trace files and the directory of its saved traces}
    String name();

    /// {@return the names of the operations a step can run, by code; a trace file names them}
    List<String> operations();

    /// {@return the operations that leave the path alone, which the calm scenarios of a campaign draw their steps
    /// from: no outage, block or anything else that takes a datagram's way away; none by default, and a subject that
    /// names none has no calm share in its campaign ([TraceCampaign]): every one of its scenarios may be impaired}
    default List<String> calmOperations() {
        return List.of();
    }

    /// Builds the components of one run on a trace.
    ///
    /// @param context the trace
    /// @return the run
    /// @throws Exception if the components cannot be built; a failure of the run
    Run start(TraceContext context) throws Exception;

    /// {@return a random scenario of this subject for a campaign ([TraceCampaign]): by default
    /// [Scenario#random(java.util.Random, TraceSubject, int, boolean)], whose steps are uniform over the operations
    /// (the calm ones, for a calm scenario) and their arguments}
    ///
    /// A subject whose rules are about situations that uniform steps reach rarely (a whole exchange, then a change,
    /// then another exchange) overrides it to draw such sequences more often; the result must still be drawn from
    /// `random` alone, so that a seed names one scenario, and a calm one must impair neither direction and hold only
    /// steps of [#calmOperations()].
    ///
    /// @param random   the source, the only one the scenario may draw from
    /// @param maxSteps the most steps
    /// @param calm     whether the scenario is calm
    default Scenario randomScenario(java.util.Random random, int maxSteps, boolean calm) {
        return Scenario.random(random, this, maxSteps, calm);
    }

    /// One run of a subject.
    interface Run extends AutoCloseable {
        /// Runs one operation.
        ///
        /// @param operation the operation, an index into [TraceSubject#operations()]
        /// @param argument  its argument, `0..255`, which the subject reads as it sees fit
        /// @throws Exception a failure of the run
        void apply(int operation, int argument) throws Exception;

        /// Checks the rules of the run once every step ran.
        ///
        /// @throws Exception a failure of the run, a [TraceViolation] for a broken rule
        void check() throws Exception;

        /// Closes the components; the runner calls it whatever happened.
        @Override
        void close();
    }
}
