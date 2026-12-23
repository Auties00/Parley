package com.github.auties00.parley.ice;

import java.util.List;
import java.util.Optional;

/// Decides which valid candidate pair a controlling [IceAgent] nominates and moves to: the choice an edge-selection
/// service, a pool of servers that answers from several sites, a cost or metered-link rule, or a simulation makes
/// instead of the agent's pair priorities.
///
/// The agent keeps everything that is not a choice: it forms, orders and checks the pairs, keeps consent and falls back
/// when a pair stops answering. It asks the policy two questions, both only while it is controlling:
///
/// - [#mayNominate(IceCandidatePair, IceCandidatePairStatistics)]: whether a pair may carry `USE-CANDIDATE` now. A
///   refused pair is still checked and stays valid, so the policy can let it in later; under
///   [Nomination#AGGRESSIVE] it is asked for every check, under [Nomination#REGULAR] for the pair the agent is about to
///   nominate.
/// - [#preferred(List)]: which valid pair the agent should use. Before a pair is nominated the agent sends on the
///   preferred pair and nominates it without waiting for a pair of higher priority; once one is nominated, a preferred
///   pair other than the selected one is nominated in its place, as [IceAgent#renominate(IceCandidatePair)] does. An
///   empty answer leaves the choice to the agent: the valid pair of highest priority, nominated once the best pair it
///   can expect has succeeded.
///
/// [#standard()], the default, allows every nomination and prefers nothing, which is the agent's behaviour without a
/// policy. An application implements [CustomPairSelectionPolicy] for another.
///
/// {@snippet lang = java :
/// // Prefers the valid pair with the lowest round-trip time, moving only for a gain of 20 ms or more
/// final class LowestRoundTripTime implements CustomPairSelectionPolicy {
///     public boolean mayNominate(IceCandidatePair pair, IceCandidatePairStatistics statistics) {
///         return statistics.currentRoundTripTime().isPresent();
///     }
///
///     public Optional<IceCandidatePair> preferred(List<IceCandidatePairStatistics> validPairs) {
///         IceCandidatePairStatistics best = null;
///         IceCandidatePairStatistics current = null;
///         for (var pair : validPairs) {
///             if (pair.selected()) {
///                 current = pair;
///             }
///             if (pair.currentRoundTripTime().isPresent() && (best == null
///                     || pair.currentRoundTripTime().get().compareTo(best.currentRoundTripTime().get()) < 0)) {
///                 best = pair;
///             }
///         }
///         if (best == null || current != null && current.currentRoundTripTime().isPresent()
///                 && current.currentRoundTripTime().get().minus(best.currentRoundTripTime().get()).toMillis() < 20) {
///             return Optional.empty();
///         }
///         return Optional.of(best.pair());
///     }
/// }
///
/// IceAgent agent = IceAgent.builder().pairSelectionPolicy(new LowestRoundTripTime()).build();
/// }
///
/// # When it is asked
///
/// The policy is consulted at the rate of connectivity and consent checks, never per datagram: when a check of a pair
/// succeeds, when a consent check is answered, when the agent evaluates its nomination, and for each check it sends
/// under aggressive nomination. Nothing it returns is cached, so a policy that changes its mind (new measurements, a
/// changed cost) is followed at the next of those moments. A controlled agent never asks it: the controlling peer
/// chooses the pair.
///
/// A pair the policy moves to is nominated with the same make-before-break rule as
/// [IceAgent#renominate(IceCandidatePair)]: the selected pair keeps carrying data until the nominating check of the
/// new one succeeds. The policy is responsible for not moving back and forth: the agent follows each answer, so a
/// policy that prefers each of two pairs in turn renominates on every check. A hysteresis, as in the example, avoids
/// it.
///
/// # Threading
///
/// The agent calls the policy on its timer thread or on the reading thread of the socket a response arrived on, with
/// its lock held, one call at a time. A call must be quick, must not block and must not call the agent: the
/// statistics it gets are a snapshot taken for the call. A call that throws is logged and answered as [#standard()]
/// would answer it.
///
/// @apiNote Experimental in 0.x.
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html#section-8.1.1 RFC 8445 section 8.1.1: Nominating Pairs
public sealed interface PairSelectionPolicy permits StandardPairSelectionPolicy, CustomPairSelectionPolicy {
    /// {@return the policy of an agent without one: every nomination is allowed and no pair is preferred, so the agent
    /// nominates and selects by pair priority}
    static PairSelectionPolicy standard() {
        return StandardPairSelectionPolicy.INSTANCE;
    }

    /// Decides whether a pair may be nominated now.
    ///
    /// @param pair       the pair the agent would send `USE-CANDIDATE` on
    /// @param statistics a snapshot of the pair's counters: its round-trip times, checks and packets so far
    /// @return `true` to let the pair carry `USE-CANDIDATE`; `false` to keep checking it without nominating it, which
    ///         the agent asks again about later
    boolean mayNominate(IceCandidatePair pair, IceCandidatePairStatistics statistics);

    /// Chooses the valid pair the agent should use.
    ///
    /// @param validPairs the valid pairs the agent could send on, each one's check succeeded and its consent not
    ///                   expired, ordered by pair priority, highest first; never empty when the agent asks
    /// @return one of `validPairs`' pairs, or an empty optional to leave the choice to the agent; a pair not in
    ///         `validPairs`, or one [#mayNominate(IceCandidatePair, IceCandidatePairStatistics)] refuses, is ignored
    Optional<IceCandidatePair> preferred(List<IceCandidatePairStatistics> validPairs);
}
