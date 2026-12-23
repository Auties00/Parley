package com.github.auties00.parley.ice;

/// A [PairSelectionPolicy] the application implements: an edge or relay election from latency reports, the
/// lowest-round-trip server of a pool, a cost rule that keeps a metered link for when nothing else answers, a sticky
/// choice that only moves on failure, or a scripted choice in a simulation.
///
/// The agent consults the policy at check rate, never per datagram, so an implementation may allocate, but each call
/// holds the agent's lock and delays its checks while it runs.
///
/// @implSpec An implementation keeps the contract of [PairSelectionPolicy]: it returns quickly, never blocks, never
/// calls the agent it serves, and reports its decisions through its return values. An exception thrown from a call is
/// logged and the call is answered as [PairSelectionPolicy#standard()] answers it: the nomination is allowed, and no
/// pair is preferred. A policy instance may serve several agents, which call it from their own threads, so a policy
/// that keeps state across calls synchronizes it.
///
/// @apiNote Experimental in 0.x.
public non-sealed interface CustomPairSelectionPolicy extends PairSelectionPolicy {
}
