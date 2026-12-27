package com.github.auties00.parley.harness.literals;

/// Drives a documented cap: offers `units` units to a fresh instance and reports what it did with them.
///
/// Each call must start from a fresh instance, so the four counts a cap is driven to (cap - 1, cap, cap + 1 and ten
/// times the cap) do not see each other's state.
@FunctionalInterface
public interface CapProbe {
    /// {@return what a fresh instance did with `units` units}
    ///
    /// @param units the number of units offered, at least 1
    /// @throws Exception when the probe cannot run
    Outcome drive(int units) throws Exception;

    /// What a capped instance did with the units offered to it, counted by the probe from what the API reports.
    ///
    /// @param accepted the units taken (a channel opened, an event queued, a section kept)
    /// @param refused  the units turned away or dropped (a refusal, an eviction, a drop counter)
    /// @param retained the units the instance still holds once the last one was offered
    public record Outcome(long accepted, long refused, long retained) {
    }
}
