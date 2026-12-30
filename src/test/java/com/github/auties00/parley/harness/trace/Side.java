package com.github.auties00.parley.harness.trace;

/// One of the two sides of a trace's network: the forward direction carries datagrams from [#A] to [#B], the backward
/// direction from [#B] to [#A].
public enum Side {
    /// The first side, whose sends travel the forward direction.
    A,

    /// The second side, whose sends travel the backward direction.
    B;

    /// {@return the other side}
    public Side other() {
        return this == A ? B : A;
    }
}
