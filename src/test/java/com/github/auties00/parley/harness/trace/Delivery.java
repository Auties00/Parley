package com.github.auties00.parley.harness.trace;

/// How a trace's links hand a datagram to its receiver once its delay has passed.
public enum Delivery {
    /// Every delivery is a task of the trace's scheduler, run on the thread that moves the clock, one at a time and
    /// in due order; a datagram on a [TraceNetwork] is also read by its endpoint's reader before the next task runs.
    /// The plainest mode, which replays exactly, and the one shrinking moves toward.
    SCHEDULED,

    /// A datagram without delay reaches its receiver on the sending thread, inside the send call, as a datagram
    /// pair standing in for a DTLS association's application data does: a layer that holds a lock while it sends then
    /// enters its peer's receive path under it, which is how two layers that each lock while calling the other hang.
    /// A delayed datagram is a task of the scheduler, as with [#SCHEDULED].
    INLINE,

    /// Each direction delivers on a thread of its own, in due order, so the receiver runs beside the scheduler's
    /// thread and the sender, as on a real network. Traces in this mode replay their decisions but not the order in
    /// which the threads interleave.
    THREADED
}
