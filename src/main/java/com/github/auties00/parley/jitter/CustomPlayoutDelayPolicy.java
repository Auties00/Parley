package com.github.auties00.parley.jitter;

/// A [PlayoutDelayPolicy] the application implements: a delay estimate other than the buffer's own, such as one
/// learned from a model, one tuned for a satellite or cellular path, a fixed delay for a deployment that knows its
/// network, or a research algorithm under test.
///
/// The buffer calls the policy for every packet it inserts and every frame it plays, so an implementation is on the
/// hot path: it allocates nothing per call and keeps its state in primitive fields or preallocated arrays.
///
/// @implSpec An implementation keeps the contract of [PlayoutDelayPolicy]: it serves one buffer, returns quickly,
/// never blocks, never calls back into the buffer, and reports its decisions only through the return value of
/// [PlayoutDelayPolicy#decide(long, long, long)], never by throwing. An exception thrown from a call propagates out of
/// the buffer method that made it ([AudioPlayoutBuffer#insert(com.github.auties00.parley.rtp.RtpPacket, long)],
/// [AudioPlayoutBuffer#next()], [AudioPlayoutBuffer#poll()] and the statistics); the packet it was called for is then
/// not kept, or the outcome not handed out, and the buffer stays usable.
public non-sealed interface CustomPlayoutDelayPolicy extends PlayoutDelayPolicy {
}
