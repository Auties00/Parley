package com.github.auties00.parley.cc;

import java.net.URI;
import java.nio.ByteBuffer;

/// A [SendTimeSource] of the application's own: a header extension the estimator reads each packet's departure time
/// from, for senders that write it in another element than `abs-send-time`, such as a wider or finer send time, a
/// capture time, or a timestamp a deployment's senders write with a
/// [com.github.auties00.parley.rtp.session.SendTimeStamper].
///
/// An RTP session whose arrival observer is a [RembGenerator#arrivalObserver()] of such a source finds the element
/// of [#extensionUri()] through the session's header extension map and hands its data to
/// [#sendTime(ByteBuffer, int, int)], which returns the departure time as a counter of [#bits()] bits that wraps,
/// ticking [#ticksPerSecond()] times a second. The estimator unwraps it, on one clock shared by every SSRC or, when
/// [#clockPerSource()] says so, on a clock per SSRC, as it does the RTP timestamp. A packet without the element, or
/// whose element the source rejects, is not counted.
///
/// {@snippet lang = java :
/// // A 32-bit send time in microseconds, written by the senders as the packet leaves
/// final class SendMicros implements CustomSendTimeSource {
///     public URI extensionUri() {
///         return URI.create("urn:example:send-micros");
///     }
///
///     public int bits() {
///         return 32;
///     }
///
///     public long ticksPerSecond() {
///         return 1_000_000;
///     }
///
///     public long sendTime(ByteBuffer packet, int offset, int length) {
///         return length == 4 ? packet.getInt(offset) & 0xFFFF_FFFFL : ABSENT;
///     }
/// }
///
/// RembGenerator estimator = RembGenerator.create(localSsrc, clock, sink, new SendMicros(), estimates, true);
/// }
///
/// # Threading
///
/// [#sendTime(ByteBuffer, int, int)] is called for every packet that carries the element, on the transport's reader
/// thread, before the packet is routed and without a lock of the session's or the estimator's held. It must not
/// block. [#extensionUri()], [#bits()], [#ticksPerSecond()] and [#clockPerSource()] are each read once, when the
/// estimator is created; a session built later takes the URI the estimator read, not the source's.
///
/// @apiNote Experimental in 0.x.
/// @implSpec [#sendTime(ByteBuffer, int, int)] reads only the `length` bytes from `offset`, with absolute gets in
/// network byte order, never moves the buffer's position or limit, keeps no reference to it, and allocates nothing.
public non-sealed interface CustomSendTimeSource extends SendTimeSource {
    /// The departure time of a packet whose element does not hold one.
    long ABSENT = -1;

    /// {@return the URI of the header extension that carries the departure time}
    URI extensionUri();

    /// {@return the width of the departure time counter, in bits, `1..62`}
    int bits();

    /// {@return how many times a second the departure time counter ticks, positive}
    long ticksPerSecond();

    /// {@return the departure time the element holds, its low [#bits()] bits read, or [#ABSENT] when it holds none}
    ///
    /// @param packet the buffer the packet was received in, read-only; valid only during the call
    /// @param offset the absolute index of the element's data
    /// @param length the length of the element's data
    long sendTime(ByteBuffer packet, int offset, int length);

    /// {@return whether each SSRC has a departure clock of its own, with its own offset, as a capture time on the
    /// media clock does, rather than one clock the sender's whole session shares}
    ///
    /// @implSpec The default implementation returns `false`.
    default boolean clockPerSource() {
        return false;
    }
}
