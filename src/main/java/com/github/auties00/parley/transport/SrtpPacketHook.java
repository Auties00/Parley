package com.github.auties00.parley.transport;

import java.nio.ByteBuffer;

/// A hook on the datagrams an [SrtpTransport] sends and receives, for data a protocol carries after the SRTP or SRTCP
/// authentication tag: a hop-by-hop integrity tag of a relay, a telemetry or routing trailer, or faults a test injects.
///
/// [#afterProtect(ByteBuffer, int, int, boolean)] sees each packet once it is protected and may append bytes after its
/// tag, within the [#extraTailroom()] it declared; [#beforeUnprotect(ByteBuffer, int, int, boolean)] sees each
/// received datagram before it is unprotected and returns how much of it is the SRTP or SRTCP packet, so bytes after
/// the tag never reach the SRTP layer. The hook is set on [SrtpOptions#packetHook()]; [#NONE], the default, changes
/// nothing.
///
/// {@snippet lang = java :
/// // appends a 4-byte sequence trailer to every packet, and strips it from every received one
/// var hook = new SrtpPacketHook() {
///     private final java.util.concurrent.atomic.AtomicInteger next = new java.util.concurrent.atomic.AtomicInteger();
///     private volatile int lastReceived;
///
///     @Override
///     public int extraTailroom() {
///         return 4;
///     }
///
///     @Override
///     public int afterProtect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
///         buffer.putInt(offset + length, next.getAndIncrement());
///         return length + 4;
///     }
///
///     @Override
///     public int beforeUnprotect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
///         if (length < 4) {
///             return -1;
///         }
///         lastReceived = buffer.getInt(offset + length - 4);
///         return length - 4;
///     }
/// };
/// var srtp = SrtpTransport.keyed(path, keying, SrtpOptions.DEFAULT.withPacketHook(hook));
/// }
///
/// # Buffers
///
/// Both methods get the datagram as a buffer and the absolute index and length of the datagram in it: they read and
/// write with the absolute accessors of [ByteBuffer], never through a slice or the buffer's position and limit, which
/// they leave alone, so a hook allocates nothing per packet. The buffer is valid only during the call and may be
/// heap or direct, in any byte order: a hook that keeps data copies it, and reads multi-byte values in the order its
/// protocol defines rather than the buffer's. [#afterProtect(ByteBuffer, int, int, boolean)] gets a writable buffer
/// whose limit lies [#extraTailroom()] bytes past the packet for the call, so the absolute accessors reach the
/// tailroom; the buffer [#beforeUnprotect(ByteBuffer, int, int, boolean)] gets may be read-only, and a hook never
/// writes to it.
///
/// # Security
///
/// The bytes after the tag are not authenticated by SRTP: a hook that relies on a trailer authenticates it itself,
/// with a key of its own, and a hook that reads one treats it as input from anyone on the path. A received trailer is
/// read before the SRTP packet in front of it is authenticated, so a forged datagram reaches the hook as readily as a
/// genuine one, and a hook that acts on a trailer does so for packets the transport then drops.
///
/// # Threading
///
/// The methods are called on the threads that send and receive packets, several at once, so a hook is thread-safe;
/// they run on the packet path, so they are quick and never block. [#afterProtect(ByteBuffer, int, int, boolean)] of
/// an RTCP packet runs while the transport holds the lock that orders its SRTCP indexes.
///
/// @apiNote Experimental in 0.x.
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
public interface SrtpPacketHook {
    /// The hook that changes nothing: no tailroom, and every datagram received is the SRTP or SRTCP packet.
    SrtpPacketHook NONE = new SrtpPacketHook() {
        @Override
        public String toString() {
            return "SrtpPacketHook.NONE";
        }
    };

    /// {@return the most bytes [#afterProtect(ByteBuffer, int, int, boolean)] appends to a packet, from `0` to
    /// [#MAX_EXTRA_TAILROOM]}
    ///
    /// The transport reads it once, when it is created, and adds it to its
    /// [protection overhead][SrtpTransport#protectionOverhead()], so the RTP session above leaves that much room after
    /// every packet it sends.
    ///
    /// @implSpec The default returns `0`. An implementation returns the same value every time.
    default int extraTailroom() {
        return 0;
    }

    /// The largest [#extraTailroom()], so the tailroom of a datagram stays far below the largest one a path carries.
    int MAX_EXTRA_TAILROOM = 1024;

    /// Sees a packet once it is protected and before it is sent, and may append bytes after its authentication tag.
    ///
    /// The protected packet is `length` bytes at index `offset` of `buffer`, and the bytes from `offset + length` up to
    /// [#extraTailroom()] more are free. The method writes what it appends there, and may change nothing before it:
    /// the packet's index is already spent, so a changed packet would only be refused by the peer.
    ///
    /// @implSpec The default returns `length`. An implementation returns a length from `length` to
    /// `length + extraTailroom()`; any other value, or an exception it throws, makes the send fail with an
    /// [java.io.IOException] (the exception as its cause), and nothing is sent. The packet's index is spent either way.
    ///
    /// @param buffer the buffer holding the packet, writable
    /// @param offset the absolute index of the packet's first byte
    /// @param length the length of the protected packet, its tag included
    /// @param rtcp   whether the packet is SRTCP
    /// @return the length of the datagram to send
    default int afterProtect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
        return length;
    }

    /// Sees a received datagram classified as RTP or RTCP before it is unprotected, and tells how much of it is the
    /// SRTP or SRTCP packet.
    ///
    /// The datagram is `length` bytes at index `offset` of `buffer`; the bytes after the length the method returns are
    /// the trailer, which it reads during the call, and which the transport neither authenticates nor hands to the RTP
    /// receiver. The datagram was checked against [SrtpOptions#maxReceivedPacketLength()] first, so a hook never sees
    /// one longer.
    ///
    /// @implSpec The default returns `length`. An implementation returns a length from `1` to `length`, the SRTP or
    /// SRTCP packet then unprotected; `0` when it consumed the datagram itself, which is then dropped without being
    /// counted; or a negative value to drop it as malformed. A value above `length`, or an exception it throws, which
    /// is logged, drops it as malformed too.
    ///
    /// @param buffer the buffer holding the datagram, possibly read-only
    /// @param offset the absolute index of the datagram's first byte
    /// @param length the length of the datagram
    /// @param rtcp   whether the datagram's header makes it SRTCP
    /// @return the length of the SRTP or SRTCP packet at the datagram's start, `0`, or a negative value
    default int beforeUnprotect(ByteBuffer buffer, int offset, int length, boolean rtcp) {
        return length;
    }
}
