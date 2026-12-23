package com.github.auties00.parley.net;
import java.net.URI;
import java.nio.ByteBuffer;

/// Receives the arrival of every incoming RTP packet as primitive values, so the per-packet receive path builds no
/// arrival record and no optional values for it.
///
/// An RTP session whose arrival observer also implements this interface calls [#onArrival] instead of building its
/// arrival record for the observer; an observer that does not implement it is given the record. It is the form a
/// receive-side congestion control or bandwidth estimator of the application's own takes when it must allocate
/// nothing per packet: an absent extension is the sentinel [#ABSENT] rather than an empty optional, and the
/// extension the sink names is handed over as an offset and a length into the packet's buffer.
///
/// @implSpec An implementation runs on the transport's reader thread for every packet, before the packet is routed,
/// so it must not block and should not allocate; it reads `buffer` only during the call.
@FunctionalInterface
public interface PacketArrivalSink {
    /// The value of an extension the packet did not carry.
    int ABSENT = -1;

    /// Receives the arrival of one packet, on the transport's reader thread before the packet is routed.
    ///
    /// @param ssrc              the packet's SSRC
    /// @param payloadType       the packet's payload type, `0..127`
    /// @param sequence          the packet's RTP sequence number, `0..65535`
    /// @param sizeBytes         the packet's size, header and padding included
    /// @param transportSequence the transport-wide sequence number, `0..65535`, or [#ABSENT]
    /// @param absSendTime       the 24-bit absolute send time, or [#ABSENT]
    /// @param rtpTimestamp      the packet's RTP timestamp, an unsigned 32-bit value
    /// @param buffer            the read-only buffer the packet was received in, which `element` counts into; valid
    ///                          only during the call
    /// @param element           the element of [#extensionUri()], its absolute offset in `buffer` shifted left by 32
    ///                          bits ORed with its length, or `0` when the sink names no extension or the packet
    ///                          carries no such element
    /// @param arrivalNanos      when the packet arrived, in nanoseconds of the session's clock
    void onArrival(long ssrc, int payloadType, int sequence, int sizeBytes, int transportSequence, int absSendTime,
                   long rtpTimestamp, ByteBuffer buffer, long element, long arrivalNanos);

    /// {@return the URI of a header extension whose element the sink reads besides the transport-wide sequence number
    /// and the absolute send time, or `null` for none}
    ///
    /// The session reads it once, when it is built, and finds its id through its header extension map.
    default URI extensionUri() {
        return null;
    }
}
