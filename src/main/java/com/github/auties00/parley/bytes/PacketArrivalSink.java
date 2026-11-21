package com.github.auties00.parley.bytes;

/// Receives the arrival of every incoming RTP packet as primitive values, so the per-packet receive path builds no
/// arrival record and no optional values for it.
///
/// An RTP session whose arrival observer also implements this interface calls [#onArrival] instead of building the
/// public arrival record for the observer; an observer that does not implement it is given the record, as its
/// public contract says. The interface is internal to Parley, because its absent values are the sentinel [#ABSENT],
/// which the public API never uses.
@FunctionalInterface
public interface PacketArrivalSink {
    /// The value of an extension the packet did not carry.
    int ABSENT = -1;

    /// Receives the arrival of one packet, on the transport's reader thread before the packet is routed.
    ///
    /// @param ssrc              the packet's SSRC
    /// @param sequence          the packet's RTP sequence number, `0..65535`
    /// @param sizeBytes         the packet's size, header and padding included
    /// @param transportSequence the transport-wide sequence number, `0..65535`, or [#ABSENT]
    /// @param absSendTime       the 24-bit absolute send time, or [#ABSENT]
    /// @param arrivalNanos      when the packet arrived, in nanoseconds of the session's clock
    void onArrival(long ssrc, int sequence, int sizeBytes, int transportSequence, int absSendTime, long arrivalNanos);
}
