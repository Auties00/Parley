package com.github.auties00.parley.rtp.session;

import java.util.Objects;
import java.util.OptionalInt;

/// The arrival of one RTP packet, as a receive-side congestion controller needs it: transport-wide feedback reports
/// arrival times by transport-wide sequence number, RFC 8888 feedback by SSRC and RTP sequence number, and REMB
/// estimates delay from the absolute send time or, for a sender without it, from the RTP timestamp.
///
/// @param ssrc              the packet's SSRC
/// @param payloadType       the packet's payload type, `0..127`, which tells a media stream from a repair stream and
///                          names the clock its RTP timestamp counts
/// @param sequence          the packet's RTP sequence number, `0..65535`, which RFC 8888 feedback names it by
/// @param sizeBytes         the packet's size, header and padding included
/// @param transportSequence the transport-wide sequence number, when the packet carried one
/// @param absSendTime       the 24-bit absolute send time, when the packet carried one
/// @param rtpTimestamp      the packet's RTP timestamp, an unsigned 32-bit value
/// @param arrivalNanos      when the packet arrived, in nanoseconds of the session's clock
/// @spec https://datatracker.ietf.org/doc/html/draft-holmer-rmcat-transport-wide-cc-extensions-01 draft-holmer-rmcat-transport-wide-cc-extensions-01: RTP Extensions for Transport-wide Congestion Control
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
public record PacketArrival(long ssrc, int payloadType, int sequence, int sizeBytes, OptionalInt transportSequence,
                            OptionalInt absSendTime, long rtpTimestamp, long arrivalNanos) {
    /// Checks the optional fields are not `null` and the payload type and the timestamp are in range.
    ///
    /// @throws IllegalArgumentException if `payloadType` is outside `0..127` or `rtpTimestamp` is not an unsigned
    ///                                  32-bit value
    public PacketArrival {
        if (payloadType < 0 || payloadType > 127) {
            throw new IllegalArgumentException("payloadType must be in 0..127: " + payloadType);
        }
        Objects.requireNonNull(transportSequence, "transportSequence cannot be null");
        Objects.requireNonNull(absSendTime, "absSendTime cannot be null");
        if (rtpTimestamp < 0 || rtpTimestamp > 0xFFFF_FFFFL) {
            throw new IllegalArgumentException("rtpTimestamp must be an unsigned 32-bit value: " + rtpTimestamp);
        }
    }
}
