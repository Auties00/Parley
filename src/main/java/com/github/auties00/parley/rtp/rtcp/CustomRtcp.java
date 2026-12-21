package com.github.auties00.parley.rtp.rtcp;

/// An RTCP packet of a type or feedback format Parley does not model, defined by the application: vendor feedback,
/// an experimental congestion signal, or a control message of a deployment with its own signaling.
///
/// A custom packet is written like any other: [#encodedLength()] and [#writeTo(ByteBuffer)] produce the whole
/// packet, common header included, so it can be stacked in a compound packet beside the built-in ones. It is read
/// back by registering an [RtcpPacketDecoder] for its packet type and format in an [RtcpCodecRegistry]; without one
/// the bytes parse as an [UnknownRtcp].
///
/// A feedback packet that asks for what a built-in one asks for, a retransmission or a decoder refresh, says so
/// through [#asNack()] and [#asPictureLossIndication()]: a session that receives it then acts as on the built-in
/// packet, so a sender honours a vendor key frame request without knowing its format.
///
/// @apiNote Experimental in 0.x.
/// @implSpec An implementation is immutable and safe to share between threads, keeps no reference to the buffer it
///           was decoded from, and writes exactly [#encodedLength()] bytes, a multiple of four, as one or more
///           complete RTCP packets of version 2.
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.1 RFC 3550 section 6.1: RTCP Packet Format
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html#section-6.1 RFC 4585 section 6.1: Common Packet Format for Feedback Messages
public non-sealed interface CustomRtcp extends RtcpPacket {
    /// {@return the NACK this packet carries, which a receiving session handles as a received [Nack]: it
    /// retransmits the named packets of the media SSRC; `null` when the packet asks for no retransmission}
    ///
    /// @implSpec The default implementation returns `null`. An implementation that returns a NACK returns an equal
    ///           one on every call.
    default Nack asNack() {
        return null;
    }

    /// {@return the picture loss indication this packet carries, which a receiving session handles as a received
    /// [PictureLossIndication]: the send stream of the media SSRC is asked for a key frame; `null` when the packet
    /// asks for no decoder refresh}
    ///
    /// @implSpec The default implementation returns `null`. An implementation that returns a PLI returns an equal
    ///           one on every call.
    default PictureLossIndication asPictureLossIndication() {
        return null;
    }
}
