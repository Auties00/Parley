package com.github.auties00.parley.rtp.rtcp;

import java.nio.ByteBuffer;

/// Decodes the RTCP packets of one packet type and format, and optionally one 4-byte identifier, into an
/// application's [CustomRtcp], for an [RtcpCodecRegistry].
///
/// The decoder reads the packet where it lies in the compound packet, by absolute index, so decoding allocates
/// nothing beyond the packet it returns.
///
/// {@snippet lang = java :
/// static final int LAYER = RtcpCodecRegistry.identifier("LAYR");
///
/// record LayerHint(long senderSsrc, long mediaSsrc, int layer) implements CustomRtcp {
///     @Override
///     public int encodedLength() {
///         return 20;
///     }
///
///     @Override
///     public int writeTo(ByteBuffer destination) {
///         destination.putInt(0x8F_CE_00_04)         // V=2, FMT=15, PT=206, length 4
///                 .putInt((int) senderSsrc).putInt((int) mediaSsrc)
///                 .putInt(LAYER).putInt(layer);
///         return 20;
///     }
/// }
///
/// static RtcpCodecRegistry registry() {
///     return RtcpCodecRegistry.builder()
///             .decoder(RtcpPacket.PAYLOAD_FEEDBACK, 15, LAYER, (packet, offset, length) -> {
///                 if (length != 20) {
///                     throw new RtcpFormatException("layer hint of " + length + " bytes");
///                 }
///                 return new LayerHint(packet.getInt(offset + 4) & 0xFFFFFFFFL,
///                         packet.getInt(offset + 8) & 0xFFFFFFFFL, packet.getInt(offset + 16));
///             })
///             .build();
/// }
/// }
///
/// # Threading
///
/// A registry is shared by every thread that parses with it, so a decoder is called concurrently and must be safe
/// for that; a stateless decoder is.
///
/// @apiNote Experimental in 0.x.
/// @param <P> the packet the decoder returns
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-6.1 RFC 3550 section 6.1: RTCP Packet Format
@FunctionalInterface
public interface RtcpPacketDecoder<P extends CustomRtcp> {
    /// Decodes one RTCP packet.
    ///
    /// `packet` is a big-endian view of the whole compound packet; the packet to decode starts with its 4-byte common
    /// header at index `offset` and spans `length` bytes, its padding, if the header's padding bit was set, already
    /// excluded. The common header was checked: version 2, a length within the compound packet, a valid padding
    /// count.
    ///
    /// @implSpec An implementation reads only the indices `offset` to `offset + length - 1`, by absolute index; it
    /// does not modify the buffer, and keeps neither the buffer nor a view of it, since the buffer is reused for the
    /// next datagram once parsing returns. A malformed packet is reported with an [RtcpFormatException]; any other
    /// exception the decoder throws is turned into one, and in both cases the whole compound packet fails to parse,
    /// as it does for a malformed built-in packet. A decoder returns `null` for a packet it declines, which is then
    /// kept as an [UnknownRtcp].
    ///
    /// @param packet the compound packet
    /// @param offset the index of the packet's first byte
    /// @param length the length of the packet in bytes, header included, padding excluded, at least 4
    /// @return the packet, or `null` to keep it as an [UnknownRtcp]
    /// @throws RtcpFormatException if the packet is malformed
    P decode(ByteBuffer packet, int offset, int length) throws RtcpFormatException;
}
