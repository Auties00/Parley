package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;

import java.util.List;

/// The format-specific half of a [VideoDepacketizer]: it parses the payload header of one packet and assembles a
/// frame from parsed packets, while the [VideoDepacketizer] around it reads the header extensions (the dependency
/// descriptor, the frames' presentation) and adds what they carry to each frame.
///
/// The built-in video formats each have one; a [CustomPayloadFormat] whose frames span packets implements one and
/// hands it to [VideoDepacketizer#of(FrameDepacketizer, DepacketizerConfig)]. It belongs to one incoming stream, like
/// the depacketizer it is wrapped in, and is called by one thread at a time.
///
/// {@snippet lang = java :
/// final class LengthPrefixedDepacketizer implements FrameDepacketizer {
///     private static final CustomPayloadHeader HEADER = new CustomPayloadHeader() {};   // one byte of flags
///
///     @Override
///     public ParsedPacket parse(RtpPacket packet, DependencyDescriptor descriptor)
///             throws PayloadFormatException {
///         if (packet.payloadLength() < 2) {
///             throw new PayloadFormatException("payload shorter than its header");
///         }
///         var flags = packet.payloadByte(0);
///         var start = (flags & 0x80) != 0;
///         return ParsedPacket.of(packet, start, packet.marker(), true, start && (flags & 0x40) != 0, 0, 0,
///                 descriptor, HEADER);
///     }
///
///     @Override
///     public EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException {
///         var size = 0;
///         for (var parsed : packetsOfOneFrame) {
///             size += parsed.packet().payloadLength() - 1;
///         }
///         var data = ByteBuffer.allocate(size);                // the media after each one-byte header
///         for (var parsed : packetsOfOneFrame) {
///             var payload = parsed.packet().payload();
///             data.put(payload.position(payload.position() + 1));
///         }
///         var first = packetsOfOneFrame.getFirst();
///         return EncodedFrame.of(MediaKind.VIDEO, data.flip(), first.packet().timestamp(), first.keyFrame());
///     }
/// }
/// }
///
/// @implSpec [#parse(RtpPacket, DependencyDescriptor)] reads only the packet's payload and returns a [ParsedPacket]
/// made with [ParsedPacket#of(RtpPacket, boolean, boolean, boolean, boolean, int, int, DependencyDescriptor,
/// CustomPayloadHeader)] over that same packet, passing on the descriptor it is given so a negotiated dependency
/// descriptor decides the frame boundaries and layers. Neither method keeps a reference to a packet or its bytes after
/// it returns: a packet is a view only as durable as the receiving buffer, and [#assemble(List)] copies the media into
/// the frame it returns.
/// Both report a payload that does not follow the format with a [PayloadFormatException], never with an unchecked
/// exception.
public interface FrameDepacketizer {
    /// Parses the payload header of one packet.
    ///
    /// @param packet     the packet
    /// @param descriptor the dependency descriptor of the packet, whose start and end bits replace the payload's own
    ///                   boundaries, or `null` when none is negotiated or the packet carries none
    /// @return the parsed packet
    /// @throws PayloadFormatException if the payload does not follow the format
    ParsedPacket parse(RtpPacket packet, DependencyDescriptor descriptor) throws PayloadFormatException;

    /// Assembles one frame from all of its parsed packets, as [Depacketizer#assemble(List)] does, without the
    /// dependencies and the presentation the header extensions carry, which the [VideoDepacketizer] adds.
    ///
    /// @param packetsOfOneFrame the parsed packets of one frame, in sequence number order, each parsed by this
    ///                          depacketizer
    /// @return the frame, owning a copy of the media bytes
    /// @throws PayloadFormatException if the packets do not form one complete frame of the format
    EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException;
}
