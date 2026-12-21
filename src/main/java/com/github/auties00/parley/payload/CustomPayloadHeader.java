package com.github.auties00.parley.payload;

/// The parsed payload header of a packet of a [CustomPayloadFormat]: whatever its [FrameDepacketizer] read from the
/// payload when it parsed the packet and needs again to assemble the frame.
///
/// A depacketizer puts one in every [ParsedPacket] it makes, through
/// [ParsedPacket#of(com.github.auties00.parley.rtp.RtpPacket, boolean, boolean, boolean, boolean, int, int,
/// com.github.auties00.parley.rtp.extension.DependencyDescriptor, CustomPayloadHeader)], and reads it back in
/// [FrameDepacketizer#assemble(java.util.List)] to cut the media out of each payload without parsing the header again.
/// A format with nothing to remember shares one constant header between all its packets, so parsing allocates none.
///
/// {@snippet lang = java :
/// record ChunkHeader(int mediaOffset, boolean lastChunk) implements CustomPayloadHeader {}
/// }
///
/// @implSpec A header is immutable and refers to the payload only by offsets relative to the payload's start, never
/// by a view of its bytes: a [ParsedPacket#copy()] keeps the header for the copied packet, so the header must stay
/// valid for any packet with the same payload.
public non-sealed interface CustomPayloadHeader extends PayloadHeader {
}
