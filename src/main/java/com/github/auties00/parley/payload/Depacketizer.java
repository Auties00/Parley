package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.RtpPacket;

import java.util.List;

/// Reads RTP payloads back into encoded frames, in two steps: [#parse(RtpPacket)] reads each packet's payload header
/// once, as the packet arrives, and [#assemble(List)] cuts the media of a complete frame out of the parsed packets
/// without reading those headers again.
///
/// A depacketizer comes from [PayloadFormat#depacketizer(DepacketizerConfig)] and belongs to one incoming RTP stream:
/// some formats remember state across packets and frames (the parameter sets of H.264, the template structure of a
/// dependency descriptor). It is not safe for concurrent use. It keeps no reference to the packets passed to it, and
/// the frames it assembles own their bytes.
///
/// {@snippet lang = java :
/// var depacketizer = format.depacketizer();
/// var parsed = depacketizer.parse(packet); // as each packet arrives
/// if (parsed.keyFrame()) {
///     // forward it, start decoding here, ...
/// }
/// var frame = depacketizer.assemble(parsedPacketsOfOneFrame);
/// }
public sealed interface Depacketizer permits AudioDepacketizer, VideoDepacketizer {
    /// Parses the payload header of one packet, without assembling its frame.
    ///
    /// @param packet the packet
    /// @return the packet with its frame boundaries, key frame flag, layers, dependency descriptor and payload header;
    ///         it holds `packet` itself, so it is only as durable as the packet's bytes (see [ParsedPacket#copy()])
    /// @throws PayloadFormatException if the payload does not follow the format
    ParsedPacket parse(RtpPacket packet) throws PayloadFormatException;

    /// Assembles one frame from all of its parsed packets.
    ///
    /// The packets must be the complete frame in sequence number order, each parsed by a depacketizer of this
    /// format: from the packet that starts the frame to the one that ends it, without gaps. The frame's RTP timestamp
    /// is the packets' timestamp.
    ///
    /// @param packetsOfOneFrame the parsed packets, in sequence number order
    /// @return the frame, owning a copy of the media bytes, with the metadata the payloads carry and the codec of the
    ///         format that made the depacketizer
    /// @throws PayloadFormatException  if the packets do not form one complete frame (a fragment without its start,
    ///                                 mixed timestamps), or a packet was parsed by a depacketizer of another format
    /// @throws IllegalArgumentException if `packetsOfOneFrame` is empty
    EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException;
}
