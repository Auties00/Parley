package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;

import java.util.List;
import java.util.Optional;

/// The format-specific half of a [VideoDepacketizer]: it parses the payload header of one packet and assembles a
/// frame from parsed packets, while the [VideoDepacketizer] reads the header extensions around it.
sealed interface FrameDepacketizer permits Vp8Depacketizer, Vp9Depacketizer, Av1Depacketizer, NalDepacketizer,
        GenericDepacketizer {
    /// Parses the payload header of one packet.
    ///
    /// @param descriptor the dependency descriptor of the packet, whose start and end bits replace the payload's own
    ///                   boundaries when present
    /// @throws PayloadFormatException if the payload does not follow the format
    ParsedPacket parse(RtpPacket packet, Optional<DependencyDescriptor> descriptor) throws PayloadFormatException;

    /// Assembles one frame from all of its parsed packets, as [Depacketizer#assemble(List)] does, without the
    /// dependencies and the presentation the header extensions carry.
    ///
    /// @throws PayloadFormatException if the packets do not form one complete frame of the format
    EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException;
}
