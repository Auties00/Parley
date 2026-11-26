package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;

/// The header of a payload that has none: all of it is media, as for every audio format and the opaque passthrough.
///
/// A depacketizer makes one and hands it out with every packet it parses, so parsing allocates no header, and
/// assembly tells a packet of its own format from one of another format that has no header either by the codec, with
/// the rule negotiation uses ([Codec#matches(Codec)]): two codecs that negotiate as one format read the same
/// payloads.
///
/// @param codec the codec of the format that parsed the packet
record RawPayload(Codec codec) implements PayloadHeader {
    /// Checks that a parsed packet carries this header or one of a format whose codec [matches][Codec#matches(Codec)]
    /// this one.
    ///
    /// @throws PayloadFormatException if the packet was parsed by a depacketizer of another format
    void check(ParsedPacket packet) throws PayloadFormatException {
        var header = packet.header();
        if (header != this && !(header instanceof RawPayload other && other.codec.matches(codec))) {
            throw new PayloadFormatException("packet parsed by a depacketizer of another format");
        }
    }
}
