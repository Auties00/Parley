package com.github.auties00.parley.payload;

/// The payload header of one RTP packet as a [Depacketizer] parsed it: the descriptor of its format (a VP8 or VP9
/// payload descriptor, an AV1 aggregation header, the NAL unit structure of an H.264 or H.265 payload), with the
/// offset of every part relative to the start of the payload.
///
/// It is what lets [Depacketizer#assemble(java.util.List)] cut the media out of the payloads without reading their
/// headers again, except the units of an aggregation packet, which are found again so that a held packet keeps
/// nothing per unit. The variants of the built-in formats are private to their depacketizers, and a
/// [CustomPayloadFormat]'s depacketizer brings its own [CustomPayloadHeader]: the facts a receiver acts on (frame
/// boundaries, key frame, layers) are the components of [ParsedPacket]. A header holds offsets, never a view of the
/// bytes, so it stays valid for any packet with the same payload, a [copy][ParsedPacket#copy()] included.
public sealed interface PayloadHeader permits RawPayload, Vp8Descriptor, Vp9Descriptor, Av1Depacketizer.Aggregation,
        NalDepacketizer.Units, CustomPayloadHeader {
}
