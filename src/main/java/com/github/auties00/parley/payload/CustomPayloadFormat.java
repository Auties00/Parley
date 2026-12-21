package com.github.auties00.parley.payload;

/// A payload format the application defines, for a codec Parley has no format for: a research or vendor audio
/// codec, a video codec carried with its own payload header, or a metadata stream.
///
/// A custom format is a [PayloadFormat] like the built-in ones: a playout buffer, a frame assembler, a forwarding unit
/// and the RTP session ask it, through the methods of [PayloadFormat], whether a payload is a key frame, how long it
/// lasts and whether it is silence, and never test its type. [PayloadFormat#of(com.github.auties00.parley.media.Codec,
/// PayloadFormatRegistry)] returns it for the codecs a [PayloadFormatRegistry] maps to it.
///
/// It supplies the two halves of the format:
///
/// - the [Packetizer], which any class implements: it splits an encoded frame into [PacketizedPayload]s, writing the
///   format's payload header into each one's `header` and leaving the frame's bytes as slices in its `body`;
///   [AudioPacketizer#of(PayloadFormat, PacketizerConfig)] is the one-frame-per-packet packetizer of the built-in
///   audio formats, for a format that has no payload header;
/// - the [Depacketizer], which is one of two kinds: [AudioDepacketizer#of(com.github.auties00.parley.media.Codec,
///   DepacketizerConfig)] for audio, one frame per payload, and [VideoDepacketizer#of(FrameDepacketizer,
///   DepacketizerConfig)] for a format whose frames span packets, around a [FrameDepacketizer] that parses the
///   format's payload header into a [ParsedPacket] with a [CustomPayloadHeader] and assembles a frame from the parsed
///   packets.
///
/// {@snippet lang = java :
/// record LowRateSpeechFormat(Codec codec) implements CustomPayloadFormat {
///     @Override
///     public Packetizer packetizer(PacketizerConfig config) {
///         return AudioPacketizer.of(this, config);
///     }
///
///     @Override
///     public Depacketizer depacketizer(DepacketizerConfig config) {
///         return AudioDepacketizer.of(codec, config);
///     }
///
///     @Override
///     public boolean isKeyFrame(ByteBuffer payload) {
///         return true;
///     }
///
///     @Override
///     public OptionalInt timestampDuration(ByteBuffer payload) {
///         return OptionalInt.of(320);                       // 20 ms at a 16 kHz clock
///     }
///
///     @Override
///     public boolean isSilence(ByteBuffer buffer, int offset, int length) {
///         return length == 1;                               // the codec's one-byte comfort frame
///     }
/// }
///
/// static PayloadFormat speechFormat() {
///     var registry = PayloadFormatRegistry.builder()
///             .register("audio/x-speech", LowRateSpeechFormat::new)
///             .build();
///     return PayloadFormat.of(Codec.of("audio/x-speech", 16000), registry);
/// }
/// }
///
/// @implSpec A custom format is an immutable value, safe to share between threads, and every method other than the
/// two factories is a pure function of its arguments: it keeps no state and no reference to a buffer it is given. The
/// packetizers and depacketizers it makes follow the contracts of [Packetizer] and [Depacketizer].
public non-sealed interface CustomPayloadFormat extends PayloadFormat {
    /// {@return a new packetizer for one outgoing stream of the format}
    ///
    /// @param config the packetizer settings; every payload must fit its maximum payload size
    @Override
    Packetizer packetizer(PacketizerConfig config);

    /// {@return a new depacketizer for one incoming stream of the format}
    ///
    /// @param config the header extensions the depacketizer reads
    @Override
    Depacketizer depacketizer(DepacketizerConfig config);
}
