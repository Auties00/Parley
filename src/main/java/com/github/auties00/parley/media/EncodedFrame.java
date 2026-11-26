package com.github.auties00.parley.media;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.Objects;
import java.util.Optional;

/// One encoded frame, the unit an application's encoder produces and its decoder consumes: an Opus packet, a VP8
/// frame, an H.264 access unit in Annex B byte-stream format, an AV1 temporal unit (or, with a dependency descriptor,
/// the frame of one layer) in low-overhead bitstream format.
///
/// The frame is immutable. Its bytes are a read-only view of the buffer passed in, from that buffer's position to its
/// limit, not a copy: whoever creates a frame hands its bytes over and must not change them afterwards. [#data()]
/// returns a fresh view each time, so reading it never moves another reader's position.
///
/// @param kind         the kind of media; the metadata must describe the same kind
/// @param data         the encoded bytes, read-only
/// @param rtpTimestamp the RTP timestamp of the frame, an unsigned 32-bit value in units of the codec's clock rate;
///                     RTP timestamps wrap, so a larger value passed in, such as a media clock that keeps counting,
///                     is kept modulo 2^32
/// @param keyFrame     whether the frame decodes without any earlier frame (an intra frame); always `true` for
///                     audio frames from a depacketizer, since every audio frame stands alone
/// @param captureTime  the wall-clock time the frame was captured, on the sender's clock: on the send side what the
///                     application sets, on the system clock the connection stamps its sender reports with, which
///                     then anchors their RTP to NTP mapping (so lip sync from them follows capture, not encoder
///                     latency) and is sent in `abs-capture-time` when negotiated; on the receive side what the
///                     jitter buffers derive from the `abs-capture-time` header extension when the stream carries
///                     it, else from the RTP to NTP mapping of the sender's latest RTCP sender report; empty when
///                     neither is known
/// @param metadata     the per-format metadata
/// @param codec        the codec the frame is encoded with, the counterpart of the `mimeType` of the W3C encoded
///                     frame metadata: on the send side what the application names, so that a sender whose codec
///                     changed drops the frame instead of sending it under the new codec's payload type; on the
///                     receive side the codec of the payload format whose depacketizer assembled the frame; empty
///                     when unnamed
/// @param presentation how the decoded picture is to be shown: on the send side what the application sets, which
///                     Parley signals in the header extensions the peer negotiated; on the receive side what the
///                     sender signaled; [VideoPresentation#none()] for audio
/// @spec https://www.w3.org/TR/webrtc-encoded-transform/ WebRTC Encoded Transform
public record EncodedFrame(MediaKind kind, ByteBuffer data, long rtpTimestamp, boolean keyFrame,
                           Optional<Instant> captureTime, FrameMetadata metadata, Optional<Codec> codec,
                           VideoPresentation presentation) {
    /// Creates a frame.
    ///
    /// @param kind         the kind
    /// @param data         the bytes, from position to limit; the frame keeps a read-only view without copying
    /// @param rtpTimestamp the RTP timestamp, reduced modulo 2^32
    /// @param keyFrame     the key frame flag
    /// @param captureTime  the capture time
    /// @param metadata     the metadata
    /// @param codec        the codec, or an empty optional
    /// @param presentation the presentation
    /// @throws IllegalArgumentException if `rtpTimestamp` is negative, `metadata` or `codec` describes another kind
    ///                                  of media, or an audio frame has a presentation that signals something
    public EncodedFrame {
        Objects.requireNonNull(kind, "kind cannot be null");
        Objects.requireNonNull(data, "data cannot be null");
        Objects.requireNonNull(captureTime, "captureTime cannot be null");
        Objects.requireNonNull(metadata, "metadata cannot be null");
        Objects.requireNonNull(codec, "codec cannot be null");
        Objects.requireNonNull(presentation, "presentation cannot be null");
        if (kind == MediaKind.AUDIO && !presentation.isEmpty()) {
            throw new IllegalArgumentException("an audio frame has no video presentation");
        }
        if (rtpTimestamp < 0) {
            throw new IllegalArgumentException("negative RTP timestamp: " + rtpTimestamp);
        }
        rtpTimestamp &= 0xFFFFFFFFL;
        if (metadata.kind() != kind) {
            throw new IllegalArgumentException(kind + " frame with " + metadata.kind() + " metadata");
        }
        if (codec.isPresent() && codec.get().kind() != kind) {
            throw new IllegalArgumentException(kind + " frame of the " + codec.get().kind() + " codec "
                    + codec.get().mimeType());
        }
        data = data.slice().asReadOnlyBuffer();
    }

    /// {@return a frame with no capture time and metadata that knows nothing about it}
    ///
    /// The metadata is [AudioFrameMetadata#none()] for audio and [GenericFrameMetadata#none(MediaKind)] for video.
    ///
    /// @param kind         the kind
    /// @param data         the bytes, from position to limit, kept without copying
    /// @param rtpTimestamp the RTP timestamp, reduced modulo 2^32
    /// @param keyFrame     whether the frame decodes on its own
    /// @throws IllegalArgumentException if `rtpTimestamp` is negative
    public static EncodedFrame of(MediaKind kind, ByteBuffer data, long rtpTimestamp, boolean keyFrame) {
        FrameMetadata metadata = kind == MediaKind.AUDIO ? AudioFrameMetadata.none() : GenericFrameMetadata.none(kind);
        return new EncodedFrame(kind, data, rtpTimestamp, keyFrame, Optional.empty(), metadata, Optional.empty(),
                VideoPresentation.none());
    }

    /// {@return a new read-only view of the encoded bytes, positioned at zero}
    @Override
    public ByteBuffer data() {
        return data.duplicate();
    }

    /// {@return the number of encoded bytes}
    public int size() {
        return data.remaining();
    }

    /// {@return a copy of the encoded bytes}
    public byte[] toByteArray() {
        var bytes = new byte[data.remaining()];
        data.get(0, bytes);
        return bytes;
    }

    /// {@return a copy of the frame with other bytes, such as the output of an encryption transform}
    ///
    /// @param newData the bytes, from position to limit, kept without copying
    public EncodedFrame withData(ByteBuffer newData) {
        return new EncodedFrame(kind, newData, rtpTimestamp, keyFrame, captureTime, metadata, codec, presentation);
    }

    /// {@return a copy of the frame with other metadata}
    ///
    /// @param newMetadata the metadata, of the same kind
    /// @throws IllegalArgumentException if `newMetadata` describes another kind of media
    public EncodedFrame withMetadata(FrameMetadata newMetadata) {
        return new EncodedFrame(kind, data, rtpTimestamp, keyFrame, captureTime, newMetadata, codec, presentation);
    }

    /// {@return a copy of the frame with a capture time}
    ///
    /// @param time the capture time
    public EncodedFrame withCaptureTime(Instant time) {
        return new EncodedFrame(kind, data, rtpTimestamp, keyFrame, Optional.of(time), metadata, codec,
                presentation);
    }

    /// {@return a copy of the frame that names the codec it is encoded with}
    ///
    /// @param newCodec the codec, of the same kind
    /// @throws IllegalArgumentException if `newCodec` is a codec of another kind of media
    public EncodedFrame withCodec(Codec newCodec) {
        return new EncodedFrame(kind, data, rtpTimestamp, keyFrame, captureTime, metadata,
                Optional.of(Objects.requireNonNull(newCodec, "newCodec cannot be null")), presentation);
    }

    /// {@return a copy of the frame with a video presentation}
    ///
    /// @param newPresentation the presentation
    /// @throws IllegalArgumentException if the frame is audio and `newPresentation` signals something
    public EncodedFrame withPresentation(VideoPresentation newPresentation) {
        return new EncodedFrame(kind, data, rtpTimestamp, keyFrame, captureTime, metadata, codec, newPresentation);
    }

    /// {@return a description of the frame with its size instead of its bytes}
    @Override
    public String toString() {
        return "EncodedFrame[kind=" + kind + ", size=" + data.remaining() + ", rtpTimestamp=" + rtpTimestamp
                + ", keyFrame=" + keyFrame + ", captureTime=" + captureTime + ", metadata=" + metadata + ", codec="
                + codec + ", presentation=" + presentation + "]";
    }
}
