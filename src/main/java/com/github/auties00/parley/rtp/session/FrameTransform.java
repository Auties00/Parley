package com.github.auties00.parley.rtp.session;

import java.nio.ByteBuffer;

/// A transformation of the media bytes of one RTP stream, done in place on the bytes Parley hands it: end-to-end
/// encryption such as SFrame, an authentication tag, a vendor envelope, or the matching decryption and check on the
/// receiving side.
///
/// A transform runs at one of two levels:
///
/// - on whole frames: before packetization on a send stream
///   ([RtpSendStream#setFrameTransform(FrameTransform)], for the frames given to
///   [RtpSendStream#send(com.github.auties00.parley.media.EncodedFrame, com.github.auties00.parley.payload.Packetizer,
///   OutgoingPacketScheduler.Priority)]), and on the receiving side in the frame assembler of the `jitter` package,
///   once a frame is assembled, or in its playout buffer, on each payload before the payload format reads it (an
///   audio frame is one payload);
/// - on each packet's payload: after packetization on a send stream
///   ([RtpSendStream#setPacketTransform(FrameTransform)]) and before delivery on a receive stream
///   ([RtpReceiveStream#setPacketTransform(FrameTransform)]). This is the form for audio, whose frame is one packet:
///   on the send side it runs within buffers the stream reuses, with no allocation of its own.
///
/// Either way the RTP header stays readable, so a forwarding unit routes the packets without the transform's keys.
///
/// # Frames and payload formats
///
/// A frame transform runs before the payload format packetizes the frame and after the receiving side's format
/// assembled it, so the format reads the transformed bytes on both sides. Most video formats read the frame itself:
/// the packetizer of H.264 and H.265 splits it at its start codes and reads each NAL unit header, that of AV1 its OBU
/// headers, and the depacketizers tell a key frame, and its picture size, from the first bytes of the frame (the first
/// byte of a VP8 frame, the first ten of a VP8 key frame, which carry its size). A frame transform of such a stream
/// therefore leaves those bytes as the encoder wrote them and writes nothing that reads as them, a start code inside a
/// NAL unit included: it writes its own header after the bytes it keeps rather than before them, as end-to-end
/// encryption of encoded frames in browsers leaves the start of a VP8 frame in the clear. A transform that seals the
/// whole frame needs a payload format that reads nothing of it, such as the passthrough format Parley uses for a codec
/// it has no format for or a [custom one][com.github.auties00.parley.payload.CustomPayloadFormat], or runs on each
/// packet's payload instead. An audio frame is read by no format, and a packet transform is applied after the format
/// wrote its payload header and removed before the receiving format reads it, so neither has the constraint.
///
/// # In place
///
/// [#transform(long, long, ByteBuffer, int, int)] gets the bytes at `[offset, offset + length)` of a writable buffer,
/// with at least [#headroom()] spare bytes before `offset` and [#tailroom()] after the end, and returns where the
/// result lies, as [#range(int, int)] packs it: anywhere inside that extended window, so an encryptor writes a header
/// into the headroom and a tag into the tailroom, and a decryptor returns the plaintext between them. A transform that
/// declares no room may only shrink the bytes.
///
/// {@snippet lang = java :
/// final class TaggingTransform implements FrameTransform {
///     @Override
///     public int tailroom() {
///         return 4;
///     }
///
///     @Override
///     public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
///         buffer.putInt(offset + length, checksum(buffer, offset, length));      // append a 4-byte tag
///         return FrameTransform.range(offset, length + 4);
///     }
/// }
/// }
///
/// # Threading
///
/// A send stream calls its transforms on the thread that sends, holding the stream's frame lock, one frame at a time;
/// a receive stream calls its packet transform on the transport's reader thread or the session's timer thread, one
/// packet at a time and in delivery order, holding the stream's delivery lock. A transform therefore needs no
/// synchronization of its own for state it keeps per stream (a counter, a replay window), but must not block, or
/// every packet of the stream waits behind it.
///
/// @implSpec An implementation reads and writes only the buffer's bytes within the window it is given, never its
/// position or limit, and keeps no reference to the buffer after it returns: the buffer is reused for the next frame
/// or packet. [#headroom()] and [#tailroom()] return constants. It reports a frame or packet it rejects (one that fails
/// authentication) by returning [#DROP], never by throwing: on the receiving side an exception is treated as
/// [#DROP], and on the sending side it propagates to the caller of the send and nothing of the frame is sent.
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html RFC 9605: Secure Frame (SFrame): Lightweight Authenticated Encryption for Real-Time Media
public interface FrameTransform {
    /// The result of a transform that drops the frame or packet: nothing of it is sent, or delivered.
    long DROP = -1L;

    /// The transform that leaves every frame and packet unchanged, the default of every stream, which a stream tests
    /// for by identity to skip the transform path.
    FrameTransform NONE = new FrameTransform() {
        @Override
        public long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length) {
            return FrameTransform.range(offset, length);
        }

        @Override
        public String toString() {
            return "FrameTransform.NONE";
        }
    };

    /// {@return the spare bytes the transform may write before the bytes it is given, non-negative}
    ///
    /// @implSpec The default implementation returns `0`.
    default int headroom() {
        return 0;
    }

    /// {@return the spare bytes the transform may write after the bytes it is given, non-negative}
    ///
    /// @implSpec The default implementation returns `0`.
    default int tailroom() {
        return 0;
    }

    /// Transforms a frame or a payload in place.
    ///
    /// @param ssrc         the synchronization source of the stream, an unsigned 32-bit value
    /// @param rtpTimestamp the RTP timestamp of the frame or packet, an unsigned 32-bit value
    /// @param buffer       the writable buffer holding the bytes, with the declared room around them
    /// @param offset       the absolute index of the first byte
    /// @param length       the number of bytes
    /// @return where the result lies, as [#range(int, int)] packs it, within `[offset - headroom(), offset + length +
    ///         tailroom())`; or [#DROP]
    long transform(long ssrc, long rtpTimestamp, ByteBuffer buffer, int offset, int length);

    /// {@return the result of a transform whose bytes lie at `[offset, offset + length)` of the buffer it was given,
    /// packed in a `long` so the call returns no object}
    ///
    /// @param offset the absolute index of the first byte of the result, non-negative
    /// @param length the length of the result, non-negative
    /// @throws IllegalArgumentException if `offset` or `length` is negative
    static long range(int offset, int length) {
        if (offset < 0 || length < 0) {
            throw new IllegalArgumentException("negative range: offset " + offset + ", length " + length);
        }
        return (long) offset << 32 | length;
    }

    /// {@return the absolute index of the first byte of a [#range(int, int)]}
    ///
    /// @param range a range, not [#DROP]
    static int offsetOf(long range) {
        return (int) (range >>> 32);
    }

    /// {@return the length of a [#range(int, int)]}
    ///
    /// @param range a range, not [#DROP]
    static int lengthOf(long range) {
        return (int) range;
    }

    /// {@return whether a transform's result is a range inside the window it was allowed to write, rather than
    /// [#DROP] or a range that leaves it}
    ///
    /// @param range    the result
    /// @param offset   the absolute index of the first byte the transform was given
    /// @param length   the number of bytes it was given
    /// @param headroom the room it declared before them
    /// @param tailroom the room it declared after them
    static boolean isWithin(long range, int offset, int length, int headroom, int tailroom) {
        if (range < 0 || lengthOf(range) < 0) {
            return false;
        }
        var start = offsetOf(range);
        var end = (long) start + lengthOf(range);
        return start >= offset - headroom && end <= (long) offset + length + tailroom;
    }
}

