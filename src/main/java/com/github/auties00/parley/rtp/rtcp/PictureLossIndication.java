package com.github.auties00.parley.rtp.rtcp;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Objects;

/// A picture loss indication (payload-specific feedback, format 1): the receiver lost an undefined amount of coded
/// video data and asks the sender of `mediaSsrc` for a decoder refresh, usually a key frame.
///
/// RFC 4585 defines no feedback control information for a PLI, but some senders append some, such as a request
/// sequence number that lets the media sender tell a repeated request from a new one. Those bytes are kept as
/// [#extraFci()], so such a PLI round-trips unchanged; a receiving session acts on the PLI whatever they hold.
///
/// @param senderSsrc the feedback sender, an unsigned 32-bit value
/// @param mediaSsrc  the media source to refresh, an unsigned 32-bit value
/// @param extraFci   the bytes after the two SSRCs, a multiple of four bytes, empty for an RFC 4585 PLI; kept as a
///                   read-only copy
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
public record PictureLossIndication(long senderSsrc, long mediaSsrc, ByteBuffer extraFci) implements RtcpPacket {
    /// The feedback message type of a PLI.
    public static final int FORMAT = 1;

    /// The empty feedback control information of an RFC 4585 PLI.
    private static final ByteBuffer NO_FCI = ByteBuffer.allocate(0).asReadOnlyBuffer();

    /// Validates the ranges and copies `extraFci`.
    ///
    /// @throws IllegalArgumentException if an SSRC is out of range, `extraFci` is not a multiple of four bytes, or
    ///                                  the packet would be longer than [RtcpPacket#MAX_LENGTH]
    public PictureLossIndication {
        RtcpCodec.checkUint32(senderSsrc, "senderSsrc");
        RtcpCodec.checkUint32(mediaSsrc, "mediaSsrc");
        Objects.requireNonNull(extraFci, "extraFci cannot be null");
        if (extraFci.remaining() % 4 != 0) {
            throw new IllegalArgumentException("extraFci length must be a multiple of four: " + extraFci.remaining());
        }
        RtcpCodec.checkPacketLength(RtcpCodec.HEADER_LENGTH + 8L + extraFci.remaining(), PAYLOAD_FEEDBACK);
        extraFci = extraFci.hasRemaining() ? RtcpCodec.copyOf(extraFci) : NO_FCI;
    }

    /// Creates an RFC 4585 PLI, without feedback control information.
    ///
    /// @param senderSsrc the feedback sender, an unsigned 32-bit value
    /// @param mediaSsrc  the media source to refresh, an unsigned 32-bit value
    /// @throws IllegalArgumentException if an SSRC is out of range
    public PictureLossIndication(long senderSsrc, long mediaSsrc) {
        this(senderSsrc, mediaSsrc, NO_FCI);
    }

    @Override
    public ByteBuffer extraFci() {
        return extraFci.duplicate();
    }

    static PictureLossIndication parse(ByteBuffer body) throws RtcpFormatException {
        RtcpCodec.requireRemaining(body, 8, "PLI");
        var sender = RtcpCodec.uint32(body);
        var media = RtcpCodec.uint32(body);
        if (!body.hasRemaining()) {
            return new PictureLossIndication(sender, media, NO_FCI);
        }
        var length = body.remaining();
        if (length % 4 == 0) {
            return new PictureLossIndication(sender, media, body);
        }
        // Padding was stripped from a body that was word-aligned on the wire: restore its zeros
        var padded = ByteBuffer.allocate(RtcpCodec.padTo4(length));
        padded.put(body.duplicate()).position(0);
        return new PictureLossIndication(sender, media, padded);
    }

    @Override
    public int encodedLength() {
        return RtcpCodec.HEADER_LENGTH + 8 + extraFci.remaining();
    }

    @Override
    public int writeTo(ByteBuffer destination) {
        var length = encodedLength();
        if (destination.remaining() < length) {
            throw new java.nio.BufferOverflowException();
        }
        var order = destination.order();
        destination.order(ByteOrder.BIG_ENDIAN);
        try {
            RtcpCodec.writeHeader(destination, FORMAT, PAYLOAD_FEEDBACK, length);
            destination.putInt((int) senderSsrc);
            destination.putInt((int) mediaSsrc);
            destination.put(extraFci.duplicate());
            return length;
        } finally {
            destination.order(order);
        }
    }
}
