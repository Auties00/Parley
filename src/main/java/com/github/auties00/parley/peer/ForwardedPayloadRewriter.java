package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.PayloadFormatException;
import com.github.auties00.parley.payload.Vp8PayloadRewriter;
import com.github.auties00.parley.payload.Vp9PayloadRewriter;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;

import java.nio.ByteBuffer;
import java.util.Locale;

/// Rewrites the picture ids of the VP8 and VP9 packets one forwarded stream sends, so a receiver sees them continue
/// across a change of forwarded source; packets of other codecs pass through untouched.
///
/// A packet is copied once into a buffer the rewriter reuses, rewritten there and returned as a view of it, which stays
/// valid until the next call: the send stream copies the packet into its own output before that. The codec of each
/// packet is classified once per codec instance, not per packet.
///
/// A rewriter belongs to one forwarded stream and is not safe for concurrent use.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7741.html RFC 7741: RTP Payload Format for VP8 Video
/// @spec https://www.rfc-editor.org/rfc/rfc9628.html RFC 9628: RTP Payload Format for VP9 Video
/// @spec https://www.rfc-editor.org/rfc/rfc7667.html RFC 7667: RTP Topologies
final class ForwardedPayloadRewriter {
    /// The codecs whose payload carries a picture id.
    private enum Kind {
        /// VP8.
        VP8,
        /// VP9.
        VP9,
        /// Any other codec, whose packets pass through.
        OTHER
    }

    /// The codec the last packet carried, compared by identity, or `null`.
    private Codec lastCodec;
    /// The kind of [#lastCodec].
    private Kind lastKind = Kind.OTHER;
    /// The VP8 picture id rewriter, created on the first VP8 packet.
    private Vp8PayloadRewriter vp8;
    /// The VP9 picture id rewriter, created on the first VP9 packet.
    private Vp9PayloadRewriter vp9;
    /// The buffer packets are rewritten in, grown on demand.
    private ByteBuffer scratch = ByteBuffer.allocate(0);

    /// Marks a change of forwarded source, so the next pictures continue the numbering of the previous source.
    void switchSource() {
        if (vp8 != null) {
            vp8.switchSource();
        }
        if (vp9 != null) {
            vp9.switchSource();
        }
    }

    /// {@return `packet` with its picture id rewritten, a view of the rewriter's buffer valid until the next call, or
    /// `packet` itself for a codec without picture ids}
    ///
    /// @param codec  the codec the packet carries
    /// @param packet the packet as received from its source, which is left unchanged
    /// @throws PayloadFormatException if the payload descriptor is malformed
    RtpPacket rewrite(Codec codec, RtpPacket packet) throws PayloadFormatException {
        var kind = kindOf(codec);
        if (kind == Kind.OTHER) {
            return packet;
        }
        var length = packet.length();
        if (scratch.capacity() < length) {
            scratch = ByteBuffer.allocate(Math.max(length, 1500));
        }
        var bytes = scratch.clear().put(0, packet.buffer(), packet.buffer().position(), length).limit(length);
        var payload = bytes.slice(packet.headerLength(), length - packet.headerLength() - packet.paddingLength());
        if (kind == Kind.VP8) {
            if (vp8 == null) {
                vp8 = new Vp8PayloadRewriter();
            }
            vp8.rewrite(payload);
        } else {
            if (vp9 == null) {
                vp9 = new Vp9PayloadRewriter();
            }
            vp9.rewrite(payload);
        }
        try {
            return RtpPacket.parse(bytes);
        } catch (RtpFormatException exception) {
            throw new PayloadFormatException("the rewritten packet does not parse", exception);
        }
    }

    /// Closes the picture id of a VP8 packet the forwarder leaves out; packets of other codecs keep their ids, since
    /// VP9 and AV1 name references by id differences that a closed id would break, and so does a packet without a
    /// payload, which carries no picture (the header-only packet a `RAW_PACKETS` stream delivers for a sequence
    /// number spent on FEC or padding).
    ///
    /// @param codec  the codec the packet carries
    /// @param packet the packet as received from its source, which is left unchanged
    /// @throws PayloadFormatException if the payload descriptor is malformed
    void drop(Codec codec, RtpPacket packet) throws PayloadFormatException {
        if (packet.payloadLength() == 0 || kindOf(codec) != Kind.VP8) {
            return;
        }
        if (vp8 == null) {
            vp8 = new Vp8PayloadRewriter();
        }
        vp8.drop(packet.payload());
    }

    /// {@return the kind of a codec, classified once per codec instance}
    private Kind kindOf(Codec codec) {
        if (codec != lastCodec) {
            lastKind = switch (codec.name().toLowerCase(Locale.ROOT)) {
                case "vp8" -> Kind.VP8;
                case "vp9" -> Kind.VP9;
                default -> Kind.OTHER;
            };
            lastCodec = codec;
        }
        return lastKind;
    }
}
