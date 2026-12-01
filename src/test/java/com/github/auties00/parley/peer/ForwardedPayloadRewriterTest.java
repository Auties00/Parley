package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/// The per-packet rewrite of forwarded VP8 payloads: picture ids continue across a source switch, the source packet is
/// left as received, and packets of codecs without picture ids pass through as they are.
@DisplayName("ForwardedPayloadRewriter")
class ForwardedPayloadRewriterTest {
    /// {@return a VP8 packet of `ssrc` whose payload descriptor carries the 15-bit `pictureId`}
    private static RtpPacket vp8(long ssrc, int sequence, int pictureId) throws Exception {
        var packet = ByteBuffer.allocate(40);
        packet.put((byte) 0x80).put((byte) 96).putShort((short) sequence).putInt(sequence * 3000).putInt((int) ssrc);
        packet.put((byte) 0x90).put((byte) 0x80).put((byte) (0x80 | (pictureId >> 8))).put((byte) pictureId);
        while (packet.hasRemaining()) {
            packet.put((byte) 7);
        }
        return RtpPacket.parse(packet.flip());
    }

    /// {@return the picture id of a VP8 packet with a 15-bit one}
    private static int pictureId(RtpPacket packet) {
        var payload = packet.payload();
        return ((payload.get(payload.position() + 2) & 0x7F) << 8) | (payload.get(payload.position() + 3) & 0xFF);
    }

    @Test
    @DisplayName("continues the picture ids across a source switch and leaves the received packet unchanged")
    void continuous() throws Exception {
        var rewriter = new ForwardedPayloadRewriter();
        var codec = Codec.vp8();
        var first = pictureId(rewriter.rewrite(codec, vp8(1, 1, 100)));
        assertEquals((first + 1) & 0x7FFF, pictureId(rewriter.rewrite(codec, vp8(1, 2, 101))));
        rewriter.switchSource();
        var other = vp8(2, 50, 7000);
        var rewritten = rewriter.rewrite(codec, other);
        assertEquals((first + 2) & 0x7FFF, pictureId(rewritten), "the new source continues the numbering");
        assertEquals(7000, pictureId(other), "the received packet is left as it was");
        assertEquals(other.length(), rewritten.length());
        assertEquals(other.ssrc(), rewritten.ssrc());
    }

    @Test
    @DisplayName("leaves the picture ids as they are for a dropped header-only packet, a number spent on FEC or padding")
    void dropHeaderOnly() throws Exception {
        var rewriter = new ForwardedPayloadRewriter();
        var codec = Codec.vp8();
        var first = pictureId(rewriter.rewrite(codec, vp8(1, 1, 100)));
        var empty = ByteBuffer.allocate(12);
        empty.put((byte) 0x80).put((byte) 96).putShort((short) 2).putInt(6000).putInt(1);
        rewriter.drop(codec, RtpPacket.parse(empty.flip()));
        assertEquals((first + 1) & 0x7FFF, pictureId(rewriter.rewrite(codec, vp8(1, 3, 101))),
                "the header-only packet closed no picture id");
    }

    @Test
    @DisplayName("passes packets of a codec without picture ids through")
    void passThrough() throws Exception {
        var rewriter = new ForwardedPayloadRewriter();
        var packet = vp8(1, 1, 5);
        assertSame(packet, rewriter.rewrite(Codec.opus(), packet));
    }
}
