package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;

import static com.github.auties00.parley.payload.TestPackets.packet;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// The AV1 RTP payload format (section 5): "The temporal delimiter OBU, if present, SHOULD be removed when
/// transmitting, and MUST be ignored by receivers." A sender that keeps it puts it before the sequence header of a key
/// frame; [Av1Format#isKeyFrame(ByteBuffer)], which a forwarding unit asks of every packet to find a switch point,
/// must ignore it as the depacketizer does.
@DisplayName("AV1 key frame detection ignores a temporal delimiter the sender kept")
class Av1KeyFrameAfterTemporalDelimiterTest {
    private static final Av1Format FORMAT = new Av1Format(Codec.av1());

    @Test
    @DisplayName("a packet of a temporal delimiter and a sequence header is a key frame")
    void delimiterBeforeSequenceHeader() throws PayloadFormatException {
        var payload = new ByteArrayOutputStream();
        // Aggregation header: W=2, N=0 (a repeated sequence header that starts no new coded video sequence)
        payload.write(0x20);
        // First element, with its length: a temporal delimiter OBU header without size field
        payload.write(1);
        payload.write(0x10);
        // Last element, without its length: a sequence header OBU without size field
        payload.write(0x08);
        payload.writeBytes(Av1PayloadTest.SEQUENCE_HEADER);
        assertKeyFrame(payload.toByteArray(), true);
    }

    @Test
    @DisplayName("with W=0, every element carrying its length, the sequence header after the delimiter is found")
    void delimiterBeforeSequenceHeaderWithoutCount() throws PayloadFormatException {
        var payload = new ByteArrayOutputStream();
        payload.write(0x00);
        payload.write(1);
        payload.write(0x10);
        payload.write(1 + Av1PayloadTest.SEQUENCE_HEADER.length);
        payload.write(0x08);
        payload.writeBytes(Av1PayloadTest.SEQUENCE_HEADER);
        assertKeyFrame(payload.toByteArray(), true);
    }

    @Test
    @DisplayName("a temporal delimiter before a frame OBU is not a key frame")
    void delimiterBeforeFrame() throws PayloadFormatException {
        var payload = new ByteArrayOutputStream();
        payload.write(0x20);
        payload.write(1);
        payload.write(0x10);
        // OBU_FRAME header without size field, then some frame bytes
        payload.write(0x30);
        payload.writeBytes(new byte[]{0x10, 0x20, 0x30});
        assertKeyFrame(payload.toByteArray(), false);
    }

    private static void assertKeyFrame(byte[] bytes, boolean expected) throws PayloadFormatException {
        var parsed = FORMAT.depacketizer().parse(packet(96, false, 1, 0, ByteBuffer.wrap(bytes)));
        assertEquals(expected, parsed.keyFrame(), "the depacketizer's key frame flag");
        assertEquals(expected, FORMAT.isKeyFrame(ByteBuffer.wrap(bytes)), "Av1Format.isKeyFrame");
    }
}
