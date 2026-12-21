package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;

import java.nio.ByteBuffer;

/// Builds the small RTP packets the loss recovery tests inject: a payload of the sequence number's two bytes and one
/// more, on a 3000-tick timestamp step.
final class TestRtp {
    private TestRtp() {
    }

    static ByteBuffer packet(long ssrc, int sequence, int payloadType) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(ssrc).payloadType(payloadType)
                .sequence(sequence & 0xFFFF).timestamp(3000L * sequence)
                .payload(ByteBuffer.wrap(new byte[]{(byte) sequence, (byte) (sequence >> 8), 42})).finish();
    }
}
