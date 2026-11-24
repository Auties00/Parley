package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A receive stream places each redundant block of a RED packet by looking for the packets it took around the block's
/// position. A peer that sends consecutive packets one RTP tick apart sets the learned packet duration to one tick,
/// and then a 1200-byte RED packet of about 290 redundant blocks, either numbered far past the newest packet or sent
/// right after a packet that follows a long dropout, must not make each block walk thousands of sequence numbers under
/// the session lock every packet of the BUNDLE group and every send waits for.
@DisplayName("placing the redundant blocks of a hostile RED packet")
class RedBlockPlacementCpuTest {
    private static final long SSRC = 1111;
    private static final int RED = 63;
    private static final int OPUS = 111;

    private static ByteBuffer plain(int sequence, long timestamp) {
        return RtpPacketWriter.into(ByteBuffer.allocate(200)).ssrc(SSRC).payloadType(RED).sequence(sequence & 0xFFFF)
                .timestamp(timestamp).payload(ByteBuffer.wrap(new byte[]{OPUS, 1, 2, 3})).finish();
    }

    /// {@return a RED packet of `blocks` empty redundant blocks one tick apart before its primary, within 1200
    /// bytes}
    private static ByteBuffer hostile(int sequence, long timestamp, int blocks) {
        var payload = ByteBuffer.allocate(blocks * 4 + 5);
        for (var block = 0; block < blocks; block++) {
            var offset = block + 1;
            var rest = offset << 10;
            payload.put((byte) (0x80 | OPUS)).put((byte) (rest >>> 16)).put((byte) (rest >>> 8)).put((byte) rest);
        }
        payload.put((byte) OPUS).put(new byte[]{1, 2, 3, 4}).flip();
        return RtpPacketWriter.into(ByteBuffer.allocate(1300)).ssrc(SSRC).payloadType(RED).sequence(sequence & 0xFFFF)
                .timestamp(timestamp).payload(payload).finish();
    }

    @Test
    @DisplayName("costs about as much CPU as an ordinary packet when it is numbered far past the newest packet")
    void farPastNewest() {
        assertBounded((receiver, nanos, sequence, timestamp) -> hostile(sequence + 2000, timestamp + 2000, 290));
    }

    @Test
    @DisplayName("costs about as much CPU as an ordinary packet after a dropout that hides a pause")
    void afterDropout() {
        // A packet 2000 sequence numbers past the newest one, with a timestamp that disagrees with the gap, then RED
        // packets right after it: each block agrees with that packet and walks back across the dropout
        assertBounded((receiver, nanos, sequence, timestamp) -> {
            receiver.receive(plain(sequence + 2000, timestamp + 50_000), nanos);
            return hostile(sequence + 2001, timestamp + 50_001, 290);
        });
    }

    private interface Hostile {
        ByteBuffer packet(PacketReceiver receiver, long nanos, int sequence, long timestamp);
    }

    private static void assertBounded(Hostile hostile) {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        session.createReceiveStream(ReceiveStreamConfig.builder(OPUS, 48_000).ssrc(SSRC).redPayloadType(RED).build(),
                packet -> {
                }, sequence -> {
                });
        var receiver = net.right.rtpReceiver;
        var sequence = 1000;
        var timestamp = 100_000L;
        long ordinary = 0;
        long hostileCost = 0;
        // Several rounds, the last one measured, so both paths are compiled before they are timed
        for (var round = 0; round < 3; round++) {
            var start = System.nanoTime();
            for (var index = 0; index < 100_000; index++) {
                // consecutive packets one tick apart: the stream learns a packet duration of one tick
                receiver.receive(plain(sequence++, timestamp++), net.clock.nanos());
            }
            ordinary = (System.nanoTime() - start) / 100_000;
            var packet = hostile.packet(receiver, net.clock.nanos(), sequence, timestamp);
            assertTrue(packet.remaining() <= 1200, "the hostile packet is " + packet.remaining() + " bytes");
            start = System.nanoTime();
            for (var index = 0; index < 500; index++) {
                receiver.receive(packet.duplicate(), net.clock.nanos());
            }
            hostileCost = (System.nanoTime() - start) / 500;
            sequence += 3000;
            timestamp += 100_000;
        }
        assertTrue(hostileCost <= 50 * Math.max(ordinary, 1_000), "a 1200-byte RED packet cost " + hostileCost / 1000
                + " us under the session lock, an ordinary packet " + ordinary + " ns");
    }
}
