package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.fec.FecEncoder;
import com.github.auties00.parley.rtp.fec.FecFormat;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/// RFC 3550 appendix A.1 refuses a single packet whose sequence number jumps more than `MAX_DROPOUT` (3000) ahead:
/// only a second sequential packet confirms a restart. A receive stream must therefore keep delivering the in-order
/// packets that follow one stray packet far ahead, instead of taking the stray packet as the newest one and
/// discarding every packet behind it as too old.
@DisplayName("a single packet far ahead of the sequence")
class StrayForwardJumpPacketTest {
    private static ByteBuffer rtp(int sequence, long timestamp) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence & 0xFFFF)
                .timestamp(timestamp).ssrc(500).payload(ByteBuffer.wrap(new byte[]{1, 2})).finish();
    }

    private static ByteBuffer rtx(int rtxSequence, int originalSequence, long timestamp) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(97).sequence(rtxSequence)
                .timestamp(timestamp).ssrc(501)
                .payload(ByteBuffer.wrap(new byte[]{(byte) (originalSequence >>> 8), (byte) originalSequence, 1, 2}))
                .finish();
    }

    @ParameterizedTest(name = "jump {0}")
    @ValueSource(ints = {5_000, 20_000, 32_767})
    @DisplayName("the in-order packets after one stray network packet are delivered")
    void inOrderPacketsDelivered(int jump) {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var delivered = new ArrayList<Integer>();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(500).build(),
                packet -> delivered.add(packet.sequence()), sequence -> {
                });
        for (var index = 0; index < 100; index++) {
            net.right.rtpReceiver.receive(rtp(1_000 + index, index * 3000L), net.clock.nanos());
            net.clock.advanceMillis(10);
        }
        delivered.clear();
        // one stray packet far ahead of the stream: A.1 marks it bad_seq and does not count it as valid
        var stray = (1_100 + jump) & 0xFFFF;
        net.right.rtpReceiver.receive(rtp(stray, 300_000), net.clock.nanos());
        for (var index = 100; index < 200; index++) {
            net.right.rtpReceiver.receive(rtp(1_000 + index, index * 3000L), net.clock.nanos());
            net.clock.advanceMillis(10);
        }
        delivered.remove(Integer.valueOf(stray));
        assertEquals(100, delivered.size(), "in-order packets delivered after the stray one: " + delivered.size()
                + " of 100");
    }

    @Test
    @DisplayName("a late retransmission of the old numbering after a backward restart does not stall the new one")
    void lateRetransmissionAfterRestart() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var delivered = new ArrayList<Integer>();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(500).rtxSsrc(501)
                        .rtxPayloadType(97, 96).build(),
                packet -> delivered.add(packet.sequence()), sequence -> {
                });
        for (var index = 0; index < 100; index++) {
            net.right.rtpReceiver.receive(rtp(10_000 + index, index * 3000L), net.clock.nanos());
            net.clock.advanceMillis(10);
        }
        // the source restarts its numbering 5000 lower (A.1 follows it on the second sequential packet)
        for (var index = 0; index < 10; index++) {
            net.right.rtpReceiver.receive(rtp(5_000 + index, 300_000 + index * 3000L), net.clock.nanos());
            net.clock.advanceMillis(10);
        }
        // a retransmission the old numbering was owed arrives late on the RTX SSRC
        net.right.rtpReceiver.receive(rtx(7, 10_090, 90 * 3000L), net.clock.nanos());
        delivered.clear();
        for (var index = 10; index < 110; index++) {
            net.right.rtpReceiver.receive(rtp(5_000 + index, 300_000 + index * 3000L), net.clock.nanos());
            net.clock.advanceMillis(10);
        }
        delivered.remove(Integer.valueOf(10_090));
        assertEquals(100, delivered.size(), "packets of the new numbering delivered after the late retransmission: "
                + delivered.size() + " of 100");
    }

    @Test
    @DisplayName("a ULPFEC packet protecting a packet of another numbering does not stall the stream")
    void ulpfecOfAnotherNumbering() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var delivered = new ArrayList<Integer>();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(500)
                        .fec(new FecConfig.Ulpfec(100, 101, 10)).build(),
                packet -> delivered.add(packet.sequence()), sequence -> {
                });
        for (var index = 0; index < 100; index++) {
            net.right.rtpReceiver.receive(rtp(1_000 + index, index * 3000L), net.clock.nanos());
            net.clock.advanceMillis(10);
        }
        // ULPFEC that names sequence numbers 10000 away (a stale FEC packet from before a renumbering, or one an SFU
        // forwarded with its upstream numbers) and protects a single packet, which the decoder rebuilds at once
        var encoder = FecEncoder.create(FecFormat.ULPFEC, 500, 100);
        encoder.add(rtp(11_100, 999_000));
        var fec = encoder.flush().getFirst();
        var red = ByteBuffer.allocate(1 + fec.remaining()).put((byte) 101).put(fec).flip();
        net.right.rtpReceiver.receive(RtpPacketWriter.into(ByteBuffer.allocate(512)).payloadType(100)
                .sequence(1_100).timestamp(100 * 3000L).ssrc(500).payload(red).finish(), net.clock.nanos());
        delivered.clear();
        for (var index = 101; index < 201; index++) {
            net.right.rtpReceiver.receive(rtp(1_000 + index, index * 3000L), net.clock.nanos());
            net.clock.advanceMillis(10);
        }
        delivered.remove(Integer.valueOf(11_100));
        assertEquals(100, delivered.size(), "in-order packets delivered after the ULPFEC packet: "
                + delivered.size() + " of 100");
    }
}
