package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.harness.cost.CostWorkload;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.RtpPacketWriter;

import java.nio.ByteBuffer;
import java.util.List;

/// The cost workloads of an RTP session's receive path: one hostile RED packet (RFC 2198) of many redundant blocks,
/// received after a stream that learned a packet duration of one RTP tick, so each block's place is a sequence number
/// the stream may look for among the packets it took. The cost of the packet is a function of its bytes: it grows
/// with its blocks, and does not grow with how far its number lies past the newest packet, or past a dropout. Each run
/// also receives one ordinary packet first (step `ordinary`), the unit a hostile packet's cost is bounded by.
public final class RtpCostWorkloads {
    private static final long SSRC = 1111;
    private static final int RED = 63;
    private static final int OPUS = 111;
    /// The ordinary packets the stream takes first, consecutive and one tick apart.
    private static final int ORDINARY = 3000;
    /// The redundant blocks of a hostile packet whose distance grows: the most that fit 1200 bytes.
    private static final int BLOCKS = 288;

    private RtpCostWorkloads() {
        throw new AssertionError();
    }

    private static ByteBuffer plain(int sequence, long timestamp) {
        return RtpPacketWriter.into(ByteBuffer.allocate(200)).ssrc(SSRC).payloadType(RED).sequence(sequence & 0xFFFF)
                .timestamp(timestamp).payload(ByteBuffer.wrap(new byte[]{OPUS, 1, 2, 3})).finish();
    }

    /// {@return a RED packet of `blocks` empty redundant blocks, one tick apart, before its primary}
    private static ByteBuffer hostile(int sequence, long timestamp, int blocks) {
        var payload = ByteBuffer.allocate(blocks * 4 + 5);
        for (var block = 0; block < blocks; block++) {
            var rest = (block + 1) << 10;
            payload.put((byte) (0x80 | OPUS)).put((byte) (rest >>> 16)).put((byte) (rest >>> 8)).put((byte) rest);
        }
        payload.put((byte) OPUS).put(new byte[]{1, 2, 3, 4}).flip();
        return RtpPacketWriter.into(ByteBuffer.allocate(1300)).ssrc(SSRC).payloadType(RED).sequence(sequence & 0xFFFF)
                .timestamp(timestamp).payload(payload).finish();
    }

    /// The stream before the hostile packet, and what makes that packet.
    private abstract static class Red implements CostWorkload {
        /// {@return the hostile packet at `size`, after what the receiver must take first}
        abstract ByteBuffer packet(PacketReceiver receiver, long nanos, int sequence, long timestamp, int size);

        @Override
        public Run prepare(int size) {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).build();
            session.createReceiveStream(ReceiveStreamConfig.builder(OPUS, 48_000).ssrc(SSRC).redPayloadType(RED)
                    .build(), packet -> {
            }, sequence -> {
            });
            var receiver = net.right.rtpReceiver;
            var sequence = 1000;
            var timestamp = 100_000L;
            for (var index = 0; index < ORDINARY; index++) {
                receiver.receive(plain(sequence++, timestamp++), net.clock.nanos());
            }
            var ordinary = plain(sequence++, timestamp++);
            var packet = packet(receiver, net.clock.nanos(), sequence, timestamp, size);
            if (packet.remaining() > 1200) {
                throw new IllegalStateException("the hostile packet is " + packet.remaining() + " bytes");
            }
            var bytes = packet.remaining();
            return new Run(bytes, List.of(new Step("ordinary", () -> receiver.receive(ordinary, net.clock.nanos())),
                    new Step("receive", () -> receiver.receive(packet, net.clock.nanos()))), session::close);
        }
    }

    /// A RED packet of `size` blocks numbered 2000 past the newest packet.
    public static final class RedBlocks extends Red {
        @Override
        ByteBuffer packet(PacketReceiver receiver, long nanos, int sequence, long timestamp, int size) {
            return hostile(sequence + 2000, timestamp + 2000, size);
        }
    }

    /// A RED packet of [#BLOCKS] blocks numbered `size` past the newest packet.
    public static final class RedDistance extends Red {
        @Override
        ByteBuffer packet(PacketReceiver receiver, long nanos, int sequence, long timestamp, int size) {
            return hostile(sequence + size, timestamp + size, BLOCKS);
        }
    }

    /// A RED packet of [#BLOCKS] blocks right after a packet `size` past the newest one whose timestamp disagrees with
    /// the gap, so each block agrees with that packet and its place lies back across the dropout.
    public static final class RedAfterDropout extends Red {
        @Override
        ByteBuffer packet(PacketReceiver receiver, long nanos, int sequence, long timestamp, int size) {
            receiver.receive(plain(sequence + size, timestamp + 50_000), nanos);
            return hostile(sequence + size + 1, timestamp + 50_001, BLOCKS);
        }
    }

    /// `size` consecutive ordinary packets received through the session, one tick apart, after the same history of
    /// [#ORDINARY] packets: each costs what any packet costs, so the step grows with the packets and not with what the
    /// stream took before them (an allocation or a scan per packet that grows with its history fails here).
    public static final class Received implements CostWorkload {
        @Override
        public Run prepare(int size) {
            var net = new TestNetwork();
            var session = net.session(net.right, 20).build();
            session.createReceiveStream(ReceiveStreamConfig.builder(OPUS, 48_000).ssrc(SSRC).redPayloadType(RED)
                    .build(), packet -> {
            }, sequence -> {
            });
            var receiver = net.right.rtpReceiver;
            var sequence = 1000;
            var timestamp = 100_000L;
            for (var index = 0; index < ORDINARY; index++) {
                receiver.receive(plain(sequence++, timestamp++), net.clock.nanos());
            }
            var packets = new java.util.ArrayList<ByteBuffer>(size);
            for (var index = 0; index < size; index++) {
                packets.add(plain(sequence++, timestamp++));
            }
            return new Run(size, List.of(new Step("receive", () -> {
                for (var packet : packets) {
                    receiver.receive(packet, net.clock.nanos());
                }
            })), session::close);
        }
    }
}
