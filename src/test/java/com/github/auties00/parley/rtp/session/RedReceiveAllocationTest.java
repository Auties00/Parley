package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.fec.Red;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.SplittableRandom;
import java.util.function.IntFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Bounds the allocation of receiving a RED packet: the session parses the RED block layout into a per-stream
/// scratch and rebuilds the primary into one array, so a packet costs its view, the rebuilt array and the view the
/// stream holds, with no block list, header arrays or intermediate buffers. The bounds sit between the cost of
/// those (measured at up to about 1,580 and 520 bytes, the first in a JVM that ran the other session tests) and the
/// cost with a block list per packet (about 1,790 and 1,020).
@DisplayName("RED receive allocation")
class RedReceiveAllocationTest {
    private static final long SSRC = 0x11223344L;

    /// A session with one receive stream, fed through the receiver its transport is given.
    private static final class Receiver implements AutoCloseable {
        private long now = 1_000_000_000L;
        private PacketReceiver receiver;
        private final RtpSession session;
        private int delivered;

        private Receiver(HeaderExtensionMap extensions, ReceiveStreamConfig.Builder config) {
            var transport = new SessionTransport() {
                @Override
                public void sendRtp(ByteBuffer plainRtp) {
                }

                @Override
                public void sendRtcp(ByteBuffer plainCompoundRtcp) {
                }

                @Override
                public void setRtpReceiver(PacketReceiver packetReceiver) {
                    receiver = packetReceiver;
                }

                @Override
                public void setRtcpReceiver(PacketReceiver packetReceiver) {
                }

                @Override
                public int protectionOverhead() {
                    return 0;
                }
            };
            // seed: the session's own SSRC and sequence choices are irrelevant to the allocation measured
            var random = new SplittableRandom(1);
            session = RtpSession.builder(transport).clock(() -> now).manualTimers().random(random)
                    .localSsrc(0x2000).cname("receiver").extensions(extensions).build();
            session.createReceiveStream(config.build(), packet -> delivered++, sequence -> {
            });
        }

        /// {@return the bytes allocated per packet over `count` packets after a warm-up, the packet of index `i`
        /// written by `packets`}
        private double bytesPerPacket(IntFunction<ByteBuffer> packets, int count) {
            var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
            var thread = Thread.currentThread().threadId();
            for (var index = 0; index < 40_000; index++) {
                receive(packets, index);
            }
            var before = bean.getThreadAllocatedBytes(thread);
            for (var index = 40_000; index < 40_000 + count; index++) {
                receive(packets, index);
            }
            return (double) (bean.getThreadAllocatedBytes(thread) - before) / count;
        }

        private void receive(IntFunction<ByteBuffer> packets, int index) {
            now += 20_000_000L;
            receiver.receive(packets.apply(index), now);
            if ((index & 31) == 31) {
                session.tick();
            }
        }

        @Override
        public void close() {
            session.close();
        }
    }

    @Test
    @DisplayName("receives a ULPFEC-in-RED video packet without a block list per packet")
    void ulpfecMedia() {
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID));
        var config = ReceiveStreamConfig.builder(96, 90_000).mid("0").extensions(extensions)
                .fec(new FecConfig.Ulpfec(100, 101, 10));
        var red = new byte[1001];
        red[0] = 96;
        red[1] = 0x10;
        var packet = RtpPacketWriter.into(ByteBuffer.allocate(1200)).ssrc(SSRC).payloadType(100).sequence(0)
                .timestamp(0).extension(1, new Mid("0").encode()).payload(ByteBuffer.wrap(red)).finish();
        var bytes = new byte[packet.remaining()];
        packet.get(bytes);
        var buffer = ByteBuffer.wrap(bytes);
        try (var receiver = new Receiver(extensions, config)) {
            var perPacket = receiver.bytesPerPacket(index -> {
                buffer.putShort(2, (short) index).putInt(4, 3000 * index);
                return buffer.clear();
            }, 50_000);
            assertEquals(90_000, receiver.delivered);
            assertTrue(perPacket < 1_680, "a ULPFEC-in-RED media packet allocates " + perPacket + " bytes");
        }
    }

    @Test
    @DisplayName("receives a RED audio packet with one redundant block without a block list per packet")
    void redAudio() {
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID));
        var config = ReceiveStreamConfig.builder(111, 48_000).mid("0").redPayloadType(63).extensions(extensions);
        var frame = new byte[120];
        frame[0] = (byte) 0xF8;
        var body = Red.encode(List.of(new Red.Redundant(111, 960, ByteBuffer.wrap(frame))), 111,
                ByteBuffer.wrap(frame));
        var packet = RtpPacketWriter.into(ByteBuffer.allocate(400)).ssrc(SSRC).payloadType(63).sequence(0)
                .timestamp(0).extension(1, new Mid("0").encode()).payload(body).finish();
        var bytes = new byte[packet.remaining()];
        packet.get(bytes);
        var buffer = ByteBuffer.wrap(bytes);
        try (var receiver = new Receiver(extensions, config)) {
            var perPacket = receiver.bytesPerPacket(index -> {
                buffer.putShort(2, (short) index).putInt(4, 960 * index);
                return buffer.clear();
            }, 50_000);
            assertEquals(90_000, receiver.delivered);
            assertTrue(perPacket < 700, "a RED audio packet allocates " + perPacket + " bytes");
        }
    }
}
