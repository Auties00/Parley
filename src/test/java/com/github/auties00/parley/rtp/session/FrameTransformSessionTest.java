package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Drives [FrameTransform]s end to end through two sessions over [TestNetwork]: per packet on the send and receive
/// streams, and per frame on the send stream and in the playout buffer and frame assembler, with the sealing transform
/// of [CustomFormats] writing into its declared headroom and tailroom.
@DisplayName("frame and packet transforms")
class FrameTransformSessionTest {
    private static final long SSRC = 3131;

    /// {@return the bytes of a buffer, from position to limit}
    private static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }

    /// {@return `length` bytes of a pattern of `seed`}
    private static byte[] pattern(int seed, int length) {
        var out = new byte[length];
        for (var index = 0; index < length; index++) {
            out[index] = (byte) (seed * 13 + index);
        }
        return out;
    }

    @Nested
    @DisplayName("per packet")
    class PerPacket {
        private final TestNetwork net = new TestNetwork();
        private final RtpSession left = net.session(net.left, 10).build();
        private final RtpSession right = net.session(net.right, 20).build();
        private final RtpSendStream send = left.createSendStream(SendStreamConfig.builder("a", SSRC, 111, 48_000)
                .build());
        private final RtpReceiveStream receive = right.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000)
                .ssrc(SSRC).build());
        private final List<RtpPacket> received = new ArrayList<>();

        PerPacket() {
            receive.setPacketReceiver(packet -> received.add(packet.copy()));
        }

        private void sendPayload(int index, byte[] payload) throws Exception {
            RtpSessionTest.send(send, List.of(ByteBuffer.wrap(payload)), 960L * index, true, Map.of(),
                    OutgoingPacketScheduler.Priority.AUDIO);
            net.deliver();
        }

        @Test
        @DisplayName("seals each payload on the wire and opens it before the receiver")
        void roundTrip() throws Exception {
            var seal = new CustomFormats.Seal();
            send.setPacketTransform(seal);
            receive.setPacketTransform(new CustomFormats.Open());
            assertSame(seal, send.packetTransform());
            for (var index = 0; index < 20; index++) {
                sendPayload(index, pattern(index, 40 + index));
            }
            assertEquals(20, received.size());
            for (var index = 0; index < 20; index++) {
                var wire = net.left.sentRtp.get(index);
                assertEquals(44 + index, wire.payloadLength(), "the wire payload carries the magic and the sum");
                assertEquals(CustomFormats.MAGIC, wire.payload().getShort(0) & 0xFFFF);
                var packet = received.get(index);
                assertArrayEquals(pattern(index, 40 + index), bytes(packet.payload()));
                assertEquals(wire.sequence(), packet.sequence());
                assertEquals(wire.timestamp(), packet.timestamp());
                assertEquals(SSRC, packet.ssrc());
            }
            assertEquals(0, receive.transformDrops());
            assertEquals(0, send.transformDrops());
        }

        @Test
        @DisplayName("drops the packets the receive transform rejects, counting them")
        void receiveDrops() throws Exception {
            receive.setPacketTransform(new CustomFormats.Open());
            for (var index = 0; index < 5; index++) {
                sendPayload(index, pattern(index, 30));
            }
            assertEquals(0, received.size());
            assertEquals(5, receive.transformDrops());
        }

        @Test
        @DisplayName("drops a frame whose transform leaves its declared room, counting it")
        void sendOutsideRoom() throws Exception {
            send.setPacketTransform((ssrc, timestamp, buffer, offset, length) ->
                    FrameTransform.range(offset, length + 1));
            sendPayload(0, pattern(0, 30));
            assertEquals(0, net.left.sentRtp.size());
            assertEquals(1, send.transformDrops());
        }

        @Test
        @DisplayName("drops a payload whose transform returns a negative length, counting it")
        void sendNegativeLength() throws Exception {
            send.setPacketTransform((ssrc, timestamp, buffer, offset, length) -> (long) offset << 32 | 0xFFFF_FFFFL);
            sendPayload(0, pattern(0, 30));
            assertEquals(0, net.left.sentRtp.size());
            assertEquals(1, send.transformDrops());
            assertFalse(FrameTransform.isWithin((long) 10 << 32 | 0xFFFF_FFFFL, 10, 5, 0, 0));
        }

        @ParameterizedTest(name = "{0}")
        @ValueSource(strings = {"red", "ulpfec", "flexfec"})
        @DisplayName("seals the payloads RED and FEC carry, and opens a packet FEC recovers or RED repeats")
        void redundancy(String scheme) throws Exception {
            var net = new TestNetwork();
            var left = net.session(net.left, 10).build();
            var right = net.session(net.right, 20).build();
            var config = SendStreamConfig.builder("v", SSRC, 96, 90_000);
            var receiving = ReceiveStreamConfig.builder(96, 90_000).ssrc(SSRC);
            switch (scheme) {
                case "red" -> {
                    config.red(new RedConfig(100, 1, 1_000));
                    receiving.redPayloadType(100);
                }
                case "ulpfec" -> {
                    config.fec(new FecConfig.Ulpfec(100, 101, 100));
                    receiving.fec(new FecConfig.Ulpfec(100, 101, 0));
                }
                default -> {
                    config.fec(new FecConfig.Flexfec(98, 5555, false, 100));
                    receiving.fec(new FecConfig.Flexfec(98, 5555, false, 0));
                }
            }
            var stream = left.createSendStream(config.build());
            var rx = right.createReceiveStream(receiving.build());
            var got = new java.util.TreeMap<Long, byte[]>();
            rx.setPacketReceiver(packet -> got.put(packet.timestamp(), bytes(packet.payload())));
            stream.setPacketTransform(new CustomFormats.Seal());
            rx.setPacketTransform(new CustomFormats.Open());
            // The third media packet is lost, after two that tell the receiver the timestamp step; RED repeats it in
            // the fourth, FEC rebuilds it from its parity
            var media = new int[1];
            net.left.dropRtp = packet -> packet.ssrc() == SSRC && packet.payloadType() != 101
                    && !(packet.payloadType() == 100 && packet.payload().get(0) == 101) && ++media[0] == 3;
            for (var index = 0; index < 5; index++) {
                RtpSessionTest.send(stream, List.of(ByteBuffer.wrap(pattern(index, 60 + index))), 3_000L * index,
                        true, Map.of(), OutgoingPacketScheduler.Priority.VIDEO);
                net.clock.advanceMillis(20);
                net.deliver();
            }
            assertEquals(5, got.size(), "delivered " + got.keySet() + ", transform drops " + rx.transformDrops());
            for (var index = 0; index < 5; index++) {
                assertArrayEquals(pattern(index, 60 + index), got.get(3_000L * index), "payload " + index);
            }
            if (!scheme.equals("red")) {
                assertEquals(1, rx.statistics().packetsRecovered());
            }
            assertEquals(0, rx.transformDrops());
            left.close();
            right.close();
        }

        @Test
        @DisplayName("sends retransmissions with the sealed bytes the packet first carried")
        void retransmission() throws Exception {
            var nack = new TestNetwork();
            var sender = nack.session(nack.left, 10).build();
            var receiver = nack.session(nack.right, 20).build();
            var stream = sender.createSendStream(SendStreamConfig.builder("v", SSRC, 96, 90_000)
                    .feedback(Set.of(FeedbackMechanism.NACK)).build());
            var receiving = receiver.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(SSRC)
                    .feedback(Set.of(FeedbackMechanism.NACK)).build());
            var got = new ArrayList<RtpPacket>();
            receiving.setPacketReceiver(packet -> got.add(packet.copy()));
            stream.setPacketTransform(new CustomFormats.Seal());
            receiving.setPacketTransform(new CustomFormats.Open());
            nack.left.dropRtp = packet -> nack.left.sentRtp.size() == 2;
            for (var index = 0; index < 4; index++) {
                RtpSessionTest.send(stream, List.of(ByteBuffer.wrap(pattern(index, 50))), 3_000L * index, true,
                        Map.of(), OutgoingPacketScheduler.Priority.VIDEO);
                nack.deliver();
                nack.clock.advanceMillis(10);
                sender.tick();
                receiver.tick();
                nack.deliver();
            }
            for (var step = 0; step < 50 && got.size() < 4; step++) {
                nack.clock.advanceMillis(10);
                sender.tick();
                receiver.tick();
                nack.deliver();
            }
            assertEquals(4, got.size(), "the lost packet was retransmitted");
            for (var packet : got) {
                var index = (int) (packet.timestamp() / 3_000L);
                assertArrayEquals(pattern(index, 50), bytes(packet.payload()));
            }
            assertEquals(0, receiving.transformDrops());
        }

        @Test
        @DisplayName("passes payloads through unchanged without a transform")
        void none() throws Exception {
            assertSame(FrameTransform.NONE, send.packetTransform());
            sendPayload(0, pattern(0, 30));
            assertArrayEquals(pattern(0, 30), bytes(received.getFirst().payload()));
            assertThrows(NullPointerException.class, () -> send.setPacketTransform(null));
        }
    }

    @Nested
    @DisplayName("per frame")
    class PerFrame {
        private final TestNetwork net = new TestNetwork();
        private final RtpSession left = net.session(net.left, 10).build();
        private final RtpSession right = net.session(net.right, 20).build();

        @Test
        @DisplayName("seals each video frame before packetization and opens it once assembled")
        void video() throws Exception {
            var format = new CustomFormats.ChunkFormat(Codec.of(CustomFormats.CHUNK, 90_000));
            var send = left.createSendStream(SendStreamConfig.builder("v", SSRC, 96, 90_000).build());
            send.setFrameTransform(new CustomFormats.Seal());
            var assembler = VideoFrameAssembler.create(format, VideoAssemblerConfig.defaults().withClock(net.clock),
                    FeedbackSink.NONE);
            assembler.setFrameTransform(new CustomFormats.Open());
            var receive = right.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(SSRC).build());
            receive.setPacketReceiver(packet -> assembler.insert(packet, net.clock.nanos()));
            var packetizer = format.packetizer();
            var frames = new ArrayList<EncodedFrame>();
            for (var index = 0; index < 6; index++) {
                var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(pattern(index, 2_500)), 3_000L * index,
                        index == 0);
                send.send(frame, packetizer, OutgoingPacketScheduler.Priority.VIDEO);
                net.deliver();
                net.clock.advanceMillis(33);
                assembler.poll().ifPresent(frames::add);
            }
            for (var step = 0; step < 10; step++) {
                net.clock.advanceMillis(33);
                assembler.poll().ifPresent(frames::add);
            }
            assertEquals(6, frames.size());
            for (var index = 0; index < frames.size(); index++) {
                assertArrayEquals(pattern(index, 2_500), bytes(frames.get(index).data()));
            }
            var wire = 0;
            for (var packet : net.left.sentRtp) {
                wire += packet.payloadLength() - 1;
            }
            assertEquals(6 * 2_504, wire, "each frame carries its magic and sum once, not per packet");
            assertTrue(net.left.sentRtp.size() > 6, "frames span packets");
        }

        @Test
        @DisplayName("seals each audio frame and opens it in the playout buffer")
        void audio() throws Exception {
            var format = new CustomFormats.SpeechFormat(Codec.of(CustomFormats.SPEECH, 16_000));
            var send = left.createSendStream(SendStreamConfig.builder("a", SSRC, 120, 16_000).build());
            send.setFrameTransform(new CustomFormats.Seal());
            var buffer = AudioPlayoutBuffer.create(format, AudioPlayoutConfig.defaults().withClock(net.clock)
                    .withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)));
            buffer.setFrameTransform(new CustomFormats.Open());
            var receive = right.createReceiveStream(ReceiveStreamConfig.builder(120, 16_000).ssrc(SSRC).build());
            receive.setPacketReceiver(packet -> buffer.insert(packet, net.clock.nanos()));
            var packetizer = format.packetizer();
            var played = new ArrayList<EncodedFrame>();
            for (var index = 0; index < 20; index++) {
                var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(pattern(index, 20)),
                        (long) index * CustomFormats.SpeechFormat.FRAME_TICKS, true);
                send.send(frame, packetizer, OutgoingPacketScheduler.Priority.AUDIO);
                net.deliver();
                for (var millis = 0; millis < 20; millis++) {
                    net.clock.advanceMillis(1);
                    buffer.poll().ifPresent(outcome -> {
                        if (outcome instanceof AudioPlayout.Frame(var out, var ignored)) {
                            played.add(out);
                        }
                    });
                }
            }
            assertTrue(played.size() >= 16, "played " + played.size());
            for (var frame : played) {
                var index = (int) (frame.rtpTimestamp() / CustomFormats.SpeechFormat.FRAME_TICKS);
                assertArrayEquals(pattern(index, 20), bytes(frame.data()));
            }
            assertEquals(24, net.left.sentRtp.getFirst().payloadLength());
        }

        @Test
        @DisplayName("drops a frame its transform drops, sending nothing of it")
        void sendDrop() throws Exception {
            var format = PayloadFormat.of(Codec.of("video/x-opaque", 90_000));
            var send = left.createSendStream(SendStreamConfig.builder("v", SSRC, 96, 90_000).build());
            send.setFrameTransform((ssrc, timestamp, buffer, offset, length) -> FrameTransform.DROP);
            send.send(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(pattern(1, 100)), 0, true),
                    format.packetizer(), OutgoingPacketScheduler.Priority.VIDEO);
            assertEquals(0, net.left.sentRtp.size());
            assertEquals(1, send.transformDrops());
        }
    }
}
