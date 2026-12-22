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
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.sframe.SFrameBaseKey;
import com.github.auties00.parley.sframe.SFrameCipherSuite;
import com.github.auties00.parley.sframe.SFrameContext;
import com.github.auties00.parley.sframe.SFrameTransform;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// SFrame end to end through two [RtpSession]s over [TestNetwork], through [SFrameTransform]: per packet on the send
/// and receive streams (audio), per frame before packetization and after assembly (video over a format that reads
/// nothing of the frame), audio frames opened in the playout buffer, a key rotation while media flows, and packets a
/// forwarder tampers with or replays.
@DisplayName("SFrame through RTP sessions")
class SFrameSessionTest {
    private static final long SSRC = 4242;
    private static final SFrameBaseKey KEY = SFrameBaseKey.of("an end-to-end key".getBytes(StandardCharsets.US_ASCII));
    private static final SFrameBaseKey NEXT_KEY = SFrameBaseKey.of("the next one".getBytes(StandardCharsets.US_ASCII));

    private static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }

    private static byte[] pattern(int seed, int length) {
        var out = new byte[length];
        for (var index = 0; index < length; index++) {
            out[index] = (byte) (seed * 13 + index);
        }
        return out;
    }

    /// {@return a copy of the bytes a packet was sent as}
    private static byte[] wireBytes(RtpPacket packet) {
        var out = new byte[packet.length()];
        packet.backingBuffer().get(packet.offset(), out);
        return out;
    }

    private static SFrameContext sender(SFrameCipherSuite suite, long keyId) {
        var context = SFrameContext.of(suite);
        context.addEncryptionKey(keyId, KEY);
        return context;
    }

    private static SFrameContext receiver(SFrameCipherSuite suite, long keyId) {
        var context = SFrameContext.of(suite);
        context.addDecryptionKey(keyId, KEY);
        return context;
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(SFrameCipherSuite.Standard.class)
    @DisplayName("seals each audio payload on the wire and opens it before the receiver, per packet")
    void perPacket(SFrameCipherSuite.Standard suite) throws Exception {
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var right = net.session(net.right, 20).build();
        var send = left.createSendStream(SendStreamConfig.builder("a", SSRC, 111, 48_000).build());
        var receive = right.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).ssrc(SSRC).build());
        var received = new ArrayList<RtpPacket>();
        receive.setPacketReceiver(packet -> received.add(packet.copy()));
        var senderContext = sender(suite, 1);
        var receiverContext = receiver(suite, 1);
        send.setPacketTransform(SFrameTransform.encrypting(senderContext, 1));
        receive.setPacketTransform(SFrameTransform.decrypting(receiverContext));
        for (var index = 0; index < 30; index++) {
            RtpSessionTest.send(send, List.of(ByteBuffer.wrap(pattern(index, 60 + index))), 960L * index, true,
                    Map.of(), OutgoingPacketScheduler.Priority.AUDIO);
            net.deliver();
        }
        assertEquals(30, received.size());
        for (var index = 0; index < 30; index++) {
            var wire = net.left.sentRtp.get(index);
            var header = index < 8 ? 1 : 2;
            assertEquals(header + 60 + index + suite.tagLength(), wire.payloadLength(),
                    "the wire payload is an SFrame ciphertext");
            assertFalse(java.util.Arrays.equals(pattern(index, 60 + index),
                    java.util.Arrays.copyOfRange(bytes(wire.payload()), header, header + 60 + index)));
            assertArrayEquals(pattern(index, 60 + index), bytes(received.get(index).payload()));
            assertEquals(wire.sequence(), received.get(index).sequence());
        }
        assertEquals(30, receiverContext.statistics().decrypted());
        assertEquals(0, receive.transformDrops());
        left.close();
        right.close();
    }

    @Test
    @DisplayName("drops packets a forwarder tampers with, and packets it replays, counting both")
    void tamperAndReplay() throws Exception {
        var suite = SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_80;
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var right = net.session(net.right, 20).build();
        var send = left.createSendStream(SendStreamConfig.builder("a", SSRC, 111, 48_000).build());
        var receive = right.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).ssrc(SSRC).build());
        var received = new ArrayList<RtpPacket>();
        receive.setPacketReceiver(packet -> received.add(packet.copy()));
        var receiverContext = receiver(suite, 1);
        send.setPacketTransform(SFrameTransform.encrypting(sender(suite, 1), 1));
        receive.setPacketTransform(SFrameTransform.decrypting(receiverContext));
        // The forwarder holds back the third packet and delivers it with one payload bit flipped
        net.left.dropRtp = packet -> net.left.sentRtp.size() == 3;
        for (var index = 0; index < 5; index++) {
            RtpSessionTest.send(send, List.of(ByteBuffer.wrap(pattern(index, 40))), 960L * index, true, Map.of(),
                    OutgoingPacketScheduler.Priority.AUDIO);
            net.deliver();
        }
        assertEquals(4, received.size());
        var tampered = wireBytes(net.left.sentRtp.get(2));
        tampered[net.left.sentRtp.get(2).headerLength() + 4] ^= 0x10;
        net.right.rtpReceiver.receive(ByteBuffer.wrap(tampered), net.clock.nanos());
        assertEquals(4, received.size());
        assertEquals(1, receiverContext.statistics().authenticationFailures());
        assertEquals(1, receive.transformDrops());

        // The forwarder replays the ciphertext of the first packet in a fresh packet of the same payload length, under
        // a fresh sequence number and timestamp
        net.left.dropRtp = packet -> true;
        RtpSessionTest.send(send, List.of(ByteBuffer.wrap(pattern(9, 40))), 960L * 5, true, Map.of(),
                OutgoingPacketScheduler.Priority.AUDIO);
        var fresh = net.left.sentRtp.getLast();
        var replayed = wireBytes(fresh);
        var stolen = bytes(net.left.sentRtp.getFirst().payload());
        assertEquals(stolen.length, fresh.payloadLength());
        System.arraycopy(stolen, 0, replayed, fresh.headerLength(), stolen.length);
        net.right.rtpReceiver.receive(ByteBuffer.wrap(replayed), net.clock.nanos());
        assertEquals(4, received.size(), "the replayed ciphertext is refused");
        assertEquals(1, receiverContext.statistics().replays());
        left.close();
        right.close();
    }

    @Test
    @DisplayName("seals each video frame once before packetization and opens it once assembled")
    void perFrameVideo() throws Exception {
        var suite = SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128;
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var right = net.session(net.right, 20).build();
        var format = new CustomFormats.ChunkFormat(Codec.of(CustomFormats.CHUNK, 90_000));
        var send = left.createSendStream(SendStreamConfig.builder("v", SSRC, 96, 90_000).build());
        send.setFrameTransform(SFrameTransform.encrypting(sender(suite, 3), 3));
        var receiverContext = receiver(suite, 3);
        var assembler = VideoFrameAssembler.create(format, VideoAssemblerConfig.defaults().withClock(net.clock),
                FeedbackSink.NONE);
        assembler.setFrameTransform(SFrameTransform.decrypting(receiverContext));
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
        assertEquals(6 * (1 + 2_500 + 16), wire, "one header and tag per frame, not per packet");
        assertTrue(net.left.sentRtp.size() > 6, "frames span packets");
        assertEquals(6, receiverContext.statistics().decrypted());
        left.close();
        right.close();
    }

    @Test
    @DisplayName("seals audio frames before packetization and opens them in the playout buffer")
    void perFrameAudio() throws Exception {
        var suite = SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_32;
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var right = net.session(net.right, 20).build();
        var format = new CustomFormats.SpeechFormat(Codec.of(CustomFormats.SPEECH, 16_000));
        var send = left.createSendStream(SendStreamConfig.builder("a", SSRC, 120, 16_000).build());
        send.setFrameTransform(SFrameTransform.encrypting(sender(suite, 1), 1));
        var buffer = AudioPlayoutBuffer.create(format, AudioPlayoutConfig.defaults().withClock(net.clock)
                .withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)));
        buffer.setFrameTransform(SFrameTransform.decrypting(receiver(suite, 1)));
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
        assertEquals(1 + 20 + 4, net.left.sentRtp.getFirst().payloadLength());
        left.close();
        right.close();
    }

    @Test
    @DisplayName("rotates keys while media flows, with no frame lost across the switch")
    void rotation() throws Exception {
        var suite = SFrameCipherSuite.Standard.AES_256_GCM_SHA512_128;
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var right = net.session(net.right, 20).build();
        var send = left.createSendStream(SendStreamConfig.builder("a", SSRC, 111, 48_000).build());
        var receive = right.createReceiveStream(ReceiveStreamConfig.builder(111, 48_000).ssrc(SSRC).build());
        var received = new ArrayList<RtpPacket>();
        receive.setPacketReceiver(packet -> received.add(packet.copy()));
        var senderContext = sender(suite, 1);
        var receiverContext = SFrameContext.builder(suite).clock(net.clock).build();
        receiverContext.addDecryptionKey(1, KEY);
        var encryptor = SFrameTransform.encrypting(senderContext, 1);
        send.setPacketTransform(encryptor);
        receive.setPacketTransform(SFrameTransform.decrypting(receiverContext));
        for (var index = 0; index < 40; index++) {
            if (index == 20) {
                receiverContext.addDecryptionKey(2, NEXT_KEY);
                senderContext.addEncryptionKey(2, NEXT_KEY);
                encryptor.setKeyId(2);
                senderContext.removeKey(1);
                receiverContext.retireKey(1, Duration.ofMillis(500));
            }
            RtpSessionTest.send(send, List.of(ByteBuffer.wrap(pattern(index, 50))), 960L * index, true, Map.of(),
                    OutgoingPacketScheduler.Priority.AUDIO);
            net.deliver();
            net.clock.advanceMillis(20);
        }
        assertEquals(40, received.size());
        for (var index = 0; index < 40; index++) {
            assertArrayEquals(pattern(index, 50), bytes(received.get(index).payload()));
            var config = net.left.sentRtp.get(index).payload().get(0) & 0xFF;
            assertEquals(index < 20 ? 1 : 2, config >>> 4, "the key identifier in the header");
        }
        net.clock.advanceMillis(1_000);
        RtpSessionTest.send(send, List.of(ByteBuffer.wrap(pattern(40, 50))), 960L * 40, true, Map.of(),
                OutgoingPacketScheduler.Priority.AUDIO);
        net.deliver();
        assertEquals(41, received.size());
        assertTrue(receiverContext.hasKey(1), "an expired key goes at the next frame under it, none came");
        left.close();
        right.close();
    }
}
