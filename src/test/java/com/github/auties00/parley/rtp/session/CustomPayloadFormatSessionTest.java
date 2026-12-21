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
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.PayloadFormatRegistry;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Drives application-defined payload formats, found through a [PayloadFormatRegistry], end to end: packetized onto
/// an [RtpSendStream], carried by two sessions over [TestNetwork], and read back by the playout buffer and the frame
/// assembler, which ask the format, not its type, what its payloads are.
@DisplayName("custom payload formats through an RTP session")
class CustomPayloadFormatSessionTest {
    private static final PayloadFormatRegistry REGISTRY = PayloadFormatRegistry.builder()
            .register(CustomFormats.SPEECH, CustomFormats.SpeechFormat::new)
            .register(CustomFormats.CHUNK, CustomFormats.ChunkFormat::new)
            .build();

    private static final long SSRC = 4242;

    /// {@return the bytes of a buffer, from position to limit}
    private static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }

    @Nested
    @DisplayName("an audio format")
    class Audio {
        private final TestNetwork net = new TestNetwork();
        private final RtpSession left = net.session(net.left, 10).build();
        private final RtpSession right = net.session(net.right, 20).build();
        private final PayloadFormat format = PayloadFormat.of(Codec.of(CustomFormats.SPEECH, 16_000), REGISTRY);
        private final AudioPlayoutBuffer buffer = AudioPlayoutBuffer.create(format, AudioPlayoutConfig.defaults()
                .withClock(net.clock).withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)));
        private final RtpSendStream send = left.createSendStream(SendStreamConfig.builder("a", SSRC, 120, 16_000)
                .build());
        private final Packetizer packetizer = format.packetizer();
        private final List<AudioPlayout> outcomes = new ArrayList<>();

        Audio() {
            var receive = right.createReceiveStream(ReceiveStreamConfig.builder(120, 16_000).ssrc(SSRC).build());
            receive.setPacketReceiver(packet -> buffer.insert(packet, net.clock.nanos()));
        }

        /// Sends frame `index` of `size` bytes, then runs 20 ms of playout.
        private void sendAndPlay(int index, int size) throws Exception {
            var data = new byte[size];
            data[0] = (byte) index;
            var frame = EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(data),
                    (long) index * CustomFormats.SpeechFormat.FRAME_TICKS, true);
            send.send(frame, packetizer, OutgoingPacketScheduler.Priority.AUDIO);
            net.deliver();
            idle(20);
        }

        /// Runs playout for `millis` ms without sending.
        private void idle(int millis) {
            for (var step = 0; step < millis; step++) {
                net.clock.advanceMillis(1);
                buffer.poll().ifPresent(outcomes::add);
            }
        }

        @Test
        @DisplayName("resolves the registry's format")
        void resolved() {
            assertInstanceOf(CustomFormats.SpeechFormat.class, format);
        }

        @Test
        @DisplayName("plays every frame once, 20 ms apart as the format's durations say")
        void plays() throws Exception {
            for (var index = 0; index < 30; index++) {
                sendAndPlay(index, 12);
            }
            var played = outcomes.stream().filter(AudioPlayout.Frame.class::isInstance)
                    .map(AudioPlayout.Frame.class::cast).toList();
            assertTrue(played.size() >= 26, "played " + played.size());
            for (var index = 0; index < played.size(); index++) {
                var frame = played.get(index).frame();
                assertEquals(Duration.ofMillis(20), played.get(index).duration());
                assertEquals(frame.rtpTimestamp() / CustomFormats.SpeechFormat.FRAME_TICKS,
                        frame.data().get(0) & 0xFF);
                assertEquals(12, frame.size());
            }
            assertEquals(0, outcomes.stream().filter(AudioPlayout.Missing.class::isInstance).count());
        }

        @Test
        @DisplayName("fills the gap after a frame the format calls silence with silence, not concealment")
        void silenceGap() throws Exception {
            for (var index = 0; index < 10; index++) {
                sendAndPlay(index, 12);
            }
            sendAndPlay(10, 1);
            outcomes.clear();
            idle(200);
            assertTrue(outcomes.stream().anyMatch(AudioPlayout.Silence.class::isInstance), outcomes.toString());
            assertTrue(outcomes.stream().noneMatch(AudioPlayout.Missing.class::isInstance), outcomes.toString());
        }

        @Test
        @DisplayName("conceals the gap after a frame the format calls media")
        void mediaGap() throws Exception {
            for (var index = 0; index < 11; index++) {
                sendAndPlay(index, 12);
            }
            outcomes.clear();
            idle(200);
            assertTrue(outcomes.stream().anyMatch(AudioPlayout.Missing.class::isInstance), outcomes.toString());
        }
    }

    @Nested
    @DisplayName("a video format with its own payload header")
    class Video {
        private final TestNetwork net = new TestNetwork();
        private final RtpSession left = net.session(net.left, 10).build();
        private final RtpSession right = net.session(net.right, 20).build();
        private final PayloadFormat format = PayloadFormat.of(Codec.of(CustomFormats.CHUNK, 90_000), REGISTRY);
        private final VideoFrameAssembler assembler = VideoFrameAssembler.create(format,
                VideoAssemblerConfig.defaults().withClock(net.clock), FeedbackSink.NONE);
        private final RtpSendStream send = left.createSendStream(SendStreamConfig.builder("v", SSRC, 96, 90_000)
                .build());

        Video() {
            var receive = right.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(SSRC).build());
            receive.setPacketReceiver(packet -> assembler.insert(packet, net.clock.nanos()));
        }

        @Test
        @DisplayName("assembles each frame from its chunks, with its key frame flag and custom metadata")
        void roundTrip() throws Exception {
            var packetizer = format.packetizer();
            var sent = new ArrayList<byte[]>();
            var frames = new ArrayList<EncodedFrame>();
            for (var index = 0; index < 8; index++) {
                var data = new byte[3_000 + index];
                for (var at = 0; at < data.length; at++) {
                    data[at] = (byte) (index * 31 + at);
                }
                sent.add(data);
                var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 3_000L * index, index == 0)
                        .withMetadata(CustomFormats.ChunkFrameMetadata.of(index % 2));
                send.send(frame, packetizer, OutgoingPacketScheduler.Priority.VIDEO);
                net.deliver();
                net.clock.advanceMillis(33);
                assembler.poll().ifPresent(frames::add);
            }
            for (var step = 0; step < 10; step++) {
                net.clock.advanceMillis(33);
                assembler.poll().ifPresent(frames::add);
            }
            assertEquals(sent.size(), frames.size());
            for (var index = 0; index < frames.size(); index++) {
                var frame = frames.get(index);
                assertArrayEquals(sent.get(index), bytes(frame.data()));
                assertEquals(index == 0, frame.keyFrame());
                var metadata = assertInstanceOf(CustomFormats.ChunkFrameMetadata.class, frame.metadata());
                assertEquals(index % 2, metadata.temporalId());
                assertTrue(metadata.frameId().isPresent(), "the assembler numbers the frame");
            }
            assertTrue(net.left.sentRtp.size() > sent.size(), "frames span packets");
        }
    }
}
