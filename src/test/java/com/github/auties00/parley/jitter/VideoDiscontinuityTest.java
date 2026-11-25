package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.DecodeTargetIndication;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.FrameDependencyTemplate;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.TemplateStructure;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers how [VideoFrameAssembler] follows a stream that breaks its numbering on one MID: a new SSRC, a sender
/// that restarts its picture ids or dependency descriptor frame numbers lower, and sequence numbers that restart
/// 100 to 1000 behind the newest. Frames arrive steadily on a manual clock; release must resume at the next key
/// frame instead of stalling until the new numbers pass the old ones.
@DisplayName("video assembly discontinuities")
class VideoDiscontinuityTest {
    /// The SSRC of the first source.
    private static final long SSRC = 0x1234_5678L;

    /// The manual time.
    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    /// The clock reading `now`.
    private final MonotonicClock clock = now::get;

    /// The feedback sink, counting key frame requests.
    private final AtomicLong keyFrameRequests = new AtomicLong();

    private VideoFrameAssembler assembler(Codec codec, DepacketizerConfig depacketizer) {
        return VideoFrameAssembler.create(PayloadFormat.of(codec), VideoAssemblerConfig.defaults()
                .withClock(clock).withDepacketizer(depacketizer), new FeedbackSink() {
            @Override
            public void requestKeyFrame() {
                keyFrameRequests.incrementAndGet();
            }

            @Override
            public void requestRetransmission(List<Integer> sequences) {
            }
        });
    }

    /// {@return a one-packet frame of `codec`: VP8 or VP9 with a 15-bit picture id, or VP8 without one for
    /// `"DD"`, which carries its frame number in a dependency descriptor (extension id 1) instead}
    private static RtpPacket packet(String codec, int sequence, long timestamp, int pictureId, boolean key,
                                    long ssrc) {
        return switch (codec) {
            case "VP8" -> TestPackets.packet(96, true, sequence & 0xFFFF, timestamp & 0xFFFF_FFFFL, ssrc,
                    ByteBuffer.wrap(new byte[]{(byte) 0x90, (byte) 0x80, (byte) (0x80 | (pictureId >> 8 & 0x7F)),
                            (byte) pictureId, (byte) (key ? 0x10 : 0x11), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}),
                    Map.of(), List.of());
            case "VP9" -> TestPackets.packet(98, true, sequence & 0xFFFF, timestamp & 0xFFFF_FFFFL, ssrc,
                    ByteBuffer.wrap(new byte[]{(byte) (key ? 0x8C : 0xCC), (byte) (0x80 | (pictureId >> 8 & 0x7F)),
                            (byte) pictureId, 1, 2, 3, 4}), Map.of(), List.of());
            default -> {
                var descriptor = DependencyDescriptor.fromTemplate(STRUCTURE, key ? 0 : 1, true, true,
                        pictureId & 0xFFFF, key);
                var value = ByteBuffer.allocate(descriptor.encodedLength(STRUCTURE));
                descriptor.writeTo(value, STRUCTURE);
                yield TestPackets.packet(96, true, sequence & 0xFFFF, timestamp & 0xFFFF_FFFFL, ssrc,
                        ByteBuffer.wrap(new byte[]{0x10, (byte) (key ? 0x10 : 0x11), 2, 0, 1, 2, 3}),
                        Map.of(1, value.array()), List.of());
            }
        };
    }

    /// One spatial and one temporal layer: a key frame template and a delta frame referencing the previous.
    private static final TemplateStructure STRUCTURE = new TemplateStructure(0, 1, List.of(
            new FrameDependencyTemplate(0, 0, List.of(DecodeTargetIndication.SWITCH), List.of(), List.of()),
            new FrameDependencyTemplate(0, 0, List.of(DecodeTargetIndication.REQUIRED), List.of(1), List.of())),
            0, List.of(), List.of());

    /// Sends 100 frames, then 300 more (a key frame every 30) from `newSequence` and `newId`, and counts the
    /// frames released after the jump.
    private int run(VideoFrameAssembler assembler, String codec, int newSequence, int newId, boolean newSsrc,
                    long newTimestamp) {
        var timestamp = 90_000L;
        for (var index = 0; index < 100; index++) {
            assembler.insert(packet(codec, 1_000 + index, timestamp += 3_000, 20_000 + index, index == 0, SSRC),
                    now.get());
            now.addAndGet(33_000_000);
            while (assembler.poll().isPresent()) {
                // drained
            }
        }
        if (newTimestamp >= 0) {
            timestamp = newTimestamp;
        }
        var released = 0;
        for (var index = 0; index < 300; index++) {
            assembler.insert(packet(codec, newSequence + index, timestamp += 3_000, newId + index,
                    index % 30 == 0, newSsrc ? 0x0BAD_CAFEL : SSRC), now.get());
            now.addAndGet(33_000_000);
            while (assembler.poll().isPresent()) {
                released++;
            }
        }
        return released;
    }

    @ParameterizedTest(name = "{0}, sequence numbers from {1}")
    @CsvSource({"VP8, 1100", "VP8, 40000", "VP9, 1100", "VP9, 40000", "DD, 1100", "DD, 40000"})
    @DisplayName("starts a new numbering at a key frame when the picture ids or frame numbers restart lower")
    void idRestart(String codec, int newSequence) {
        var depacketizer = codec.equals("DD") ? DepacketizerConfig.none().withDependencyDescriptorExtensionId(1)
                : DepacketizerConfig.none();
        var assembler = assembler(codec.equals("VP9") ? Codec.vp9() : Codec.vp8(), depacketizer);
        var released = run(assembler, codec, newSequence, 5_000, false, -1);
        // A sequence jump drops the first packet of the new numbers until the next confirms them, a key frame
        assertTrue(released >= (newSequence == 1100 ? 300 : 300 - 30), released + " of 300 frames released");
        assertTrue(assembler.idRestarts() >= 1);
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({"VP8, 1050, 5", "VP8, 60000, 2000000000", "DD, 1050, 5"})
    @DisplayName("restarts on a new SSRC, whatever its numbers and timestamps, and drops the old source's late "
            + "packets")
    void newSource(String codec, int newSequence, long newTimestamp) {
        var depacketizer = codec.equals("DD") ? DepacketizerConfig.none().withDependencyDescriptorExtensionId(1)
                : DepacketizerConfig.none();
        var assembler = assembler(Codec.vp8(), depacketizer);
        var released = run(assembler, codec, newSequence, 5_000, true, newTimestamp);
        assertTrue(released >= 299, released + " of 300 frames released");
        var before = assembler.statistics().packetsDiscarded();
        assembler.insert(packet(codec, 1_099, 3_000, 20_099, false, SSRC), now.get());
        assertEquals(before + 1, assembler.statistics().packetsDiscarded(), "a late packet of the old source");
    }

    @ParameterizedTest(name = "{0} numbers back")
    @ValueSource(ints = {101, 200, 600, 900, 999})
    @DisplayName("restarts on two packets in sequence more than 100 numbers behind the released frames with newer "
            + "timestamps, as RFC 3550's probation does")
    void nearBackwardRestart(int back) {
        var assembler = assembler(Codec.vp8(), DepacketizerConfig.none());
        var released = run(assembler, "VP8", 1_100 - back, 20_100, false, -1);
        assertTrue(keyFrameRequests.get() >= 1, "no key frame request after the restart");
        // The first packet of the new numbers waits for the next to confirm them, so the frames after it wait for
        // the next key frame
        assertTrue(released >= 300 - 31, released + " of 300 frames released after a restart " + back + " back");
        assertEquals(0, assembler.idRestarts());
    }

    @Test
    @DisplayName("drops packets far behind with old timestamps, a retransmission burst, without restarting")
    void staleBurst() {
        var assembler = assembler(Codec.vp8(), DepacketizerConfig.none());
        var timestamp = 90_000L;
        var released = 0;
        for (var index = 0; index < 400; index++) {
            assembler.insert(packet("VP8", 1_000 + index, timestamp + 3_000L * index, 20_000 + index, index == 0,
                    SSRC), now.get());
            if (index == 300) {
                // Three old packets in sequence, 200 behind, repeated as a late retransmission would be
                for (var old = 100; old < 103; old++) {
                    assembler.insert(packet("VP8", 1_000 + old, timestamp + 3_000L * old, 20_000 + old, false,
                            SSRC), now.get());
                }
            }
            now.addAndGet(33_000_000);
            while (assembler.poll().isPresent()) {
                released++;
            }
        }
        assertEquals(400, released);
        assertEquals(0, keyFrameRequests.get());
    }
}
