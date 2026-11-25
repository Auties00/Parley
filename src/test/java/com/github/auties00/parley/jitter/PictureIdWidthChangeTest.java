package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.VideoPresentation;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Streams whose first frames are delta frames with a 7-bit picture id, then a 15-bit one (a width change RFC 7741
/// and RFC 9628 let a sender make), then a key frame whose 15-bit id lies `2^14 - 1` below: the key frame's unwrapped
/// id must stay non-negative, so it is released rather than refused by the frame metadata.
@DisplayName("VideoFrameAssembler with a key frame far below the first picture id after a width change")
class PictureIdWidthChangeTest {
    private final AtomicLong now = new AtomicLong(1_000_000_000L);

    @Test
    @DisplayName("releases the key frame instead of throwing")
    void releasesKeyFrame() {
        MonotonicClock clock = now::get;
        var format = PayloadFormat.of(Codec.vp8());
        var assembler = VideoFrameAssembler.create(format, VideoAssemblerConfig.defaults().withClock(clock),
                FeedbackSink.NONE);
        var packetizer = format.packetizer(PacketizerConfig.defaults());
        var metadata = List.of(Vp8FrameMetadata.none().withShortPictureId(0), Vp8FrameMetadata.none().withPictureId(0),
                Vp8FrameMetadata.none().withPictureId(16385));
        var packets = new ArrayList<RtpPacket>();
        var sequence = 100;
        for (var index = 0; index < metadata.size(); index++) {
            var key = index == 2;
            var data = new byte[100];
            data[0] = (byte) (key ? 0x10 : 0x11);
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 3000L * (index + 1), key)
                    .withMetadata(metadata.get(index));
            var payloads = packetizer.packetize(frame);
            packets.addAll(TestPackets.packets(payloads, 96, sequence, frame.rtpTimestamp()));
            sequence += payloads.size();
        }
        var released = new ArrayList<EncodedFrame>();
        for (var packet : packets) {
            assertDoesNotThrow(() -> assembler.insert(packet, now.get()), "inserting the packet with sequence "
                    + packet.sequence());
            now.addAndGet(33_000_000L);
            Optional<EncodedFrame> frame;
            while ((frame = assembler.poll()).isPresent()) {
                released.add(frame.get());
            }
        }
        assertTrue(released.stream().anyMatch(EncodedFrame::keyFrame), "the key frame was not released: " + released);
        assembler.close();
    }

    @Test
    @DisplayName("releases the VP9 key frame instead of throwing")
    void releasesVp9KeyFrame() {
        MonotonicClock clock = now::get;
        var format = PayloadFormat.of(Codec.vp9());
        var assembler = VideoFrameAssembler.create(format, VideoAssemblerConfig.defaults().withClock(clock),
                FeedbackSink.NONE);
        var packetizer = format.packetizer(PacketizerConfig.defaults());
        // 7-bit id 0 (delta), 15-bit id 0 (delta), 15-bit id 16385 (key frame), single spatial layer, flexible mode
        int[][] pictures = {{0, 7, 0}, {0, 15, 0}, {16385, 15, 1}};
        var packets = new ArrayList<RtpPacket>();
        var sequence = 100;
        for (var index = 0; index < pictures.length; index++) {
            var key = pictures[index][2] == 1;
            var metadata = new Vp9FrameMetadata(OptionalInt.of(pictures[index][0]), pictures[index][1],
                    OptionalInt.empty(), OptionalInt.of(0), OptionalInt.of(0), false, false, !key, false, true,
                    key ? List.of() : List.of(1), Optional.empty(), true, Optional.empty(), OptionalLong.empty(),
                    List.of());
            var frame = new EncodedFrame(MediaKind.VIDEO, ByteBuffer.wrap(new byte[100]), 3000L * (index + 1), key,
                    Optional.empty(), metadata, Optional.empty(), VideoPresentation.none());
            var payloads = packetizer.packetize(frame);
            packets.addAll(TestPackets.packets(payloads, 96, sequence, frame.rtpTimestamp()));
            sequence += payloads.size();
        }
        var released = new ArrayList<EncodedFrame>();
        for (var packet : packets) {
            assertDoesNotThrow(() -> assembler.insert(packet, now.get()), "inserting the packet with sequence "
                    + packet.sequence());
            now.addAndGet(33_000_000L);
            Optional<EncodedFrame> frame;
            while ((frame = assembler.poll()).isPresent()) {
                released.add(frame.get());
            }
        }
        assertTrue(released.stream().anyMatch(EncodedFrame::keyFrame), "the key frame was not released: " + released);
        assembler.close();
    }
}
