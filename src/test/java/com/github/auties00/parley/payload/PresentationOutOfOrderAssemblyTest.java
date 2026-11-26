package com.github.auties00.parley.payload;

import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.VideoOrientation;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A sender signals the video orientation (CVO, 3GPP TS 26.114) on the last packet of a frame and, as libwebrtc does
/// for rotation 0, only when it changes, so a receiver keeps the last value signalled. The depacketizer updates that
/// value when it assembles a frame, and a jitter buffer assembles frames as they complete, not in order: a frame whose
/// last packet was retransmitted completes after the newer frame that signalled a new orientation, and puts the old
/// orientation back for every frame after it, until the sender signals a change again.
@DisplayName("video orientation with a frame completed out of order")
class PresentationOutOfOrderAssemblyTest {
    /// The negotiated id of the orientation extension.
    private static final int ORIENTATION = 3;

    @Test
    void orientationFollowsSendOrder() throws InterruptedException {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var config = VideoAssemblerConfig.defaults().withClock(clock)
                .withDepacketizer(DepacketizerConfig.none().withVideoOrientationExtensionId(ORIENTATION));
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), config, FeedbackSink.NONE);
        // Frames 0..10 are rotated 90 degrees (signalled on every frame, as libwebrtc does for a non-zero rotation),
        // frame 11 signals the change back to 0 and frames 12..20 signal nothing; frame 10 has two packets
        var packets = new ArrayList<RtpPacket>();
        var sequence = 100;
        RtpPacket delayed = null;
        for (var picture = 0; picture <= 20; picture++) {
            var timestamp = 3000L * picture;
            Map<Integer, byte[]> extensions = picture <= 10 ? Map.of(ORIENTATION, new byte[]{0x01})
                    : picture == 11 ? Map.of(ORIENTATION, new byte[]{0x00}) : Map.of();
            if (picture == 10) {
                packets.add(TestPackets.packet(96, false, sequence++, timestamp, 1, vp8(picture, true, false),
                        Map.of(), List.of()));
                delayed = TestPackets.packet(96, true, sequence++, timestamp, 1, vp8(picture, false, false),
                        extensions, List.of());
                continue;
            }
            packets.add(TestPackets.packet(96, true, sequence++, timestamp, 1, vp8(picture, true, picture == 0),
                    extensions, List.of()));
        }
        var released = new HashMap<Long, EncodedFrame>();
        for (var packet : packets) {
            assembler.insert(packet, now.get());
            now.addAndGet(1_000_000);
            if (packet.timestamp() == 3000L * 11) {
                // The last packet of frame 10, retransmitted, arrives after frame 11
                assembler.insert(delayed, now.get());
            }
        }
        now.addAndGet(5_000_000_000L);
        Optional<EncodedFrame> frame;
        while ((frame = assembler.poll()).isPresent()) {
            released.put(frame.get().rtpTimestamp() / 3000, frame.get());
        }
        assembler.close();
        assertEquals(21, released.size(), "frames released");
        assertEquals(Optional.of(new VideoOrientation(false, false, 90)), released.get(10L).presentation().orientation());
        assertEquals(Optional.of(new VideoOrientation(false, false, 0)), released.get(11L).presentation().orientation());
        for (var picture = 12L; picture <= 20; picture++) {
            assertEquals(Optional.of(new VideoOrientation(false, false, 0)),
                    released.get(picture).presentation().orientation(), "orientation of frame " + picture);
        }
    }

    /// {@return a VP8 payload with a 15-bit picture id: the start of a frame (a key frame or not), or a continuation}
    private static ByteBuffer vp8(int pictureId, boolean start, boolean keyFrame) {
        var payload = new byte[24];
        payload[0] = (byte) (0x80 | (start ? 0x10 : 0));
        payload[1] = (byte) 0x80;
        payload[2] = (byte) (0x80 | pictureId >>> 8);
        payload[3] = (byte) pictureId;
        payload[4] = (byte) (start && !keyFrame ? 0x01 : 0x00);
        for (var i = 5; i < payload.length; i++) {
            payload[i] = (byte) (i * 7);
        }
        return ByteBuffer.wrap(payload);
    }
}
