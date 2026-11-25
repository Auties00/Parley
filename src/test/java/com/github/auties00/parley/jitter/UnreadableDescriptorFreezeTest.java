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

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A VP8 stream with the dependency descriptor, as Chrome sends it when the extension is negotiated. A sender attaches
/// a new template structure, at a new template id offset, to the first packet of the key frame that starts it (on an
/// encoder reconfiguration, or for a new source after an SSRC change). When that key frame is lost, every later packet
/// names a template the assembler does not know and is rejected, so no gap ever shows to NACK: the assembler must ask
/// for a key frame, and ask again each request interval while the packets stay unreadable, also after a packet of the
/// structure before was kept, after an SSRC change, and after the receive stream reported a number without media.
@DisplayName("a stream whose descriptors stop parsing after its first frames")
class UnreadableDescriptorFreezeTest {
    private static final int DESCRIPTOR_ID = 5;

    /// A key frame template and a delta frame template referencing the frame before, at template id `offset`.
    private static TemplateStructure structure(int offset) {
        return new TemplateStructure(offset, 1, List.of(
                new FrameDependencyTemplate(0, 0, List.of(DecodeTargetIndication.SWITCH), List.of(), List.of()),
                new FrameDependencyTemplate(0, 0, List.of(DecodeTargetIndication.SWITCH), List.of(1), List.of())),
                0, List.of(), List.of());
    }

    private final AtomicLong now = new AtomicLong(1_000_000_000L);
    private final AtomicInteger keyFrameRequests = new AtomicInteger();
    private final List<Integer> nacked = new ArrayList<>();
    private final VideoFrameAssembler assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
            VideoAssemblerConfig.defaults().withClock((MonotonicClock) now::get)
                    .withDepacketizer(DepacketizerConfig.none().withDependencyDescriptorExtensionId(DESCRIPTOR_ID)),
            new FeedbackSink() {
                @Override
                public void requestKeyFrame() {
                    keyFrameRequests.incrementAndGet();
                }

                @Override
                public void requestRetransmission(List<Integer> sequences) {
                    nacked.addAll(sequences);
                }
            });
    private int released;

    /// {@return a one-packet VP8 frame with its descriptor; a key frame attaches the structure}
    private static RtpPacket frame(TemplateStructure structure, boolean key, int frameNumber, int sequence,
                                   long timestamp, long ssrc) {
        var descriptor = DependencyDescriptor.fromTemplate(structure, key ? 0 : 1, true, true, frameNumber, key);
        var payload = new byte[40];
        // VP8 payload descriptor with S set, then the frame tag: P clear for a key frame
        payload[0] = 0x10;
        payload[1] = (byte) (key ? 0x10 : 0x11);
        return TestPackets.packet(96, true, sequence & 0xFFFF, timestamp, ssrc, ByteBuffer.wrap(payload),
                Map.of(DESCRIPTOR_ID, TestPackets.array(descriptor.encode(structure))), List.of());
    }

    /// Inserts a packet and lets 33 ms pass, polling every millisecond as a decoding thread would.
    private void deliver(RtpPacket packet) {
        assembler.insert(packet, now.get());
        for (var millis = 0; millis < 33; millis++) {
            while (assembler.poll().isPresent()) {
                released++;
            }
            now.addAndGet(1_000_000L);
        }
    }

    /// Plays 30 frames of a first structure on SSRC 1, all released.
    private void firstStructure() {
        var first = structure(0);
        for (var index = 0; index < 30; index++) {
            deliver(frame(first, index == 0, 100 + index, 1000 + index, index * 3000L, 1));
        }
        assertEquals(30, released, "the frames of the first structure are released");
        assertEquals(0, keyFrameRequests.get());
    }

    @Test
    @DisplayName("NACKs the lost key frame or asks for another when the structure changes on the same SSRC")
    void structureChange() {
        firstStructure();
        // The key frame attaching the new structure (sequence 1030, frame 130) is lost; three seconds of its delta
        // frames follow
        var second = structure(20);
        for (var index = 1; index < 90; index++) {
            deliver(frame(second, false, 130 + index, 1030 + index, (30 + index) * 3000L, 1));
        }
        assertTrue(nacked.contains(1030) || keyFrameRequests.get() > 0, "three seconds without a decodable frame "
                + "and no feedback: NACKed " + nacked + ", key frame requests " + keyFrameRequests.get() + ", "
                + assembler.statistics());
    }

    @Test
    @DisplayName("keeps asking for a key frame at a stream's start once an FEC or padding number was reported")
    void emptyNumberAtStart() {
        // A fresh stream whose first key frame (and so its structure) is lost: its delta frames are rejected, and the
        // receive stream reports the ULPFEC packet sent with them (a number without media); the key frame request
        // the first rejected packet sends goes unanswered
        var structure = structure(20);
        for (var index = 1; index < 90; index++) {
            deliver(frame(structure, false, 300 + index, 2000 + 2 * index, index * 3000L, 3));
            assembler.insertEmpty(2000 + 2 * index + 1);
        }
        assertEquals(0, released);
        assertTrue(keyFrameRequests.get() >= 3, "three seconds without a decodable frame and "
                + keyFrameRequests.get() + " key frame request(s), at most one per "
                + VideoAssemblerConfig.defaults().keyFrameRequestInterval() + "; " + assembler.statistics());
    }

    @Test
    @DisplayName("asks for a key frame again when the first request after an SSRC change goes unanswered")
    void sourceChange() {
        firstStructure();
        // A new source whose key frame is lost: three seconds of its delta frames, and the key frame request the
        // assembler sends goes unanswered (lost on the way, as RTCP may be)
        var second = structure(20);
        for (var index = 1; index < 90; index++) {
            deliver(frame(second, false, 5000 + index, 40_000 + index, 900_000 + index * 3000L, 2));
        }
        assertTrue(keyFrameRequests.get() >= 3, "three seconds without a decodable frame and "
                + keyFrameRequests.get() + " key frame request(s), at most one per "
                + VideoAssemblerConfig.defaults().keyFrameRequestInterval() + "; " + assembler.statistics());
    }
}
