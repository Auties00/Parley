package com.github.auties00.parley.payload;

import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.DecodeTargetIndication;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.FrameDependencyTemplate;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor.TemplateStructure;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Dependency descriptors whose template structure is not the latest one the depacketizer read: a delta frame
/// reordered ahead of the key frame that attaches the structure, and a frame of an older structure reordered after a
/// key frame that attaches a new one.
@DisplayName("dependency descriptors read before or after their template structure")
class Av1DescriptorBeforeStructureTest {
    private static final int DESCRIPTOR_ID = 5;

    /// A sequence header OBU payload for 1920x1080, as the AV1 tests in this package use.
    private static final byte[] SEQUENCE_HEADER = {0, 0, 0, 0x42, (byte) 0xAB, (byte) 0xBF, (byte) 0xC3, 0x71,
            (byte) 0xAB, (byte) 0xE6, 0x01};

    /// One template at template id offset 0.
    private static final TemplateStructure FIRST = new TemplateStructure(0, 1, List.of(
            new FrameDependencyTemplate(0, 0, List.of(DecodeTargetIndication.SWITCH), List.of(1), List.of())),
            0, List.of(), List.of());

    /// One template at template id offset 10, whose ids the frames of [#FIRST] do not use.
    private static final TemplateStructure SECOND = new TemplateStructure(10, 1, List.of(
            new FrameDependencyTemplate(0, 0, List.of(DecodeTargetIndication.SWITCH), List.of(2), List.of())),
            0, List.of(), List.of());

    @Test
    @DisplayName("assembles every frame when a delta frame's packets overtake the key frame, retransmitting them")
    void reorderedAheadOfKeyFrame() throws Exception {
        var format = new Av1Format(Codec.av1());
        var packetizer = format.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(200)
                .withDependencyDescriptor(true));
        var frames = List.of(temporalUnit(true, 100), temporalUnit(false, 300), temporalUnit(false, 100));
        var sent = new HashMap<Integer, RtpPacket>();
        var packetsByFrame = new ArrayList<List<RtpPacket>>();
        var sequence = 100;
        for (var index = 0; index < frames.size(); index++) {
            var timestamp = index * 3000L;
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frames.get(index)), timestamp, index == 0);
            var packets = new ArrayList<RtpPacket>();
            for (var payload : packetizer.packetize(frame)) {
                var descriptor = TestPackets.array(payload.extensions()
                        .get(HeaderExtensionUris.DEPENDENCY_DESCRIPTOR));
                var packet = packet(descriptor, TestPackets.array(payload.payload()), payload.marker(), sequence,
                        timestamp);
                sent.put(sequence++, packet);
                packets.add(packet);
            }
            packetsByFrame.add(packets);
        }
        // The delta frame's packets arrive first, then the key frame, then the last frame: nothing is lost
        var arrival = new ArrayList<RtpPacket>();
        arrival.addAll(packetsByFrame.get(1));
        arrival.addAll(packetsByFrame.get(0));
        arrival.addAll(packetsByFrame.get(2));

        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var config = VideoAssemblerConfig.defaults().withClock(clock)
                .withDepacketizer(DepacketizerConfig.none().withDependencyDescriptorExtensionId(DESCRIPTOR_ID));
        var requested = new ArrayList<Integer>();
        var keyFrameRequests = new AtomicInteger();
        var assembler = VideoFrameAssembler.create(format, config, new FeedbackSink() {
            @Override
            public void requestKeyFrame() {
                keyFrameRequests.incrementAndGet();
            }

            @Override
            public void requestRetransmission(List<Integer> sequences) {
                requested.addAll(sequences);
            }
        });
        var released = new ArrayList<Long>();
        for (var packet : arrival) {
            assembler.insert(packet, now.get());
            now.addAndGet(1_000_000L);
        }
        for (var round = 0; round < 50; round++) {
            // The sender answers each retransmission request
            for (var retransmitted : List.copyOf(requested)) {
                assembler.insert(sent.get(retransmitted), now.get());
            }
            requested.clear();
            now.addAndGet(100_000_000L);
            for (Optional<EncodedFrame> frame; (frame = assembler.poll()).isPresent(); ) {
                released.add(frame.get().rtpTimestamp());
            }
        }
        assembler.close();
        assertEquals(List.of(0L, 3000L, 6000L), released);
        // The rejected packets came before any packet was kept, which asks for a key frame once
        assertEquals(1, keyFrameRequests.get());
    }

    @Test
    @DisplayName("reads a frame of an older structure reordered after a key frame that attaches a new one")
    void olderStructure() throws Exception {
        var depacketizer = new GenericFormat(Codec.of("video/x-custom", 90000))
                .depacketizer(DepacketizerConfig.none().withDependencyDescriptorExtensionId(DESCRIPTOR_ID));
        var payload = new byte[]{1, 2, 3};
        var delta = packet(descriptor(FIRST, 2, false), payload, true, 2, 3000);
        assertFalse(TestPackets.valid(depacketizer, delta), "a descriptor before any structure is rejected");
        TestPackets.parse(depacketizer, packet(descriptor(FIRST, 1, true), payload, true, 1, 0));
        TestPackets.parse(depacketizer, packet(descriptor(SECOND, 3, true), payload, true, 3, 6000));
        var late = TestPackets.parse(depacketizer, delta).dependencyDescriptor();
        assertTrue(late.isPresent());
        assertEquals(2, late.get().frameNumber());
        assertEquals(List.of(1), late.get().frameDependencies());
        var next = TestPackets.parse(depacketizer, packet(descriptor(SECOND, 4, false), payload, true, 4, 9000))
                .dependencyDescriptor();
        assertEquals(List.of(2), next.orElseThrow().frameDependencies());
    }

    /// {@return the encoded descriptor of a frame using the only template of `structure`}
    private static byte[] descriptor(TemplateStructure structure, int frame, boolean attach) {
        var descriptor = DependencyDescriptor.fromTemplate(structure, 0, true, true, frame, attach);
        return TestPackets.array(descriptor.encode(structure));
    }

    /// {@return a temporal unit: a temporal delimiter, a sequence header on a key frame, and a frame OBU}
    private static byte[] temporalUnit(boolean key, int frameSize) {
        var out = new ByteArrayOutputStream();
        out.writeBytes(Av1PayloadTest.obu(2, 0, 0, false, new byte[0]));
        if (key) {
            out.writeBytes(Av1PayloadTest.obu(1, 0, 0, false, SEQUENCE_HEADER));
        }
        var frame = new byte[frameSize];
        for (var index = 0; index < frameSize; index++) {
            frame[index] = (byte) (index * 7 + 1);
        }
        // show_existing_frame 0, frame_type KEY_FRAME (0) or INTER_FRAME (1)
        frame[0] = (byte) (key ? 0x10 : 0x30);
        out.writeBytes(Av1PayloadTest.obu(6, 0, 0, false, frame));
        return out.toByteArray();
    }

    /// {@return an RTP packet of a payload with its dependency descriptor in a two-byte header extension}
    private static RtpPacket packet(byte[] descriptor, byte[] payload, boolean marker, int sequence, long timestamp)
            throws RtpFormatException {
        var elements = new ByteArrayOutputStream();
        elements.write(DESCRIPTOR_ID);
        elements.write(descriptor.length);
        elements.writeBytes(descriptor);
        while (elements.size() % 4 != 0) {
            elements.write(0);
        }
        var out = new ByteArrayOutputStream();
        out.write(0x90);
        out.write((marker ? 0x80 : 0) | 96);
        out.write(sequence >>> 8);
        out.write(sequence);
        out.write((int) (timestamp >>> 24));
        out.write((int) (timestamp >>> 16));
        out.write((int) (timestamp >>> 8));
        out.write((int) timestamp);
        out.writeBytes(new byte[]{0x12, 0x34, 0x56, 0x78});
        out.write(0x10);
        out.write(0x00);
        out.write(elements.size() / 4 >>> 8);
        out.write(elements.size() / 4);
        out.writeBytes(elements.toByteArray());
        out.writeBytes(payload);
        return RtpPacket.parse(ByteBuffer.wrap(out.toByteArray()));
    }
}
