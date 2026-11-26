package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Av1FrameMetadata;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import static com.github.auties00.parley.payload.Av1PayloadTest.obu;
import static com.github.auties00.parley.payload.TestPackets.packets;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the AV1 packetizer's dependency descriptor and the depacketizer's temporal delimiter.
@DisplayName("AV1 dependency descriptor and temporal delimiter")
class Av1DependencyDescriptorTest {
    /// The format.
    private static final Av1Format FORMAT = new Av1Format(Codec.av1());

    /// A minimal sequence header payload.
    private static final byte[] SEQUENCE_HEADER = {0x00, 0x00, 0x00};

    /// {@return the concatenation of byte arrays}
    private static byte[] concat(byte[]... parts) {
        var out = new ByteArrayOutputStream();
        for (var part : parts) {
            out.writeBytes(part);
        }
        return out.toByteArray();
    }

    /// {@return a temporal unit with one frame OBU of a layer, with a sequence header for a key frame}
    private static EncodedFrame frame(boolean key, int spatial, int temporal, int size) {
        var frameObu = obu(6, temporal, spatial, true, new byte[size]);
        var data = key ? concat(obu(2, 0, 0, false, new byte[0]), obu(1, 0, 0, false, SEQUENCE_HEADER), frameObu)
                : concat(obu(2, 0, 0, false, new byte[0]), frameObu);
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 0, key).withMetadata(Av1FrameMetadata.none());
    }

    /// {@return the descriptors of the packets of a frame, read against the latest structure}
    private static List<DependencyDescriptor> descriptors(List<PacketizedPayload> payloads,
                                                          DependencyDescriptor.TemplateStructure[] latest)
            throws RtpFormatException {
        var result = new ArrayList<DependencyDescriptor>();
        for (var payload : payloads) {
            var value = payload.extensions().get(HeaderExtensionUris.DEPENDENCY_DESCRIPTOR);
            var descriptor = latest[0] != null ? DependencyDescriptor.parse(value, latest[0]) : DependencyDescriptor.parse(value);
            descriptor.structure().ifPresent(structure -> latest[0] = structure);
            result.add(descriptor);
        }
        return result;
    }

    @Test
    @DisplayName("writes a descriptor on every packet, the structure on key frames, and the L1T3 references")
    void l1t3() throws RtpFormatException {
        var packetizer = FORMAT.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(200)
                .withDependencyDescriptor(true));
        var latest = new DependencyDescriptor.TemplateStructure[1];
        var key = descriptors(packetizer.packetize(frame(true, 0, 0, 500)), latest);
        assertTrue(key.size() > 1);
        assertTrue(key.getFirst().structure().isPresent());
        assertTrue(key.getFirst().startOfFrame());
        assertTrue(key.getLast().endOfFrame());
        assertTrue(key.stream().skip(1).allMatch(descriptor -> descriptor.structure().isEmpty()));
        assertTrue(key.getFirst().frameDependencies().isEmpty());
        assertEquals(3, latest[0].decodeTargetCount());
        assertTrue(key.getFirst().decodeTargetIndications().stream()
                .allMatch(indication -> indication == DependencyDescriptor.DecodeTargetIndication.SWITCH));
        var frameNumber = key.getFirst().frameNumber();
        var pattern = new int[]{2, 1, 2, 0, 2, 1, 2};
        var expected = new int[]{1, 2, 1, 4, 1, 2, 1};
        for (var i = 0; i < pattern.length; i++) {
            var delta = descriptors(packetizer.packetize(frame(false, 0, pattern[i], 50)), latest);
            assertEquals(1, delta.size());
            var descriptor = delta.getFirst();
            assertEquals((frameNumber + i + 1) & 0xFFFF, descriptor.frameNumber());
            assertEquals(pattern[i], descriptor.temporalId());
            assertTrue(descriptor.structure().isEmpty(), "no new structure for layers the first one covers");
            assertEquals(List.of(expected[i]), descriptor.frameDependencies(), "references of frame " + i);
            assertEquals(pattern[i] == 0, descriptor.decodeTargetIndications().get(0)
                    != DependencyDescriptor.DecodeTargetIndication.NOT_PRESENT);
        }
    }

    @Test
    @DisplayName("describes a spatial layer the current structure lacks with the closest template, and references the "
            + "layer below")
    void spatialLayers() throws RtpFormatException {
        var packetizer = FORMAT.packetizer(PacketizerConfig.defaults().withDependencyDescriptor(true));
        var latest = new DependencyDescriptor.TemplateStructure[1];
        descriptors(packetizer.packetize(frame(true, 0, 0, 100)), latest);
        var upper = descriptors(packetizer.packetize(frame(true, 1, 0, 100)), latest).getFirst();
        assertTrue(upper.structure().isEmpty(), "only the first packet of a coded video sequence attaches a structure");
        assertEquals(0, upper.spatialId());
        assertEquals(List.of(1), upper.frameDependencies(), "the upper layer of a key frame references the base");
        assertEquals(3, latest[0].decodeTargetCount());
    }

    /// {@return an L2T1 key frame temporal unit: a sequence header, then a frame OBU of each spatial layer}
    private static EncodedFrame l2t1KeyFrame(int baseSize, int upperSize) {
        var data = concat(obu(2, 0, 0, false, new byte[0]), obu(1, 0, 0, false, SEQUENCE_HEADER),
                obu(6, 0, 0, true, new byte[baseSize]), obu(6, 0, 1, true, new byte[upperSize]));
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 0, true).withMetadata(Av1FrameMetadata.none());
    }

    /// {@return the spatial ids of the OBUs with an extension header in each packet, a fragment continuing an OBU
    /// counted with the OBU's id}
    private static List<List<Integer>> packetLayers(List<PacketizedPayload> payloads) {
        var result = new ArrayList<List<Integer>>();
        var carried = -1;
        for (var payload : payloads) {
            var body = payload.payload();
            var header = body.get() & 0xFF;
            var count = header >> 4 & 3;
            var layers = new ArrayList<Integer>();
            for (var element = 0; body.hasRemaining(); element++) {
                var length = body.remaining();
                if (count == 0 || element < count - 1) {
                    length = 0;
                    for (var shift = 0; ; shift += 7) {
                        var b = body.get() & 0xFF;
                        length |= (b & 0x7F) << shift;
                        if ((b & 0x80) == 0) {
                            break;
                        }
                    }
                }
                var start = body.position();
                var spatial = -1;
                if (element == 0 && (header & 0x80) != 0) {
                    spatial = carried;
                } else if ((body.get(start) & 0x04) != 0) {
                    spatial = (body.get(start + 1) & 0xFF) >> 3 & 3;
                }
                if (spatial >= 0) {
                    layers.add(spatial);
                }
                carried = spatial;
                body.position(start + length);
            }
            result.add(layers);
        }
        return result;
    }

    @Test
    @DisplayName("never packs OBUs of two spatial layers of one temporal unit into one packet")
    void layerFramesSeparate() throws PayloadFormatException {
        var unit = l2t1KeyFrame(300, 20);
        var payloads = FORMAT.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(200)).packetize(unit);
        var layers = packetLayers(payloads);
        assertEquals(List.of(List.of(0), List.of(0), List.of(1)), layers);
        assertTrue(payloads.getLast().marker());
        assertTrue(payloads.stream().limit(payloads.size() - 1).noneMatch(PacketizedPayload::marker));
        assertArrayEquals(unit.toByteArray(),
                TestPackets.assemble(FORMAT.depacketizer(), packets(payloads, 45, 1, 0)).toByteArray());
    }

    @Test
    @DisplayName("describes each layer frame of a temporal unit on its own, under one structure covering the unit")
    void layerFrameDescriptors() throws RtpFormatException {
        var packetizer = FORMAT.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(200)
                .withDependencyDescriptor(true));
        var latest = new DependencyDescriptor.TemplateStructure[1];
        var payloads = packetizer.packetize(l2t1KeyFrame(300, 20));
        var descriptors = descriptors(payloads, latest);
        assertEquals(3, descriptors.size());
        assertEquals(6, latest[0].decodeTargetCount(), "the structure covers both spatial layers");
        assertTrue(descriptors.getFirst().structure().isPresent());
        assertTrue(descriptors.stream().skip(1).allMatch(descriptor -> descriptor.structure().isEmpty()));
        assertEquals(List.of(0, 0, 1), descriptors.stream().map(DependencyDescriptor::spatialId).toList());
        assertEquals(List.of(true, false, true),
                descriptors.stream().map(DependencyDescriptor::startOfFrame).toList());
        assertEquals(List.of(false, true, true), descriptors.stream().map(DependencyDescriptor::endOfFrame).toList());
        var base = descriptors.getFirst().frameNumber();
        assertEquals((base + 1) & 0xFFFF, descriptors.getLast().frameNumber());
        assertEquals(List.of(1), descriptors.getLast().frameDependencies(), "the upper layer references the base");
    }

    @Test
    @DisplayName("writes no descriptor unless the session negotiated it")
    void disabled() {
        for (var payload : FORMAT.packetizer(PacketizerConfig.defaults()).packetize(frame(true, 0, 0, 100))) {
            assertTrue(payload.extensions().isEmpty());
        }
    }

    @Test
    @DisplayName("restores the temporal delimiter of a base layer frame, not of a higher spatial layer's")
    void temporalDelimiter() throws PayloadFormatException {
        var packetizer = FORMAT.packetizer(PacketizerConfig.defaults());
        var base = frame(true, 0, 0, 100);
        var assembled = TestPackets.assemble(FORMAT.depacketizer(), packets(packetizer.packetize(base), 45, 1, 0));
        assertArrayEquals(base.toByteArray(), assembled.toByteArray());
        var upper = frame(false, 1, 0, 100);
        var upperAssembled = TestPackets.assemble(FORMAT.depacketizer(), packets(packetizer.packetize(upper), 45, 1, 0));
        var withoutDelimiter = obu(6, 0, 1, true, new byte[100]);
        assertArrayEquals(withoutDelimiter, upperAssembled.toByteArray());
        assertFalse(upperAssembled.keyFrame());
    }
}
