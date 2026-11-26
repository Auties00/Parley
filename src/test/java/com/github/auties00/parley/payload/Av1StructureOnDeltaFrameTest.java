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
import java.util.List;

import static com.github.auties00.parley.payload.Av1PayloadTest.obu;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The AV1 RTP payload format, Appendix A: "template_dependency_structure_present_flag MUST be set to 1 for the first
/// packet of a coded video sequence, and MUST be set to 0 otherwise." A receiver takes a packet that attaches a
/// structure for the start of a coded video sequence (libwebrtc marks its frame a key frame), so the packetizer must
/// not attach one to a delta frame, also when the frame is in a layer its last structure did not describe.
@DisplayName("AV1 dependency descriptor structure only on the first packet of a coded video sequence")
class Av1StructureOnDeltaFrameTest {
    /// {@return a sequence header OBU payload for 1280x720 with one operating point of `operatingPointIdc`}
    static byte[] sequenceHeader(int operatingPointIdc) {
        return new TestPackets.BitWriter()
                .bits(0, 3).bits(0, 1).bits(0, 1)
                .bits(0, 1).bits(0, 1).bits(0, 5)
                .bits(operatingPointIdc, 12).bits(8, 5).bits(0, 1)
                .bits(10, 4).bits(9, 4).bits(1279, 11).bits(719, 10)
                .bits(0x5A, 8)
                .toBytes();
    }

    /// {@return a temporal unit: a delimiter, a sequence header of `operatingPointIdc` for a key frame of the base
    /// layer, and one frame OBU of a layer}
    private static EncodedFrame frame(boolean key, int spatial, int temporal, int operatingPointIdc) {
        var out = new ByteArrayOutputStream();
        out.writeBytes(obu(2, 0, 0, false, new byte[0]));
        if (key && spatial == 0) {
            out.writeBytes(obu(1, 0, 0, false, sequenceHeader(operatingPointIdc)));
        }
        var payload = new byte[300];
        payload[0] = (byte) (key ? 0x10 : 0x30);
        out.writeBytes(obu(6, temporal, spatial, true, payload));
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(out.toByteArray()), 0, key)
                .withMetadata(Av1FrameMetadata.none());
    }

    /// {@return the dependency descriptor of the only packet of a frame}
    private static ByteBuffer descriptor(Packetizer packetizer, EncodedFrame frame) {
        var payloads = packetizer.packetize(frame);
        assertEquals(1, payloads.size());
        return payloads.getFirst().extensions().get(HeaderExtensionUris.DEPENDENCY_DESCRIPTOR);
    }

    /// {@return whether a dependency descriptor value attaches a template structure: the
    /// `template_dependency_structure_present_flag`, the first bit after the three mandatory bytes}
    private static boolean attachesStructure(ByteBuffer descriptor) {
        return descriptor.remaining() > 3 && (descriptor.get(descriptor.position() + 3) & 0x80) != 0;
    }

    /// {@return a packetizer writing dependency descriptors}
    private static Packetizer packetizer() {
        return new Av1Format(Codec.av1()).packetizer(PacketizerConfig.defaults().withDependencyDescriptor(true));
    }

    @Test
    @DisplayName("a delta frame of a temporal layer above the structure's carries no structure")
    void deltaFrameOfNewTemporalLayer() throws RtpFormatException {
        var packetizer = packetizer();
        var key = descriptor(packetizer, frame(true, 0, 0, 0));
        assertTrue(attachesStructure(key), "the key frame starts the coded video sequence and attaches the structure");
        var structure = DependencyDescriptor.parse(key).structure().orElseThrow();
        for (var temporal = 0; temporal < 8; temporal++) {
            var delta = descriptor(packetizer, frame(false, 0, temporal, 0));
            assertFalse(attachesStructure(delta),
                    "the delta frame of temporal layer " + temporal + " attaches a template structure");
            assertEquals(List.of(1), DependencyDescriptor.parse(delta, structure).frameDependencies());
        }
        var next = DependencyDescriptor.parse(descriptor(packetizer, frame(true, 0, 0, 0)));
        assertEquals(8, next.structure().orElseThrow().decodeTargetCount(),
                "the next key frame's structure covers every temporal layer sent");
    }

    @Test
    @DisplayName("a structure covers the layers the sequence header's operating points name")
    void operatingPointLayers() throws RtpFormatException {
        var packetizer = packetizer();
        // spatial layers 0 and 1, temporal layers 0 to 3
        var key = descriptor(packetizer, frame(true, 0, 0, 0x30F));
        var structure = DependencyDescriptor.parse(key).structure().orElseThrow();
        assertEquals(8, structure.decodeTargetCount());
        var upper = descriptor(packetizer, frame(true, 1, 0, 0x30F));
        assertFalse(attachesStructure(upper), "the upper spatial layer of the key frame attaches a structure");
        var parsed = DependencyDescriptor.parse(upper, structure);
        assertEquals(1, parsed.spatialId());
        assertEquals(List.of(1), parsed.frameDependencies(), "the upper layer of a key frame references the base");
        var delta = descriptor(packetizer, frame(false, 0, 3, 0x30F));
        assertFalse(attachesStructure(delta));
        assertEquals(3, DependencyDescriptor.parse(delta, structure).temporalId());
    }

    @Test
    @DisplayName("a spatial layer frame sent on its own after an unnamed key frame carries no structure")
    void spatialLayerWithoutOperatingPoints() throws RtpFormatException {
        var packetizer = packetizer();
        var key = descriptor(packetizer, frame(true, 0, 0, 0));
        var structure = DependencyDescriptor.parse(key).structure().orElseThrow();
        var upper = descriptor(packetizer, frame(true, 1, 0, 0));
        assertFalse(attachesStructure(upper));
        assertEquals(List.of(1), DependencyDescriptor.parse(upper, structure).frameDependencies());
        var next = DependencyDescriptor.parse(descriptor(packetizer, frame(true, 0, 0, 0)));
        assertEquals(6, next.structure().orElseThrow().decodeTargetCount(),
                "the next key frame's structure covers both spatial layers");
    }
}
