package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The AV1 packetizer writes a dependency descriptor on every packet when the session negotiated it; an RTP header
/// extension element holds at most 255 bytes (RFC 8285, two-byte header), so every descriptor it writes must fit,
/// whatever layers (spatial `0..3`, temporal `0..7`, the ranges of the OBU extension header) the stream uses. A
/// structure too large for that keeps one decode target per spatial layer, at the highest temporal layer.
@DisplayName("the AV1 dependency descriptor fits an RTP header extension element")
class Av1DependencyDescriptorSizeTest {
    @Test
    @DisplayName("a stream with four spatial and eight temporal layers gets descriptors of at most 255 bytes")
    void fourSpatialEightTemporal() throws Exception {
        var packetizer = PayloadFormat.of(Codec.av1()).packetizer(new PacketizerConfig(1100, true));
        var key = new ByteArrayOutputStream();
        key.writeBytes(obu(1, -1, 0, Av1StructureOnDeltaFrameTest.sequenceHeader(0xFFF)));
        for (var spatial = 0; spatial < 4; spatial++) {
            key.writeBytes(obu(6, spatial, 0, new byte[]{0x10, 1, 2, 3}));
        }
        var top = new ByteArrayOutputStream();
        for (var spatial = 0; spatial < 4; spatial++) {
            top.writeBytes(obu(6, spatial, 7, new byte[]{0x30, 1, 2, 3}));
        }
        var largest = 0;
        DependencyDescriptor.TemplateStructure structure = null;
        var units = new byte[][]{key.toByteArray(), top.toByteArray()};
        for (var index = 0; index < units.length; index++) {
            for (var payload : packetizer.packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(units[index]),
                    3000L * index, index == 0))) {
                var descriptor = payload.extensions().get(HeaderExtensionUris.DEPENDENCY_DESCRIPTOR);
                largest = Math.max(largest, descriptor.remaining());
                var attached = (structure == null ? DependencyDescriptor.parse(descriptor)
                        : DependencyDescriptor.parse(descriptor, structure)).structure();
                if (attached.isPresent()) {
                    structure = attached.get();
                }
                assertDoesNotThrow(() -> RtpPacketWriter.into(ByteBuffer.allocate(2048)).extension(5, descriptor),
                        "descriptor of " + descriptor.remaining() + " bytes");
            }
        }
        assertTrue(largest <= 255, "largest descriptor " + largest + " bytes");
        assertEquals(4, structure.decodeTargetCount());
        for (var target = 0; target < 4; target++) {
            assertEquals(target, structure.decodeTargetSpatialId(target));
            assertEquals(7, structure.decodeTargetTemporalId(target));
        }
    }

    /// {@return an OBU with `obu_has_size_field` set, and an extension header when `spatial` is not negative}
    private static byte[] obu(int type, int spatial, int temporal, byte[] payload) {
        var out = new ByteArrayOutputStream();
        out.write(type << 3 | (spatial >= 0 ? 0x04 : 0) | 0x02);
        if (spatial >= 0) {
            out.write(temporal << 5 | spatial << 3);
        }
        out.write(payload.length);
        out.writeBytes(payload);
        return out.toByteArray();
    }
}
