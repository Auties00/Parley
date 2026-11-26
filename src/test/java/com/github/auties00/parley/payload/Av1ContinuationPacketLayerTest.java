package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// An AV1 OBU fragmented over several packets: every packet of the layer frame belongs to the frame's spatial and
/// temporal layer, which its dependency descriptor states, so a forwarding unit thinning layers by
/// [ParsedPacket#spatialId()] and [ParsedPacket#temporalId()] must see them on every packet, not only the first.
@DisplayName("AV1 continuation packets report their layer frame's layers")
class Av1ContinuationPacketLayerTest {
    /// The negotiated id of the dependency descriptor extension.
    private static final int DD_ID = 5;

    @Test
    @DisplayName("every packet of an S1T2 layer frame parses as spatial 1, temporal 2")
    void continuationPacketsKeepLayers() throws Exception {
        var format = PayloadFormat.of(Codec.av1());
        var packetizer = format.packetizer(new PacketizerConfig(200, true));
        var depacketizer = format.depacketizer(DepacketizerConfig.none().withDependencyDescriptorExtensionId(DD_ID));
        // A key frame first so the stream's template structure is attached and known to the receiver; its sequence
        // header names spatial layers 0 and 1, temporal layers 0 to 2, which the structure then covers
        var key = new ByteArrayOutputStream();
        key.writeBytes(obu(1, -1, 0, Av1StructureOnDeltaFrameTest.sequenceHeader(0x307)));
        key.writeBytes(obu(6, 0, 0, filled(100, 0x10)));
        var sequence = 0;
        for (var payload : packetizer.packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(key.toByteArray()),
                0, true))) {
            depacketizer.parse(packet(payload, sequence++, 0));
        }
        // An inter frame of spatial layer 1, temporal layer 2, one OBU of 1000 bytes: several packets
        var unit = obu(6, 1, 2, filled(1000, 0x30));
        var payloads = packetizer.packetize(EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(unit), 3000, false));
        assertTrue(payloads.size() >= 3, "the frame spans several packets");
        var layers = new ArrayList<String>();
        for (var payload : payloads) {
            var parsed = depacketizer.parse(packet(payload, sequence++, 3000));
            var descriptor = parsed.dependencyDescriptor().orElseThrow();
            assertEquals(1, descriptor.spatialId());
            assertEquals(2, descriptor.temporalId());
            layers.add("S" + parsed.spatialId() + "T" + parsed.temporalId());
        }
        for (var index = 0; index < layers.size(); index++) {
            assertEquals("S1T2", layers.get(index), "layers of packet " + index + " of " + layers);
        }
    }

    /// {@return an OBU with `obu_has_size_field` set, and an extension header when `spatial` is not negative}
    private static byte[] obu(int type, int spatial, int temporal, byte[] payload) {
        var out = new ByteArrayOutputStream();
        out.write(type << 3 | (spatial >= 0 ? 0x04 : 0) | 0x02);
        if (spatial >= 0) {
            out.write(temporal << 5 | spatial << 3);
        }
        var size = payload.length;
        while (size >= 0x80) {
            out.write(size & 0x7F | 0x80);
            size >>>= 7;
        }
        out.write(size);
        out.writeBytes(payload);
        return out.toByteArray();
    }

    /// {@return `length` bytes whose first is `first` (the frame header's leading bits) and the rest a pattern}
    private static byte[] filled(int length, int first) {
        var bytes = new byte[length];
        for (var i = 0; i < length; i++) {
            bytes[i] = (byte) (i * 7);
        }
        bytes[0] = (byte) first;
        return bytes;
    }

    /// {@return an RTP packet of a payload with its dependency descriptor in a two-byte header extension, which the
    /// descriptor with a template structure needs}
    private static RtpPacket packet(PacketizedPayload payload, int sequence, long timestamp) throws RtpFormatException {
        var descriptor = TestPackets.array(payload.extensions().get(HeaderExtensionUris.DEPENDENCY_DESCRIPTOR));
        var out = new ByteArrayOutputStream();
        out.write(0x90);
        out.write((payload.marker() ? 0x80 : 0) | 45);
        out.write(sequence >>> 8 & 0xFF);
        out.write(sequence & 0xFF);
        for (var value : new long[]{timestamp, 0x11223344L}) {
            out.write((int) (value >>> 24) & 0xFF);
            out.write((int) (value >>> 16) & 0xFF);
            out.write((int) (value >>> 8) & 0xFF);
            out.write((int) value & 0xFF);
        }
        var elements = new ByteArrayOutputStream();
        elements.write(DD_ID);
        elements.write(descriptor.length);
        elements.writeBytes(descriptor);
        while (elements.size() % 4 != 0) {
            elements.write(0);
        }
        out.write(0x10);
        out.write(0x00);
        out.write(elements.size() / 4 >>> 8);
        out.write(elements.size() / 4 & 0xFF);
        out.writeBytes(elements.toByteArray());
        out.writeBytes(TestPackets.array(payload.payload()));
        return RtpPacket.parse(ByteBuffer.wrap(out.toByteArray()));
    }
}
