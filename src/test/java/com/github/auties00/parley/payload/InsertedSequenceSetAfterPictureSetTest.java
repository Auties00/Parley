package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.H265FrameMetadata;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The NAL depacketizer promises that a frame it reports as a key frame "decodes on its own": it inserts the
/// remembered parameter sets a random access picture names but its access unit lacks. A picture parameter set is
/// parsed against the sequence parameter set it names (its H.264 scaling lists depend on `chroma_format_idc`, and
/// decoders such as libavcodec reject a picture parameter set whose sequence parameter set they have not seen), so an
/// access unit that carries its picture parameter set but not its sequence parameter set must get the sequence
/// parameter set before the picture parameter set, not after it.
@DisplayName("a remembered sequence parameter set inserted into an access unit carrying its picture parameter set")
class InsertedSequenceSetAfterPictureSetTest {
    /// A baseline SPS (id 0, 1280x720) and a PPS (id 0, SPS 0).
    private static final byte[] H264_SPS = {0x67, 0x42, (byte) 0xC0, 0x1F, (byte) 0xDA, 0x01, 0x40, 0x16, (byte) 0xE8};
    private static final byte[] H264_PPS = {0x68, (byte) 0xCE, 0x3C, (byte) 0x80};
    /// An IDR slice: first_mb_in_slice 0, slice_type 7, pic_parameter_set_id 0.
    private static final byte[] H264_IDR = {0x65, (byte) 0x88, (byte) 0x84, 0x21, 0x43, 0x55};

    @Test
    @DisplayName("H.264: the SPS goes before the PPS that names it")
    void h264() throws PayloadFormatException {
        var format = new H264Format(Codec.h264().withFormatParameters(Map.of("packetization-mode", "1")));
        var depacketizer = format.depacketizer();
        // A key frame with all its parameter sets, which the depacketizer remembers
        var first = TestPackets.assemble(depacketizer, single(List.of(H264_SPS, H264_PPS, H264_IDR), 1, 0));
        assertEquals(List.of(7, 8, 5), ((H264FrameMetadata) first.metadata()).nalUnitTypes());
        // A key frame carrying only its PPS: the SPS it needs is remembered
        var second = TestPackets.assemble(depacketizer, single(List.of(H264_PPS, H264_IDR), 10, 3000));
        assertTrue(second.keyFrame());
        assertEquals(List.of(7, 8, 5), ((H264FrameMetadata) second.metadata()).nalUnitTypes());
    }

    @Test
    @DisplayName("H.265: the VPS and SPS go before the PPS that names them")
    void h265() throws PayloadFormatException {
        var format = new H265Format(Codec.h265());
        var depacketizer = format.depacketizer();
        var idr = InterleavedH265.idr(true, 1);
        var first = TestPackets.assemble(depacketizer, single(List.of(InterleavedH265.VPS, InterleavedH265.SPS,
                InterleavedH265.PPS, idr), 1, 0));
        assertEquals(List.of(32, 33, 34, 19), ((H265FrameMetadata) first.metadata()).nalUnitTypes());
        var second = TestPackets.assemble(depacketizer, single(List.of(InterleavedH265.PPS, idr), 10, 3000));
        assertTrue(second.keyFrame());
        assertEquals(List.of(32, 33, 34, 19), ((H265FrameMetadata) second.metadata()).nalUnitTypes());
    }

    @Test
    @DisplayName("H.264 packetizer: the SPS it inserts goes before the PPS the frame carries")
    void h264Packetizer() throws PayloadFormatException {
        var format = new H264Format(Codec.h264().withFormatParameters(Map.of("packetization-mode", "1")));
        var packetizer = format.packetizer();
        packetizer.packetize(EncodedFrame.of(com.github.auties00.parley.media.MediaKind.VIDEO,
                ByteBuffer.wrap(annexB(List.of(H264_SPS, H264_PPS, H264_IDR))), 0, true));
        var payloads = packetizer.packetize(EncodedFrame.of(com.github.auties00.parley.media.MediaKind.VIDEO,
                ByteBuffer.wrap(annexB(List.of(H264_PPS, H264_IDR))), 3000, true));
        // A fresh depacketizer only reads back the units in the order they were sent
        var frame = TestPackets.assemble(format.depacketizer(), TestPackets.packets(payloads, 96, 1, 3000));
        assertEquals(List.of(7, 8, 5), ((H264FrameMetadata) frame.metadata()).nalUnitTypes());
    }

    /// {@return the units as an Annex B byte stream}
    private static byte[] annexB(List<byte[]> nals) {
        var out = new ByteArrayOutputStream();
        for (var nal : nals) {
            out.writeBytes(NalUnits.START_CODE);
            out.writeBytes(nal);
        }
        return out.toByteArray();
    }

    /// {@return one single NAL unit packet per unit, the marker on the last}
    private static List<com.github.auties00.parley.rtp.RtpPacket> single(List<byte[]> nals, int sequence,
                                                                         long timestamp) {
        var packets = new ArrayList<com.github.auties00.parley.rtp.RtpPacket>();
        for (var index = 0; index < nals.size(); index++) {
            packets.add(TestPackets.packet(96, index == nals.size() - 1, sequence + index, timestamp,
                    ByteBuffer.wrap(nals.get(index))));
        }
        return packets;
    }
}
