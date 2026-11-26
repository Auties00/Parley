package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.H265FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.payload.NalPayloadTest.PPS;
import static com.github.auties00.parley.payload.NalPayloadTest.SPS_640;
import static com.github.auties00.parley.payload.NalPayloadTest.annexB;
import static com.github.auties00.parley.payload.NalPayloadTest.nal;
import static com.github.auties00.parley.payload.NalPayloadTest.units;
import static com.github.auties00.parley.payload.TestPackets.packets;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the cap on the parameter sets a NAL depacketizer remembers: a peer that sends one huge in-band or
/// `sprop` parameter set must not have it copied into every later one-packet random access picture.
@DisplayName("NAL parameter set cap")
class NalParameterSetCapTest {
    /// The longest parameter set the depacketizer remembers, the value of `NalParameterSets.MAX_SET_BYTES`.
    private static final int CAP = 4096;

    /// The bytes a remembered set may add to an access unit: the set and its four-byte start code.
    private static final int PER_SET = CAP + 4;

    @Test
    @DisplayName("never inserts a 1 MiB in-band H.264 SPS before a later lone IDR")
    void h264InBand() throws PayloadFormatException {
        var format = new H264Format(Codec.h264());
        var depacketizer = format.depacketizer();
        var huge = nal(1 << 20, 0x67, 0x42, 0xE0, 0x1F, 0x80);
        var first = TestPackets.assemble(depacketizer, packets(format.packetizer().packetize(h264(huge, PPS,
                nal(4, 0x65, 0x88, 0x80))), 102, 1, 0));
        assertEquals(huge.length + PPS.length + 4 + 3 * 4, first.data().remaining(),
                "the oversized set still passes through in its own access unit");
        var idr = nal(4, 0x65, 0x88, 0x80);
        var sequence = 1 + 1000;
        for (var i = 1; i <= 50; i++) {
            var lone = TestPackets.assemble(depacketizer, packets(new H264Format(Codec.h264()).packetizer()
                    .packetize(h264(idr)), 102, sequence++, i * 3000L));
            assertTrue(lone.data().remaining() <= idr.length + 4 + PER_SET, "frame of " + lone.data().remaining());
            assertEquals(List.of(8, 5), ((H264FrameMetadata) lone.metadata()).nalUnitTypes());
            assertFalse(lone.keyFrame(), "an IDR whose SPS could not be stored is not a key frame");
        }
    }

    @Test
    @DisplayName("clears a remembered SPS that an oversized one replaces")
    void h264Replacement() throws PayloadFormatException {
        var format = new H264Format(Codec.h264());
        var depacketizer = format.depacketizer();
        TestPackets.assemble(depacketizer, packets(format.packetizer().packetize(h264(SPS_640, PPS, nal(4, 0x65,
                0x88, 0x80))), 102, 1, 0));
        TestPackets.assemble(depacketizer, packets(new H264Format(Codec.h264()).packetizer().packetize(h264(
                nal(CAP + 1, 0x67, 0x42, 0xE0, 0x1F, 0x80), nal(4, 0x65, 0x88, 0x80))), 102, 100, 3000));
        var lone = TestPackets.assemble(depacketizer, packets(new H264Format(Codec.h264()).packetizer()
                .packetize(h264(nal(4, 0x65, 0x88, 0x80))), 102, 200, 6000));
        assertEquals(List.of(8, 5), ((H264FrameMetadata) lone.metadata()).nalUnitTypes());
        assertFalse(lone.keyFrame());
    }

    @Test
    @DisplayName("keeps a set of exactly the cap")
    void h264AtCap() throws PayloadFormatException {
        var format = new H264Format(Codec.h264());
        var depacketizer = format.depacketizer();
        var sps = nal(CAP, 0x67, 0x42, 0xE0, 0x1F, 0x80);
        TestPackets.assemble(depacketizer, packets(format.packetizer().packetize(h264(sps, PPS, nal(4, 0x65,
                0x88, 0x80))), 102, 1, 0));
        var lone = TestPackets.assemble(depacketizer, packets(new H264Format(Codec.h264()).packetizer()
                .packetize(h264(nal(4, 0x65, 0x88, 0x80))), 102, 100, 3000));
        assertEquals(List.of(7, 8, 5), ((H264FrameMetadata) lone.metadata()).nalUnitTypes());
        assertTrue(lone.keyFrame());
    }

    @Test
    @DisplayName("ignores an oversized SPS in sprop-parameter-sets")
    void h264Sprop() throws PayloadFormatException {
        var encoder = Base64.getEncoder();
        var codec = Codec.h264().withFormatParameters(Map.of("packetization-mode", "1", "sprop-parameter-sets",
                encoder.encodeToString(nal(64 * 1024, 0x67, 0x42, 0xE0, 0x1F, 0x80)) + "," + encoder.encodeToString(PPS)));
        var seeded = new H264Format(codec);
        var lone = TestPackets.assemble(seeded.depacketizer(), packets(new H264Format(Codec.h264()).packetizer()
                .packetize(h264(nal(4, 0x65, 0x88, 0x80))), 102, 1, 0));
        assertEquals(List.of(8, 5), ((H264FrameMetadata) lone.metadata()).nalUnitTypes());
        assertFalse(lone.keyFrame());
    }

    @Test
    @DisplayName("never inserts oversized in-band H.265 VPS, SPS or PPS before a later lone IDR")
    void h265InBand() throws PayloadFormatException {
        var format = new H265Format(Codec.h265());
        var depacketizer = format.depacketizer();
        var vps = nal(256 * 1024, 0x40, 0x01, 0x0C);
        var sps = nal(256 * 1024, 0x42, 0x01);
        var pps = nal(256 * 1024, 0x44, 0x01, 0xC1);
        TestPackets.assemble(depacketizer, packets(format.packetizer().packetize(h265(vps, sps, pps,
                nal(6, 19 << 1, 0x01, 0xA0))), 103, 1, 0));
        var idr = nal(6, 19 << 1, 0x01, 0xA0);
        var lone = TestPackets.assemble(depacketizer, packets(new H265Format(Codec.h265()).packetizer()
                .packetize(h265(idr)), 103, 1000, 3000));
        assertEquals(1, units(lone.data()).size());
        assertEquals(idr.length + 4, lone.data().remaining());
        assertFalse(lone.keyFrame());
    }

    @Test
    @DisplayName("bounds every lone random access picture after random parameter sets")
    void fuzz() throws PayloadFormatException {
        var random = FuzzInputs.random(6184_0636L);
        for (var iteration = 0; iteration < FuzzInputs.iterations(200); iteration++) {
            var h265 = random.nextBoolean();
            var format = h265 ? new H265Format(Codec.h265()) : new H264Format(Codec.h264());
            var types = h265 ? new int[]{32 << 1, 33 << 1, 34 << 1} : new int[]{0x67, 0x68};
            var irap = h265 ? new int[]{19 << 1, 0x01, 0xA0} : new int[]{0x65, 0x88, 0x80};
            var payloadType = h265 ? 103 : 102;
            var depacketizer = format.depacketizer();
            var nals = new ArrayList<byte[]>();
            for (var type : types) {
                if (random.nextInt(4) != 0) {
                    var length = random.nextBoolean()
                            ? 3 + random.nextInt(2 * CAP)
                            : 3 + random.nextInt(128 * 1024);
                    nals.add(nal(length, type, 0x01));
                }
            }
            nals.add(nal(3 + random.nextInt(64), irap));
            TestPackets.assemble(depacketizer, packets(format.packetizer().packetize(frame(h265,
                    annexB(nals.toArray(byte[][]::new)))), payloadType, 1, 0));
            var count = 1 + random.nextInt(8);
            var sequence = 10_000;
            for (var i = 1; i <= count; i++) {
                var idr = nal(3 + random.nextInt(32), irap);
                var fresh = h265 ? new H265Format(Codec.h265()) : new H264Format(Codec.h264());
                var lone = TestPackets.assemble(depacketizer, packets(fresh.packetizer().packetize(frame(h265,
                        annexB(idr))), payloadType, sequence++, i * 3000L));
                assertTrue(lone.data().remaining() <= idr.length + 4 + types.length * PER_SET,
                        "iteration " + iteration + ": frame of " + lone.data().remaining());
            }
        }
    }

    /// {@return an H.264 frame of NAL units}
    private static EncodedFrame h264(byte[]... nals) {
        return frame(false, annexB(nals));
    }

    /// {@return an H.265 frame of NAL units}
    private static EncodedFrame h265(byte[]... nals) {
        return frame(true, annexB(nals));
    }

    /// {@return a video frame of an Annex B stream}
    private static EncodedFrame frame(boolean h265, ByteBuffer data) {
        var frame = EncodedFrame.of(MediaKind.VIDEO, data, 900, false);
        return h265 ? frame.withMetadata(H265FrameMetadata.none()) : frame.withMetadata(H264FrameMetadata.none());
    }
}
