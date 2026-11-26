package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.H265FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static com.github.auties00.parley.payload.NalPayloadTest.SPS_640;
import static com.github.auties00.parley.payload.NalPayloadTest.annexB;
import static com.github.auties00.parley.payload.NalPayloadTest.units;
import static com.github.auties00.parley.payload.TestPackets.packets;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers parameter sets with several ids per type: the NAL depacketizer and packetizer keep them by type and id and
/// put before a random access picture the chain of sets its slices name, never another set of the same type.
@DisplayName("NAL parameter set ids")
class NalParameterSetIdTest {
    /// {@return an H.264 PPS of an id naming an SPS id}
    static byte[] h264Pps(int id, int spsId) {
        return new TestPackets.BitWriter().bits(0x68, 8).ue(id).ue(spsId).bits(0, 1).bits(0, 1).ue(0)
                .toBytesWithStopBit();
    }

    /// {@return an H.264 IDR slice starting a picture and naming a PPS id}
    static byte[] h264Idr(int ppsId) {
        return new TestPackets.BitWriter().bits(0x65, 8).ue(0).ue(7).ue(ppsId).bits(0x5A5A, 16)
                .toBytesWithStopBit();
    }

    /// {@return an H.265 VPS of an id}
    static byte[] h265Vps(int id) {
        return new TestPackets.BitWriter().bits(0x4001, 16).bits(id, 4).bits(0x3F, 6).bits(0x5A5A, 16)
                .toBytesWithStopBit();
    }

    /// {@return an H.265 SPS of an id, naming a VPS id, of a size}
    static byte[] h265SpsOf(int id, int vpsId, int width, int height) {
        var writer = new TestPackets.BitWriter().bits(0x42, 8).bits(0x01, 8)
                .bits(vpsId, 4).bits(0, 3).bits(1, 1)
                .bits(0x01, 8).bits(0x60000000L, 32).bits(0, 32).bits(0, 16).bits(93, 8);
        writer.ue(id).ue(1).ue(width).ue(height).bits(0, 1);
        return writer.toBytesWithStopBit();
    }

    /// {@return an H.265 PPS of an id naming an SPS id}
    static byte[] h265Pps(int id, int spsId) {
        return new TestPackets.BitWriter().bits(0x4401, 16).ue(id).ue(spsId).bits(0, 1).bits(0x5A, 8)
                .toBytesWithStopBit();
    }

    /// {@return an H.265 IDR_W_RADL slice starting a picture and naming a PPS id}
    static byte[] h265Idr(int ppsId) {
        return new TestPackets.BitWriter().bits(19 << 9 | 1, 16).bits(1, 1).bits(0, 1).ue(ppsId)
                .bits(0x5A5A, 16).toBytesWithStopBit();
    }

    /// {@return a video frame of an Annex B stream}
    private static EncodedFrame frame(boolean h265, ByteBuffer data) {
        var frame = EncodedFrame.of(MediaKind.VIDEO, data, 900, false);
        return h265 ? frame.withMetadata(H265FrameMetadata.none()) : frame.withMetadata(H264FrameMetadata.none());
    }

    /// {@return the frame a depacketizer assembles from a frame a fresh packetizer, which remembers nothing, sends}
    private static EncodedFrame receive(Depacketizer depacketizer, boolean h265, int sequence, byte[]... nals) throws PayloadFormatException {
        var sender = h265 ? new H265Format(Codec.h265()) : new H264Format(Codec.h264());
        return TestPackets.assemble(depacketizer, packets(sender.packetizer().packetize(frame(h265, annexB(nals))),
                h265 ? 103 : 102, sequence, sequence * 3000L));
    }

    @Nested
    @DisplayName("H.264")
    class H264 {
        /// The format.
        private final H264Format format = new H264Format(Codec.h264());

        @Test
        @DisplayName("puts the PPS a lone IDR names before it when the stream sent two in band")
        void twoPpsInBand() throws PayloadFormatException {
            var pps0 = h264Pps(0, 0);
            var pps1 = h264Pps(1, 0);
            var depacketizer = format.depacketizer();
            var first = receive(depacketizer, false, 1, SPS_640, pps0, pps1, h264Idr(0));
            assertEquals(List.of(7, 8, 8, 5), ((H264FrameMetadata) first.metadata()).nalUnitTypes());
            assertTrue(first.keyFrame());
            for (var id = 0; id < 2; id++) {
                var idr = h264Idr(id);
                var lone = receive(depacketizer, false, 10 + id, idr);
                var nals = units(lone.data());
                assertEquals(3, nals.size());
                assertArrayEquals(SPS_640, nals.get(0));
                assertArrayEquals(id == 0 ? pps0 : pps1, nals.get(1), "the PPS of id " + id);
                assertArrayEquals(idr, nals.get(2));
                assertTrue(lone.keyFrame());
                assertEquals(Optional.of(new Resolution(640, 480)), ((H264FrameMetadata) lone.metadata()).resolution());
            }
        }

        @Test
        @DisplayName("keeps every PPS of sprop-parameter-sets")
        void twoPpsInSprop() throws PayloadFormatException {
            var pps0 = h264Pps(0, 0);
            var pps1 = h264Pps(1, 0);
            var encoder = Base64.getEncoder();
            var seeded = new H264Format(Codec.h264().withFormatParameters(Map.of("packetization-mode", "1",
                    "sprop-parameter-sets", encoder.encodeToString(SPS_640) + "," + encoder.encodeToString(pps0)
                            + "," + encoder.encodeToString(pps1))));
            var depacketizer = seeded.depacketizer();
            var lone = receive(depacketizer, false, 1, h264Idr(0));
            assertArrayEquals(pps0, units(lone.data()).get(1));
            assertTrue(lone.keyFrame());
            var packetized = seeded.packetizer().packetize(frame(false, annexB(h264Idr(0))));
            var sent = TestPackets.assemble(format.depacketizer(), packets(packetized, 102, 1, 0));
            assertArrayEquals(pps0, units(sent.data()).get(1), "the packetizer inserts the PPS the slice names");
            assertTrue(sent.keyFrame());
        }

        @Test
        @DisplayName("replaces only the set of the same id, and follows the PPS to the SPS it names")
        void chain() throws PayloadFormatException {
            var sps1 = h264SpsId(1280, 720, 1);
            var depacketizer = format.depacketizer();
            receive(depacketizer, false, 1, SPS_640, sps1, h264Pps(0, 0), h264Pps(1, 1), h264Idr(0));
            var lone = receive(depacketizer, false, 2, h264Idr(1));
            var nals = units(lone.data());
            assertArrayEquals(sps1, nals.get(0));
            assertArrayEquals(h264Pps(1, 1), nals.get(1));
            assertEquals(Optional.of(new Resolution(1280, 720)), ((H264FrameMetadata) lone.metadata()).resolution());
            assertTrue(lone.keyFrame());
            // A new PPS 1 naming SPS 0 replaces PPS 1 only
            receive(depacketizer, false, 3, h264Pps(1, 0), h264Idr(1));
            var again = units(receive(depacketizer, false, 4, h264Idr(1)).data());
            assertArrayEquals(SPS_640, again.get(0));
            assertArrayEquals(h264Pps(1, 0), again.get(1));
            var zero = units(receive(depacketizer, false, 5, h264Idr(0)).data());
            assertArrayEquals(h264Pps(0, 0), zero.get(1));
        }

        @Test
        @DisplayName("does not report a key frame whose slice names an unknown PPS, or whose PPS names an unknown SPS")
        void unknownId() throws PayloadFormatException {
            var depacketizer = format.depacketizer();
            receive(depacketizer, false, 1, SPS_640, h264Pps(0, 0), h264Pps(1, 3), h264Idr(0));
            var unknownPps = receive(depacketizer, false, 2, h264Idr(2));
            assertFalse(unknownPps.keyFrame());
            assertEquals(List.of(5), ((H264FrameMetadata) unknownPps.metadata()).nalUnitTypes());
            var unknownSps = receive(depacketizer, false, 3, h264Idr(1));
            assertFalse(unknownSps.keyFrame());
            assertEquals(List.of(8, 5), ((H264FrameMetadata) unknownSps.metadata()).nalUnitTypes());
            var inBand = receive(depacketizer, false, 4, SPS_640, h264Pps(0, 0), h264Idr(2));
            assertFalse(inBand.keyFrame(), "the access unit carries sets, but not the one its slice names");
        }

        @Test
        @DisplayName("bounds the remembered sets: a picture naming a set forgotten for space is not a key frame")
        void memoryBound() throws PayloadFormatException {
            var depacketizer = format.depacketizer();
            var nals = new ArrayList<byte[]>();
            nals.add(SPS_640);
            for (var id = 0; id < 256; id++) {
                nals.add(padded(h264Pps(id, 0), NalParameterSets.MAX_SET_BYTES));
            }
            nals.add(h264Idr(255));
            var all = receive(depacketizer, false, 1, nals.toArray(byte[][]::new));
            assertTrue(all.keyFrame());
            var newest = receive(depacketizer, false, 2, h264Idr(255));
            assertTrue(newest.keyFrame());
            assertTrue(newest.data().remaining() <= NalParameterSets.MAX_TOTAL_BYTES);
            var oldest = receive(depacketizer, false, 3, h264Idr(0));
            assertFalse(oldest.keyFrame());
        }

        /// {@return an H.264 SPS of a size and an id}
        private static byte[] h264SpsId(int width, int height, int id) {
            var writer = new TestPackets.BitWriter().bits(0x67, 8).bits(66, 8).bits(0xE0, 8).bits(31, 8).ue(id)
                    .ue(0).ue(2);
            writer.ue(1).bits(0, 1).ue(width / 16 - 1).ue((height + 15) / 16 - 1).bits(1, 1).bits(1, 1).bits(0, 1);
            writer.bits(0, 1);
            return writer.toBytesWithStopBit();
        }
    }

    @Nested
    @DisplayName("H.265")
    class H265 {
        /// The format.
        private final H265Format format = new H265Format(Codec.h265());

        @Test
        @DisplayName("follows a slice to its PPS, SPS and VPS among several of each")
        void chain() throws PayloadFormatException {
            var vps0 = h265Vps(0);
            var vps1 = h265Vps(1);
            var sps0 = h265SpsOf(0, 0, 640, 480);
            var sps1 = h265SpsOf(1, 1, 1280, 720);
            var pps0 = h265Pps(0, 0);
            var pps1 = h265Pps(1, 1);
            var depacketizer = format.depacketizer();
            var first = receive(depacketizer, true, 1, vps0, vps1, sps0, sps1, pps0, pps1, h265Idr(0));
            assertTrue(first.keyFrame());
            var lone = receive(depacketizer, true, 2, h265Idr(1));
            var nals = units(lone.data());
            assertEquals(4, nals.size());
            assertArrayEquals(vps1, nals.get(0));
            assertArrayEquals(sps1, nals.get(1));
            assertArrayEquals(pps1, nals.get(2));
            assertTrue(lone.keyFrame());
            assertEquals(Optional.of(new Resolution(1280, 720)), ((H265FrameMetadata) lone.metadata()).resolution());
            var zero = units(receive(depacketizer, true, 3, h265Idr(0)).data());
            assertArrayEquals(vps0, zero.get(0));
            assertArrayEquals(sps0, zero.get(1));
            assertArrayEquals(pps0, zero.get(2));
            assertFalse(receive(depacketizer, true, 4, h265Idr(7)).keyFrame());
        }
    }

    @Test
    @DisplayName("survives random parameter sets and slices: lone pictures stay bounded and never throw")
    void fuzz() throws PayloadFormatException {
        var random = FuzzInputs.random(6184_8110L);
        for (var iteration = 0; iteration < FuzzInputs.iterations(300); iteration++) {
            var h265 = random.nextBoolean();
            var depacketizer = (h265 ? new H265Format(Codec.h265()) : new H264Format(Codec.h264())).depacketizer();
            var headers = h265 ? new int[]{32 << 1, 33 << 1, 34 << 1, 19 << 1} : new int[]{0x67, 0x68, 0x65};
            for (var round = 0; round < 6; round++) {
                var nals = new ArrayList<byte[]>();
                var count = 1 + random.nextInt(8);
                for (var i = 0; i < count; i++) {
                    var header = headers[random.nextInt(headers.length)];
                    var nal = new byte[(h265 ? 2 : 1) + 1 + random.nextInt(random.nextBoolean() ? 16 : 6000)];
                    for (var k = 0; k < nal.length; k++) {
                        nal[k] = (byte) (1 + random.nextInt(255));
                    }
                    nal[0] = (byte) header;
                    if (h265) {
                        nal[1] = 0x01;
                    }
                    nals.add(nal);
                }
                var slice = nals.getLast();
                var frame = receive(depacketizer, h265, 1 + round * 1000, nals.toArray(byte[][]::new));
                assertTrue(frame.data().remaining() <= NalParameterSets.MAX_TOTAL_BYTES
                        + nals.stream().mapToInt(nal -> nal.length + 8).sum(), "iteration " + iteration);
                var lone = receive(depacketizer, h265, 500 + round * 1000, slice);
                assertTrue(lone.data().remaining() <= NalParameterSets.MAX_TOTAL_BYTES + slice.length + 64,
                        "iteration " + iteration + ": frame of " + lone.data().remaining());
            }
        }
    }

    /// {@return a NAL unit followed by `0x5A` bytes up to a length, keeping its ids}
    private static byte[] padded(byte[] nal, int length) {
        var out = java.util.Arrays.copyOf(nal, length);
        for (var i = nal.length; i < length; i++) {
            out[i] = 0x5A;
        }
        return out;
    }
}
