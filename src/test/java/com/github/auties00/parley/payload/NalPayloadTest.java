package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.H265FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;

import static com.github.auties00.parley.payload.TestPackets.array;
import static com.github.auties00.parley.payload.TestPackets.bytes;
import static com.github.auties00.parley.payload.TestPackets.packet;
import static com.github.auties00.parley.payload.TestPackets.packets;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the NAL-unit payload formats: H.264 (RFC 6184 single NAL unit, STAP-A, FU-A, packetization modes,
/// parameter set insertion, `sprop-parameter-sets`, SPS resolution) and H.265 (RFC 7798 AP and FU, IRAP key frames,
/// SPS resolution).
@DisplayName("NAL-unit payload formats")
class NalPayloadTest {
    /// A 640x480 Constrained Baseline SPS.
    static final byte[] SPS_640 = h264Sps(66, 0xE0, 640, 480, 0);

    /// A PPS.
    static final byte[] PPS = {0x68, (byte) 0xCE, 0x3C, (byte) 0x80};

    /// {@return an H.264 SPS of a profile and size, cropping `cropBottom` chroma rows off the bottom}
    static byte[] h264Sps(int profile, int constraints, int width, int height, int cropBottom) {
        var writer = new TestPackets.BitWriter().bits(0x67, 8).bits(profile, 8).bits(constraints, 8).bits(31, 8).ue(0);
        if (profile == 100) {
            writer.ue(1).ue(0).ue(0).bits(0, 1).bits(1, 1);
            writer.bits(1, 1);
            for (var j = 0; j < 16; j++) {
                writer.se(j % 2 == 0 ? 3 : -2);
            }
            for (var i = 1; i < 8; i++) {
                writer.bits(0, 1);
            }
            writer.ue(0).ue(0).ue(2);
        } else {
            writer.ue(0).ue(2);
        }
        writer.ue(1).bits(0, 1).ue(width / 16 - 1).ue((height + 15) / 16 - 1).bits(1, 1).bits(1, 1);
        if (cropBottom > 0) {
            writer.bits(1, 1).ue(0).ue(0).ue(0).ue(cropBottom);
        } else {
            writer.bits(0, 1);
        }
        writer.bits(0, 1);
        return writer.toBytesWithStopBit();
    }

    /// {@return an H.265 SPS of a size with `subLayers` sub-layers and a conformance window bottom crop}
    static byte[] h265Sps(int width, int height, int cropBottom, int subLayers) {
        var writer = new TestPackets.BitWriter().bits(0x42, 8).bits(0x01, 8)
                .bits(0, 4).bits(subLayers - 1, 3).bits(1, 1)
                .bits(0x01, 8).bits(0x60000000L, 32).bits(0, 32).bits(0, 16).bits(93, 8);
        for (var i = 0; i < subLayers - 1; i++) {
            writer.bits(1, 1).bits(1, 1);
        }
        if (subLayers > 1) {
            for (var i = subLayers - 1; i < 8; i++) {
                writer.bits(0, 2);
            }
        }
        for (var i = 0; i < subLayers - 1; i++) {
            writer.bits(0, 32).bits(0, 32).bits(0, 24).bits(90, 8);
        }
        writer.ue(0).ue(1).ue(width).ue(height);
        if (cropBottom > 0) {
            writer.bits(1, 1).ue(0).ue(0).ue(0).ue(cropBottom);
        } else {
            writer.bits(0, 1);
        }
        return writer.toBytesWithStopBit();
    }

    /// {@return an Annex B stream of NAL units, alternating three- and four-byte start codes}
    static ByteBuffer annexB(byte[]... nals) {
        var out = new ByteArrayOutputStream();
        for (var i = 0; i < nals.length; i++) {
            if (i % 2 == 0) {
                out.write(0);
            }
            out.writeBytes(new byte[]{0, 0, 1});
            out.writeBytes(nals[i]);
        }
        return ByteBuffer.wrap(out.toByteArray());
    }

    /// {@return a NAL unit of a header followed by `length - header.length` pseudo-random bytes without zeros}
    static byte[] nal(int length, int... header) {
        var data = new byte[length];
        // seed: a fixture unit of the given shape, filler the format does not read
        var random = new Random(length * 31L + header[0]);
        for (var i = 0; i < length; i++) {
            data[i] = (byte) (1 + random.nextInt(255));
        }
        for (var i = 0; i < header.length; i++) {
            data[i] = (byte) header[i];
        }
        return data;
    }

    /// {@return the NAL units of an Annex B buffer as arrays}
    static List<byte[]> units(ByteBuffer stream) {
        return NalUnits.splitAnnexB(stream).stream().map(TestPackets::array).toList();
    }

    @Nested
    @DisplayName("NAL unit plumbing")
    class Plumbing {
        @Test
        @DisplayName("splits Annex B streams with mixed start codes and trailing zeros")
        void splits() {
            var stream = bytes(0, 0, 0, 1, 0x67, 1, 2, 0, 0, 0, 1, 0x68, 3, 0, 0, 1, 0x65, 4, 0, 0);
            var nals = units(stream);
            assertEquals(3, nals.size());
            assertArrayEquals(new byte[]{0x67, 1, 2}, nals.get(0));
            assertArrayEquals(new byte[]{0x68, 3}, nals.get(1));
            assertArrayEquals(new byte[]{0x65, 4}, nals.get(2));
            assertThrows(IllegalArgumentException.class, () -> NalUnits.splitAnnexB(bytes(0x67, 0, 0, 1, 0x68)));
            assertThrows(IllegalArgumentException.class, () -> NalUnits.splitAnnexB(bytes(0, 0, 1, 0, 0, 1, 0x68)));
            assertThrows(IllegalArgumentException.class, () -> NalUnits.splitAnnexB(bytes(0, 0, 0)));
        }

        @Test
        @DisplayName("removes emulation prevention bytes")
        void unescapes() {
            assertArrayEquals(new byte[]{0x67, 0, 0, 1, 0, 0, 3},
                    NalUnits.unescape(bytes(0x67, 0, 0, 3, 1, 0, 0, 3, 3), 100));
        }

        @Test
        @DisplayName("reads H.264 SPS sizes, with High profile scaling lists and cropping")
        void h264Sizes() {
            assertEquals(Optional.of(new Resolution(640, 480)), NalUnits.h264Resolution(ByteBuffer.wrap(SPS_640)));
            assertEquals(Optional.of(new Resolution(1920, 1080)),
                    NalUnits.h264Resolution(ByteBuffer.wrap(h264Sps(100, 0, 1920, 1088, 4))));
            assertEquals(Optional.of(new Resolution(1280, 720)),
                    NalUnits.h264Resolution(ByteBuffer.wrap(h264Sps(66, 0xC0, 1280, 720, 0))));
            assertTrue(NalUnits.h264Resolution(bytes(0x67, 66)).isEmpty());
        }

        @Test
        @DisplayName("reads H.265 SPS sizes, with sub-layers and a conformance window")
        void h265Sizes() {
            assertEquals(Optional.of(new Resolution(1920, 1080)),
                    NalUnits.h265Resolution(ByteBuffer.wrap(h265Sps(1920, 1088, 4, 1))));
            assertEquals(Optional.of(new Resolution(640, 360)),
                    NalUnits.h265Resolution(ByteBuffer.wrap(h265Sps(640, 360, 0, 3))));
            assertTrue(NalUnits.h265Resolution(bytes(0x42, 0x01, 0x01)).isEmpty());
        }
    }

    @Nested
    @DisplayName("H.264")
    class H264 {
        /// Packetization mode 1.
        private final H264Format format = new H264Format(Codec.h264());

        @ParameterizedTest(name = "max payload {0}")
        @ValueSource(ints = {64, 100, 1100, 1400})
        @DisplayName("round-trips an IDR access unit across payload sizes with STAP-A and FU-A")
        void roundTrip(int maxPayload) throws PayloadFormatException {
            var idr = nal(5000, 0x65, 0x88, 0x80);
            var payloads = format.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(maxPayload)).packetize(frame(annexB(SPS_640, PPS, idr)));
            for (var payload : payloads) {
                assertTrue(payload.payload().remaining() <= maxPayload);
            }
            assertEquals(H264Packetizer.STAP_A, payloads.getFirst().payload().get(0) & 0x1F);
            assertEquals(H264Packetizer.FU_A, payloads.getLast().payload().get(0) & 0x1F);
            var rtp = packets(payloads, 102, 65000, 900);
            var depacketizer = format.depacketizer();
            var first = TestPackets.parse(depacketizer, rtp.getFirst());
            assertTrue(first.frameStart() && first.keyFrame());
            assertFalse(first.explicitStart());
            assertTrue(TestPackets.parse(depacketizer, rtp.getLast()).frameEnd());
            assertTrue(format.isKeyFrame(rtp.getFirst().payload()));
            assertTrue(format.isKeyFrame(rtp.getLast().payload()));
            var assembled = TestPackets.assemble(depacketizer, rtp);
            var nals = units(assembled.data());
            assertEquals(3, nals.size());
            assertArrayEquals(SPS_640, nals.get(0));
            assertArrayEquals(PPS, nals.get(1));
            assertArrayEquals(idr, nals.get(2));
            assertTrue(assembled.keyFrame());
            var metadata = (H264FrameMetadata) assembled.metadata();
            assertTrue(metadata.idr());
            assertEquals(List.of(7, 8, 5), metadata.nalUnitTypes());
            assertEquals(Optional.of(new Resolution(640, 480)), metadata.resolution());
        }

        @Test
        @DisplayName("rebuilds an access unit whose SPS, PPS and slice are all fragmented")
        void fragmentedParameterSets() throws PayloadFormatException {
            var idr = nal(900, 0x65, 0x88, 0x80);
            var rtp = new ArrayList<RtpPacket>();
            for (var nal : List.of(SPS_640, PPS, idr)) {
                var cuts = new int[]{1, 2, Math.max(3, nal.length / 2), nal.length};
                for (var index = 0; index + 1 < cuts.length; index++) {
                    var header = (cuts[index] == 1 ? 0x80 : 0) | (cuts[index + 1] == nal.length ? 0x40 : 0)
                            | nal[0] & 0x1F;
                    var payload = new byte[2 + cuts[index + 1] - cuts[index]];
                    payload[0] = (byte) (nal[0] & 0xE0 | H264Packetizer.FU_A);
                    payload[1] = (byte) header;
                    System.arraycopy(nal, cuts[index], payload, 2, cuts[index + 1] - cuts[index]);
                    rtp.add(packet(102, nal == idr && cuts[index + 1] == nal.length, 10 + rtp.size(), 900,
                            ByteBuffer.wrap(payload)));
                }
            }
            var assembled = TestPackets.assemble(format.depacketizer(), rtp);
            var nals = units(assembled.data());
            assertEquals(3, nals.size());
            assertArrayEquals(SPS_640, nals.get(0));
            assertArrayEquals(PPS, nals.get(1));
            assertArrayEquals(idr, nals.get(2));
            assertTrue(assembled.keyFrame());
            assertEquals(Optional.of(new Resolution(640, 480)),
                    ((H264FrameMetadata) assembled.metadata()).resolution());
        }

        @Test
        @DisplayName("aggregates the max-size STAP-A exactly and sends single NAL units as slices")
        void aggregation() {
            var small = nal(100, 0x41, 0x80);
            var payloads = format.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(1 + 2 * (2 + 100))).packetize(frame(annexB(small, small)));
            assertEquals(1, payloads.size());
            var single = format.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100)).packetize(frame(annexB(small)));
            assertEquals(1, single.size());
            assertArrayEquals(small, array(single.getFirst().payload()));
            assertTrue(single.getFirst().payload().isReadOnly());
        }

        @Test
        @DisplayName("sends only single NAL units in packetization mode 0, rejecting oversized ones")
        void modeZero() {
            var mode0 = new H264Format(Codec.of("video/H264", 90000));
            assertEquals(0, mode0.packetizationMode());
            var payloads = mode0.packetizer().packetize(frame(annexB(SPS_640, PPS, nal(200, 0x65, 0x88, 0x80))));
            assertEquals(3, payloads.size());
            assertThrows(IllegalArgumentException.class,
                    () -> mode0.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100)).packetize(frame(annexB(nal(200, 0x65)))));
            var mode2 = new H264Format(Codec.h264().withFormatParameters(Map.of("packetization-mode", "2")));
            assertThrows(IllegalArgumentException.class, mode2::packetizer);
        }

        @Test
        @DisplayName("inserts remembered SPS and PPS before an IDR picture on both sides")
        void parameterSetInsertion() throws PayloadFormatException {
            var packetizer = format.packetizer();
            packetizer.packetize(frame(annexB(SPS_640, PPS, nal(50, 0x65, 0x88, 0x80))));
            var withSets = TestPackets.assemble(format.depacketizer(), packets(packetizer.packetize(frame(annexB(nal(50, 0x65,
                    0x88, 0x80)))), 102, 1, 0));
            assertEquals(List.of(7, 8, 5), ((H264FrameMetadata) withSets.metadata()).nalUnitTypes());
            var depacketizer = format.depacketizer();
            var plain = format.packetizer();
            var lonely = TestPackets.assemble(depacketizer, packets(plain.packetize(frame(annexB(nal(50, 0x65, 0x88, 0x80)))), 102, 1, 0));
            assertFalse(lonely.keyFrame());
            TestPackets.assemble(depacketizer, packets(plain.packetize(frame(annexB(SPS_640, PPS, nal(50, 0x65, 0x88, 0x80)))), 102, 2, 0));
            var later = TestPackets.assemble(depacketizer, packets(format.packetizer().packetize(frame(annexB(nal(50, 0x65, 0x88, 0x80)))),
                    102, 5, 3000));
            assertTrue(later.keyFrame());
            assertEquals(List.of(7, 8, 5), ((H264FrameMetadata) later.metadata()).nalUnitTypes());
            assertEquals(Optional.of(new Resolution(640, 480)), ((H264FrameMetadata) later.metadata()).resolution());
        }

        @Test
        @DisplayName("keeps a remembered parameter set a key frame repeats, and replaces one that changed")
        @SuppressWarnings("unchecked")
        void unchangedParameterSets() throws ReflectiveOperationException, PayloadFormatException {
            var depacketizer = format.depacketizer();
            var inner = VideoDepacketizer.class.getDeclaredField("inner");
            inner.setAccessible(true);
            var field = NalDepacketizer.class.getDeclaredField("parameterSets");
            field.setAccessible(true);
            var sets = NalParameterSets.class.getDeclaredField("sets");
            sets.setAccessible(true);
            var stored = (Map<Integer, NalParameterSets.ParameterSet>) sets.get(field.get(inner.get(depacketizer)));
            var packetizer = format.packetizer();
            var sps720 = h264Sps(66, 0xE0, 1280, 720, 0);
            var timestamp = 0L;
            var sequence = 1;
            var resolutions = new ArrayList<Optional<Resolution>>();
            var spsBuffers = new ArrayList<ByteBuffer>();
            var ppsBuffers = new ArrayList<ByteBuffer>();
            for (var sps : List.of(SPS_640, SPS_640, sps720, sps720, SPS_640)) {
                var payloads = packetizer.packetize(frame(annexB(sps, PPS, nal(1500, 0x65, 0x88, 0x80))));
                var rtp = packets(payloads, 102, sequence, timestamp);
                sequence += rtp.size();
                timestamp += 3000;
                var assembled = TestPackets.assemble(depacketizer, rtp);
                resolutions.add(((H264FrameMetadata) assembled.metadata()).resolution());
                // Keyed by type index and id: the SPS and the PPS, both of id 0
                spsBuffers.add(stored.get(0).nal());
                ppsBuffers.add(stored.get(1 << 16).nal());
            }
            var r640 = Optional.of(new Resolution(640, 480));
            var r720 = Optional.of(new Resolution(1280, 720));
            assertEquals(List.of(r640, r640, r720, r720, r640), resolutions);
            assertTrue(spsBuffers.get(0) == spsBuffers.get(1), "a repeated SPS is not copied again");
            assertTrue(spsBuffers.get(2) == spsBuffers.get(3));
            assertFalse(spsBuffers.get(1) == spsBuffers.get(2), "a changed SPS replaces the stored one");
            assertEquals(ByteBuffer.wrap(SPS_640), spsBuffers.get(4));
            assertTrue(ppsBuffers.stream().allMatch(buffer -> buffer == ppsBuffers.getFirst()),
                    "the PPS never changed");
            var later = TestPackets.assemble(depacketizer, packets(format.packetizer().packetize(frame(annexB(nal(50, 0x65,
                    0x88, 0x80)))), 102, sequence, timestamp));
            assertEquals(List.of(7, 8, 5), ((H264FrameMetadata) later.metadata()).nalUnitTypes());
            assertEquals(r640, ((H264FrameMetadata) later.metadata()).resolution());
        }

        @Test
        @DisplayName("seeds parameter sets from sprop-parameter-sets")
        void sprop() throws PayloadFormatException {
            var encoder = Base64.getEncoder();
            var codec = Codec.h264().withFormatParameters(Map.of("packetization-mode", "1",
                    "sprop-parameter-sets", encoder.encodeToString(SPS_640) + "," + encoder.encodeToString(PPS) + ",%%"));
            var seeded = new H264Format(codec);
            assertEquals(2, seeded.spropParameterSets().size());
            var frame = TestPackets.assemble(seeded.depacketizer(), packets(format.packetizer().packetize(frame(annexB(nal(40, 0x65,
                    0x88, 0x80)))), 102, 1, 0));
            assertTrue(frame.keyFrame());
            assertEquals(Optional.of(new Resolution(640, 480)), ((H264FrameMetadata) frame.metadata()).resolution());
            var payloads = seeded.packetizer().packetize(frame(annexB(nal(40, 0x65, 0x88, 0x80))));
            assertEquals(H264Packetizer.STAP_A, payloads.getFirst().payload().get(0) & 0x1F);
        }

        @Test
        @DisplayName("tells slice starts from continuation slices")
        void sliceStarts() {
            var depacketizer = format.depacketizer();
            assertTrue(TestPackets.parse(depacketizer, packet(102, false, 1, 0, bytes(0x41, 0x80, 1))).frameStart());
            assertFalse(TestPackets.parse(depacketizer, packet(102, false, 1, 0, bytes(0x41, 0x40, 1))).frameStart());
            assertTrue(TestPackets.parse(depacketizer, packet(102, false, 1, 0, bytes(0x09, 0xF0))).frameStart());
            assertFalse(TestPackets.parse(depacketizer, packet(102, false, 1, 0, bytes(0x7C, 0x05, 1))).frameStart());
            assertTrue(TestPackets.parse(depacketizer, packet(102, false, 1, 0, bytes(0x7C, 0x85, 0x80))).frameStart());
            assertFalse(format.isKeyFrame(bytes(0x41, 0x80)));
            assertTrue(format.isKeyFrame(bytes(0x78, 0, 2, 0x67, 0x42, 0, 3, 0x65, 0x88, 0x80)));
        }

        @Test
        @DisplayName("rejects broken fragments and interleaved-mode packets")
        void rejects() {
            var depacketizer = format.depacketizer();
            var middle = packet(102, true, 1, 0, bytes(0x7C, 0x05, 1, 2));
            assertThrows(PayloadFormatException.class, () -> TestPackets.assemble(depacketizer, List.of(middle)));
            var unfinished = packet(102, true, 1, 0, bytes(0x7C, 0x85, 1, 2));
            assertThrows(PayloadFormatException.class, () -> TestPackets.assemble(depacketizer, List.of(unfinished)));
            var both = packet(102, true, 1, 0, bytes(0x7C, 0xC5, 1, 2));
            assertFalse(TestPackets.valid(depacketizer, both));
            for (var type : new int[]{25, 26, 27, 29}) {
                assertFalse(TestPackets.valid(depacketizer, packet(102, true, 1, 0, bytes(type, 1, 2))));
            }
            assertFalse(TestPackets.valid(depacketizer, packet(102, true, 1, 0, bytes(0x78, 0, 9, 1))));
            assertFalse(TestPackets.valid(depacketizer, packet(102, true, 1, 0, ByteBuffer.allocate(0))));
            assertThrows(IllegalArgumentException.class, () -> format.packetizer().packetize(frame(bytes(0x65, 1))));
        }

        @ParameterizedTest(name = "type {0}")
        @ValueSource(ints = {0, 30, 31})
        @DisplayName("accepts a packet of an unspecified NAL unit type and leaves it out of the access unit")
        void ignoredPacket(int type) throws PayloadFormatException {
            var depacketizer = format.depacketizer();
            var first = packet(102, false, 1, 0, bytes(0x41, 0x80, 1, 2));
            var ignored = packet(102, false, 2, 0, bytes(type, 7, 7, 7));
            var last = packet(102, true, 3, 0, bytes(0x41, 0x40, 3, 4));
            var parsed = TestPackets.parse(depacketizer, ignored);
            assertFalse(parsed.frameStart());
            assertFalse(parsed.keyFrame());
            var frame = TestPackets.assemble(depacketizer, List.of(first, ignored, last));
            var nals = units(frame.data());
            assertEquals(2, nals.size());
            assertArrayEquals(new byte[]{0x41, (byte) 0x80, 1, 2}, nals.get(0));
            assertArrayEquals(new byte[]{0x41, 0x40, 3, 4}, nals.get(1));
        }

        @ParameterizedTest(name = "type {0}")
        @ValueSource(ints = {0, 30, 31})
        @DisplayName("skips a STAP-A's aggregated NAL unit of an unspecified type")
        void ignoredAggregatedUnit(int type) throws PayloadFormatException {
            var depacketizer = format.depacketizer();
            var stap = packet(102, true, 1, 0, bytes(0x18, 0, 3, type, 9, 9, 0, 3, 0x41, 0x80, 5, 0, 2, type, 1));
            var frame = TestPackets.assemble(depacketizer, List.of(stap));
            var nals = units(frame.data());
            assertEquals(1, nals.size());
            assertArrayEquals(new byte[]{0x41, (byte) 0x80, 5}, nals.getFirst());
        }

        @Test
        @DisplayName("assembles the same access unit whatever ignored NAL units are added around and inside it")
        void ignoredUnitsFuzz() throws PayloadFormatException {
            var random = FuzzInputs.random(6184_30);
            var ignoredTypes = new int[]{0, 30, 31};
            for (var i = 0; i < FuzzInputs.iterations(2000); i++) {
                var nals = new ArrayList<byte[]>();
                var count = 1 + random.nextInt(4);
                for (var n = 0; n < count; n++) {
                    nals.add(nal(2 + random.nextInt(40), 0x41, n == 0 ? 0x80 : 0x40));
                }
                var plain = new ArrayList<RtpPacket>();
                var noisy = new ArrayList<RtpPacket>();
                var sequence = 0;
                for (var n = 0; n < count; n++) {
                    var nal = nals.get(n);
                    var marker = n == count - 1;
                    plain.add(packet(102, marker, n, 0, ByteBuffer.wrap(nal)));
                    if (random.nextBoolean()) {
                        var junk = new byte[1 + random.nextInt(10)];
                        random.nextBytes(junk);
                        junk[0] = (byte) (junk[0] & 0xE0 | ignoredTypes[random.nextInt(3)]);
                        noisy.add(packet(102, false, sequence++, 0, ByteBuffer.wrap(junk)));
                    }
                    if (random.nextBoolean()) {
                        // The NAL unit in a STAP-A between two ignored units
                        var out = new ByteArrayOutputStream();
                        out.write(0x18);
                        for (var part = 0; part < 3; part++) {
                            byte[] unit;
                            if (part == 1) {
                                unit = nal;
                            } else {
                                unit = new byte[1 + random.nextInt(6)];
                                random.nextBytes(unit);
                                unit[0] = (byte) (unit[0] & 0xE0 | ignoredTypes[random.nextInt(3)]);
                            }
                            out.write(unit.length >>> 8);
                            out.write(unit.length & 0xFF);
                            out.writeBytes(unit);
                        }
                        noisy.add(packet(102, marker, sequence++, 0, ByteBuffer.wrap(out.toByteArray())));
                    } else {
                        noisy.add(packet(102, marker, sequence++, 0, ByteBuffer.wrap(nal)));
                    }
                }
                var expected = TestPackets.assemble(format.depacketizer(), plain);
                var actual = TestPackets.assemble(format.depacketizer(), noisy);
                assertEquals(expected.data(), actual.data());
            }
        }

        /// {@return a video frame}
        private static EncodedFrame frame(ByteBuffer data) {
            return EncodedFrame.of(MediaKind.VIDEO, data, 900, false).withMetadata(H264FrameMetadata.none());
        }
    }

    @Nested
    @DisplayName("H.265")
    class H265 {
        /// The format.
        private final H265Format format = new H265Format(Codec.h265());

        /// A VPS.
        private static final byte[] VPS = nal(24, 0x40, 0x01, 0x0C);

        /// A PPS.
        private static final byte[] H265_PPS = nal(8, 0x44, 0x01, 0xC1);

        @ParameterizedTest(name = "max payload {0}")
        @ValueSource(ints = {64, 300, 1100})
        @DisplayName("round-trips an IRAP access unit across payload sizes with AP and FU")
        void roundTrip(int maxPayload) throws PayloadFormatException {
            var sps = h265Sps(1280, 720, 0, 1);
            var idr = nal(4000, 19 << 1, 0x01, 0xA0);
            var payloads = format.packetizer(PacketizerConfig.defaults().withMaxPayloadSize(maxPayload)).packetize(
                    EncodedFrame.of(MediaKind.VIDEO, annexB(VPS, sps, H265_PPS, idr), 0, true)
                            .withMetadata(H265FrameMetadata.none()));
            for (var payload : payloads) {
                assertTrue(payload.payload().remaining() <= maxPayload);
            }
            var rtp = packets(payloads, 103, 10, 0);
            var depacketizer = format.depacketizer();
            assertTrue(TestPackets.parse(depacketizer, rtp.getFirst()).frameStart());
            assertTrue(TestPackets.parse(depacketizer, rtp.getFirst()).keyFrame() || maxPayload < 100);
            assertTrue(format.isKeyFrame(rtp.getLast().payload()));
            var assembled = TestPackets.assemble(depacketizer, rtp);
            var nals = units(assembled.data());
            assertEquals(4, nals.size());
            assertArrayEquals(idr, nals.get(3));
            assertTrue(assembled.keyFrame());
            var metadata = (H265FrameMetadata) assembled.metadata();
            assertTrue(metadata.irap());
            assertEquals(List.of(32, 33, 34, 19), metadata.nalUnitTypes());
            assertEquals(Optional.of(new Resolution(1280, 720)), metadata.resolution());
            if (maxPayload == 1100) {
                assertEquals(H265Packetizer.AP, (payloads.getFirst().payload().get(0) >>> 1) & 0x3F);
            }
        }

        @Test
        @DisplayName("reads the temporal id and rejects PACI, forbidden bits and decoding order numbers")
        void details() throws PayloadFormatException {
            var depacketizer = format.depacketizer();
            var trail = packet(103, true, 1, 0, bytes(0x02, 0x03, 0x80, 1));
            assertEquals(2, TestPackets.parse(depacketizer, trail).temporalId());
            assertEquals(2, ((H265FrameMetadata) TestPackets.assemble(depacketizer, List.of(trail)).metadata()).temporalId());
            assertFalse(TestPackets.valid(depacketizer, packet(103, true, 1, 0, bytes(50 << 1, 1, 0, 0))));
            assertFalse(TestPackets.valid(depacketizer, packet(103, true, 1, 0, bytes(0x82, 1, 0, 0))));
            assertFalse(TestPackets.valid(depacketizer, packet(103, true, 1, 0, bytes(49 << 1, 1, 0xD3))));
            var don = new H265Format(Codec.h265().withFormatParameters(Map.of("sprop-max-don-diff", "2")));
            assertDoesNotThrow(() -> don.depacketizer());
            assertThrows(IllegalArgumentException.class, don::packetizer);
            assertEquals(1, format.profileId());
            assertEquals(0, format.tierFlag());
            assertEquals(93, format.levelId());
        }

        @ParameterizedTest(name = "decoding order numbers {0}")
        @ValueSource(booleans = {false, true})
        @DisplayName("tells key frames as the depacketizer reads the payload, for random structured payloads")
        void keyFrameFuzz(boolean decodingOrderNumbers) {
            var checked = decodingOrderNumbers
                    ? new H265Format(Codec.h265().withFormatParameters(Map.of("sprop-max-don-diff", "2")))
                    : format;
            var random = FuzzInputs.random(7798 + (decodingOrderNumbers ? 1 : 0));
            var keyFrames = 0;
            for (var i = 0; i < FuzzInputs.iterations(20_000); i++) {
                var payload = structuredH265Payload(random);
                var expected = referenceIsKeyFrame(payload, decodingOrderNumbers);
                keyFrames += expected ? 1 : 0;
                assertEquals(expected, checked.isKeyFrame(payload), () -> "payload " + hex(payload));
            }
            assertTrue(keyFrames > 100, keyFrames + " key frames generated");
        }

        @Test
        @DisplayName("checks for a key frame without allocating, with and without decoding order numbers")
        void keyFrameAllocation() {
            var don = new H265Format(Codec.h265().withFormatParameters(Map.of("sprop-max-don-diff", "2")));
            var single = bytes(19 << 1, 1, 0x80, 1, 2, 3);
            var fragment = bytes(49 << 1, 1, 0x80 | 19, 0, 0, 1, 2);
            var aggregation = bytes(48 << 1, 1, 0, 3, 32 << 1, 1, 9, 0, 3, 33 << 1, 1, 9);
            var donAggregation = bytes(48 << 1, 1, 0, 0, 0, 3, 32 << 1, 1, 9, 0, 0, 3, 33 << 1, 1, 9);
            var paci = bytes(50 << 1, 1, 19 << 1, 0, 0x80, 1, 2);
            var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
            var hits = 0;
            for (var round = 0; round < 2; round++) {
                var before = threads.getCurrentThreadAllocatedBytes();
                for (var i = 0; i < 200_000; i++) {
                    hits += format.isKeyFrame(single) ? 1 : 0;
                    hits += format.isKeyFrame(fragment) ? 1 : 0;
                    hits += format.isKeyFrame(aggregation) ? 1 : 0;
                    hits += format.isKeyFrame(paci) ? 1 : 0;
                    hits += don.isKeyFrame(single) ? 1 : 0;
                    hits += don.isKeyFrame(fragment) ? 1 : 0;
                    hits += don.isKeyFrame(donAggregation) ? 1 : 0;
                }
                var allocated = threads.getCurrentThreadAllocatedBytes() - before;
                // A fresh depacketizer and a list of units per call made about 600 bytes each
                assertTrue(round == 0 || allocated < 4096, allocated + " bytes for 1,400,000 checks");
            }
            assertEquals(2 * 7 * 200_000, hits);
        }

        /// {@return a payload built of random pieces of the H.265 packet structures, often malformed}
        private static ByteBuffer structuredH265Payload(Random random) {
            var types = new int[]{1, 16, 19, 21, 23, 24, 32, 33, 34, 39, 47, 48, 48, 49, 49, 50, 50, 51, 63};
            var out = new ByteArrayOutputStream();
            var type = types[random.nextInt(types.length)];
            out.write((random.nextInt(16) == 0 ? 0x80 : 0) | type << 1 | random.nextInt(2));
            out.write(random.nextInt(256));
            if (type == 50) {
                var cType = types[random.nextInt(types.length)];
                out.write((random.nextInt(16) == 0 ? 0x80 : 0) | cType << 1 | random.nextInt(2));
                var extension = random.nextInt(4);
                out.write(extension << 4 | random.nextInt(16));
                out.writeBytes(randomBytes(random, extension));
                type = cType;
            }
            switch (type) {
                case 48 -> {
                    var units = random.nextInt(4);
                    for (var unit = 0; unit < units; unit++) {
                        out.writeBytes(randomBytes(random, random.nextInt(3)));
                        var size = random.nextInt(8) == 0 ? random.nextInt(40) : 2 + random.nextInt(6);
                        out.write(size >>> 8);
                        out.write(size);
                        if (random.nextBoolean()) {
                            out.write(types[random.nextInt(types.length)] << 1);
                            out.writeBytes(randomBytes(random, Math.max(0, size - 1 - random.nextInt(2))));
                        } else {
                            out.writeBytes(randomBytes(random, random.nextInt(size + 2)));
                        }
                    }
                }
                case 49 -> {
                    out.write(random.nextInt(4) << 6 | types[random.nextInt(types.length)]);
                    out.writeBytes(randomBytes(random, random.nextInt(5)));
                }
                default -> out.writeBytes(randomBytes(random, random.nextInt(5)));
            }
            return ByteBuffer.wrap(out.toByteArray());
        }

        /// {@return `length` random bytes}
        private static byte[] randomBytes(Random random, int length) {
            var bytes = new byte[length];
            random.nextBytes(bytes);
            return bytes;
        }

        /// {@return whether the depacketizer reads an IRAP slice or a sequence parameter set in a payload, the
        /// definition of an H.265 key frame packet}
        private static boolean referenceIsKeyFrame(ByteBuffer payload, boolean decodingOrderNumbers) {
            List<NalDepacketizer.Unit> units;
            try {
                units = new H265Depacketizer(Codec.h265(), List.of(), decodingOrderNumbers).units(payload);
            } catch (PayloadFormatException exception) {
                return false;
            }
            for (var unit : units) {
                var header = switch (unit) {
                    case NalDepacketizer.Unit.Whole whole -> whole.nal().getShort(whole.nal().position()) & 0xFFFF;
                    case NalDepacketizer.Unit.Fragment fragment -> fragment.header();
                };
                var type = (header >>> 9) & 0x3F;
                if (type >= 16 && type <= 23 || type == 33) {
                    return true;
                }
            }
            return false;
        }

        /// {@return the bytes of a buffer in hexadecimal}
        private static String hex(ByteBuffer buffer) {
            return java.util.HexFormat.of().formatHex(array(buffer));
        }

        @Test
        @DisplayName("seeds VPS, SPS and PPS from the sprop parameters")
        void sprop() throws PayloadFormatException {
            var encoder = Base64.getEncoder();
            var codec = Codec.h265().withFormatParameters(Map.of("sprop-vps", encoder.encodeToString(VPS),
                    "sprop-sps", encoder.encodeToString(h265Sps(640, 360, 0, 1)),
                    "sprop-pps", encoder.encodeToString(H265_PPS)));
            var seeded = new H265Format(codec);
            var idr = nal(60, 19 << 1, 0x01, 0xA0);
            var rtp = packets(format.packetizer().packetize(EncodedFrame.of(MediaKind.VIDEO, annexB(idr), 0, true)
                    .withMetadata(H265FrameMetadata.none())), 103, 1, 0);
            var frame = TestPackets.assemble(seeded.depacketizer(), rtp);
            assertTrue(frame.keyFrame());
            assertEquals(4, units(frame.data()).size());
        }
    }

    @Test
    @DisplayName("survives random payloads in both NAL formats")
    void fuzz() {
        var random = FuzzInputs.random(6184);
        var formats = List.<PayloadFormat>of(new H264Format(Codec.h264()), new H265Format(Codec.h265()));
        for (var format : formats) {
            for (var i = 0; i < FuzzInputs.iterations(5000); i++) {
                var depacketizer = format.depacketizer();
                var run = new ArrayList<RtpPacket>();
                var count = 1 + random.nextInt(3);
                for (var p = 0; p < count; p++) {
                    var data = new byte[random.nextInt(30)];
                    random.nextBytes(data);
                    run.add(packet(102, p == count - 1, p, 0, ByteBuffer.wrap(data)));
                    TestPackets.valid(depacketizer, run.getLast());
                    format.isKeyFrame(ByteBuffer.wrap(data));
                }
                try {
                    TestPackets.assemble(depacketizer, run);
                } catch (PayloadFormatException expected) {
                    // Malformed input is reported this way and only this way.
                }
            }
        }
    }
}
