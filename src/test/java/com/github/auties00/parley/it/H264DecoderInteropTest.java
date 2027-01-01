package com.github.auties00.parley.it;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.H264Format;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// Checks that an H.264 stream sent through Parley's RFC 6184 packetizer decodes, in decoders written independently
/// of Parley, to exactly the pictures of the stream the encoder wrote.
///
/// FFmpeg's libx264 encodes a constrained baseline stream the way a real-time sender produces one: periodic IDRs, an
/// IDR forced mid-stream as the answer to a key frame request (a PLI), and a bitrate ramp up then down. Each access
/// unit goes through Parley's packetizer at the default payload size. In packetization mode 1 parameter sets travel in
/// STAP-A packets and large slices in FU-A packets; in mode 0, with slices small enough for one packet each, every
/// packet must be a single NAL unit packet (RFC 6184 section 6.2). The packets are reassembled twice: by Parley's
/// receive path (the [com.github.auties00.parley.jitter.VideoFrameAssembler] over the H.264 depacketizer) and by an
/// RFC 6184 non-interleaved depacketizer written here, independent of Parley's. Both must rebuild every access unit
/// NAL unit for NAL unit, and both Annex B streams must decode, in OpenH264's `h264dec` and in FFmpeg, to the pictures
/// FFmpeg decodes from the encoder's own stream.
///
/// The tests run only in the `interop` Maven profile. FFmpeg is `parley.test.ffmpeg` or `PARLEY_TEST_FFMPEG`,
/// OpenH264's decoder `parley.test.h264dec` or `PARLEY_TEST_H264DEC`, else `ffmpeg` and `h264dec` on the `PATH`; a
/// case skips when its programs are missing, unless `parley.interop.required` is set.
@Tag("interop")
@DisplayName("H.264 through Parley's packetizer against independent decoders")
class H264DecoderInteropTest {
    /// The frames of each stream, four seconds at 30 frames per second.
    private static final int FRAMES = 120;

    /// The frame whose IDR answers the key frame request.
    private static final int PLI_FRAME = 25;

    /// The RTP clock ticks of one frame at 30 frames per second.
    private static final long FRAME_TICKS = 3_000;

    /// The payload type.
    private static final int PAYLOAD_TYPE = 102;

    /// The source.
    private static final long SSRC = 0x5EED_1234L;

    /// The RTP packet types of RFC 6184 the packetizer writes besides single NAL units.
    private static final int STAP_A = 24;
    private static final int FU_A = 28;

    @TempDir
    Path directory;

    /// A decoder written independently of Parley.
    enum Decoder {
        /// OpenH264's decoder console.
        OPENH264(ExternalTool.H264DEC),

        /// FFmpeg's H.264 decoder.
        FFMPEG(ExternalTool.FFMPEG);

        private final ExternalTool tool;

        Decoder(ExternalTool tool) {
            this.tool = tool;
        }

        /// {@return the MD5 of each picture the decoder decodes from an Annex B stream}
        List<String> decode(Path stream, int width, int height) throws IOException, InterruptedException {
            return switch (this) {
                case OPENH264 -> ExternalTool.openH264Decode(stream, width, height);
                case FFMPEG -> ExternalTool.ffmpegDecode(stream, "h264", "h264", width, height);
            };
        }
    }

    /// One encoded stream.
    ///
    /// @param width         the picture width
    /// @param height        the picture height
    /// @param bitrate       the target bitrate before the ramp, in kbit/s
    /// @param sliceMaxSize  the largest slice x264 writes, in bytes, or zero for one slice per picture
    /// @param mode          the RFC 6184 packetization mode, `0` or `1`
    record Source(int width, int height, int bitrate, int sliceMaxSize, int mode) {
        /// Creates a stream sent in packetization mode 1.
        Source(int width, int height, int bitrate, int sliceMaxSize) {
            this(width, height, bitrate, sliceMaxSize, 1);
        }

        /// {@return the payload format of the stream's packetization mode}
        H264Format format() {
            return new H264Format(mode == 1 ? Codec.h264() : Codec.h264().withFormatParameters(Map.of(
                    "level-asymmetry-allowed", "1", "packetization-mode", "0", "profile-level-id", "42e01f")));
        }

        @Override
        public String toString() {
            return width + "x" + height + (sliceMaxSize == 0 ? "" : " in slices of " + sliceMaxSize + " bytes")
                    + " in packetization mode " + mode;
        }
    }

    static Stream<Arguments> cases() {
        // Mode 0 needs every NAL unit within the 1100-byte default payload, so its slices stay at 1000 bytes
        var sources = List.of(new Source(352, 288, 500, 0), new Source(640, 480, 900, 500),
                new Source(1280, 720, 2000, 0), new Source(640, 480, 900, 1000, 0),
                new Source(1280, 720, 2000, 1000, 0));
        var cases = new ArrayList<Arguments>();
        for (var decoder : Decoder.values()) {
            for (var source : sources) {
                cases.add(Arguments.of(decoder, source));
            }
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0} at {1}")
    @MethodSource("cases")
    @DisplayName("decodes every picture, through a requested IDR and a rate ramp, equal to the encoder's stream")
    void decodesLikeTheEncoder(Decoder decoder, Source source) throws Exception {
        decoder.tool.require();
        var units = encode(source);
        var reference = ExternalTool.ffmpegDecode(directory.resolve("source.264"), "h264", "h264", source.width(),
                source.height());
        assertEquals(FRAMES, reference.size(), "FFmpeg decodes one picture per access unit");
        if (decoder == Decoder.OPENH264) {
            assertEquals(reference, decoder.decode(directory.resolve("source.264"), source.width(), source.height()),
                    "OpenH264 and FFmpeg agree on the encoder's stream");
        }

        var config = PacketizerConfig.defaults();
        var packetizer = source.format().packetizer(config);
        var payloads = new ArrayList<List<PacketizedPayload>>();
        var types = new int[32];
        for (var index = 0; index < FRAMES; index++) {
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(VideoBitstreams.annexB(units.get(index))),
                    timestamp(index), VideoBitstreams.h264KeyFrame(units.get(index)));
            var framePayloads = packetizer.packetize(frame);
            for (var payload = 0; payload < framePayloads.size(); payload++) {
                var bytes = framePayloads.get(payload);
                assertTrue(bytes.length() <= config.maxPayloadSize(), "payload over the size");
                assertEquals(payload == framePayloads.size() - 1, bytes.marker(), "the marker closes the frame");
                types[bytes.payload().get(0) & 0x1F]++;
            }
            PacketCounts.checkH264(framePayloads.stream().map(PacketCounts::bytes).toList(), config.maxPayloadSize(),
                    "access unit " + index);
            payloads.add(framePayloads);
        }
        if (source.mode() == 0) {
            var aggregated = IntStream.of(0, 24, 25, 26, 27, 28, 29, 30, 31).map(type -> types[type]).sum();
            assertEquals(0, aggregated, "packetization mode 0 sends single NAL unit packets only, no STAP, MTAP or"
                    + " FU (RFC 6184 6.2)");
        } else {
            assertTrue(types[STAP_A] > 0, "parameter sets travel in STAP-A packets");
            if (source.sliceMaxSize() == 0) {
                assertTrue(types[FU_A] > 0, "large slices travel in FU-A packets");
            }
        }

        var parleyUnits = receive(new ManualReceivePath(source.format(), true), payloads, -1);
        assertEquals(FRAMES, parleyUnits.size(), "Parley rebuilt every access unit");
        var independentUnits = new ArrayList<List<byte[]>>();
        for (var framePayloads : payloads) {
            independentUnits.add(VideoBitstreams.nalUnits(independentDepacketize(framePayloads)));
        }
        for (var index = 0; index < FRAMES; index++) {
            assertNalUnitsEqual(units.get(index), parleyUnits.get(index), "Parley, access unit " + index);
            assertNalUnitsEqual(units.get(index), independentUnits.get(index), "independent, access unit " + index);
        }

        var parleyStream = write("parley.264", parleyUnits);
        var independentStream = write("independent.264", independentUnits);
        assertEquals(reference, decoder.decode(parleyStream, source.width(), source.height()),
                decoder + " decodes Parley's reassembly to the encoder's pictures");
        assertEquals(reference, decoder.decode(independentStream, source.width(), source.height()),
                decoder + " decodes the independent reassembly to the encoder's pictures");
        System.out.printf("h264 %s %s: %d frames, %d single NAL, %d STAP-A, %d FU-A packets decode identically%n",
                decoder, source, FRAMES, IntStream.rangeClosed(1, 23).map(type -> types[type]).sum(), types[STAP_A],
                types[FU_A]);
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Decoder.class)
    @DisplayName("asks for a key frame after a lost frame and resumes at the requested IDR, which decodes cleanly")
    void resumesAtTheRequestedKeyFrame(Decoder decoder) throws Exception {
        decoder.tool.require();
        var source = new Source(352, 288, 500, 0);
        var units = encode(source);
        var reference = ExternalTool.ffmpegDecode(directory.resolve("source.264"), "h264", "h264", source.width(),
                source.height());
        var packetizer = new H264Format(Codec.h264()).packetizer(PacketizerConfig.defaults());
        var payloads = new ArrayList<List<PacketizedPayload>>();
        for (var index = 0; index < FRAMES; index++) {
            payloads.add(packetizer.packetize(EncodedFrame.of(MediaKind.VIDEO,
                    ByteBuffer.wrap(VideoBitstreams.annexB(units.get(index))), timestamp(index),
                    VideoBitstreams.h264KeyFrame(units.get(index)))));
        }
        // The frames after the loss start where the lost numbers end, so they complete once those are given up, after
        // the assembler's wait budget (three 100 ms round trips), and are dropped a budget later: the loss is early
        // enough for the key frame request to go out before the IDR answering it arrives
        var lost = PLI_FRAME - 22;
        assertFalse(VideoBitstreams.h264KeyFrame(units.get(lost)), "the lost frame is a delta frame");

        var receivePath = new ManualReceivePath(new H264Format(Codec.h264()), false);
        var frames = receiveFrames(receivePath, payloads, lost);
        assertTrue(receivePath.keyFrameRequests() > 0, "the receiver asked for a key frame");
        var expectedIndices = IntStream.range(0, FRAMES).filter(index -> index < lost || index >= PLI_FRAME).boxed()
                .toList();
        var releasedIndices = frames.stream()
                .map(frame -> (int) (((frame.rtpTimestamp() - timestamp(0)) & 0xFFFF_FFFFL) / FRAME_TICKS))
                .toList();
        assertEquals(expectedIndices, releasedIndices,
                "the frames after the loss are dropped until the requested IDR");
        var released = frames.stream().map(frame -> VideoBitstreams.nalUnits(frame.toByteArray())).toList();
        var expectedPictures = new ArrayList<String>();
        for (var position = 0; position < expectedIndices.size(); position++) {
            var index = expectedIndices.get(position);
            assertNalUnitsEqual(units.get(index), released.get(position), "access unit " + index);
            expectedPictures.add(reference.get(index));
        }
        var stream = write("resumed.264", released);
        assertEquals(expectedPictures, decoder.decode(stream, source.width(), source.height()),
                decoder + " decodes the frames before the loss and from the IDR on to the encoder's pictures");
    }

    /// Encodes the test pattern with libx264 into `source.264` and returns its access units, checked for the IDRs
    /// and the bitrate ramp the test needs.
    private List<List<byte[]>> encode(Source source) throws IOException, InterruptedException {
        ExternalTool.FFMPEG.require();
        ExternalTool.requireEncoder("libx264");
        // The zones ramp the bitrate up for frames 30..59 and down for frames 60..89
        var parameters = "zones=30,59,b=2.5/60,89,b=0.4"
                + (source.sliceMaxSize() == 0 ? "" : ":slice-max-size=" + source.sliceMaxSize());
        var file = directory.resolve("source.264");
        ExternalTool.FFMPEG.run(List.of("-f", "lavfi", "-i", "testsrc2=size=" + source.width() + "x" + source.height()
                        + ":rate=30", "-frames:v", String.valueOf(FRAMES), "-pix_fmt", "yuv420p", "-c:v", "libx264",
                "-profile:v", "baseline", "-preset", "veryfast", "-tune", "zerolatency", "-threads", "1", "-b:v",
                source.bitrate() + "k", "-g", "30", "-keyint_min", "30", "-sc_threshold", "0", "-forced-idr", "1",
                "-force_key_frames", "expr:eq(n," + PLI_FRAME + ")", "-x264-params", parameters, "-f", "h264",
                file.toString()), directory.resolve("encode.log"));
        var units = VideoBitstreams.accessUnits(Files.readAllBytes(file));
        assertEquals(FRAMES, units.size(), "x264 wrote one access unit per frame");
        var keyFrames = IntStream.range(0, FRAMES).filter(index -> VideoBitstreams.h264KeyFrame(units.get(index)))
                .boxed().toList();
        assertTrue(keyFrames.size() >= 3 && keyFrames.getFirst() == 0 && keyFrames.contains(PLI_FRAME),
                "the stream carries the first, the requested and a periodic IDR: " + keyFrames);
        assertTrue(meanDeltaSize(units, 35, 55) > 1.5 * meanDeltaSize(units, 65, 85),
                "the bitrate ramps down between the zones");
        return units;
    }

    /// {@return the mean size of the delta frames among the access units `from` (inclusive) to `to` (exclusive)}
    private static double meanDeltaSize(List<List<byte[]>> units, int from, int to) {
        return IntStream.range(from, to).filter(index -> !VideoBitstreams.h264KeyFrame(units.get(index)))
                .mapToLong(index -> units.get(index).stream().mapToLong(nal -> nal.length).sum())
                .average().orElseThrow();
    }

    /// {@return the RTP timestamp of a frame, starting just before the 32-bit wrap}
    private static long timestamp(int index) {
        return (0xFFFF_F000L + index * FRAME_TICKS) & 0xFFFF_FFFFL;
    }

    /// {@return the NAL units of each access unit a receive path rebuilds from the payloads}
    private static List<List<byte[]>> receive(ManualReceivePath receivePath, List<List<PacketizedPayload>> payloads,
                                              int lostFrame) throws RtpFormatException {
        return receiveFrames(receivePath, payloads, lostFrame).stream()
                .map(frame -> VideoBitstreams.nalUnits(frame.toByteArray()))
                .toList();
    }

    /// {@return the frames a receive path releases from the payloads, numbered from just before the 16-bit sequence
    /// wrap, with every packet of `lostFrame` lost (`-1` for none)}
    private static List<EncodedFrame> receiveFrames(ManualReceivePath receivePath,
                                                    List<List<PacketizedPayload>> payloads, int lostFrame)
            throws RtpFormatException {
        var packets = new ArrayList<RtpPacket>();
        var sequence = 65_500;
        for (var index = 0; index < payloads.size(); index++) {
            for (var payload : payloads.get(index)) {
                var bytes = ManualReceivePath.write(payload, PAYLOAD_TYPE, sequence++, timestamp(index), SSRC);
                if (index != lostFrame) {
                    packets.add(RtpPacket.parseOwned(bytes));
                }
            }
        }
        return receivePath.receive(packets);
    }

    /// Reassembles the payloads of one access unit as an RFC 6184 non-interleaved receiver does, independently of
    /// Parley: a single NAL unit packet is one NAL unit, a STAP-A packet holds several behind 16-bit sizes, and the
    /// FU-A packets of one NAL unit rebuild its header from their indicator and header bytes. The headers a receiver
    /// or a middlebox prioritizes by must describe what they carry: a STAP-A header's `F` bit is the OR and its `NRI`
    /// the largest of its NAL units' (RFC 6184 section 5.7.1), and every FU indicator of a NAL unit carries its `F`
    /// and `NRI`, and every FU header its type (section 5.8), which the rebuilt NAL unit is then compared with.
    ///
    /// @return the access unit in Annex B form
    /// @spec https://www.rfc-editor.org/rfc/rfc6184.html#section-5.7 RFC 6184 section 5.7: Aggregation Packets
    /// @spec https://www.rfc-editor.org/rfc/rfc6184.html#section-5.8 RFC 6184 section 5.8: Fragmentation Units
    private static byte[] independentDepacketize(List<PacketizedPayload> payloads) {
        var out = new ByteArrayOutputStream();
        var fragmenting = false;
        var fragmentIndicator = 0;
        var fragmentType = 0;
        for (var payload : payloads) {
            var packet = new byte[payload.length()];
            payload.payload().get(packet);
            assertEquals(0, packet[0] & 0x80, "the forbidden bit is clear");
            var type = packet[0] & 0x1F;
            if (type == STAP_A) {
                assertFalse(fragmenting, "a STAP-A packet inside a fragmented NAL unit");
                var offset = 1;
                var count = 0;
                var forbidden = 0;
                var nri = 0;
                while (offset + 2 <= packet.length) {
                    var size = (packet[offset] & 0xFF) << 8 | packet[offset + 1] & 0xFF;
                    offset += 2;
                    assertTrue(size > 0 && offset + size <= packet.length, "a STAP-A unit within the packet");
                    forbidden |= packet[offset] & 0x80;
                    nri = Math.max(nri, packet[offset] & 0x60);
                    out.writeBytes(new byte[]{0, 0, 0, 1});
                    out.write(packet, offset, size);
                    offset += size;
                    count++;
                }
                assertEquals(packet.length, offset, "the STAP-A units fill the packet");
                assertTrue(count >= 2, "a STAP-A packet aggregates at least two NAL units");
                assertEquals(forbidden, packet[0] & 0x80, "the STAP-A F bit is the OR of its NAL units' F bits"
                        + " (RFC 6184 5.7.1)");
                assertEquals(nri >> 5, (packet[0] & 0x60) >> 5, "the STAP-A NRI is the largest NRI of its NAL units"
                        + " (RFC 6184 5.7.1)");
            } else if (type == FU_A) {
                var start = (packet[1] & 0x80) != 0;
                var end = (packet[1] & 0x40) != 0;
                assertFalse(start && end, "an FU-A packet cannot both start and end a NAL unit");
                assertEquals(!start, fragmenting, start ? "an FU-A start inside a fragmented NAL unit"
                        : "an FU-A continuation without a start");
                if (start) {
                    fragmentIndicator = packet[0] & 0xE0;
                    fragmentType = packet[1] & 0x1F;
                    out.writeBytes(new byte[]{0, 0, 0, 1});
                    out.write(packet[0] & 0xE0 | packet[1] & 0x1F);
                } else {
                    assertEquals(fragmentIndicator, packet[0] & 0xE0, "every FU indicator of a NAL unit carries its F"
                            + " and NRI (RFC 6184 5.8)");
                    assertEquals(fragmentType, packet[1] & 0x1F, "every FU header of a NAL unit carries its type"
                            + " (RFC 6184 5.8)");
                }
                out.write(packet, 2, packet.length - 2);
                fragmenting = !end;
            } else if (type >= 1 && type <= 23) {
                assertFalse(fragmenting, "a single NAL unit packet inside a fragmented NAL unit");
                out.writeBytes(new byte[]{0, 0, 0, 1});
                out.writeBytes(packet);
            } else {
                fail("unexpected RTP packet type " + type);
            }
        }
        assertFalse(fragmenting, "the access unit ends inside a fragmented NAL unit");
        return out.toByteArray();
    }

    /// Checks that two access units hold the same NAL units in the same order.
    private static void assertNalUnitsEqual(List<byte[]> expected, List<byte[]> actual, String what) {
        assertEquals(expected.size(), actual.size(), what + ": NAL unit count");
        for (var index = 0; index < expected.size(); index++) {
            assertArrayEquals(expected.get(index), actual.get(index), what + ": NAL unit " + index);
        }
    }

    /// {@return a file in the test's directory holding access units as an Annex B stream}
    private Path write(String name, List<List<byte[]>> units) throws IOException {
        var file = directory.resolve(name);
        try (var out = Files.newOutputStream(file)) {
            for (var unit : units) {
                out.write(VideoBitstreams.annexB(unit));
            }
        }
        return file;
    }
}
