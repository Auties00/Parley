package com.github.auties00.parley.it;

import com.github.auties00.parley.accounting.InTestReruns;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestInfo;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.PortUnreachableException;
import java.net.SocketException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the VP8 (RFC 7741), VP9 (RFC 9628), AV1 and H.264 (RFC 6184, packetization modes 0 and 1) RTP payload formats
/// against FFmpeg as an independent implementation, both ways, over UDP on the loopback interface.
///
/// FFmpeg to Parley: FFmpeg encodes its `testsrc2` pattern once and writes the same packets to a file and to its RTP
/// muxer through the `tee` muxer. Parley's receive path (the [com.github.auties00.parley.jitter.VideoFrameAssembler]
/// over the format's depacketizer) must rebuild every frame from the datagrams, VP8 and VP9 byte for byte, AV1 OBU for
/// OBU, H.264 NAL unit for NAL unit, and the rebuilt stream must decode, in FFmpeg's default decoder and in a second
/// one when FFmpeg has another implementation of the codec (checked to differ from the default one; without one the
/// case skips, or fails a required run), to the pictures FFmpeg decodes from the file. Parley to FFmpeg: Parley's
/// packetizer sends the file's frames to FFmpeg's RTP demuxer, described by an SDP file, which must decode them to the
/// same pictures. In H.264 packetization mode 0 both sides must send single NAL unit packets only (RFC 6184 section
/// 6.2). Parley's packets of each frame must be the fewest the payload size allows (see [PacketCounts]), only the last
/// of them may carry the marker bit, and its VP8 descriptors must leave `N` clear, since the application named no frame
/// non-reference (RFC 7741 section 4.2).
///
/// A stream FFmpeg's socket dropped datagrams of is sent again, at most three times; every repeat is recorded through
/// [InTestReruns], so the build lists it by name and fails on it like any rerun.
///
/// The tests run only in the `interop` Maven profile. FFmpeg is `parley.test.ffmpeg` or `PARLEY_TEST_FFMPEG`, else
/// `ffmpeg` on the `PATH`; a case skips when FFmpeg is missing or lacks the encoder or the payload format (AV1 needs
/// FFmpeg 8.0 or later) or is not the release `.github/interop-tools.tsv` pins, unless `parley.interop.required` is
/// set.
@Tag("interop")
@DisplayName("video RTP payload formats against FFmpeg")
class VideoRtpFfmpegInteropTest {
    /// The largest datagram either side sends: FFmpeg's `pkt_size`, and Parley's payload size plus the RTP header.
    private static final int PACKET_SIZE = 1200;

    /// The length of an RTP header without CSRCs or extensions (RFC 3550 section 5.1), which Parley's packets carry.
    private static final int RTP_HEADER_LENGTH = 12;

    /// The payload type, the first dynamic one, which FFmpeg's muxer picks too.
    private static final int PAYLOAD_TYPE = 96;

    /// The source Parley sends from.
    private static final long SSRC = 0x1B2C3D4EL;

    /// The frames of each stream, two seconds at 30 frames per second.
    private static final int FRAMES = 60;

    /// The RTP clock ticks of one frame at 30 frames per second.
    private static final long FRAME_TICKS = 3_000;

    @TempDir
    Path directory;

    /// A video codec FFmpeg and Parley both carry over RTP.
    ///
    /// @param sdpName          the encoding name of the SDP `rtpmap`
    /// @param fmtp             the SDP `fmtp` parameters, or `null` for none
    /// @param fourcc           the IVF four-character code, or `null` for an H.264 Annex B file
    /// @param codec    the codec's FFmpeg name
    /// @param decoders the software decoders of the codec FFmpeg may have, each an implementation of its own, in the
    ///                 order a second decoder is taken from; empty for none (H.264's second decoder, OpenH264, is
    ///                 checked by [H264DecoderInteropTest])
    enum Format {
        VP8("VP8", null, "VP80", "vp8", List.of("libvpx", "vp8")),
        VP9("VP9", null, "VP90", "vp9", List.of("libvpx-vp9", "vp9")),
        AV1("AV1", null, "AV01", "av1", List.of("libaom-av1", "libdav1d")),
        H264("H264", "packetization-mode=1", null, "h264", List.of()),

        /// H.264 in packetization mode 0, single NAL unit packets only.
        H264_SINGLE_NAL("H264", "packetization-mode=0", null, "h264", List.of());

        private final String sdpName;
        private final String fmtp;
        private final String fourcc;
        private final String codec;
        private final List<String> decoders;

        Format(String sdpName, String fmtp, String fourcc, String codec, List<String> decoders) {
            this.sdpName = sdpName;
            this.fmtp = fmtp;
            this.fourcc = fourcc;
            this.codec = codec;
            this.decoders = decoders;
        }

        /// {@return Parley's payload format of the codec}
        PayloadFormat payloadFormat() {
            return PayloadFormat.of(switch (this) {
                case VP8 -> Codec.vp8();
                case VP9 -> Codec.vp9();
                case AV1 -> Codec.av1();
                case H264 -> Codec.h264();
                case H264_SINGLE_NAL -> Codec.h264().withFormatParameters(Map.of("level-asymmetry-allowed", "1",
                        "packetization-mode", "0", "profile-level-id", "42e01f"));
            });
        }

        /// {@return whether the stream is H.264, in either packetization mode}
        boolean h264() {
            return this == H264 || this == H264_SINGLE_NAL;
        }

        /// {@return the options of FFmpeg's RTP muxer for the format, after `f=rtp`}
        String muxerOptions() {
            return this == H264_SINGLE_NAL ? ":rtpflags=h264_mode0" : "";
        }

        /// {@return the FFmpeg muxer of the file the stream is written to}
        String fileMuxer() {
            return fourcc == null ? "h264" : "ivf";
        }

        /// {@return whether a frame of the codec is a key frame, read from its bitstream}
        boolean keyFrame(byte[] frame) {
            return switch (this) {
                case VP8 -> VideoBitstreams.vp8KeyFrame(frame);
                case VP9 -> VideoBitstreams.vp9KeyFrame(frame);
                case AV1 -> VideoBitstreams.av1KeyFrame(frame);
                case H264, H264_SINGLE_NAL -> VideoBitstreams.h264KeyFrame(VideoBitstreams.nalUnits(frame));
            };
        }
    }

    /// One encoded stream.
    ///
    /// @param format  the codec
    /// @param width   the picture width
    /// @param height  the picture height
    /// @param name    the display name of the encoder settings
    /// @param encoder the FFmpeg encoder
    /// @param options the encoder options, space separated
    /// @param feature the bitstream feature the stream must carry
    record Source(Format format, int width, int height, String name, String encoder, String options,
                  Feature feature) {
        /// Creates a stream with no particular feature.
        Source(Format format, int width, int height, String name, String encoder, String options) {
            this(format, width, height, name, encoder, options, Feature.NONE);
        }

        @Override
        public String toString() {
            return format + " " + name + " " + width + "x" + height;
        }
    }

    /// A bitstream feature a stream is encoded to carry, which the test checks it does.
    enum Feature {
        /// No particular feature.
        NONE,

        /// VP9 superframes, a hidden alternate reference frame and a shown frame in one frame of the file, which
        /// libvpx writes only in its second pass.
        VP9_SUPERFRAMES,

        /// AV1 temporal units of several frames, a hidden frame and the frame that shows it.
        AV1_HIDDEN_FRAMES
    }

    /// One frame of an encoded stream.
    ///
    /// @param data     the frame's bytes: a VP8 or VP9 frame (a VP9 superframe holds several), an AV1 temporal unit,
    ///                 an H.264 access unit in Annex B form
    /// @param pts      its presentation time in frames
    /// @param keyFrame whether its bitstream says it is a key frame
    record SourceFrame(byte[] data, long pts, boolean keyFrame) {
    }

    static Stream<Arguments> sources() {
        return Stream.of(
                new Source(Format.VP8, 320, 240, "libvpx realtime", "libvpx",
                        "-deadline realtime -cpu-used 8 -b:v 400k -g 30 -lag-in-frames 0 -threads 1"),
                new Source(Format.VP8, 640, 360, "libvpx good quality", "libvpx",
                        "-deadline good -cpu-used 4 -b:v 900k -g 60 -auto-alt-ref 1 -lag-in-frames 16"),
                new Source(Format.VP9, 320, 240, "libvpx-vp9 realtime", "libvpx-vp9",
                        "-deadline realtime -cpu-used 8 -b:v 400k -g 30 -lag-in-frames 0 -threads 1"),
                new Source(Format.VP9, 640, 360, "libvpx-vp9 two-pass alternate reference superframes",
                        "libvpx-vp9", "-deadline good -cpu-used 4 -b:v 900k -auto-alt-ref 1 -lag-in-frames 25 -g 60",
                        Feature.VP9_SUPERFRAMES),
                new Source(Format.AV1, 320, 240, "libaom-av1 realtime", "libaom-av1",
                        "-usage realtime -cpu-used 8 -b:v 400k -g 30 -threads 1"),
                new Source(Format.AV1, 640, 360, "libaom-av1 good quality with hidden frames", "libaom-av1",
                        "-cpu-used 6 -b:v 900k -g 60 -lag-in-frames 8", Feature.AV1_HIDDEN_FRAMES),
                new Source(Format.AV1, 640, 360, "SVT-AV1", "libsvtav1",
                        "-preset 10 -b:v 900k -g 30"),
                new Source(Format.H264, 320, 240, "libx264 constrained baseline", "libx264",
                        "-profile:v baseline -preset veryfast -tune zerolatency -b:v 400k -g 30 -threads 1"),
                new Source(Format.H264, 640, 360, "libx264 sliced constrained baseline", "libx264",
                        "-profile:v baseline -preset veryfast -tune zerolatency -b:v 900k -g 30 -threads 1"
                                + " -x264-params slice-max-size=400"),
                // Mode 0 sends every NAL unit in a packet of its own, so x264 keeps each slice within the payload
                new Source(Format.H264_SINGLE_NAL, 640, 360, "libx264 single NAL unit packets", "libx264",
                        "-profile:v baseline -preset veryfast -tune zerolatency -b:v 900k -g 30 -threads 1"
                                + " -x264-params slice-max-size=1000"),
                new Source(Format.H264_SINGLE_NAL, 1280, 720, "libx264 single NAL unit packets", "libx264",
                        "-profile:v baseline -preset veryfast -tune zerolatency -b:v 2500k -g 30 -threads 1"
                                + " -x264-params slice-max-size=1100"))
                .map(Arguments::of);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("sources")
    @DisplayName("rebuilds FFmpeg's RTP stream exactly, and the rebuilt stream decodes to FFmpeg's pictures")
    void ffmpegToParley(Source source) throws Exception {
        requireSupport(source);
        var alternate = independentDecoder(source.format());
        InteropRequirement.require(alternate.isPresent() || source.format().decoders.isEmpty(), "ffmpeg has no "
                + source.format().codec + " decoder besides its default one to cross-check the rebuilt stream with");
        var file = directory.resolve("source." + source.format().fileMuxer());
        var log = directory.resolve("encode.log");
        List<byte[]> datagrams;
        try (var ports = PortPair.open()) {
            var arguments = encodeArguments(source);
            arguments.addAll(List.of("-f", "tee", "[f=" + source.format().fileMuxer() + "]"
                    + file.toString().replace('\\', '/') + "|[f=rtp:strict=experimental"
                    + source.format().muxerOptions() + "]rtp://127.0.0.1:" + ports.rtp().getLocalPort()
                    + "?pkt_size=" + PACKET_SIZE));
            var process = ExternalTool.FFMPEG.start(arguments, log);
            datagrams = receive(ports, process);
            ExternalTool.FFMPEG.finish(process, log);
        }
        var expected = readSource(source, file);
        var reference = ExternalTool.ffmpegDecode(file, fileFormat(source), null, source.width(), source.height());
        assertEquals(expected.size(), reference.size(), "FFmpeg shows one picture per frame of the file");
        assertTrue(!datagrams.isEmpty(), "FFmpeg sent the stream");

        var packets = new ArrayList<RtpPacket>(datagrams.size());
        for (var index = 0; index < datagrams.size(); index++) {
            var datagram = datagrams.get(index);
            assertTrue(datagram.length <= PACKET_SIZE, "datagram of " + datagram.length + " bytes");
            if (source.format() == Format.H264_SINGLE_NAL) {
                assertSingleNalUnitPacket(RtpHeaders.payload(datagram), "FFmpeg's packet " + index);
            }
            if (index > 0) {
                assertEquals((RtpHeaders.sequence(datagrams.get(index - 1)) + 1) & 0xFFFF,
                        RtpHeaders.sequence(datagram), "no datagram lost or reordered on the loopback interface");
            }
            packets.add(RtpPacket.parseOwned(datagram.clone()));
        }
        var receivePath = new ManualReceivePath(source.format().payloadFormat(), true);
        var rebuilt = receivePath.receive(packets);
        assertEquals(expected.size(), rebuilt.size(), "every frame rebuilt");
        assertEquals(0, receivePath.keyFrameRequests(), "no key frame requested on a complete stream");
        assertEquals(0, receivePath.retransmissionRequests(), "no retransmission requested on a complete stream");
        var firstTimestamp = RtpHeaders.timestamp(datagrams.getFirst());
        for (var index = 0; index < expected.size(); index++) {
            var frame = expected.get(index);
            var picture = rebuilt.get(index);
            assertEquals((firstTimestamp + (frame.pts() - expected.getFirst().pts()) * FRAME_TICKS) & 0xFFFF_FFFFL,
                    picture.rtpTimestamp(), "frame " + index + " timestamp");
            assertFrameEquals(source.format(), frame.data(), picture.toByteArray(), index);
            // FFmpeg's VP9 descriptor clears the P bit on every frame, which claims no inter-picture prediction, so
            // the descriptor makes every VP9 frame a key frame; the other formats must agree with the bitstream
            if (source.format() != Format.VP9) {
                assertEquals(frame.keyFrame(), picture.keyFrame(), "frame " + index + " key frame flag");
            }
        }
        assertTrue(rebuilt.getFirst().keyFrame(), "the stream starts at a key frame");

        var rebuiltFile = directory.resolve("rebuilt." + source.format().fileMuxer());
        writeFrames(source, rebuiltFile, rebuilt.stream().map(EncodedFrame::toByteArray).toList());
        assertEquals(reference, ExternalTool.ffmpegDecode(rebuiltFile, fileFormat(source), null, source.width(),
                source.height()), "FFmpeg's default decoder decodes the rebuilt stream to the file's pictures");
        if (alternate.isPresent()) {
            assertEquals(reference, ExternalTool.ffmpegDecode(rebuiltFile, fileFormat(source), alternate.get(),
                    source.width(), source.height()), alternate.get()
                    + " decodes the rebuilt stream to the file's pictures");
        }
        System.out.printf("ffmpeg -> parley %s: %d frames in %d datagrams (largest %d bytes) rebuilt and decoded%n",
                source, rebuilt.size(), datagrams.size(),
                datagrams.stream().mapToInt(datagram -> datagram.length).max().orElse(0));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("sources")
    @DisplayName("sends frames FFmpeg's RTP demuxer rebuilds and decodes to the pictures of the original stream")
    void parleyToFfmpeg(Source source, TestInfo info) throws Exception {
        requireSupport(source);
        var file = directory.resolve("source." + source.format().fileMuxer());
        var arguments = encodeArguments(source);
        arguments.addAll(List.of("-f", source.format().fileMuxer(), file.toString()));
        ExternalTool.FFMPEG.run(arguments, directory.resolve("encode.log"));
        var frames = readSource(source, file);
        var reference = ExternalTool.ffmpegDecode(file, fileFormat(source), null, source.width(), source.height());
        assertEquals(frames.size(), reference.size(), "FFmpeg shows one picture per frame of the file");

        var packets = packetize(source.format(), frames);
        var started = System.nanoTime();
        List<String> received = null;
        for (var attempt = 0; attempt < 3 && received == null; attempt++) {
            var sent = sendToFfmpeg(source, packets, attempt);
            received = sent.pictures();
            if (received == null && attempt < 2) {
                InTestReruns.record(VideoRtpFfmpegInteropTest.class, "parleyToFfmpeg", info.getDisplayName(),
                        "attempt " + (attempt + 1) + " sent again: " + sent.failure());
            }
        }
        assertNotNull(received, () -> "FFmpeg never received the whole stream in 3 attempts (it could not bind its"
                + " port, or its socket dropped datagrams on the loopback interface): " + lastLog());
        var log = lastLog();
        assertEquals(reference, received, () -> "FFmpeg decodes Parley's packets to the original stream's pictures: "
                + log);
        System.out.printf("parley -> ffmpeg %s: %d frames in %d packets decode identically (%d ms)%n", source,
                frames.size(), packets.size(), (System.nanoTime() - started) / 1_000_000);
    }

    /// {@return a decoder of the format's codec FFmpeg has that is not the one it picks by default, so it checks the
    /// rebuilt stream with an implementation of its own, or empty when FFmpeg has no such decoder}
    static java.util.Optional<String> independentDecoder(Format format)
            throws IOException, InterruptedException {
        var standard = ExternalTool.defaultDecoder(format.codec).orElse(null);
        for (var decoder : format.decoders) {
            if (!decoder.equals(standard) && ExternalTool.hasDecoder(decoder)) {
                return java.util.Optional.of(decoder);
            }
        }
        return java.util.Optional.empty();
    }

    /// Skips the case unless FFmpeg has the encoder and the payload format.
    static void requireSupport(Source source) throws IOException, InterruptedException {
        ExternalTool.FFMPEG.require();
        ExternalTool.requireEncoder(source.encoder());
        ExternalTool.requireRtpPayloadFormat(source.encoder());
    }

    /// {@return the FFmpeg arguments that encode a source's test pattern, up to the output}
    ///
    /// A two-pass source runs its first pass here, so the arguments returned are those of its second pass.
    private List<String> encodeArguments(Source source) throws IOException, InterruptedException {
        var arguments = new ArrayList<>(List.of("-f", "lavfi", "-i", "testsrc2=size=" + source.width() + "x"
                + source.height() + ":rate=30", "-frames:v", String.valueOf(FRAMES), "-pix_fmt", "yuv420p", "-map",
                "0:v", "-c:v", source.encoder()));
        arguments.addAll(Arrays.asList(source.options().split(" ")));
        if (source.feature() == Feature.VP9_SUPERFRAMES) {
            var passLog = directory.resolve("pass").toString();
            var firstPass = new ArrayList<>(arguments);
            firstPass.addAll(List.of("-pass", "1", "-passlogfile", passLog, "-f", "null", "-"));
            ExternalTool.FFMPEG.run(firstPass, directory.resolve("pass1.log"));
            arguments.addAll(List.of("-pass", "2", "-passlogfile", passLog));
        }
        return arguments;
    }

    /// {@return the input format FFmpeg must be told for a source's file, `null` when it probes it}
    static String fileFormat(Source source) {
        return source.format().h264() ? "h264" : null;
    }

    /// {@return the frames of a source's file}
    private static List<SourceFrame> readSource(Source source, Path file) throws IOException {
        return readSource(source, file, FRAMES);
    }

    /// {@return the frames of a source's file, which must hold `count` frames and start at a key frame}
    static List<SourceFrame> readSource(Source source, Path file, int count) throws IOException {
        var frames = new ArrayList<SourceFrame>();
        if (source.format().h264()) {
            var units = VideoBitstreams.accessUnits(Files.readAllBytes(file));
            for (var index = 0; index < units.size(); index++) {
                frames.add(new SourceFrame(VideoBitstreams.annexB(units.get(index)), index,
                        VideoBitstreams.h264KeyFrame(units.get(index))));
            }
        } else {
            for (var frame : VideoBitstreams.readIvf(file)) {
                frames.add(new SourceFrame(frame.data(), frame.pts(), source.format().keyFrame(frame.data())));
            }
        }
        assertEquals(count, frames.size(), "FFmpeg wrote every frame");
        assertTrue(frames.getFirst().keyFrame(), "the file starts at a key frame");
        switch (source.feature()) {
            case NONE -> {
            }
            case VP9_SUPERFRAMES -> assertTrue(frames.stream().anyMatch(frame ->
                    VideoBitstreams.vp9Superframe(frame.data())), "the stream carries superframes");
            case AV1_HIDDEN_FRAMES -> assertTrue(frames.stream().anyMatch(frame ->
                    VideoBitstreams.av1Frames(frame.data()) > 1), "the stream carries units of several frames");
        }
        return frames;
    }

    /// Writes rebuilt frames to a file FFmpeg reads: an IVF file, or an Annex B stream for H.264.
    static void writeFrames(Source source, Path file, List<byte[]> frames) throws IOException {
        if (source.format().h264()) {
            try (var out = Files.newOutputStream(file)) {
                for (var frame : frames) {
                    out.write(frame);
                }
            }
        } else {
            VideoBitstreams.writeIvf(file, source.format().fourcc, source.width(), source.height(), frames);
        }
    }

    /// Checks that a rebuilt frame carries what the encoder wrote: VP8 and VP9 frames byte for byte, AV1 temporal
    /// units OBU for OBU (the RTP format drops the temporal delimiter and may write an OBU without its size field),
    /// H.264 access units NAL unit for NAL unit (the start codes may differ).
    static void assertFrameEquals(Format format, byte[] expected, byte[] actual, int index) {
        switch (format) {
            case VP8, VP9 -> assertArrayEquals(expected, actual, format + " frame " + index);
            case AV1 -> {
                var expectedObus = VideoBitstreams.av1Elements(expected);
                var actualObus = VideoBitstreams.av1Elements(actual);
                assertEquals(expectedObus.size(), actualObus.size(), "AV1 temporal unit " + index + " OBU count");
                for (var obu = 0; obu < expectedObus.size(); obu++) {
                    assertArrayEquals(expectedObus.get(obu), actualObus.get(obu),
                            "AV1 temporal unit " + index + " OBU " + obu);
                }
                assertEquals(VideoBitstreams.OBU_TEMPORAL_DELIMITER, VideoBitstreams.obus(actual).getFirst().type(),
                        "a rebuilt temporal unit starts with a temporal delimiter");
            }
            case H264, H264_SINGLE_NAL -> {
                var expectedNals = VideoBitstreams.nalUnits(expected);
                var actualNals = VideoBitstreams.nalUnits(actual);
                assertEquals(expectedNals.size(), actualNals.size(), "H.264 access unit " + index + " NAL count");
                for (var nal = 0; nal < expectedNals.size(); nal++) {
                    assertArrayEquals(expectedNals.get(nal), actualNals.get(nal),
                            "H.264 access unit " + index + " NAL unit " + nal);
                }
            }
        }
    }

    /// {@return the RTP packets of the frames, from Parley's packetizer, numbered across the 16-bit sequence wrap and
    /// timestamped across the 32-bit timestamp wrap}
    private static List<byte[]> packetize(Format format, List<SourceFrame> frames) {
        var config = PacketizerConfig.defaults().withMaxPayloadSize(PACKET_SIZE - RTP_HEADER_LENGTH);
        var packetizer = format.payloadFormat().packetizer(config);
        var packets = new ArrayList<byte[]>();
        var sequence = 65_400;
        var firstTimestamp = 0xFFFF_F000L;
        for (var frame : frames) {
            var timestamp = (firstTimestamp + frame.pts() * FRAME_TICKS) & 0xFFFF_FFFFL;
            var encoded = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame.data()), timestamp, frame.keyFrame());
            if (format == Format.VP9) {
                encoded = encoded.withMetadata(nonFlexibleVp9(frame.keyFrame()));
            }
            var payloads = packetizer.packetize(encoded);
            var what = "Parley's packets of frame " + frame.pts();
            for (var index = 0; index < payloads.size(); index++) {
                var payload = payloads.get(index);
                assertEquals(index == payloads.size() - 1, payload.marker(), what + ", packet " + index + ": the marker"
                        + " bit is set on the last packet of the frame and on no other (RFC 6184 5.1, RFC 7741 4.1,"
                        + " RFC 9628 4.1, AV1 RTP 4.1)");
                if (format == Format.H264_SINGLE_NAL) {
                    assertSingleNalUnitPacket(payload.payload(), "Parley's packet of frame " + frame.pts());
                }
                if (format == Format.VP8) {
                    assertEquals(0, payload.payload().get(0) & 0x20, what + ": the application named no frame"
                            + " non-reference, so N is clear (RFC 7741 4.2)");
                }
                packets.add(ManualReceivePath.write(payload, PAYLOAD_TYPE, sequence++, timestamp, SSRC));
            }
            var bytes = payloads.stream().map(PacketCounts::bytes).toList();
            switch (format) {
                case VP8 -> PacketCounts.checkVp8(bytes, frame.data().length, config.maxPayloadSize(), what);
                case AV1 -> PacketCounts.checkAv1(bytes, VideoBitstreams.av1Elements(frame.data()),
                        config.maxPayloadSize(), what);
                case H264, H264_SINGLE_NAL -> PacketCounts.checkH264(bytes, config.maxPayloadSize(), what);
                case VP9 -> PacketCounts.checkVp9(bytes, frame.data().length, config.maxPayloadSize(), what);
            }
        }
        for (var packet : packets) {
            assertTrue(packet.length <= PACKET_SIZE, "packet of " + packet.length + " bytes");
        }
        return packets;
    }

    /// Checks that an H.264 payload is a single NAL unit packet, the only kind packetization mode 0 allows: a NAL unit
    /// type of 1 to 23, not a STAP, MTAP or FU (RFC 6184 sections 5.2 and 6.2).
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc6184.html#section-6.2 RFC 6184 section 6.2: Single NAL Unit Mode
    static void assertSingleNalUnitPacket(ByteBuffer payload, String what) {
        assertTrue(payload.hasRemaining(), what + " is empty");
        var type = payload.get(payload.position()) & 0x1F;
        assertTrue(type >= 1 && type <= 23, what + " has NAL unit type " + type
                + ", which packetization mode 0 does not allow");
    }

    /// {@return the descriptor of a single-layer VP9 frame in non-flexible mode, with a picture id the packetizer
    /// numbers}
    ///
    /// FFmpeg's VP9 depacketizer reads the payload descriptor of the 2015 draft, whose `F` bit announced reference
    /// indices of another layout, so it misreads the reference differences RFC 9628's flexible mode writes, Parley's
    /// default for a frame without metadata. Non-flexible mode, which a single-layer stream without explicit references
    /// uses, has the same layout in both.
    private static Vp9FrameMetadata nonFlexibleVp9(boolean keyFrame) {
        return new Vp9FrameMetadata(OptionalInt.empty(), 15, OptionalInt.empty(), OptionalInt.empty(),
                OptionalInt.empty(), false, false, !keyFrame, false, false, List.of(), Optional.empty(), true,
                Optional.empty(), OptionalLong.empty(), List.of());
    }

    /// One attempt to send a stream to FFmpeg.
    ///
    /// @param pictures the MD5s of the pictures FFmpeg decoded, or `null` when the attempt failed
    /// @param failure  why it failed, or `null` when it did not
    record Attempt(List<String> pictures, String failure) {
    }

    /// Starts FFmpeg on an SDP description, waits until it listens, sends the packets and an RTCP BYE, and returns
    /// the MD5s of the pictures it decoded, or the failure when FFmpeg exited before it bound the port or its socket
    /// dropped datagrams.
    ///
    /// A datagram the loopback interface drops when FFmpeg's receive buffer is full is no fault of Parley's packets;
    /// FFmpeg's RTP demuxer reports the sequence gap it leaves (`RTP: missed N packets`), and the caller sends the
    /// stream again, so a gap never reaches the comparison of the pictures.
    private Attempt sendToFfmpeg(Source source, List<byte[]> packets, int attempt)
            throws IOException, InterruptedException {
        var port = freePortPair();
        var sdp = directory.resolve("stream-" + attempt + ".sdp");
        var lines = new ArrayList<>(List.of("v=0", "o=- 0 0 IN IP4 127.0.0.1", "s=Parley", "c=IN IP4 127.0.0.1",
                "t=0 0", "m=video " + port + " RTP/AVP " + PAYLOAD_TYPE,
                "a=rtpmap:" + PAYLOAD_TYPE + " " + source.format().sdpName + "/90000"));
        if (source.format().fmtp != null) {
            lines.add("a=fmtp:" + PAYLOAD_TYPE + " " + source.format().fmtp);
        }
        lines.add("");
        Files.writeString(sdp, String.join("\r\n", lines), StandardCharsets.US_ASCII);
        var raw = directory.resolve("received-" + attempt + ".yuv");
        var log = directory.resolve("decode-" + attempt + ".log");
        // 16 MiB of receive buffer, which the system may cap, holds a burst of the largest stream
        var process = ExternalTool.FFMPEG.start(List.of("-protocol_whitelist", "file,rtp,udp", "-buffer_size",
                "16777216", "-i", sdp.toString(), "-fps_mode", "passthrough", "-f", "rawvideo", "-pix_fmt", "yuv420p",
                raw.toString()), log);
        try (var sender = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0))) {
            var destination = new InetSocketAddress(InetAddress.getLoopbackAddress(), port);
            var rtcp = new InetSocketAddress(InetAddress.getLoopbackAddress(), port + 1);
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
            while (!listening(port + 1)) {
                if (!process.isAlive()) {
                    return new Attempt(null, "FFmpeg exited with status " + process.exitValue() + " before it bound"
                            + " port " + port + ": " + Files.readString(log, StandardCharsets.UTF_8).strip());
                }
                assertTrue(System.nanoTime() < deadline, "FFmpeg never bound the RTP port");
                Thread.sleep(50);
            }
            for (var index = 0; index < packets.size(); index++) {
                var bytes = packets.get(index);
                sender.send(new DatagramPacket(bytes, bytes.length, destination));
                // A short pause every few packets keeps FFmpeg's socket buffer from overflowing
                if (index % 8 == 7) {
                    Thread.sleep(1);
                }
            }
            // FFmpeg ends its input at the BYE even while datagrams wait in its RTP socket, so the BYE waits until the
            // pictures it writes stop growing: the frames it still holds then are flushed at the end of the input
            var decodeDeadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
            var lastSize = -1L;
            var lastGrowth = System.nanoTime();
            while (process.isAlive() && System.nanoTime() < decodeDeadline) {
                var size = Files.exists(raw) ? Files.size(raw) : 0;
                if (size != lastSize) {
                    lastSize = size;
                    lastGrowth = System.nanoTime();
                } else if (size > 0 && System.nanoTime() - lastGrowth > TimeUnit.SECONDS.toNanos(1)) {
                    break;
                }
                Thread.sleep(20);
            }
            // A BYE from the stream's source ends FFmpeg's input; FFmpeg drops a datagram shorter than an RTP header,
            // so the BYE follows an empty receiver report in a compound packet
            var bye = ByteBuffer.allocate(64);
            new ReceiverReport(SSRC, List.of()).writeTo(bye);
            new Bye(List.of(SSRC), Optional.empty()).writeTo(bye);
            bye.flip();
            var byeBytes = new byte[bye.remaining()];
            bye.get(byeBytes);
            for (var tries = 0; tries < 100 && process.isAlive(); tries++) {
                sender.send(new DatagramPacket(byeBytes, byeBytes.length, rtcp));
                process.waitFor(200, TimeUnit.MILLISECONDS);
            }
        }
        var output = ExternalTool.FFMPEG.finish(process, log);
        if (output.contains("RTP: missed ")) {
            System.out.printf("parley -> ffmpeg %s: attempt %d lost datagrams on the loopback interface: %s%n", source,
                    attempt + 1, output.strip());
            return new Attempt(null, "FFmpeg's socket dropped datagrams on the loopback interface: "
                    + output.lines().filter(line -> line.contains("RTP: missed ")).findFirst().orElseThrow().strip());
        }
        return new Attempt(ExternalTool.pictureHashes(raw, source.width(), source.height()), null);
    }

    /// {@return the output of the last FFmpeg run on an SDP description}
    private String lastLog() {
        try (var logs = Files.list(directory)) {
            var last = logs.filter(path -> path.getFileName().toString().startsWith("decode-")).sorted()
                    .reduce((first, second) -> second);
            return last.isEmpty() ? "no log" : Files.readString(last.get(), StandardCharsets.UTF_8);
        } catch (IOException exception) {
            return exception.toString();
        }
    }

    /// Two adjacent UDP ports on the loopback interface: the RTP port and the RTCP port after it, which FFmpeg's
    /// muxer sends its reports to.
    ///
    /// @param rtp  the RTP socket
    /// @param rtcp the RTCP socket
    record PortPair(DatagramSocket rtp, DatagramSocket rtcp) implements AutoCloseable {
        static PortPair open() throws SocketException {
            for (var attempt = 0; attempt < 50; attempt++) {
                var rtp = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
                try {
                    var rtcp = new DatagramSocket(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                            rtp.getLocalPort() + 1));
                    rtp.setReceiveBufferSize(8 << 20);
                    rtp.setSoTimeout(250);
                    return new PortPair(rtp, rtcp);
                } catch (SocketException taken) {
                    rtp.close();
                }
            }
            throw new SocketException("no free UDP port pair");
        }

        @Override
        public void close() {
            rtp.close();
            rtcp.close();
        }
    }

    /// {@return the datagrams FFmpeg sends to the RTP port, until it exits and the socket stays quiet}
    static List<byte[]> receive(PortPair ports, Process process) throws IOException {
        var datagrams = new ArrayList<byte[]>();
        var buffer = new byte[65_536];
        while (true) {
            var packet = new DatagramPacket(buffer, buffer.length);
            try {
                ports.rtp().receive(packet);
                datagrams.add(Arrays.copyOf(buffer, packet.getLength()));
            } catch (SocketTimeoutException quiet) {
                if (!process.isAlive()) {
                    return datagrams;
                }
            }
        }
    }

    /// {@return an even UDP port below the dynamic range whose successor is free too}
    ///
    /// The test's own sockets take dynamic ports, which some systems hand out again soon after they close; a port
    /// FFmpeg is about to bind must not be one of them.
    private static int freePortPair() throws SocketException {
        // The port is no input of the test, so it is not drawn from a seed
        var random = ThreadLocalRandom.current();
        for (var attempt = 0; attempt < 100; attempt++) {
            var port = 20_000 + 2 * random.nextInt(10_000);
            try (var rtp = new DatagramSocket(new InetSocketAddress(port));
                 var rtcp = new DatagramSocket(new InetSocketAddress(port + 1))) {
                return port;
            } catch (SocketException taken) {
                // Try another pair
            }
        }
        throw new SocketException("no free UDP port pair below the dynamic range");
    }

    /// {@return whether a process listens on a UDP port: an empty RTCP receiver report sent to it draws no ICMP port
    /// unreachable}
    ///
    /// Binding the port to test it would race FFmpeg's own bind.
    private static boolean listening(int port) throws IOException {
        try (var probe = new DatagramSocket()) {
            probe.connect(new InetSocketAddress(InetAddress.getLoopbackAddress(), port));
            probe.setSoTimeout(100);
            var report = ByteBuffer.allocate(8).put((byte) 0x80).put((byte) 201).putShort((short) 1)
                    .putInt((int) ~SSRC).array();
            probe.send(new DatagramPacket(report, report.length));
            probe.receive(new DatagramPacket(new byte[64], 64));
            return true;
        } catch (PortUnreachableException closed) {
            return false;
        } catch (SocketTimeoutException quiet) {
            return true;
        }
    }
}
