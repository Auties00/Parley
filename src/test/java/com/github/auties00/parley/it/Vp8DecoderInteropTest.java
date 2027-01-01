package com.github.auties00.parley.it;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.Vp8Format;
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
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.TreeSet;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that a VP8 stream sent through Parley's RFC 7741 packetizer decodes, in two decoders written independently
/// of Parley and of each other, to exactly the pictures of the stream the encoder wrote.
///
/// FFmpeg's libvpx encodes the test pattern the way a real-time sender does: periodic key frames and a key frame
/// forced mid-stream as the answer to a key frame request (a PLI), and in one stream two temporal layers, whose upper
/// layer frames write no reference buffer. Each frame goes through Parley's packetizer at the default payload size and
/// is reassembled twice: by Parley's receive path (the [com.github.auties00.parley.jitter.VideoFrameAssembler] over
/// the VP8 depacketizer) and by an RFC 7741 depacketizer written here, which also checks every payload descriptor
/// against the RFC's rules. Both must rebuild every frame byte for byte, and both streams must decode, in FFmpeg's own
/// VP8 decoder and in libvpx, to the pictures FFmpeg decodes from the encoder's file. The packets of a frame must be
/// the fewest the payload size allows (see [PacketCounts]).
///
/// The descriptor's `N` bit is judged against the frame header (RFC 6386 sections 9.7 and 9.8, read by
/// [VideoBitstreams#vp8References(byte\[\])]): a packet may mark a frame droppable only when decoding it writes no
/// reference buffer, and a frame whose application said nothing about it is not marked (RFC 7741 section 4.2: a sender
/// that does not know sets `N` to zero). The upper layer frames of the layered stream are handed to the packetizer as
/// non-reference frames, which must then carry `N`. The picture id of the main cases starts at `0x7FF0`, through the
/// first frame's metadata, so the packetizer's own numbering of the later frames crosses the 15-bit wrap in every run;
/// the key frame request cases keep the packetizer's random start.
///
/// The tests run only in the `interop` Maven profile, with FFmpeg found as [ExternalTool#FFMPEG] says; a case skips
/// when FFmpeg, libvpx's encoder or a decoder is missing, unless `parley.interop.required` is set.
@Tag("interop")
@DisplayName("VP8 through Parley's packetizer against independent decoders")
class Vp8DecoderInteropTest {
    /// The frames of each stream, four seconds at 30 frames per second.
    private static final int FRAMES = 120;

    /// The frame whose key frame answers the key frame request.
    private static final int PLI_FRAME = 25;

    /// The RTP clock ticks of one frame at 30 frames per second.
    private static final long FRAME_TICKS = 3_000;

    /// The payload type.
    private static final int PAYLOAD_TYPE = 100;

    /// The source.
    private static final long SSRC = 0x0F8A_77E1L;

    @TempDir
    Path directory;

    /// A VP8 decoder written independently of Parley.
    enum Decoder {
        /// FFmpeg's own VP8 decoder.
        FFMPEG("vp8"),

        /// Google's libvpx, the reference implementation, through FFmpeg.
        LIBVPX("libvpx");

        private final String name;

        Decoder(String name) {
            this.name = name;
        }

        /// {@return the MD5 of each picture the decoder decodes from an IVF file}
        List<String> decode(Path file, int width, int height) throws IOException, InterruptedException {
            ExternalTool.requireDecoder(name);
            return ExternalTool.ffmpegDecode(file, null, name, width, height);
        }
    }

    /// The picture id of the first frame of the main cases, sixteen frames before the 15-bit wrap.
    private static final int FIRST_PICTURE_ID = 0x7FF0;

    /// One encoded stream.
    ///
    /// @param width   the picture width
    /// @param height  the picture height
    /// @param bitrate the target bitrate, in kbit/s
    /// @param layered whether libvpx encodes two temporal layers, the upper one writing no reference buffer
    record Source(int width, int height, int bitrate, boolean layered) {
        /// Creates a stream of one layer.
        Source(int width, int height, int bitrate) {
            this(width, height, bitrate, false);
        }

        @Override
        public String toString() {
            return width + "x" + height + " at " + bitrate + " kbit/s" + (layered ? " in two temporal layers" : "");
        }
    }

    static Stream<Arguments> cases() {
        var sources = List.of(new Source(352, 288, 500), new Source(640, 480, 1200), new Source(1280, 720, 2500),
                new Source(352, 288, 500, true));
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
    @DisplayName("decodes every picture, through a requested key frame, equal to the encoder's stream")
    void decodesLikeTheEncoder(Decoder decoder, Source source) throws Exception {
        var frames = encode(source);
        var reference = ExternalTool.ffmpegDecode(directory.resolve("source.ivf"), null, "vp8", source.width(),
                source.height());
        assertEquals(FRAMES, reference.size(), "FFmpeg decodes one picture per frame");
        if (decoder != Decoder.FFMPEG) {
            assertEquals(reference, decoder.decode(directory.resolve("source.ivf"), source.width(), source.height()),
                    decoder + " and FFmpeg agree on the encoder's stream");
        }

        var nonReference = nonReference(source, frames);
        var payloads = packetize(frames, nonReference, true);
        var multiPacket = payloads.stream().filter(frame -> frame.size() > 1).count();
        assertTrue(multiPacket > 0, "some frames span several packets");

        var parley = new ManualReceivePath(new Vp8Format(Codec.vp8()), true).receive(packets(payloads, -1));
        assertEquals(FRAMES, parley.size(), "Parley rebuilt every frame");
        var independent = independentDepacketize(frames, nonReference, payloads);
        assertEquals(FIRST_PICTURE_ID, independent.getFirst().pictureId(), "the first frame carries the picture id"
                + " its metadata names");
        assertTrue(independent.stream().anyMatch(frame -> frame.pictureId() == 0), "the picture ids cross the 15-bit"
                + " wrap");
        for (var index = 0; index < FRAMES; index++) {
            assertArrayEquals(frames.get(index), parley.get(index).toByteArray(), "Parley, frame " + index);
            assertArrayEquals(frames.get(index), independent.get(index).frame(), "independent, frame " + index);
            assertEquals(timestamp(index), parley.get(index).rtpTimestamp(), "Parley, frame " + index + " timestamp");
            assertEquals(VideoBitstreams.vp8KeyFrame(frames.get(index)), parley.get(index).keyFrame(),
                    "Parley, frame " + index + " key frame flag");
        }

        var parleyFile = write("parley.ivf", source, parley.stream().map(EncodedFrame::toByteArray).toList());
        var independentFile = write("independent.ivf", source, independent.stream().map(Depacketized::frame)
                .toList());
        assertEquals(reference, decoder.decode(parleyFile, source.width(), source.height()),
                decoder + " decodes Parley's reassembly to the encoder's pictures");
        assertEquals(reference, decoder.decode(independentFile, source.width(), source.height()),
                decoder + " decodes the independent reassembly to the encoder's pictures");
        System.out.printf("vp8 %s %s: %d frames, %d of them in several packets, decode identically%n", decoder,
                source, FRAMES, multiPacket);
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(Decoder.class)
    @DisplayName("asks for a key frame after a lost frame, hands out only frames that decode right, and resumes")
    void resumesAtTheRequestedKeyFrame(Decoder decoder) throws Exception {
        var source = new Source(352, 288, 500);
        var frames = encode(source);
        var reference = ExternalTool.ffmpegDecode(directory.resolve("source.ivf"), null, "vp8", source.width(),
                source.height());
        var payloads = packetize(frames, new boolean[FRAMES], false);
        independentDepacketize(frames, new boolean[FRAMES], payloads);
        // Lost early enough for the key frame request to go out before the key frame answering it arrives: the
        // frames after it complete once the lost numbers are given up, after three 100 ms round trips
        var lost = PLI_FRAME - 22;
        assertFalse(VideoBitstreams.vp8KeyFrame(frames.get(lost)), "the lost frame is a delta frame");

        var receivePath = new ManualReceivePath(new Vp8Format(Codec.vp8()), false);
        var released = receivePath.receive(packets(payloads, lost));
        assertTrue(receivePath.keyFrameRequests() > 0, "the receiver asked for a key frame");
        var releasedIndices = new ArrayList<Integer>();
        for (var frame : released) {
            var index = (int) (((frame.rtpTimestamp() - timestamp(0)) & 0xFFFF_FFFFL) / FRAME_TICKS);
            assertTrue(releasedIndices.isEmpty() || index > releasedIndices.getLast(),
                    "frame " + index + " handed out twice or out of order");
            assertArrayEquals(frames.get(index), frame.toByteArray(), "frame " + index);
            releasedIndices.add(index);
        }
        // A frame is owed to the application when it and every frame back to its key frame arrived
        var owed = new TreeSet<Integer>();
        for (var index = 0; index < FRAMES; index++) {
            if (index != lost && (VideoBitstreams.vp8KeyFrame(frames.get(index)) || owed.contains(index - 1))) {
                owed.add(index);
            }
        }
        assertTrue(owed.contains(PLI_FRAME), "the requested key frame starts a run of intact frames");
        var missing = new TreeSet<>(owed);
        releasedIndices.forEach(missing::remove);
        assertEquals(new TreeSet<Integer>(), missing, "intact frames not handed out; handed out " + releasedIndices);

        var file = write("resumed.ivf", source, released.stream().map(EncodedFrame::toByteArray).toList());
        assertEquals(releasedIndices.stream().map(reference::get).toList(), decoder.decode(file, source.width(),
                source.height()), decoder + " decodes the frames handed out " + releasedIndices
                + " to the encoder's pictures of those frames");
    }

    /// Encodes the test pattern with libvpx into `source.ivf` and returns its frames, checked for the key frames the
    /// test needs.
    private List<byte[]> encode(Source source) throws IOException, InterruptedException {
        ExternalTool.FFMPEG.require();
        ExternalTool.requireEncoder("libvpx");
        var file = directory.resolve("source.ivf");
        var arguments = new ArrayList<>(List.of("-f", "lavfi", "-i", "testsrc2=size=" + source.width() + "x"
                        + source.height() + ":rate=30", "-frames:v", String.valueOf(FRAMES), "-pix_fmt", "yuv420p",
                "-c:v", "libvpx", "-deadline", "realtime", "-cpu-used", "8", "-threads", "1", "-lag-in-frames", "0",
                "-b:v", source.bitrate() + "k", "-g", "30", "-keyint_min", "30", "-force_key_frames",
                "expr:eq(n," + PLI_FRAME + ")"));
        if (source.layered()) {
            // libvpx's two-layer pattern: the upper layer frames neither update nor reference the golden and
            // alternate frames, and do not update the last frame
            arguments.addAll(List.of("-ts-parameters", "ts_number_layers=2:ts_target_bitrate="
                    + source.bitrate() / 2 + "," + source.bitrate() + ":ts_rate_decimator=2,1:ts_periodicity=2"
                    + ":ts_layer_id=0,1:ts_layering_mode=2"));
        }
        arguments.addAll(List.of("-f", "ivf", file.toString()));
        ExternalTool.FFMPEG.run(arguments, directory.resolve("encode.log"));
        var frames = VideoBitstreams.readIvf(file).stream().map(VideoBitstreams.IvfFrame::data).toList();
        assertEquals(FRAMES, frames.size(), "libvpx wrote one frame per picture");
        var keyFrames = IntStream.range(0, FRAMES).filter(index -> VideoBitstreams.vp8KeyFrame(frames.get(index)))
                .boxed().toList();
        assertTrue(keyFrames.size() >= 3 && keyFrames.getFirst() == 0 && keyFrames.contains(PLI_FRAME),
                "the stream carries the first, the requested and a periodic key frame: " + keyFrames);
        // A misread frame header would read the refresh flags at random: one layer updates the last frame on every
        // frame, and two layers leave every reference buffer alone on some
        var writingNothing = frames.stream().filter(frame -> VideoBitstreams.vp8References(frame).writesNoBuffer())
                .count();
        if (source.layered()) {
            assertTrue(writingNothing >= FRAMES / 3, "the upper layer frames write no reference buffer: "
                    + writingNothing + " of " + FRAMES + " do");
        } else {
            assertTrue(frames.stream().allMatch(frame -> VideoBitstreams.vp8References(frame).refreshLast()),
                    "every frame of one layer updates the last frame");
        }
        return frames;
    }

    /// {@return for each frame whether the application tells the packetizer it is a non-reference frame: the frames
    /// of the layered stream that write no reference buffer, and no frame of a stream of one layer}
    private static boolean[] nonReference(Source source, List<byte[]> frames) {
        var nonReference = new boolean[frames.size()];
        if (source.layered()) {
            for (var index = 0; index < frames.size(); index++) {
                nonReference[index] = VideoBitstreams.vp8References(frames.get(index)).writesNoBuffer();
            }
        }
        return nonReference;
    }

    /// {@return the payloads of each frame, from Parley's packetizer at the default payload size}
    ///
    /// A frame goes out as the application hands it over: with metadata that marks it non-reference when
    /// `nonReference` says so, and, when `seeded`, the first one with the picture id [#FIRST_PICTURE_ID], which the
    /// packetizer numbers on from; every other frame without metadata of its own.
    private static List<List<PacketizedPayload>> packetize(List<byte[]> frames, boolean[] nonReference,
                                                            boolean seeded) {
        var config = PacketizerConfig.defaults();
        var packetizer = new Vp8Format(Codec.vp8()).packetizer(config);
        var payloads = new ArrayList<List<PacketizedPayload>>();
        for (var index = 0; index < frames.size(); index++) {
            var frame = frames.get(index);
            var encoded = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(frame), timestamp(index),
                    VideoBitstreams.vp8KeyFrame(frame));
            if (nonReference[index] || (seeded && index == 0)) {
                var metadata = new Vp8FrameMetadata(OptionalInt.empty(), 15, OptionalInt.empty(), OptionalInt.empty(),
                        false, OptionalInt.empty(), nonReference[index], Optional.empty(), OptionalLong.empty(),
                        List.of());
                encoded = encoded.withMetadata(seeded && index == 0 ? metadata.withPictureId(FIRST_PICTURE_ID)
                        : metadata);
            }
            var framePayloads = packetizer.packetize(encoded);
            for (var payload = 0; payload < framePayloads.size(); payload++) {
                assertTrue(framePayloads.get(payload).length() <= config.maxPayloadSize(), "payload over the size");
                assertEquals(payload == framePayloads.size() - 1, framePayloads.get(payload).marker(),
                        "frame " + index + ": the marker bit is set on the last packet of the frame, and only there"
                                + " (RFC 7741 4.1)");
            }
            PacketCounts.checkVp8(framePayloads.stream().map(PacketCounts::bytes).toList(), frame.length,
                    config.maxPayloadSize(), "frame " + index);
            payloads.add(framePayloads);
        }
        return payloads;
    }

    /// {@return the RTP timestamp of a frame, starting just before the 32-bit wrap}
    private static long timestamp(int index) {
        return (0xFFFF_F000L + index * FRAME_TICKS) & 0xFFFF_FFFFL;
    }

    /// {@return the packets of the payloads, numbered from just before the 16-bit sequence wrap, with every packet of
    /// `lostFrame` left out (`-1` for none)}
    private static List<RtpPacket> packets(List<List<PacketizedPayload>> payloads, int lostFrame)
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
        return packets;
    }

    /// A frame an RFC 7741 receiver rebuilt.
    ///
    /// @param frame         the frame's bytes
    /// @param pictureId     the picture id its packets carry
    /// @param pictureIdMask the largest picture id of the field's width, `0x7F` or `0x7FFF`
    /// @param nonReference  the `N` bit its packets carry
    record Depacketized(byte[] frame, int pictureId, int pictureIdMask, boolean nonReference) {
    }

    /// Reassembles every frame of a stream as an RFC 7741 receiver does (see
    /// [#independentDepacketize(List, String)]) and checks what the descriptors say about the stream: the picture id
    /// increases by one from frame to frame, modulo its width, and the `N` bit marks exactly the frames the
    /// application named non-reference, none of which writes a reference buffer.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7741.html#section-4.2 RFC 7741 section 4.2: VP8 Payload Descriptor
    /// @spec https://www.rfc-editor.org/rfc/rfc6386.html#section-9.7 RFC 6386 section 9.7: Refresh Golden Frame and Altref Frame
    private static List<Depacketized> independentDepacketize(List<byte[]> frames, boolean[] nonReference,
                                                             List<List<PacketizedPayload>> payloads) {
        var result = new ArrayList<Depacketized>();
        for (var index = 0; index < payloads.size(); index++) {
            var depacketized = independentDepacketize(payloads.get(index), "frame " + index);
            if (!result.isEmpty()) {
                var previous = result.getLast().pictureId();
                assertEquals(depacketized.pictureIdMask() & (previous + 1), depacketized.pictureId(),
                        "frame " + index + ": the picture id increases by one for each frame (RFC 7741 4.2)");
            }
            assertEquals(nonReference[index], depacketized.nonReference(), "frame " + index + ": the N bit is set"
                    + " exactly on the frames the application named non-reference; a sender that does not know"
                    + " leaves it clear (RFC 7741 4.2)");
            if (depacketized.nonReference()) {
                assertTrue(VideoBitstreams.vp8References(frames.get(index)).writesNoBuffer(), "frame " + index
                        + " is marked droppable but writes a reference buffer (RFC 6386 9.7, 9.8)");
            }
            result.add(depacketized);
        }
        return result;
    }

    /// Reassembles the payloads of one frame as an RFC 7741 receiver does, independently of Parley, and checks each
    /// payload descriptor: the reserved bits clear, the first packet starting partition 0 with `S` set, no later
    /// packet claiming to start the frame again, and one picture id, present in every packet, and one `N` bit for the
    /// whole frame.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7741.html#section-4.2 RFC 7741 section 4.2: VP8 Payload Descriptor
    private static Depacketized independentDepacketize(List<PacketizedPayload> payloads, String what) {
        var out = new ByteArrayOutputStream();
        Integer pictureId = null;
        Boolean nonReference = null;
        var mask = 0;
        for (var index = 0; index < payloads.size(); index++) {
            var payload = payloads.get(index);
            var packet = new byte[payload.length()];
            payload.payload().duplicate().get(packet);
            var where = what + ", packet " + index;
            var offset = 0;
            var first = packet[offset++] & 0xFF;
            var extended = (first & 0x80) != 0;
            assertEquals(0, first & 0x40, where + ": the first R bit is clear");
            assertEquals(0, first & 0x08, where + ": the second R bit is clear");
            var start = (first & 0x10) != 0;
            var partition = first & 0x07;
            var droppable = (first & 0x20) != 0;
            if (nonReference == null) {
                nonReference = droppable;
            } else {
                assertEquals(nonReference, droppable, where + ": every packet of a frame carries its N bit");
            }
            if (index == 0) {
                assertTrue(start && partition == 0, where + ": the first packet starts partition 0 with S set");
            } else {
                assertFalse(start && partition == 0, where + ": a later packet claims to start the frame");
            }
            assertTrue(extended, where + ": the descriptor carries the picture id, so X is set");
            var control = packet[offset++] & 0xFF;
            assertEquals(0, control & 0x0F, where + ": the RSV bits are clear");
            assertTrue((control & 0x80) != 0, where + ": the picture id is present");
            int id;
            int idMask;
            if ((packet[offset] & 0x80) != 0) {
                id = ((packet[offset] & 0x7F) << 8) | (packet[offset + 1] & 0xFF);
                idMask = 0x7FFF;
                offset += 2;
            } else {
                id = packet[offset] & 0x7F;
                idMask = 0x7F;
                offset += 1;
            }
            if (pictureId == null) {
                pictureId = id;
                mask = idMask;
            } else {
                assertEquals(pictureId.intValue(), id, where + ": every packet of a frame carries its picture id");
                assertEquals(mask, idMask, where + ": the picture id keeps its width within a frame");
            }
            if ((control & 0x40) != 0) {
                offset++;
            }
            if ((control & 0x30) != 0) {
                offset++;
            }
            assertTrue(offset < packet.length, where + ": the packet carries VP8 payload after its descriptor");
            out.write(packet, offset, packet.length - offset);
        }
        return new Depacketized(out.toByteArray(), pictureId, mask, nonReference);
    }

    /// {@return an IVF file in the test's directory holding frames}
    private Path write(String name, Source source, List<byte[]> frames) throws IOException {
        var file = directory.resolve(name);
        VideoBitstreams.writeIvf(file, "VP80", source.width(), source.height(), frames);
        return file;
    }
}
