package com.github.auties00.parley.it;

import com.github.auties00.parley.it.VideoRtpFfmpegInteropTest.Format;
import com.github.auties00.parley.it.VideoRtpFfmpegInteropTest.Source;
import com.github.auties00.parley.it.VideoRtpFfmpegInteropTest.SourceFrame;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Random;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

/// Checks Parley's video receive path against FFmpeg on a network that loses, reorders and duplicates packets.
///
/// FFmpeg encodes three seconds of its `testsrc2` pattern, with a key frame every 30 frames, and writes the same
/// packets to a file and to its RTP muxer. The datagrams it sends are then delivered to Parley's receive path (the
/// [com.github.auties00.parley.jitter.VideoFrameAssembler] over the format's depacketizer, on a manual clock that
/// follows each packet's arrival time) through a modelled network: each packet is sent at its frame's time, and an
/// impairment drops it, delays it past later packets or delivers it twice. Nobody answers a retransmission or key frame
/// request, so a lost packet stays lost and the stream recovers only at its next periodic key frame.
///
/// The judges are the encoder's file and FFmpeg's decoders, never Parley; each datagram is placed in the file by its
/// sequence number and timestamp read from its bytes (RFC 3550 section 5.1), not by Parley's parser:
/// - every frame Parley hands out is a frame of the file, byte for byte (OBU for OBU, NAL unit for NAL unit), each
///   at most once, in the file's order;
/// - every frame whose packets all arrived, and whose predecessors back to the last key frame all arrived too, is
///   handed out: its references survived, so a receiver has no reason to drop it;
/// - the frames handed out, written as a stream, decode in FFmpeg's default decoder and in a second, independent one
///   (libvpx for VP8, libaom for AV1, OpenH264's `h264dec` for H.264) to exactly the pictures each decodes to from the
///   file: Parley never hands out a frame whose references it lost.
///
/// A frame after a loss whose references happen to survive (one that predicts only from the last key frame) may be
/// dropped or handed out; the third rule judges it when it is handed out.
///
/// VP9 is not checked here: FFmpeg's VP9 muxer clears the `P` bit of every payload descriptor, which claims that no
/// frame predicts from another, so after a loss a receiver cannot tell FFmpeg's delta frames from key frames.
///
/// The tests run only in the `interop` Maven profile, with FFmpeg found as [ExternalTool#FFMPEG] says; a case skips
/// when FFmpeg, its encoder or the second decoder is missing, unless `parley.interop.required` is set.
@Tag("interop")
@DisplayName("video RTP from FFmpeg through loss, reordering and duplication")
class VideoRtpImpairmentInteropTest {
    /// The largest datagram FFmpeg sends.
    private static final int PACKET_SIZE = 1200;

    /// The frames of each stream, three seconds at 30 frames per second.
    private static final int FRAMES = 90;

    /// The distance between two key frames.
    private static final int KEY_FRAME_INTERVAL = 30;

    /// The RTP clock ticks of one frame at 30 frames per second.
    private static final long FRAME_TICKS = 3_000;

    /// The time between two frames, in nanoseconds.
    private static final long FRAME_NANOS = 33_333_333L;

    /// The time between two packets of one frame, in nanoseconds: a burst at 1200 bytes per 100 us, about 100 Mbit/s.
    private static final long PACKET_NANOS = 100_000L;

    /// One millisecond, in nanoseconds.
    private static final long MILLIS = 1_000_000L;

    /// How long after the last packet of its frame a frame is replayed whole: past the next four frames, as a late
    /// copy over a slower path arrives long after the frame was handed out.
    private static final long REPLAY_NANOS = 150 * MILLIS;

    @TempDir
    Path directory;

    /// One datagram FFmpeg sent.
    ///
    /// @param datagram  its bytes
    /// @param frame     the index of its frame in the file
    /// @param position  its position among the packets of its frame
    /// @param count     the packets of its frame
    /// @param keyFrame  whether its frame is a key frame, read from the file's bitstream
    /// @param sentNanos when the modelled sender sends it
    record Sent(byte[] datagram, int frame, int position, int count, boolean keyFrame, long sentNanos) {
    }

    /// One delivery of a datagram.
    ///
    /// @param sent         the index of the datagram among those FFmpeg sent
    /// @param arrivalNanos when it arrives
    record Delivery(int sent, long arrivalNanos) {
    }

    /// A network between FFmpeg and Parley.
    ///
    /// @param name    the display name
    /// @param network the deliveries it makes of the datagrams sent, in any order; a datagram it does not deliver is
    ///                lost, one it delivers twice is duplicated
    record Impairment(String name, Function<List<Sent>, List<Delivery>> network) {
        @Override
        public String toString() {
            return name;
        }
    }

    static Stream<Arguments> cases() {
        var sources = List.of(
                new Source(Format.VP8, 640, 360, "libvpx realtime", "libvpx",
                        "-deadline realtime -cpu-used 8 -b:v 1200k -g 30 -keyint_min 30 -lag-in-frames 0 -threads 1"),
                new Source(Format.H264, 640, 360, "libx264 constrained baseline", "libx264",
                        "-profile:v baseline -preset veryfast -tune zerolatency -b:v 1200k -g 30 -keyint_min 30"
                                + " -sc_threshold 0 -threads 1"),
                new Source(Format.H264_SINGLE_NAL, 640, 360, "libx264 single NAL unit packets", "libx264",
                        "-profile:v baseline -preset veryfast -tune zerolatency -b:v 1200k -g 30 -keyint_min 30"
                                + " -sc_threshold 0 -threads 1 -x264-params slice-max-size=1000"),
                new Source(Format.AV1, 640, 360, "libaom-av1 realtime", "libaom-av1",
                        "-usage realtime -cpu-used 8 -b:v 1200k -g 30 -keyint_min 30 -threads 1"));
        var impairments = List.of(
                new Impairment("reordered and duplicated, nothing lost", VideoRtpImpairmentInteropTest::shuffled),
                new Impairment("every packet again after its frame and 150 ms later, its marker once more after the"
                        + " next key frame", VideoRtpImpairmentInteropTest::duplicated),
                new Impairment("a packet inside a delta frame lost",
                        sent -> losing(sent, packetOf(sent, deltaFrame(sent, 10, 3), Packet.MIDDLE))),
                new Impairment("the first packet of a delta frame lost",
                        sent -> losing(sent, packetOf(sent, deltaFrame(sent, 10, 2), Packet.FIRST))),
                new Impairment("the marker packet of a delta frame lost",
                        sent -> losing(sent, packetOf(sent, deltaFrame(sent, 10, 2), Packet.LAST))),
                new Impairment("a whole delta frame lost",
                        sent -> losing(sent, framePackets(sent, deltaFrame(sent, 10, 1)))),
                new Impairment("a packet of a periodic key frame lost",
                        sent -> losing(sent, packetOf(sent, keyFrame(sent, KEY_FRAME_INTERVAL), Packet.MIDDLE))),
                new Impairment("a burst across three frames lost", VideoRtpImpairmentInteropTest::burst),
                new Impairment("random loss, delay and duplication, pattern 1", sent -> random(sent, 1)),
                new Impairment("random loss, delay and duplication, pattern 2", sent -> random(sent, 2)),
                new Impairment("random loss, delay and duplication, pattern 3", sent -> random(sent, 3)));
        var cases = new ArrayList<Arguments>();
        for (var source : sources) {
            for (var impairment : impairments) {
                cases.add(Arguments.of(source, impairment));
            }
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0}, {1}")
    @MethodSource("cases")
    @DisplayName("hands out exact frames, every frame whose references arrived, and only frames that decode right")
    void receivesThroughTheImpairment(Source source, Impairment impairment) throws Exception {
        VideoRtpFfmpegInteropTest.requireSupport(source);
        var alternate = VideoRtpFfmpegInteropTest.independentDecoder(source.format());
        if (source.format().h264()) {
            ExternalTool.H264DEC.require();
        } else {
            InteropRequirement.require(alternate.isPresent(), "ffmpeg has no " + source.format() + " decoder besides"
                    + " its default one to cross-check Parley's frames with");
        }

        var file = directory.resolve("source." + source.format().fileMuxer());
        List<byte[]> datagrams;
        try (var ports = VideoRtpFfmpegInteropTest.PortPair.open()) {
            var arguments = new ArrayList<>(List.of("-f", "lavfi", "-i", "testsrc2=size=" + source.width() + "x"
                    + source.height() + ":rate=30", "-frames:v", String.valueOf(FRAMES), "-pix_fmt", "yuv420p", "-map",
                    "0:v", "-c:v", source.encoder()));
            arguments.addAll(Arrays.asList(source.options().split(" ")));
            arguments.addAll(List.of("-f", "tee", "[f=" + source.format().fileMuxer() + "]"
                    + file.toString().replace('\\', '/') + "|[f=rtp:strict=experimental"
                    + source.format().muxerOptions() + "]rtp://127.0.0.1:" + ports.rtp().getLocalPort()
                    + "?pkt_size=" + PACKET_SIZE));
            var log = directory.resolve("encode.log");
            var process = ExternalTool.FFMPEG.start(arguments, log);
            datagrams = VideoRtpFfmpegInteropTest.receive(ports, process);
            ExternalTool.FFMPEG.finish(process, log);
        }
        var frames = VideoRtpFfmpegInteropTest.readSource(source, file, FRAMES);
        var keyFrames = IntStream.range(0, FRAMES).filter(index -> frames.get(index).keyFrame()).boxed().toList();
        assertEquals(List.of(0, KEY_FRAME_INTERVAL, 2 * KEY_FRAME_INTERVAL), keyFrames,
                "the encoder wrote a key frame every " + KEY_FRAME_INTERVAL + " frames and no other");
        var firstPts = frames.getFirst().pts();
        for (var index = 0; index < FRAMES; index++) {
            assertEquals(firstPts + index, frames.get(index).pts(), "the file holds one frame per frame time");
        }
        var reference = ExternalTool.ffmpegDecode(file, VideoRtpFfmpegInteropTest.fileFormat(source), null,
                source.width(), source.height());
        assertEquals(FRAMES, reference.size(), "FFmpeg shows one picture per frame of the file");

        var sent = schedule(source.format(), frames, datagrams);
        var deliveries = new ArrayList<>(impairment.network().apply(sent));
        deliveries.sort(Comparator.comparingLong(Delivery::arrivalNanos).thenComparingInt(Delivery::sent));
        var delivered = new boolean[sent.size()];
        var arrivals = new ArrayList<ManualReceivePath.Arrival>(deliveries.size());
        for (var delivery : deliveries) {
            delivered[delivery.sent()] = true;
            // Each delivery is a datagram of its own, as a duplicate on the wire is
            arrivals.add(new ManualReceivePath.Arrival(RtpPacket.parseOwned(sent.get(delivery.sent()).datagram()
                    .clone()), delivery.arrivalNanos()));
        }

        var complete = new boolean[FRAMES];
        Arrays.fill(complete, true);
        var lost = 0;
        for (var index = 0; index < sent.size(); index++) {
            if (!delivered[index]) {
                complete[sent.get(index).frame()] = false;
                lost++;
            }
        }
        var intact = new TreeSet<Integer>();
        for (var index = 0; index < FRAMES; index++) {
            if (complete[index] && (frames.get(index).keyFrame() || intact.contains(index - 1))) {
                intact.add(index);
            }
        }

        var released = new ManualReceivePath(source.format().payloadFormat(), true).receiveAt(arrivals);
        var firstTimestamp = RtpHeaders.timestamp(sent.getFirst().datagram());
        var releasedIndices = new ArrayList<Integer>();
        for (var frame : released) {
            var ticks = (frame.rtpTimestamp() - firstTimestamp) & 0xFFFF_FFFFL;
            assertEquals(0, ticks % FRAME_TICKS, "a frame handed out at timestamp " + frame.rtpTimestamp()
                    + ", which no frame of the file has");
            var index = (int) (ticks / FRAME_TICKS);
            assertTrue(index < FRAMES, "a frame handed out at timestamp " + frame.rtpTimestamp()
                    + ", after the file's last frame");
            var previous = releasedIndices.isEmpty() ? -1 : releasedIndices.getLast();
            assertTrue(index > previous, "frame " + index + " handed out after frame " + previous
                    + ": twice, or out of the file's order");
            VideoRtpFfmpegInteropTest.assertFrameEquals(source.format(), frames.get(index).data(),
                    frame.toByteArray(), index);
            releasedIndices.add(index);
        }
        var missing = new TreeSet<>(intact);
        releasedIndices.forEach(missing::remove);
        assertEquals(new TreeSet<Integer>(), missing, "frames whose packets and references all arrived, not handed "
                + "out; handed out " + releasedIndices);

        var expectedPictures = releasedIndices.stream().map(reference::get).toList();
        var stream = directory.resolve("received." + source.format().fileMuxer());
        VideoRtpFfmpegInteropTest.writeFrames(source, stream, released.stream().map(EncodedFrame::toByteArray)
                .toList());
        var fileFormat = VideoRtpFfmpegInteropTest.fileFormat(source);
        assertEquals(expectedPictures, ExternalTool.ffmpegDecode(stream, fileFormat, null, source.width(),
                source.height()), "FFmpeg's default decoder decodes the frames handed out " + releasedIndices
                + " to the file's pictures of those frames");
        if (source.format().h264()) {
            assertEquals(expectedPictures, ExternalTool.openH264Decode(stream, source.width(), source.height()),
                    "OpenH264 decodes the frames handed out " + releasedIndices + " to the file's pictures of those"
                            + " frames");
        } else {
            assertEquals(expectedPictures, ExternalTool.ffmpegDecode(stream, fileFormat, alternate.orElseThrow(),
                    source.width(), source.height()), alternate.get() + " decodes the frames handed out "
                    + releasedIndices + " to the file's pictures of those frames");
        }
        System.out.printf("impaired ffmpeg -> parley %s, %s: %d datagrams, %d lost, %d deliveries; %d of %d frames"
                        + " intact, %d handed out%n", source, impairment, sent.size(), lost, deliveries.size(),
                intact.size(), FRAMES, released.size());
    }

    /// {@return the datagrams FFmpeg sent, each with its frame and the time the modelled sender sends it: a frame's
    /// packets in a burst at its frame time}
    private static List<Sent> schedule(Format format, List<SourceFrame> frames, List<byte[]> datagrams) {
        assertTrue(!datagrams.isEmpty(), "FFmpeg sent the stream");
        var firstTimestamp = RtpHeaders.timestamp(datagrams.getFirst());
        var indices = new int[datagrams.size()];
        var counts = new int[FRAMES];
        for (var index = 0; index < datagrams.size(); index++) {
            var datagram = datagrams.get(index);
            assertTrue(datagram.length <= PACKET_SIZE, "datagram of " + datagram.length + " bytes");
            if (index > 0) {
                assertEquals((RtpHeaders.sequence(datagrams.get(index - 1)) + 1) & 0xFFFF,
                        RtpHeaders.sequence(datagram), "no datagram lost or reordered on the loopback interface");
            }
            if (format == Format.H264_SINGLE_NAL) {
                VideoRtpFfmpegInteropTest.assertSingleNalUnitPacket(RtpHeaders.payload(datagram),
                        "FFmpeg's packet " + index);
            }
            var ticks = (RtpHeaders.timestamp(datagram) - firstTimestamp) & 0xFFFF_FFFFL;
            assertEquals(0, ticks % FRAME_TICKS, "FFmpeg timestamps whole frames");
            var frame = (int) (ticks / FRAME_TICKS);
            assertTrue(frame < FRAMES, "FFmpeg sent a packet after the file's last frame");
            indices[index] = frame;
            counts[frame]++;
        }
        for (var frame = 0; frame < FRAMES; frame++) {
            assertTrue(counts[frame] > 0, "FFmpeg sent frame " + frame);
        }
        var sent = new ArrayList<Sent>(datagrams.size());
        var position = 0;
        for (var index = 0; index < datagrams.size(); index++) {
            position = index > 0 && indices[index] == indices[index - 1] ? position + 1 : 0;
            var frame = indices[index];
            sent.add(new Sent(datagrams.get(index), frame, position, counts[frame], frames.get(frame).keyFrame(),
                    frame * FRAME_NANOS + position * PACKET_NANOS));
        }
        return List.copyOf(sent);
    }

    /// The packet of a frame an impairment picks.
    private enum Packet {
        FIRST, MIDDLE, LAST
    }

    /// {@return the first delta frame from `from` on with at least `packets` packets}
    private static int deltaFrame(List<Sent> sent, int from, int packets) {
        for (var datagram : sent) {
            if (datagram.frame() >= from && !datagram.keyFrame() && datagram.count() >= packets) {
                return datagram.frame();
            }
        }
        return fail("no delta frame from " + from + " on has " + packets + " packets: raise the bitrate");
    }

    /// {@return the key frame at `frame`, checked to span at least two packets}
    private static int keyFrame(List<Sent> sent, int frame) {
        var first = sent.stream().filter(datagram -> datagram.frame() == frame).findFirst().orElseThrow();
        assertTrue(first.keyFrame() && first.count() >= 2, "frame " + frame + " is a key frame of several packets");
        return frame;
    }

    /// {@return the index of the picked packet of a frame among the datagrams sent}
    private static List<Integer> packetOf(List<Sent> sent, int frame, Packet which) {
        var packets = framePackets(sent, frame);
        return List.of(switch (which) {
            case FIRST -> packets.getFirst();
            case MIDDLE -> packets.get(packets.size() / 2);
            case LAST -> packets.getLast();
        });
    }

    /// {@return the indices of every packet of a frame among the datagrams sent}
    private static List<Integer> framePackets(List<Sent> sent, int frame) {
        return IntStream.range(0, sent.size()).filter(index -> sent.get(index).frame() == frame).boxed().toList();
    }

    /// {@return every datagram delivered once at its sending time, except the lost ones}
    private static List<Delivery> losing(List<Sent> sent, List<Integer> lost) {
        var deliveries = new ArrayList<Delivery>();
        for (var index = 0; index < sent.size(); index++) {
            if (!lost.contains(index)) {
                deliveries.add(new Delivery(index, sent.get(index).sentNanos()));
            }
        }
        return deliveries;
    }

    /// {@return every datagram delivered, some late enough to arrive after later packets of their frame or after the
    /// next frame, and some twice, one copy after its frame is complete}
    ///
    /// The delays stay within the 300 ms a receiver waits for a missing packet at the default round trip, so a late
    /// packet is reordered, never given up.
    private static List<Delivery> shuffled(List<Sent> sent) {
        var deliveries = new ArrayList<Delivery>();
        for (var index = 0; index < sent.size(); index++) {
            var time = sent.get(index).sentNanos();
            var delay = index % 5 == 1 ? 12 * MILLIS : index % 11 == 4 ? 45 * MILLIS : 0;
            deliveries.add(new Delivery(index, time + delay));
            if (index % 6 == 3) {
                deliveries.add(new Delivery(index, time + 25 * MILLIS));
            }
            if (index % 13 == 7) {
                deliveries.add(new Delivery(index, time + 80 * MILLIS));
            }
        }
        return deliveries;
    }

    /// {@return every datagram delivered at its sending time, again 1 ms after the last packet of its frame (before the
    /// next frame is sent), a third time [#REPLAY_NANOS] after that last packet, when its frame was handed out and the
    /// frames of the next 100 ms arrived, and its frame's marker packet once more 2 ms after the last packet of the next
    /// key frame}
    ///
    /// Nothing is lost, so every frame must be handed out exactly once: a copy that arrives after its frame is
    /// complete, a replay of every packet of a frame already handed out, or a copy that arrives after the key frame that
    /// follows it, must neither complete the frame again nor start a new one (RFC 3550 section 5.1: the sequence number
    /// lets a receiver detect duplicates).
    private static List<Delivery> duplicated(List<Sent> sent) {
        var frameEnds = new long[FRAMES];
        var markers = new int[FRAMES];
        for (var index = 0; index < sent.size(); index++) {
            var datagram = sent.get(index);
            frameEnds[datagram.frame()] = Math.max(frameEnds[datagram.frame()], datagram.sentNanos());
            if (datagram.position() == datagram.count() - 1) {
                markers[datagram.frame()] = index;
            }
        }
        var deliveries = new ArrayList<Delivery>();
        for (var index = 0; index < sent.size(); index++) {
            var datagram = sent.get(index);
            deliveries.add(new Delivery(index, datagram.sentNanos()));
            var again = frameEnds[datagram.frame()] + MILLIS;
            assertTrue(again < (datagram.frame() + 1) * FRAME_NANOS, "a frame's copies arrive before the next frame");
            deliveries.add(new Delivery(index, again));
            deliveries.add(new Delivery(index, frameEnds[datagram.frame()] + REPLAY_NANOS));
        }
        for (var frame = 0; frame < FRAMES; frame++) {
            var nextKeyFrame = (frame / KEY_FRAME_INTERVAL + 1) * KEY_FRAME_INTERVAL;
            if (nextKeyFrame < FRAMES) {
                deliveries.add(new Delivery(markers[frame], frameEnds[nextKeyFrame] + 2 * MILLIS));
            }
        }
        return deliveries;
    }

    /// {@return every datagram delivered, except a run from the middle of a delta frame to the middle of the frame
    /// two later}
    private static List<Delivery> burst(List<Sent> sent) {
        var first = deltaFrame(sent, 40, 2);
        var start = packetOf(sent, first, Packet.MIDDLE).getFirst();
        var end = packetOf(sent, first + 2, Packet.MIDDLE).getFirst();
        return losing(sent, IntStream.rangeClosed(start, end).boxed().toList());
    }

    /// {@return the datagrams through a network that loses 2 % of them, delays 8 % by up to 60 ms and duplicates 4 %
    /// with a copy up to 120 ms later}
    private static List<Delivery> random(List<Sent> sent, long pattern) {
        // seed: fixed per pattern, so a failure loses the same packets in every run and its known-failure row matches
        var random = new Random(0x10557_0000L + pattern);
        var deliveries = new ArrayList<Delivery>();
        for (var index = 0; index < sent.size(); index++) {
            var time = sent.get(index).sentNanos();
            if (random.nextDouble() < 0.02) {
                continue;
            }
            var delay = random.nextDouble() < 0.08 ? (1 + random.nextInt(60)) * MILLIS : 0;
            deliveries.add(new Delivery(index, time + delay));
            if (random.nextDouble() < 0.04) {
                deliveries.add(new Delivery(index, time + (1 + random.nextInt(120)) * MILLIS));
            }
        }
        return deliveries;
    }
}
