package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static com.github.auties00.parley.payload.NalParameterSetIdTest.h264Idr;
import static com.github.auties00.parley.payload.NalParameterSetIdTest.h264Pps;
import static com.github.auties00.parley.payload.NalParameterSetIdTest.h265Idr;
import static com.github.auties00.parley.payload.NalParameterSetIdTest.h265Pps;
import static com.github.auties00.parley.payload.NalPayloadTest.annexB;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the cost of resolving the parameter sets of a random access picture whose access unit floods them: an access
/// unit of many parameter sets and random access slices that name sets it does not carry must cost time linear in
/// its NAL units, on the receive path (where it runs inside the assembler's insert) and on the send path. The bounds
/// are wall-clock, about ten times above what a slow CI runner needs and far below the quadratic cost (tens of seconds
/// for two hundred thousand units) a scan of the access unit's sets per slice took.
@DisplayName("NAL parameter set resolution cost")
class NalParameterSetCostTest {
    /// The NAL units of the largest flooded access unit.
    private static final int UNITS = 200_000;

    /// {@return the NAL units of an access unit: `units / 2` PPS of random ids naming SPS 0, then as many random access
    /// slices naming random PPS ids; no SPS, so no slice resolves}
    private static List<ByteBuffer> flood(boolean h265, int units, Random random) {
        var nals = new ArrayList<ByteBuffer>(units);
        var maxId = h265 ? 64 : 256;
        for (var index = 0; index < units / 2; index++) {
            var id = random.nextInt(maxId);
            nals.add(ByteBuffer.wrap(h265 ? h265Pps(id, 0) : h264Pps(id, 0)));
        }
        for (var index = units / 2; index < units; index++) {
            var id = random.nextInt(maxId);
            nals.add(ByteBuffer.wrap(h265 ? h265Idr(id) : h264Idr(id)));
        }
        return nals;
    }

    /// {@return the fewest nanoseconds of three builds of a flooded access unit by fresh depacketizers}
    private static long build(boolean h265, int units, long seed) throws PayloadFormatException {
        var best = Long.MAX_VALUE;
        for (var attempt = 0; attempt < 3; attempt++) {
            NalDepacketizer depacketizer = h265 ? new H265Depacketizer(Codec.h265(), List.of(), false)
                    : new H264Depacketizer(Codec.h264(), List.of());
            // seed: the same flood at every size, so the build times compare
            var nals = flood(h265, units, new Random(seed));
            var start = System.nanoTime();
            var frame = depacketizer.frame(nals, 0);
            best = Math.min(best, System.nanoTime() - start);
            assertFalse(frame.keyFrame(), "no SPS was sent, so the picture is incomplete");
        }
        return best;
    }

    @Test
    @DisplayName("builds an H.264 access unit of 200,000 units naming unknown sets in bounded, linear time")
    void h264() throws PayloadFormatException {
        linear(false);
    }

    @Test
    @DisplayName("builds an H.265 access unit of 200,000 units naming unknown sets in bounded, linear time")
    void h265() throws PayloadFormatException {
        linear(true);
    }

    /// Asserts that a flooded access unit builds in bounded time, and that four times the units cost about four
    /// times the time rather than sixteen.
    private static void linear(boolean h265) throws PayloadFormatException {
        build(h265, UNITS / 4, 1);
        var quarter = build(h265, UNITS / 4, 2);
        var full = build(h265, UNITS, 3);
        assertTrue(full < 2_000_000_000L, UNITS + " units took " + full / 1_000_000 + " ms");
        // Linear growth is a ratio of about 4, quadratic about 16; the floor keeps timer noise on tiny runs out
        assertTrue(full < 8 * Math.max(quarter, 5_000_000L),
                "4x the units took " + (double) full / quarter + "x the time");
    }

    @Test
    @DisplayName("inserts a flood of STAP-A packets of PPS and IDR slices into the assembler in bounded time")
    void assembler() {
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.h264()), VideoAssemblerConfig.defaults(),
                FeedbackSink.NONE);
        byte[] pps = {0x68, (byte) 0xC0};
        byte[] idr = {0x65, (byte) 0xE0};
        var packets = 2000;
        var worst = 0L;
        for (var index = 0; index < packets; index++) {
            var stap = stap(index < packets / 2 ? pps : idr, 295);
            var packet = TestPackets.packet(96, index == packets - 1, index, 1000, ByteBuffer.wrap(stap));
            var start = System.nanoTime();
            assembler.insert(packet, start);
            worst = Math.max(worst, System.nanoTime() - start);
        }
        assertTrue(worst < 2_000_000_000L, "the worst insert took " + worst / 1_000_000 + " ms");
    }

    /// {@return an H.264 STAP-A payload of `count` copies of a NAL unit}
    private static byte[] stap(byte[] nal, int count) {
        var buffer = ByteBuffer.allocate(1 + count * (2 + nal.length));
        buffer.put((byte) 0x18);
        for (var index = 0; index < count; index++) {
            buffer.putShort((short) nal.length).put(nal);
        }
        return buffer.array();
    }

    @Test
    @DisplayName("packetizes an H.264 frame of 200,000 units naming unknown sets in bounded time")
    void packetizer() {
        // seed: a cost test, whose flood stays the same so its time compares
        var nals = flood(false, UNITS, new Random(4));
        var frame = EncodedFrame.of(MediaKind.VIDEO, annexB(nals.stream().map(ByteBuffer::array)
                .toArray(byte[][]::new)), 0, true).withMetadata(H264FrameMetadata.none());
        var packetizer = new H264Format(Codec.h264()).packetizer();
        var start = System.nanoTime();
        packetizer.packetize(frame);
        var elapsed = System.nanoTime() - start;
        assertTrue(elapsed < 2_000_000_000L, "packetizing took " + elapsed / 1_000_000 + " ms");
    }

    @Test
    @DisplayName("keeps the build time per unit bounded for random floods of both codecs")
    void fuzz() throws PayloadFormatException {
        var random = FuzzInputs.random(0x4E41_4C51L);
        for (var round = 0; round < FuzzInputs.iterations(4); round++) {
            var h265 = random.nextBoolean();
            var units = 2 + random.nextInt(UNITS);
            var nanos = build(h265, units, random.nextLong());
            // 20 us per unit, far above the linear cost, plus a floor for the fixed cost of one small access unit
            assertTrue(nanos < 20_000L * units + 50_000_000L,
                    (h265 ? "H.265 " : "H.264 ") + units + " units took " + nanos / 1_000_000 + " ms");
        }
    }
}
