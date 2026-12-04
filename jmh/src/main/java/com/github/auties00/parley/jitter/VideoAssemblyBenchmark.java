package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/// The video frame assembler fed VP8 frames of 1,212-byte packets, each assembled frame polled after its last
/// packet: in order, one packet per operation, where the time per packet must not grow with the packets of a frame (a
/// key frame of a megabyte has about 800); and a 1,369-packet key frame per operation whose second packet arrives
/// after the first 1,000, where no packet after the hole may walk the frame back to it again (each did, about 500,000
/// slot visits per frame against 4,100 in order).
///
/// The late packet arrives 999 numbers behind the newest, within the assembler's 1,000-number gap: one further behind
/// would be taken for a sender restarting its numbers and dropped, and the frame never completes.
///
/// `insertPacketWithoutEscapeAnalysis` runs `insertPacket` on five-packet frames with escape analysis off, so its
/// allocation counts the objects a receive path whose call sites have seen more types than this benchmark keeps, such
/// as the feedback actions of a lossy session, rather than the ones the compiler removes here.
/// `insertTimedPacketWithoutEscapeAnalysis` is the same on a stream that negotiated `abs-capture-time` and
/// `playout-delay` and carries both on one packet in 250, as a sender stamping the capture time once a second does:
/// the packets that carry neither must cost what they cost without the extensions negotiated.
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class VideoAssemblyBenchmark {
    /// The packets of the key frame with a hole.
    private static final int EARLY_LOSS_PACKETS = 1369;

    /// The sequence offset in that key frame after which its missing second packet arrives.
    private static final int EARLY_LOSS_HOLE_OPEN = 1000;

    /// The extension id of `abs-capture-time` on the timed stream.
    private static final int ABS_CAPTURE_TIME_ID = 5;

    /// The extension id of `playout-delay` on the timed stream.
    private static final int PLAYOUT_DELAY_ID = 6;

    /// The packets from one carrying the timing extensions to the next on the timed stream.
    private static final int TIMED_INTERVAL = 250;

    /// In-order frames fed one packet per operation.
    abstract static class Frames {
        long now = 1_000_000_000L;
        final MonotonicClock clock = () -> now;
        VideoFrameAssembler video;
        final ByteBuffer buffer = ByteBuffer.allocate(1212);
        int index;
        int sequence;
        long timestamp;
        int pictureId;
        /// Whether one packet in [#TIMED_INTERVAL] carries the timing extensions.
        boolean timed;

        /// {@return the packets of each frame}
        abstract int packetsPerFrame();

        /// Creates the assembler.
        void create() {
            video = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), VideoAssemblerConfig.defaults()
                    .withClock(clock), FeedbackSink.NONE);
        }
    }

    /// The in-order frames, one packet per operation.
    @State(Scope.Thread)
    public static class InOrder extends Frames {
        @Param({"5", "200", "800"})
        public int packetsPerFrame;

        @Override
        int packetsPerFrame() {
            return packetsPerFrame;
        }

        /// Creates the assembler.
        @Setup
        public void setup() {
            create();
        }
    }

    /// The in-order frames of five packets, one packet per operation.
    @State(Scope.Thread)
    public static class FivePackets extends Frames {
        @Override
        int packetsPerFrame() {
            return 5;
        }

        /// Creates the assembler.
        @Setup
        public void setup() {
            create();
        }
    }

    /// The in-order frames of five packets of a stream that negotiated the timing extensions, one packet per
    /// operation.
    @State(Scope.Thread)
    public static class TimedFivePackets extends Frames {
        @Override
        int packetsPerFrame() {
            return 5;
        }

        /// Creates the assembler.
        @Setup
        public void setup() {
            timed = true;
            video = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), VideoAssemblerConfig.defaults()
                    .withClock(clock).withDepacketizer(DepacketizerConfig.none()
                            .withAbsCaptureTimeExtensionId(ABS_CAPTURE_TIME_ID)
                            .withPlayoutDelayExtensionId(PLAYOUT_DELAY_ID)), FeedbackSink.NONE);
        }
    }

    /// The key frames with their second packet arriving last, one frame per operation.
    @State(Scope.Thread)
    public static class EarlyLoss {
        private long now = 1_000_000_000L;
        private final MonotonicClock clock = () -> now;
        private VideoFrameAssembler video;
        private final RtpPacket[] frame = new RtpPacket[EARLY_LOSS_PACKETS];
        private final ByteBuffer[] buffers = new ByteBuffer[EARLY_LOSS_PACKETS];
        private int sequence;
        private long timestamp;
        private int pictureId;

        /// Creates the assembler.
        @Setup
        public void setup() {
            video = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), VideoAssemblerConfig.defaults()
                    .withClock(clock), FeedbackSink.NONE);
            for (var i = 0; i < EARLY_LOSS_PACKETS; i++) {
                buffers[i] = ByteBuffer.allocate(1212);
            }
        }
    }

    /// Inserts the next packet of the current frame, and after the last one polls the frame.
    @Benchmark
    public void insertPacket(InOrder state, Blackhole blackhole) throws RtpFormatException {
        insertNext(state, blackhole);
    }

    /// Inserts the next packet of a five-packet frame, and after the last one polls the frame, with escape analysis
    /// off.
    @Benchmark
    @Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
    public void insertPacketWithoutEscapeAnalysis(FivePackets state, Blackhole blackhole) throws RtpFormatException {
        insertNext(state, blackhole);
    }

    /// Inserts the next packet of a five-packet frame of a stream that negotiated the timing extensions, and after
    /// the last one polls the frame, with escape analysis off.
    @Benchmark
    @Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
    public void insertTimedPacketWithoutEscapeAnalysis(TimedFivePackets state, Blackhole blackhole)
            throws RtpFormatException {
        insertNext(state, blackhole);
    }

    /// Inserts the next packet of the current frame of `state`, and after the last one polls the frame.
    private static void insertNext(Frames state, Blackhole blackhole) throws RtpFormatException {
        if (state.index == 0) {
            state.timestamp += 3000;
            state.pictureId = state.pictureId + 1 & 0x7FFF;
        }
        var last = state.index == state.packetsPerFrame() - 1;
        var extensions = state.timed && state.sequence % TIMED_INTERVAL == 0;
        var packet = vp8Packet(state.buffer, state.sequence++, state.timestamp, state.index == 0, last,
                state.pictureId, extensions);
        state.video.insert(packet, state.now);
        if (last) {
            state.index = 0;
            state.now += 33_000_000L;
            Optional<EncodedFrame> frame;
            while ((frame = state.video.poll()).isPresent()) {
                blackhole.consume(frame.get());
            }
        } else {
            state.index++;
        }
    }

    /// Inserts a 1,369-packet key frame whose second packet arrives after the first 1,000, then polls it.
    @Benchmark
    public void insertKeyFrameEarlyLoss(EarlyLoss state, Blackhole blackhole) throws RtpFormatException {
        state.timestamp += 3000;
        state.pictureId = state.pictureId + 1 & 0x7FFF;
        for (var i = 0; i < EARLY_LOSS_PACKETS; i++) {
            state.frame[i] = vp8Packet(state.buffers[i], state.sequence++, state.timestamp, i == 0,
                    i == EARLY_LOSS_PACKETS - 1, state.pictureId, false);
        }
        for (var i = 0; i < EARLY_LOSS_PACKETS; i++) {
            if (i != 1) {
                state.video.insert(state.frame[i], state.now);
            }
            if (i == EARLY_LOSS_HOLE_OPEN) {
                state.video.insert(state.frame[1], state.now);
            }
        }
        state.now += 33_000_000L;
        Optional<EncodedFrame> frame;
        var frames = 0;
        while ((frame = state.video.poll()).isPresent()) {
            blackhole.consume(frame.get());
            frames++;
        }
        if (frames != 1) {
            throw new IllegalStateException(frames + " frames assembled from one key frame");
        }
    }

    /// Writes a 1,212-byte VP8 packet into `buffer`: an extended descriptor with a 15-bit picture id, and on the
    /// first packet a key frame payload header; with `extensions`, a one-byte header extension carrying an
    /// `abs-capture-time` and a `playout-delay` of 0 to 320 ms.
    private static RtpPacket vp8Packet(ByteBuffer buffer, int sequence, long timestamp, boolean first, boolean last,
            int pictureId, boolean extensions) throws RtpFormatException {
        buffer.clear();
        buffer.put((byte) (extensions ? 0x90 : 0x80)).put((byte) (last ? 0x80 | 96 : 96)).putShort((short) sequence)
                .putInt((int) timestamp).putInt(0x5678);
        if (extensions) {
            // 16 bytes of elements: an 8-byte abs-capture-time, a 3-byte playout-delay, three bytes of padding
            buffer.putShort((short) 0xBEDE).putShort((short) 4)
                    .put((byte) (ABS_CAPTURE_TIME_ID << 4 | 7)).putLong(0x0123456789ABCDEFL)
                    .put((byte) (PLAYOUT_DELAY_ID << 4 | 2)).put((byte) 0).put((byte) 0).put((byte) 0x20)
                    .put((byte) 0).put((byte) 0).put((byte) 0);
        }
        // VP8 descriptor: X, and S on the first packet; I with a 15-bit picture id
        buffer.put((byte) (first ? 0x90 : 0x80)).put((byte) 0x80).put((byte) (0x80 | pictureId >>> 8))
                .put((byte) pictureId);
        if (first) {
            buffer.put((byte) 0x10);
        }
        buffer.position(buffer.capacity());
        return RtpPacket.parse(buffer.flip());
    }
}
