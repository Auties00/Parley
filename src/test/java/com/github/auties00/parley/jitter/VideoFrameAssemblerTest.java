package com.github.auties00.parley.jitter;

import com.github.auties00.parley.diagnostics.JfrCapture;
import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [VideoFrameAssembler] on a manual clock: frame grouping, reordering, NACK and recovery, giving up and
/// key frame requests, per-format references (VP8 temporal layers, VP9 spatial layers, H.264 continuity, passthrough
/// independence), statistics, and the blocking API.
@DisplayName("VideoFrameAssembler")
class VideoFrameAssemblerTest {
    /// The manual time.
    private final AtomicLong now = new AtomicLong(5_000_000_000L);

    /// The clock reading `now`.
    private final MonotonicClock clock = now::get;

    /// The feedback the assembler sent.
    private final RecordingSink sink = new RecordingSink();

    /// The next sequence number to send.
    private int sequence = 65500;

    /// Records feedback.
    private static final class RecordingSink implements FeedbackSink {
        /// The NACKed sequence numbers, in request order.
        private final List<Integer> nacked = Collections.synchronizedList(new ArrayList<>());

        /// The key frame requests.
        private final AtomicLong keyFrames = new AtomicLong();

        @Override
        public void requestKeyFrame() {
            keyFrames.incrementAndGet();
        }

        @Override
        public void requestRetransmission(List<Integer> sequences) {
            nacked.addAll(sequences);
        }

        /// The first sequence numbers of the key frames reported assembled.
        private final List<Integer> keyFramesReceived = Collections.synchronizedList(new ArrayList<>());

        @Override
        public void keyFrameReceived(int firstSequence) {
            keyFramesReceived.add(firstSequence);
        }
    }

    @Test
    @DisplayName("releases a steady VP8 stream without map views, iterators, boxed keys or dependency sets")
    void steadyStreamAllocation() throws Exception {
        var assembler = assembler(Codec.vp8());
        var buffers = new ByteBuffer[5];
        for (var index = 0; index < buffers.length; index++) {
            buffers[index] = ByteBuffer.allocate(1500);
        }
        var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        var frames = 4_000;
        var measured = 0L;
        var released = 0;
        var seq = 0;
        var timestamp = 0L;
        for (var frame = 0; frame < frames; frame++) {
            var id = frame & 0x7FFF;
            timestamp += 3000;
            var before = threads.getCurrentThreadAllocatedBytes();
            for (var index = 0; index < 5; index++) {
                var buffer = buffers[index].clear();
                buffer.put((byte) 0x80).put((byte) (index == 4 ? 0x80 | 96 : 96)).putShort((short) seq++)
                        .putInt((int) timestamp).putInt(0x5678);
                buffer.put((byte) (index == 0 ? 0x90 : 0x80)).put((byte) 0x80).put((byte) (0x80 | id >>> 8))
                        .put((byte) id);
                if (index == 0) {
                    buffer.put((byte) (id == 0 ? 0x10 : 0x11));
                }
                // 32-byte packets, so the copies of the payload do not hide the bookkeeping
                buffer.position(32);
                assembler.insert(RtpPacket.parse(buffer.flip()), now.get());
            }
            now.addAndGet(33_000_000L);
            while (assembler.poll().isPresent()) {
                released++;
            }
            if (frame >= frames / 2) {
                measured += threads.getCurrentThreadAllocatedBytes() - before;
            }
        }
        assertEquals(frames, released);
        var perFrame = measured / (frames / 2);
        // About 4,900 bytes go to the packet copies, their parsed views, the frame and its metadata; the map views,
        // iterators, boxed keys and dependency set of every release made about 7,000
        assertTrue(perFrame < 6_000, "a frame allocated " + perFrame + " bytes");
    }

    @Test
    @DisplayName("releases a long VP8 L1T3 stream allocating no more per frame than a stream without layers")
    void layeredStreamAllocation() throws Exception {
        var plain = layeredAllocation(false);
        var layered = layeredAllocation(true);
        // The boxed group maps, the scan of the 512 base layer groups and the reference streams made about 1,500
        // bytes more per frame once the stream passed 512 groups
        assertTrue(layered - plain < 300, "a layered frame allocated " + layered + " bytes, a plain one " + plain);
    }

    /// {@return the bytes the assembler allocates per single-packet VP8 frame in the second half of 8,000 frames,
    /// 2,000 `TL0PICIDX` groups of the L1T3 pattern when `layered`}
    private long layeredAllocation(boolean layered) throws Exception {
        var assembler = assembler(Codec.vp8());
        var buffer = ByteBuffer.allocate(1500);
        var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        var pattern = new int[]{0, 2, 1, 2};
        var frames = 8_000;
        var measured = 0L;
        var released = 0;
        var seq = 0;
        var tl0 = 0;
        var timestamp = 0L;
        for (var frame = 0; frame < frames; frame++) {
            var id = frame & 0x7FFF;
            var temporal = pattern[frame % pattern.length];
            if (temporal == 0 && frame > 0) {
                tl0++;
            }
            timestamp += 3000;
            var before = threads.getCurrentThreadAllocatedBytes();
            buffer.clear();
            buffer.put((byte) 0x80).put((byte) (0x80 | 96)).putShort((short) seq++).putInt((int) timestamp)
                    .putInt(0x5678);
            // X and S; I, plus L and T for the layered stream; TID and Y after TL0PICIDX
            buffer.put((byte) 0x90).put((byte) (layered ? 0xE0 : 0x80)).put((byte) (0x80 | id >>> 8)).put((byte) id);
            if (layered) {
                buffer.put((byte) tl0).put((byte) (temporal << 6 | (temporal == 2 ? 0x20 : 0)));
            }
            buffer.put((byte) (frame == 0 ? 0x10 : 0x11));
            buffer.position(32);
            assembler.insert(RtpPacket.parse(buffer.flip()), now.get());
            now.addAndGet(33_000_000L);
            while (assembler.poll().isPresent()) {
                released++;
            }
            if (frame >= frames / 2) {
                measured += threads.getCurrentThreadAllocatedBytes() - before;
            }
        }
        assertEquals(frames, released);
        return measured / (frames / 2);
    }

    @Test
    @DisplayName("keeps the largest values of a bounded set, in or out of order")
    void boundedLongSet() {
        var set = new BoundedLongSet(4);
        var model = new java.util.TreeSet<Long>();
        var random = FuzzInputs.random(7);
        for (var step = 0; step < FuzzInputs.iterations(20_000); step++) {
            var value = step + random.nextInt(9) - 4L;
            if (random.nextInt(5) == 0) {
                set.remove(value);
                model.remove(value);
            } else {
                set.add(value);
                model.add(value);
                while (model.size() > 4) {
                    model.pollFirst();
                }
            }
            assertEquals(model.size(), set.size());
            for (var probe = value - 8; probe <= value + 8; probe++) {
                assertEquals(model.contains(probe), set.contains(probe), "step " + step + " value " + probe);
            }
        }
        set.clear();
        assertEquals(0, set.size());
    }

    /// {@return an assembler for a codec on the manual clock}
    private VideoFrameAssembler assembler(Codec codec) {
        return VideoFrameAssembler.create(PayloadFormat.of(codec), VideoAssemblerConfig.defaults().withClock(clock),
                sink);
    }

    /// {@return the packets of a frame, numbered from the running sequence number}
    private List<RtpPacket> send(Packetizer packetizer, EncodedFrame frame) {
        var payloads = packetizer.packetize(frame);
        var packets = TestPackets.packets(payloads, 96, sequence & 0xFFFF, frame.rtpTimestamp());
        sequence += payloads.size();
        return packets;
    }

    /// {@return a VP8 frame of a picture id, key frame or delta, of `length` bytes}
    private static EncodedFrame vp8(int pictureId, boolean key, int length, Vp8FrameMetadata metadata) {
        var data = new byte[length];
        data[0] = (byte) (key ? 0x10 : 0x11);
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), pictureId * 3000L, key)
                .withMetadata(metadata.withPictureId(pictureId));
    }

    /// {@return the frames released now}
    private static List<EncodedFrame> drain(VideoFrameAssembler assembler) {
        var result = new ArrayList<EncodedFrame>();
        Optional<EncodedFrame> frame;
        while ((frame = assembler.poll()).isPresent()) {
            result.add(frame.get());
        }
        return result;
    }

    /// Advances the manual clock.
    private void advance(long millis) {
        now.addAndGet(TimeUnit.MILLISECONDS.toNanos(millis));
    }

    @Test
    @DisplayName("sums the target and minimum delays of released frames, the target hold counting in the delay")
    void targetAndMinimumDelay() {
        var assembler = assembler(Codec.vp8());
        assembler.setJitterBufferTarget(Duration.ofMillis(100));
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(200));
        var packets = send(packetizer, vp8(100, true, 700, Vp8FrameMetadata.none()));
        assembler.insert(packets.getFirst(), now.get());
        advance(20);
        for (var packet : packets.subList(1, packets.size())) {
            assembler.insert(packet, now.get());
        }
        assertTrue(drain(assembler).isEmpty(), "the target holds the frame");
        advance(80);
        assertEquals(1, drain(assembler).size());
        var statistics = assembler.statistics();
        assertEquals(1, statistics.jitterBufferEmittedCount());
        assertEquals(Duration.ofMillis(20), statistics.jitterBufferMinimumDelay(), "the time it took to complete");
        assertEquals(Duration.ofMillis(100), statistics.jitterBufferTargetDelay(), "the target it was held to");
        assertEquals(Duration.ofMillis(100), statistics.jitterBufferDelay(), "the time until it was handed out");
    }

    @Test
    @DisplayName("releases in-order VP8 frames with picture id references")
    void inOrder() {
        var assembler = assembler(Codec.vp8());
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(200));
        var released = new ArrayList<EncodedFrame>();
        for (var i = 0; i < 10; i++) {
            for (var packet : send(packetizer, vp8(100 + i, i == 0, 700, Vp8FrameMetadata.none()))) {
                assembler.insert(packet, now.get());
            }
            advance(33);
            released.addAll(drain(assembler));
        }
        assertEquals(10, released.size());
        for (var i = 0; i < 10; i++) {
            var metadata = released.get(i).metadata();
            if (i == 0) {
                assertTrue(released.get(i).keyFrame());
                assertTrue(metadata.dependencies().isEmpty());
            } else {
                var id = metadata.frameId().orElseThrow();
                assertEquals(List.of(id - 1), metadata.dependencies());
            }
        }
        var statistics = assembler.statistics();
        assertEquals(10, statistics.framesReceived());
        assertEquals(10, statistics.jitterBufferEmittedCount());
        assertEquals(1, statistics.keyFramesReleased());
        assertEquals(0, statistics.nackCount());
        assertEquals(0, sink.keyFrames.get());
    }

    @Test
    @DisplayName("reports each key frame it releases with the sequence number of its first packet, and no delta frame")
    void keyFrameReported() {
        var assembler = assembler(Codec.vp8());
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(200));
        var firsts = new ArrayList<Integer>();
        for (var i = 0; i < 6; i++) {
            var packets = send(packetizer, vp8(100 + i, i % 3 == 0, 700, Vp8FrameMetadata.none()));
            if (i % 3 == 0) {
                firsts.add(packets.getFirst().sequence());
            }
            for (var packet : packets) {
                assembler.insert(packet, now.get());
            }
            advance(33);
            assertEquals(1, drain(assembler).size());
        }
        assertEquals(firsts, sink.keyFramesReceived);
    }

    @Test
    @DisplayName("finds the start of an in-order frame in constant time per packet, however many packets it has")
    void largeFrameStartSearch() {
        var vp8 = assembler(Codec.vp8());
        var vp8Packetizer = PayloadFormat.of(Codec.vp8())
                .packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var vp8Packets = send(vp8Packetizer, vp8(100, true, 80_000, Vp8FrameMetadata.none()));
        vp8Packets.forEach(packet -> vp8.insert(packet, now.get()));
        var vp8Frames = drain(vp8);
        assertEquals(1, vp8Frames.size());
        assertEquals(80_000, vp8Frames.getFirst().data().remaining());
        assertTrue(vp8Packets.size() >= 800, vp8Packets.size() + " packets");
        // Walking back to the start from every packet visited about n^2 / 2 slots (over 320,000 here)
        assertTrue(vp8.startSearchSteps() <= 3L * vp8Packets.size(), vp8.startSearchSteps() + " steps for "
                + vp8Packets.size() + " packets");

        var h264 = assembler(Codec.h264());
        var h264Packetizer = PayloadFormat.of(Codec.h264())
                .packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var sps = new byte[]{0x67, 0x42, (byte) 0xE0, 0x1F, (byte) 0x8C, 0x68, 0x04};
        var pps = new byte[]{0x68, (byte) 0xCE, 0x3C, (byte) 0x80};
        var h264Packets = send(h264Packetizer, h264(new byte[][]{sps, pps, nal(0x65, 80_000)}, 0));
        h264Packets.forEach(packet -> h264.insert(packet, now.get()));
        assertEquals(1, drain(h264).size());
        assertTrue(h264.startSearchSteps() <= 3L * h264Packets.size(), h264.startSearchSteps() + " steps for "
                + h264Packets.size() + " packets");

        // A packet missing near the start: every later packet walked back to the hole, about n^2 / 2 slots again
        for (var withheld : new int[]{0, 1, vp8Packets.size() / 2}) {
            assertWithheldStartSearch(Codec.vp8(), vp8Packets, withheld, 80_000);
        }
        // H.264 marks no frame start: the frame from the second packet, without its parameter sets, is no key frame,
        // so it waits for the packets before it
        for (var withheld : new int[]{0, 1, h264Packets.size() / 2}) {
            assertWithheldStartSearch(Codec.h264(), h264Packets, withheld, -1);
        }
    }

    /// Inserts a frame's packets with one of them withheld until last, checking the frame is assembled whole and the
    /// start searches stay linear.
    private void assertWithheldStartSearch(Codec codec, List<RtpPacket> packets, int withheld, int size) {
        var assembler = assembler(codec);
        for (var i = 0; i < packets.size(); i++) {
            if (i != withheld) {
                assembler.insert(packets.get(i), now.get());
            }
        }
        assertTrue(drain(assembler).isEmpty(), "packet " + withheld + " is still missing");
        assembler.insert(packets.get(withheld), now.get());
        var frames = drain(assembler);
        assertEquals(1, frames.size(), "frames with packet " + withheld + " inserted last");
        if (size >= 0) {
            assertEquals(size, frames.getFirst().data().remaining());
        }
        assertTrue(assembler.startSearchSteps() <= 3L * packets.size(), assembler.startSearchSteps()
                + " steps for " + packets.size() + " packets with packet " + withheld + " inserted last");
    }

    @Test
    @DisplayName("assembles a frame whole when its first packets arrive after the rest")
    void lateFrameStart() {
        var assembler = assembler(Codec.h264());
        var packetizer = PayloadFormat.of(Codec.h264()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var sps = new byte[]{0x67, 0x42, (byte) 0xE0, 0x1F, (byte) 0x8C, 0x68, 0x04};
        var pps = new byte[]{0x68, (byte) 0xCE, 0x3C, (byte) 0x80};
        send(packetizer, h264(new byte[][]{sps, pps, nal(0x65, 300)}, 0))
                .forEach(packet -> assembler.insert(packet, now.get()));
        assertEquals(1, drain(assembler).size());
        var packets = send(packetizer, h264(new byte[][]{nal(0x41, 2_000)}, 3000));
        for (var packet : packets.subList(3, packets.size() - 1)) {
            assembler.insert(packet, now.get());
        }
        assembler.insert(packets.get(2), now.get());
        assembler.insert(packets.get(1), now.get());
        assembler.insert(packets.getLast(), now.get());
        assertTrue(drain(assembler).isEmpty(), "the first packet is still missing");
        assembler.insert(packets.getFirst(), now.get());
        var released = drain(assembler);
        assertEquals(1, released.size());
        assertEquals(4 + 2_000, released.getFirst().data().remaining());
    }

    @Test
    @DisplayName("wakes a waiting consumer once per frame that becomes first in line, not once per packet")
    void wakesPerFrame() {
        var assembler = assembler(Codec.vp8());
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(200));
        var packets = 0;
        for (var i = 0; i < 10; i++) {
            for (var packet : send(packetizer, vp8(100 + i, i == 0, 1_500, Vp8FrameMetadata.none()))) {
                assembler.insert(packet, now.get());
                packets++;
            }
            advance(33);
            assertEquals(1, drain(assembler).size());
        }
        assertTrue(packets >= 70, packets + " packets");
        assertEquals(10, assembler.readySignals(), "one signal per frame for " + packets + " packets");
    }

    @Test
    @DisplayName("reorders packets across frames and drops duplicates")
    void reorders() {
        var assembler = assembler(Codec.vp8());
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var packets = new ArrayList<RtpPacket>();
        for (var i = 0; i < 4; i++) {
            packets.addAll(send(packetizer, vp8(i, i == 0, 250, Vp8FrameMetadata.none())));
        }
        // seed: one arrival order of a fixture, AssemblerFuzzTest drives random ones under the campaign
        Collections.shuffle(packets, new Random(4585));
        assembler.insert(packets.getFirst(), now.get());
        for (var packet : packets) {
            assembler.insert(packet, now.get());
        }
        var released = drain(assembler);
        assertEquals(4, released.size());
        for (var i = 1; i < released.size(); i++) {
            assertTrue(released.get(i).metadata().frameId().orElseThrow()
                    > released.get(i - 1).metadata().frameId().orElseThrow());
        }
        assertEquals(1, assembler.statistics().packetsDiscarded());
    }

    @ParameterizedTest(name = "type {0}")
    @CsvSource({"0", "30", "31"})
    @DisplayName("completes an H.264 frame holding a packet of an ignored NAL unit type without asking for it again")
    void ignoredH264Packet(int type) {
        var assembler = assembler(Codec.h264());
        var sps = new byte[]{0x67, 0x42, (byte) 0xE0, 0x1F, (byte) 0x8C, 0x68, 0x04};
        var pps = new byte[]{0x68, (byte) 0xCE, 0x3C, (byte) 0x80};
        send(PayloadFormat.of(Codec.h264()).packetizer(), h264(new byte[][]{sps, pps, nal(0x65, 200)}, 0))
                .forEach(packet -> assembler.insert(packet, now.get()));
        assertEquals(1, drain(assembler).size());
        var first = sequence;
        sequence += 3;
        assembler.insert(TestPackets.packet(96, false, first & 0xFFFF, 3000, TestPackets.bytes(0x41, 0x80, 1)),
                now.get());
        assembler.insert(TestPackets.packet(96, false, (first + 1) & 0xFFFF, 3000, TestPackets.bytes(type, 9, 9)),
                now.get());
        assembler.insert(TestPackets.packet(96, true, (first + 2) & 0xFFFF, 3000, TestPackets.bytes(0x41, 0x40, 2)),
                now.get());
        var released = drain(assembler);
        assertEquals(1, released.size());
        assertEquals(List.of(1, 1), ((H264FrameMetadata) released.getFirst().metadata()).nalUnitTypes());
        advance(500);
        drain(assembler);
        assertTrue(sink.nacked.isEmpty(), "NACKed " + sink.nacked);
        assertEquals(0, assembler.statistics().packetsDiscarded());
        assertEquals(0, sink.keyFrames.get());
    }

    @Test
    @DisplayName("asks for a lost packet, retries every round trip, and releases once it arrives")
    void recovers() {
        var assembler = assembler(Codec.vp8());
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var key = send(packetizer, vp8(0, true, 250, Vp8FrameMetadata.none()));
        var second = send(packetizer, vp8(1, false, 250, Vp8FrameMetadata.none()));
        var third = send(packetizer, vp8(2, false, 250, Vp8FrameMetadata.none()));
        key.forEach(packet -> assembler.insert(packet, now.get()));
        assertEquals(1, drain(assembler).size());
        var lost = second.get(1);
        for (var packet : second) {
            if (packet != lost) {
                assembler.insert(packet, now.get());
            }
        }
        third.forEach(packet -> assembler.insert(packet, now.get()));
        assertEquals(List.of(lost.sequence()), sink.nacked);
        assertTrue(drain(assembler).isEmpty());
        advance(100);
        assertTrue(drain(assembler).isEmpty());
        assertEquals(List.of(lost.sequence(), lost.sequence()), sink.nacked);
        assembler.insert(lost, now.get());
        var released = drain(assembler);
        assertEquals(2, released.size());
        var statistics = assembler.statistics();
        assertEquals(1, statistics.packetsRecovered());
        assertEquals(2, statistics.nackCount());
        assertEquals(0, sink.keyFrames.get());
    }

    @Test
    @DisplayName("gives up after the wait budget, asks for a key frame, and resumes at it")
    void keyFrameRequest() throws Exception {
        var jfr = JfrCapture.of("parley.VideoAssembly");
        // the event of this assembler alone: another assembler of the JVM may report key frame requests too
        var connection = "key-frame-request-" + java.util.UUID.randomUUID();
        var assembler = com.github.auties00.parley.diagnostics.LogContext.EMPTY.withConnection(connection)
                .call(() -> assembler(Codec.vp8()));
        assembler.updateRtt(Duration.ofMillis(50));
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        send(packetizer, vp8(0, true, 250, Vp8FrameMetadata.none())).forEach(packet -> assembler.insert(packet, now.get()));
        drain(assembler);
        var lostFrame = send(packetizer, vp8(1, false, 250, Vp8FrameMetadata.none()));
        lostFrame.stream().skip(1).forEach(packet -> assembler.insert(packet, now.get()));
        send(packetizer, vp8(2, false, 250, Vp8FrameMetadata.none())).forEach(packet -> assembler.insert(packet, now.get()));
        advance(149);
        assertTrue(drain(assembler).isEmpty());
        assertEquals(0, sink.keyFrames.get());
        advance(2);
        drain(assembler);
        advance(160);
        assertTrue(drain(assembler).isEmpty());
        assertEquals(1, sink.keyFrames.get());
        send(packetizer, vp8(3, true, 250, Vp8FrameMetadata.none())).forEach(packet -> assembler.insert(packet, now.get()));
        var released = drain(assembler);
        assertEquals(1, released.size());
        assertTrue(released.getFirst().keyFrame());
        var statistics = assembler.statistics();
        assertEquals(1, statistics.packetsLost());
        assertTrue(statistics.framesDropped() >= 1);
        assertEquals(1, statistics.keyFrameRequests());
        try (jfr) {
            var event = jfr.await("parley.VideoAssembly", recorded -> connection.equals(recorded.getString("connection"))
                    && recorded.getLong("keyFrameRequests") > 0);
            assertEquals(1, event.getLong("keyFrameRequests"));
        }
    }

    @Test
    @DisplayName("lets a lost upper temporal layer frame go without blocking the base layer")
    void temporalLayers() {
        var assembler = assembler(Codec.vp8());
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var layers = new int[]{0, 2, 1, 2, 0, 2};
        var tl0 = new int[]{5, 5, 5, 5, 6, 6};
        var frames = new ArrayList<List<RtpPacket>>();
        for (var i = 0; i < layers.length; i++) {
            var metadata = Vp8FrameMetadata.ofTemporalLayer(layers[i], layers[i] == 2)
                    .withPictureId(10 + i, tl0[i]);
            var data = new byte[150];
            data[0] = (byte) (i == 0 ? 0x10 : 0x11);
            frames.add(send(packetizer, EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), i * 3000L, i == 0)
                    .withMetadata(metadata)));
        }
        for (var i = 0; i < frames.size(); i++) {
            for (var packet : frames.get(i)) {
                if (i != 1) {
                    assembler.insert(packet, now.get());
                }
            }
        }
        assertEquals(1, drain(assembler).size());
        advance(400);
        // The TL1 frame has no layer sync bit, so the lost picture before it may be its reference: it is dropped,
        // while the TL2 layer sync frames depend only on the base layer frame of their group and are released
        var released = drain(assembler);
        assertEquals(3, released.size());
        var ids = released.stream().map(frame -> frame.metadata().frameId().orElseThrow()).toList();
        var base = ids.getFirst() - 3;
        assertEquals(List.of(base), released.getFirst().metadata().dependencies());
        assertEquals(List.of(base), released.get(1).metadata().dependencies());
        assertEquals(List.of(ids.get(1)), released.get(2).metadata().dependencies());
    }

    @Test
    @DisplayName("resolves VP9 inter-layer references within a picture")
    void spatialLayers() {
        var assembler = assembler(Codec.vp9());
        var packetizer = PayloadFormat.of(Codec.vp9()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var released = new ArrayList<EncodedFrame>();
        for (var picture = 0; picture < 3; picture++) {
            for (var spatial = 0; spatial < 2; spatial++) {
                var metadata = new Vp9FrameMetadata(OptionalInt.of(picture), 15, OptionalInt.empty(),
                        OptionalInt.of(spatial), OptionalInt.of(0), false, spatial == 1, picture > 0, false, true,
                        picture > 0 ? List.of(1) : List.of(), Optional.empty(), spatial == 1, Optional.empty(),
                        OptionalLong.empty(), List.of());
                var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[120]), picture * 3000L, picture == 0 && spatial == 0)
                        .withMetadata(metadata);
                send(packetizer, frame).forEach(packet -> assembler.insert(packet, now.get()));
            }
            released.addAll(drain(assembler));
        }
        assertEquals(6, released.size());
        var baseId = released.getFirst().metadata().frameId().orElseThrow();
        assertEquals(List.of(baseId), released.get(1).metadata().dependencies());
        assertEquals(List.of(baseId), released.get(2).metadata().dependencies());
        assertEquals(List.of(baseId + 8 + 0, baseId + 1).stream().sorted().toList(),
                released.get(3).metadata().dependencies().stream().sorted().toList());
    }

    @Test
    @DisplayName("decodes H.264 strictly in sequence and asks for a key frame after a lost frame")
    void continuity() {
        var assembler = assembler(Codec.h264());
        var packetizer = PayloadFormat.of(Codec.h264()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var sps = new byte[]{0x67, 0x42, (byte) 0xE0, 0x1F, (byte) 0x8C, 0x68, 0x04};
        var pps = new byte[]{0x68, (byte) 0xCE, 0x3C, (byte) 0x80};
        var idr = h264(new byte[][]{sps, pps, nal(0x65, 300)}, 0);
        send(packetizer, idr).forEach(packet -> assembler.insert(packet, now.get()));
        var first = drain(assembler);
        assertEquals(1, first.size());
        assertTrue(first.getFirst().keyFrame());
        var lostFrame = send(packetizer, h264(new byte[][]{nal(0x41, 250)}, 3000));
        var after = send(packetizer, h264(new byte[][]{nal(0x41, 250)}, 6000));
        lostFrame.forEach(packet -> {
            if (packet != lostFrame.get(1)) {
                assembler.insert(packet, now.get());
            }
        });
        after.forEach(packet -> assembler.insert(packet, now.get()));
        assertTrue(drain(assembler).isEmpty());
        advance(301);
        drain(assembler);
        advance(301);
        assertTrue(drain(assembler).isEmpty());
        assertEquals(1, sink.keyFrames.get());
        var resumed = send(packetizer, h264(new byte[][]{nal(0x65, 120)}, 9000));
        resumed.forEach(packet -> assembler.insert(packet, now.get()));
        var released = drain(assembler);
        assertEquals(1, released.size());
        assertTrue(released.getFirst().keyFrame());
    }

    @ParameterizedTest(name = "{0}, reported {1}")
    @CsvSource({"H264, before", "H264, after", "VP8, before", "VP8, after"})
    @DisplayName("releases frames separated by numbers reported as carrying no media, each referencing the frame before, without loss or key frame request")
    void emptyBetweenFrames(String name, String order) {
        var assembler = assembler(name.equals("H264") ? Codec.h264() : Codec.vp8());
        var released = new ArrayList<EncodedFrame>();
        for (var index = 0; index <= 20; index++) {
            if (index > 0) {
                // The FEC or padding packet the sender put after the previous frame, which never reaches the assembler
                var empty = sequence++ & 0xFFFF;
                var packets = packets(name, false, 3000L * index);
                if (order.equals("before")) {
                    assembler.insertEmpty(empty);
                }
                packets.forEach(packet -> assembler.insert(packet, now.get()));
                if (order.equals("after")) {
                    assembler.insertEmpty(empty);
                }
            } else {
                packets(name, true, 0).forEach(packet -> assembler.insert(packet, now.get()));
            }
            advance(33);
            released.addAll(drain(assembler));
        }
        assertEquals(21, released.size());
        for (var index = 1; index < released.size(); index++) {
            assertEquals(List.of(released.get(index - 1).metadata().frameId().getAsLong()),
                    released.get(index).metadata().dependencies(), "frame " + index);
        }
        var statistics = assembler.statistics();
        assertEquals(0, statistics.packetsLost());
        assertEquals(0, statistics.framesDropped());
        assertEquals(0, sink.keyFrames.get());
    }

    /// {@return the packets of an H.264 or VP8 frame that carries no picture id, a key frame or a delta frame,
    /// numbered from the running sequence number}
    ///
    /// The VP8 packetizer always writes a picture id, so the VP8 frame is one packet built by hand: a descriptor with
    /// only the start bit, then a payload whose first byte says key or delta frame.
    private List<RtpPacket> packets(String codec, boolean key, long timestamp) {
        if (codec.equals("H264")) {
            var packetizer = PayloadFormat.of(Codec.h264())
                    .packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
            return send(packetizer, key
                    ? h264(new byte[][]{new byte[]{0x67, 0x42, (byte) 0xE0, 0x1F, (byte) 0x8C, 0x68, 0x04},
                    new byte[]{0x68, (byte) 0xCE, 0x3C, (byte) 0x80}, nal(0x65, 300)}, timestamp)
                    : h264(new byte[][]{nal(0x41, 250)}, timestamp));
        }
        var payload = new byte[250];
        payload[0] = 0x10;
        payload[1] = (byte) (key ? 0x10 : 0x11);
        return List.of(TestPackets.packet(96, true, sequence++ & 0xFFFF, timestamp, ByteBuffer.wrap(payload)));
    }

    @Test
    @DisplayName("completes the H.264 frame after a number given up as lost, then drops it as undecodable and asks for a key frame")
    void frameAfterGivenUp() {
        var assembler = assembler(Codec.h264());
        packets("H264", true, 0).forEach(packet -> assembler.insert(packet, now.get()));
        assertEquals(1, drain(assembler).size());
        sequence++;
        packets("H264", false, 3000).forEach(packet -> assembler.insert(packet, now.get()));
        assertTrue(drain(assembler).isEmpty());
        advance(301);
        drain(assembler);
        advance(301);
        assertTrue(drain(assembler).isEmpty());
        var statistics = assembler.statistics();
        assertEquals(1, statistics.packetsLost());
        assertEquals(1, statistics.framesReceived() - 1, "the frame after the gap was assembled");
        assertEquals(1, statistics.framesDropped());
        assertEquals(1, sink.keyFrames.get());
        sequence++;
        packets("H264", true, 9000).forEach(packet -> assembler.insert(packet, now.get()));
        advance(301);
        var resumed = drain(assembler);
        assertEquals(1, resumed.size());
        assertTrue(resumed.getFirst().keyFrame());
    }

    @Test
    @DisplayName("restarts on two packets in sequence far behind the newest, as a sender that restarted its numbers lower, and asks for a key frame")
    void backwardRestart() {
        var assembler = assembler(Codec.vp8());
        sequence = 20_000;
        var released = 0;
        for (var index = 0; index < 100; index++) {
            packets("VP8", index % 30 == 0, 3000L * index)
                    .forEach(packet -> assembler.insert(packet, now.get()));
            advance(33);
            released += drain(assembler).size();
        }
        assertEquals(100, released);
        var straggler = sequence;
        sequence = 5_000;
        packets("VP8", false, 3000L * 100).forEach(packet -> assembler.insert(packet, now.get()));
        sequence = straggler;
        packets("VP8", false, 3000L * 101).forEach(packet -> assembler.insert(packet, now.get()));
        advance(33);
        assertEquals(1, drain(assembler).size(), "a single straggler far behind is dropped, not a restart");
        assertEquals(0, sink.keyFrames.get());
        sequence = 100;
        released = 0;
        for (var index = 102; index < 202; index++) {
            packets("VP8", index % 30 == 0, 3000L * index)
                    .forEach(packet -> assembler.insert(packet, now.get()));
            advance(33);
            released += drain(assembler).size();
        }
        assertTrue(sink.keyFrames.get() >= 1, "no key frame request after the restart");
        // The frames from the first key frame after the restart on are released
        assertTrue(released >= 100 - 30 - 2, released + " frames after the restart");
        assertTrue(assembler.statistics().framesReceived() > 150);
    }

    @Test
    @DisplayName("asks for a key frame on request, holds back a second within the interval, and wakes a blocked next() to send it once the interval passes")
    void requestKeyFrame() throws Exception {
        var assembler = assembler(Codec.vp8());
        assembler.requestKeyFrame();
        assertEquals(1, sink.keyFrames.get());
        assembler.requestKeyFrame();
        assertEquals(1, sink.keyFrames.get(), "a second request within the interval is coalesced");
        advance(VideoAssemblerConfig.defaults().keyFrameRequestInterval().toMillis());
        var consumer = Thread.ofVirtual().start(() -> {
            try {
                assembler.next();
            } catch (NoSuchElementException | InterruptedException ignored) {
                // Closed at the end of the test
            }
        });
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (sink.keyFrames.get() < 2) {
            assertTrue(System.nanoTime() < deadline, "the held-back request was never sent");
            Thread.sleep(5);
        }
        assertEquals(2, sink.keyFrames.get(), "the coalesced requests are sent once");
        assembler.requestKeyFrame();
        assertEquals(2, sink.keyFrames.get());
        var wakeups = assembler.wakeups();
        advance(VideoAssemblerConfig.defaults().keyFrameRequestInterval().toMillis());
        while (sink.keyFrames.get() < 3) {
            assertTrue(System.nanoTime() < deadline, "the blocked consumer never sent the held-back request");
            Thread.sleep(5);
        }
        assertTrue(assembler.wakeups() > wakeups, "the request did not wake the blocked consumer");
        assembler.close();
        consumer.join(Duration.ofSeconds(5));
        assertFalse(consumer.isAlive());
    }

    @Test
    @DisplayName("releases passthrough frames independently despite loss")
    void independent() {
        var codec = Codec.of("video/x-custom", 90000);
        var assembler = assembler(codec);
        var packetizer = PayloadFormat.of(codec).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var first = send(packetizer, EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[150]), 0, false));
        var second = send(packetizer, EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[150]), 3000, false));
        var third = send(packetizer, EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(new byte[150]), 6000, false));
        first.forEach(packet -> assembler.insert(packet, now.get()));
        assembler.insert(second.getLast(), now.get());
        third.forEach(packet -> assembler.insert(packet, now.get()));
        advance(400);
        var released = drain(assembler);
        assertEquals(1, released.size());
        assertEquals(6000, released.getLast().rtpTimestamp());
        assertEquals(0, sink.keyFrames.get());
    }

    @Test
    @DisplayName("counts a freeze when releases stall")
    void freezes() {
        var assembler = assembler(Codec.vp8());
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(1100));
        for (var i = 0; i < 12; i++) {
            send(packetizer, vp8(i, i == 0, 100, Vp8FrameMetadata.none())).forEach(packet -> assembler.insert(packet,
                    now.get()));
            drain(assembler);
            advance(i == 9 ? 600 : 33);
        }
        var statistics = assembler.statistics();
        assertEquals(1, statistics.freezeCount());
        assertTrue(statistics.totalFreezesDuration().toMillis() >= 600);
    }

    @Test
    @DisplayName("measures multi-packet assembly time, inter-frame delays and their squares, and pauses")
    void timingStatistics() {
        var assembler = assembler(Codec.vp8());
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var gaps = new long[]{0, 40, 40, 6000, 40};
        var handOuts = new ArrayList<Long>();
        var multiPacket = 0;
        var assemblyMillis = 0L;
        for (var i = 0; i < gaps.length; i++) {
            advance(gaps[i]);
            var packets = send(packetizer, vp8(i, i == 0, i % 2 == 0 ? 250 : 50, Vp8FrameMetadata.none()));
            for (var index = 0; index < packets.size(); index++) {
                if (index > 0) {
                    advance(2);
                }
                assembler.insert(packets.get(index), now.get());
            }
            if (packets.size() > 1) {
                multiPacket++;
                assemblyMillis += 2L * (packets.size() - 1);
            }
            handOuts.add(now.get());
            assertEquals(1, drain(assembler).size(), "frame " + i);
        }
        var statistics = assembler.statistics();
        assertEquals(3, multiPacket);
        assertEquals(multiPacket, statistics.framesAssembledFromMultiplePackets());
        assertEquals(Duration.ofMillis(assemblyMillis), statistics.totalAssemblyTime());
        var total = 0L;
        var squared = 0.0;
        var pauses = 0L;
        for (var index = 1; index < handOuts.size(); index++) {
            var gap = handOuts.get(index) - handOuts.get(index - 1);
            total += gap;
            squared += (gap / 1e9) * (gap / 1e9);
            if (gap >= TimeUnit.SECONDS.toNanos(5)) {
                pauses += gap;
            }
        }
        assertEquals(Duration.ofNanos(total), statistics.totalInterFrameDelay());
        assertEquals(squared, statistics.totalSquaredInterFrameDelay(), 1e-9);
        assertEquals(1, statistics.pauseCount());
        assertEquals(Duration.ofNanos(pauses), statistics.totalPausesDuration());
        assertEquals(0, statistics.freezeCount(), "a pause is not a freeze");
    }

    @Test
    @DisplayName("requests a key frame when the packet limit overflows, and validates its inputs")
    void limits() throws InterruptedException {
        var config = new VideoAssemblerConfig(clock, false, Duration.ofMillis(100), Duration.ZERO,
                Duration.ofMillis(500), Duration.ofMillis(500), 10, 8, com.github.auties00.parley.payload
                .DepacketizerConfig.none(), Duration.ofSeconds(4));
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), config, sink);
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(64));
        send(packetizer, vp8(0, false, 1000, Vp8FrameMetadata.none())).forEach(packet -> assembler.insert(packet,
                now.get()));
        assertEquals(1, sink.keyFrames.get());
        assertTrue(sink.nacked.isEmpty());
        assertTrue(assembler.next(Duration.ofMillis(10)).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> assembler.updateRtt(Duration.ZERO));
        // past the nanosecond range this threw ArithmeticException
        assertThrows(IllegalArgumentException.class, () -> assembler.updateRtt(Duration.ofSeconds(Long.MAX_VALUE)));
        assertThrows(IllegalArgumentException.class, () -> VideoFrameAssembler.create(PayloadFormat.of(Codec.opus()),
                VideoAssemblerConfig.defaults(), FeedbackSink.NONE));
        assembler.close();
        assertThrows(NoSuchElementException.class, assembler::next);
        assertThrows(NoSuchElementException.class, () -> assembler.next(Duration.ZERO));
        assertThrows(NoSuchElementException.class, assembler::poll);
        assertFalse(assembler.statistics().packetsReceived() == 0);
    }

    @Test
    @DisplayName("ends a next blocked in another thread with NoSuchElementException when the assembler closes")
    void closeEndsBlockedNext() throws InterruptedException {
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), VideoAssemblerConfig.defaults(),
                FeedbackSink.NONE);
        var failure = new java.util.concurrent.atomic.AtomicReference<Throwable>();
        var consumer = Thread.ofVirtual().start(() -> {
            try {
                assembler.next();
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        Thread.sleep(20);
        assembler.close();
        consumer.join(Duration.ofSeconds(5));
        assertTrue(failure.get() instanceof NoSuchElementException, "failure " + failure.get());
    }

    @Test
    @DisplayName("hands a frame to a thread blocked in next")
    void blocking() throws Exception {
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), VideoAssemblerConfig.defaults(),
                FeedbackSink.NONE);
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer();
        var result = new java.util.concurrent.atomic.AtomicReference<EncodedFrame>();
        var consumer = Thread.ofVirtual().start(() -> {
            try {
                result.set(assembler.next());
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        });
        Thread.sleep(20);
        send(packetizer, vp8(1, true, 50, Vp8FrameMetadata.none())).forEach(packet -> assembler.insert(packet,
                System.nanoTime()));
        consumer.join(5000);
        assertTrue(result.get() != null && result.get().keyFrame());
    }

    @Test
    @DisplayName("lets a blocked next() sleep while no timer runs, and wakes it for a gap the next insert reveals")
    void idleConsumer() throws Exception {
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), VideoAssemblerConfig.defaults(),
                sink);
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(100));
        var result = new java.util.concurrent.atomic.AtomicReference<EncodedFrame>();
        var consumer = Thread.ofVirtual().start(() -> {
            try {
                result.set(assembler.next());
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        });
        Thread.sleep(500);
        // Polling every 10 ms woke it about 50 times
        assertTrue(assembler.wakeups() <= 1, assembler.wakeups() + " wake-ups while idle");
        var packets = send(packetizer, vp8(1, true, 500, Vp8FrameMetadata.none()));
        for (var packet : packets) {
            if (packet != packets.get(1)) {
                assembler.insert(packet, System.nanoTime());
            }
        }
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (sink.nacked.isEmpty() || assembler.wakeups() == 0) {
            assertTrue(System.nanoTime() < deadline, "the missing packet is never retried");
            Thread.sleep(5);
        }
        assembler.insert(packets.get(1), System.nanoTime());
        consumer.join(5000);
        assertTrue(result.get() != null && result.get().keyFrame());
        assertTrue(assembler.wakeups() > 0, "the gap woke the consumer to run its timers");
    }

    /// {@return an H.264 access unit of NAL units}
    private static EncodedFrame h264(byte[][] nals, long timestamp) {
        var out = new java.io.ByteArrayOutputStream();
        for (var nal : nals) {
            out.writeBytes(new byte[]{0, 0, 0, 1});
            out.writeBytes(nal);
        }
        return EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(out.toByteArray()), timestamp, false)
                .withMetadata(H264FrameMetadata.none());
    }

    /// {@return a slice NAL unit of a header and a length, starting a picture}
    private static byte[] nal(int header, int length) {
        var data = new byte[length];
        java.util.Arrays.fill(data, (byte) 0x55);
        data[0] = (byte) header;
        data[1] = (byte) 0x88;
        // With 0x88, a slice header naming picture parameter set 0
        data[2] = (byte) 0x80;
        return data;
    }
}
