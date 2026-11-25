package com.github.auties00.parley.jitter;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.InterleavedH265;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.Random;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Adversarial probes of the jitter buffers: random payloads, sequence numbers that jump, wrap and repeat,
/// timestamps that go backwards, on every video format and on Opus, checking that nothing but the documented
/// behaviour (counting and dropping) happens and that the buffers stay bounded.
@DisplayName("jitter buffers under hostile input")
class AssemblerFuzzTest {
    private final AtomicLong now = new AtomicLong(1_000_000_000L);
    private final MonotonicClock clock = now::get;

    /// {@return a random payload, half the time starting like a plausible descriptor}
    private static ByteBuffer payload(Random random) {
        var bytes = new byte[random.nextInt(48)];
        random.nextBytes(bytes);
        if (bytes.length > 1 && random.nextBoolean()) {
            bytes[0] &= 0x7F;
        }
        return ByteBuffer.wrap(bytes);
    }

    @ParameterizedTest
    @ValueSource(strings = {"VP8", "VP9", "H264", "H265", "AV1", "interleaved H265", "x-generic"})
    @DisplayName("assembles random packets of a video format without throwing and within its packet limit")
    void video(String name) {
        PayloadFormat format = switch (name) {
            case "VP8" -> PayloadFormat.of(Codec.vp8());
            case "VP9" -> PayloadFormat.of(Codec.vp9());
            case "H264" -> PayloadFormat.of(Codec.h264());
            case "H265" -> PayloadFormat.of(Codec.h265());
            case "AV1" -> PayloadFormat.of(Codec.av1());
            case "interleaved H265" -> InterleavedH265.format(4, 3, 0);
            default -> PayloadFormat.of(Codec.of("video/x-generic", 90000));
        };
        var random = FuzzInputs.random(name.hashCode());
        var config = VideoAssemblerConfig.defaults().withClock(clock);
        var assembler = VideoFrameAssembler.create(format, config, FeedbackSink.NONE);
        var sequence = random.nextInt(65_536);
        var timestamp = random.nextLong(0x1_0000_0000L);
        for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
            switch (random.nextInt(10)) {
                case 0 -> sequence += random.nextInt(3000) - 1000;
                case 1 -> timestamp -= random.nextInt(9000);
                case 2 -> timestamp += 3000;
                default -> sequence++;
            }
            var packet = TestPackets.packet(96, random.nextInt(3) == 0, sequence & 0xFFFF,
                    timestamp & 0xFFFFFFFFL, payload(random));
            assembler.insert(packet, now.get());
            if (random.nextInt(8) == 0) {
                // A number the receive stream reports as padding or FEC, near the stream's or anywhere
                assembler.insertEmpty(random.nextInt(4) == 0 ? random.nextInt(65_536)
                        : (sequence + random.nextInt(7) - 3) & 0xFFFF);
            }
            if (round % 7 == 0) {
                now.addAndGet(random.nextInt(40_000_000));
                while (assembler.poll().isPresent()) {
                    // Drains whatever became decodable
                }
            }
            var statistics = assembler.statistics();
            assertTrue(statistics.packetsReceived() == round + 1);
        }
        assembler.close();
    }

    @Test
    @DisplayName("bounds the missing packets, the NACKs and the timer work when a peer jumps its sequence by 999")
    void sequenceJumps() {
        var nacked = new AtomicLong();
        var sink = new FeedbackSink() {
            @Override
            public void requestKeyFrame() {
            }

            @Override
            public void requestRetransmission(java.util.List<Integer> sequences) {
                assertTrue(sequences.size() <= VideoFrameAssembler.MAX_MISSING, sequences.size() + " in one NACK");
                nacked.addAndGet(sequences.size());
            }
        };
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock(clock), sink);
        var sequence = 0;
        var packets = 3000;
        for (var round = 0; round < packets; round++) {
            sequence += 999;
            // A 24-byte VP8 packet that starts no frame and ends none: nothing is ever released
            var payload = new byte[24];
            payload[0] = 0x00;
            assembler.insert(TestPackets.packet(96, false, sequence & 0xFFFF, round * 3000L,
                    ByteBuffer.wrap(payload)), now.get());
            now.addAndGet(3_000_000);
            assertTrue(assembler.missingCount() <= VideoFrameAssembler.MAX_MISSING,
                    assembler.missingCount() + " missing after packet " + round);
        }
        // Every gap is NACKed at most once before the next one restarts the stream
        assertTrue(nacked.get() <= (long) packets * 1000, nacked.get() + " sequence numbers NACKed");
        assertTrue(assembler.missingVisits() <= (long) packets * 1000, assembler.missingVisits() + " visits");
        assembler.close();
    }

    @Test
    @DisplayName("bounds the packet window when sparse packets that end no frame outlive their gaps")
    void sparsePacketsBoundTheWindow() {
        var keyFrames = new AtomicLong();
        var sink = new FeedbackSink() {
            @Override
            public void requestKeyFrame() {
                keyFrames.incrementAndGet();
            }

            @Override
            public void requestRetransmission(java.util.List<Integer> sequences) {
            }
        };
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock(clock), sink);
        var sequence = 0;
        var widest = 0;
        for (var round = 0; round < 3000; round++) {
            sequence += 999;
            // A VP8 packet that starts no frame and ends none, so it stays buffered; its gap is given up before the
            // next one arrives, as the consumer's poll runs the timers past the 500 ms wait
            var payload = new byte[24];
            assembler.insert(TestPackets.packet(96, false, sequence & 0xFFFF, round * 3000L,
                    ByteBuffer.wrap(payload)), now.get());
            now.addAndGet(600_000_000L);
            assertTrue(assembler.poll().isEmpty());
            widest = Math.max(widest, assembler.packetWindowCapacity());
        }
        assertTrue(widest <= 2 * VideoFrameAssembler.MAX_SPAN, widest + " slots in the packet window");
        assertTrue(keyFrames.get() > 0, "the overflow asks for a key frame");
        // A jump past the largest gap restarts the stream, which gives the window back its small ring
        assembler.insert(TestPackets.packet(96, false, (sequence + 5000) & 0xFFFF, 0, ByteBuffer.wrap(new byte[24])),
                now.get());
        assertTrue(assembler.packetWindowCapacity() <= 64, assembler.packetWindowCapacity() + " slots after a restart");
        assembler.close();
    }

    @ParameterizedTest
    @ValueSource(ints = {1_200, 2_048, 60_000})
    @DisplayName("holds at most maxPackets times BYTES_PER_PACKET bytes of packets that end no frame, whatever their size")
    void oversizedPacketsBoundTheBytes(int size) {
        var keyFrames = new AtomicLong();
        var sink = new FeedbackSink() {
            @Override
            public void requestKeyFrame() {
                keyFrames.incrementAndGet();
            }

            @Override
            public void requestRetransmission(java.util.List<Integer> sequences) {
            }
        };
        var config = VideoAssemblerConfig.defaults().withClock(clock);
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), config, sink);
        var budget = (long) config.maxPackets() * VideoAssemblerConfig.BYTES_PER_PACKET;
        var widest = 0L;
        // One frame that never ends: the same timestamp, no marker, the first packet starting a VP8 partition
        for (var sequence = 0; sequence < 4_000; sequence++) {
            var payload = new byte[size];
            payload[0] = (byte) (sequence == 0 ? 0x10 : 0x00);
            assembler.insert(TestPackets.packet(96, false, sequence, 9_000, ByteBuffer.wrap(payload)), now.get());
            now.addAndGet(1_000_000);
            assembler.poll();
            widest = Math.max(widest, assembler.heldBytes());
        }
        // 2048 packets of 60,000 bytes held 114 MiB, still held 10 s later
        assertTrue(widest <= budget + size, widest + " bytes held of " + size + "-byte packets");
        assertTrue(widest >= Math.min(budget, (long) config.maxPackets() * size) / 2, "only " + widest
                + " bytes held");
        if (size > VideoAssemblerConfig.BYTES_PER_PACKET) {
            assertTrue(keyFrames.get() > 0, "the overflow asks for a key frame");
        }
        assembler.close();
        assertTrue(assembler.heldBytes() == 0, "a closed assembler holds nothing");
    }

    @Test
    @DisplayName("holds at most maxPackets times BYTES_PER_PACKET bytes of audio frames, whatever their size")
    void oversizedAudioBoundsTheBytes() {
        var config = AudioPlayoutConfig.defaults().withClock(clock);
        var buffer = AudioPlayoutBuffer.create(PayloadFormat.of(Codec.pcmu()), config);
        var budget = (long) config.maxPackets() * AudioPlayoutConfig.BYTES_PER_PACKET;
        var widest = 0L;
        for (var sequence = 0; sequence < 2_000; sequence++) {
            buffer.insert(TestPackets.packet(0, false, sequence, sequence * 160L, ByteBuffer.wrap(new byte[20_000])),
                    now.get());
            widest = Math.max(widest, buffer.heldBytes());
        }
        // 500 frames of 20,000 bytes held 10 MB
        assertTrue(widest <= budget + 20_000, widest + " bytes held of 20,000-byte frames");
        assertTrue(widest >= budget / 2, "only " + widest + " bytes held");
        buffer.close();
    }

    @Test
    @DisplayName("visits the missing packets only when one is due, not on every packet")
    void missingTimers() {
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock(clock), FeedbackSink.NONE);
        var payload = new byte[24];
        assembler.insert(TestPackets.packet(96, false, 100, 0, ByteBuffer.wrap(payload)), now.get());
        assembler.insert(TestPackets.packet(96, false, 600, 0, ByteBuffer.wrap(payload)), now.get());
        assertTrue(assembler.missingCount() == 499);
        var before = assembler.missingVisits();
        for (var sequence = 601; sequence < 1601; sequence++) {
            now.addAndGet(1_000);
            assembler.insert(TestPackets.packet(96, false, sequence, 0, ByteBuffer.wrap(payload)), now.get());
        }
        assertTrue(assembler.missingVisits() - before <= 2 * 499, assembler.missingVisits() - before
                + " visits for 1000 packets while 499 were missing");
        assembler.close();
    }

    @Test
    @DisplayName("plays out random Opus packets without throwing")
    void audio() {
        var random = FuzzInputs.random(9);
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock));
        var sequence = 0;
        var timestamp = 0xFFFF_0000L;
        for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
            switch (random.nextInt(10)) {
                case 0 -> sequence += random.nextInt(3000) - 1000;
                case 1 -> timestamp -= random.nextInt(96_000);
                default -> {
                    sequence++;
                    timestamp += 960;
                }
            }
            buffer.insert(TestPackets.packet(111, false, sequence & 0xFFFF, timestamp & 0xFFFFFFFFL,
                    payload(random)), now.get());
            if (round % 3 == 0) {
                now.addAndGet(20_000_000);
                buffer.poll();
            }
        }
        assertTrue(buffer.statistics() != null);
    }
}
