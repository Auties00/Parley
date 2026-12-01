package com.github.auties00.parley.peer;

import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The video jitter buffers of one receive stream: when the connection's thread factory refuses a delivery thread,
/// and when the sender switches through its payload types.
@DisplayName("video assemblers of a receive stream")
class VideoAssemblersTest {
    /// {@return a VP8 packet of `payloadType`}
    private static RtpPacket packet(int payloadType, int sequence) throws Exception {
        var buffer = ByteBuffer.allocate(14);
        buffer.put((byte) 0x80).put((byte) payloadType).putShort((short) sequence).putInt(sequence * 3000)
                .putInt(0x01020304).put((byte) 0x10).put((byte) 0);
        return RtpPacket.parse(buffer.flip());
    }

    /// {@return a VP8 packet of `payloadType` carrying a whole 640x480 key frame, the last of its frame when
    /// `marker`}
    private static RtpPacket packet(int payloadType, int sequence, boolean marker) throws Exception {
        var buffer = ByteBuffer.allocate(23);
        buffer.put((byte) 0x80).put((byte) ((marker ? 0x80 : 0) | payloadType)).putShort((short) sequence)
                .putInt(sequence * 3000).putInt(0x01020304).put((byte) 0x10)
                .put(new byte[]{0x10, 0x02, 0x00, (byte) 0x9d, 0x01, 0x2a, (byte) 0x80, 0x02, (byte) 0xe0, 0x01});
        return RtpPacket.parse(buffer.flip());
    }

    @Test
    @DisplayName("closes the assembler a sender switched away from once it neither delivers nor drains")
    void retiresIdleAssemblers() throws Exception {
        var running = new AtomicBoolean(true);
        var created = new CopyOnWriteArrayList<VideoFrameAssembler>();
        var codecs = new java.util.HashMap<Integer, Codec>();
        // As many video payload types as the default catalog negotiates
        for (var payloadType = 96; payloadType < 96 + 13; payloadType++) {
            codecs.put(payloadType, Codec.vp8());
        }
        var frames = new java.util.concurrent.LinkedBlockingQueue<Object>();
        var assemblers = new VideoAssemblers(codecs, 96, codec -> {
            var assembler = VideoFrameAssembler.create(PayloadFormat.of(codec), VideoAssemblerConfig.defaults(),
                    FeedbackSink.NONE);
            created.add(assembler);
            return assembler;
        }, loop -> Thread.ofVirtual().start(loop), _ -> {
        }, frames::add, running::get);
        try {
            // Packets that end no frame on every payload type in turn: each assembler kept its window, 13 of
            // them about 1.5 GiB of 60,000-byte packets
            var sequence = 0;
            for (var payloadType = 96; payloadType < 96 + 13; payloadType++) {
                for (var index = 0; index < 10; index++) {
                    assemblers.insert(packet(payloadType, sequence++, false), System.nanoTime());
                }
                assertTrue(assemblers.all().size() <= 2, assemblers.all().size() + " assemblers hold packets");
            }
            assertEquals(13, created.size());
            for (var assembler : created) {
                if (!assemblers.all().contains(assembler)) {
                    assertThrows(java.util.NoSuchElementException.class, assembler::next,
                            "an assembler no longer held is closed");
                }
            }
            // The current one delivers its first frame, which ends the drain of the one before it
            var current = assemblers.current();
            assemblers.insert(packet(96 + 12, sequence, true), System.nanoTime());
            assertNotNull(frames.poll(5, java.util.concurrent.TimeUnit.SECONDS), "no frame delivered");
            var deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(5);
            while (assemblers.all().size() > 1 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(List.of(current), assemblers.all());
            // A later packet of a retired payload type gets a new assembler
            assemblers.insert(packet(96, sequence + 1, true), System.nanoTime());
            assertEquals(14, created.size());
        } finally {
            running.set(false);
            assemblers.close();
        }
    }

    @Test
    @DisplayName("a refused delivery thread closes its assembler, joins no group and discards packets until the backoff")
    void refusedThread() throws Exception {
        var refuse = new AtomicBoolean();
        var running = new AtomicBoolean(true);
        var created = new CopyOnWriteArrayList<VideoFrameAssembler>();
        var joined = new CopyOnWriteArrayList<VideoFrameAssembler>();
        var assemblers = new VideoAssemblers(Map.of(96, Codec.vp8(), 98, Codec.vp9()), 96, codec -> {
            var assembler = VideoFrameAssembler.create(PayloadFormat.of(codec), VideoAssemblerConfig.defaults(),
                    FeedbackSink.NONE);
            created.add(assembler);
            return assembler;
        }, loop -> {
            if (refuse.get()) {
                throw new IllegalStateException("refused");
            }
            Thread.ofVirtual().start(loop);
        }, joined::add, frame -> {
        }, running::get);
        try {
            refuse.set(true);
            var now = System.nanoTime();
            for (var sequence = 0; sequence < 100; sequence++) {
                assemblers.insert(packet(98, sequence), now + sequence);
            }
            assertEquals(2, created.size(), "one assembler tried within the backoff, not one per packet");
            assertEquals(List.of(created.getFirst()), List.copyOf(joined), "the refused one never joins the group");
            assertEquals(1, assemblers.all().size(), "nor is it published");
            assertEquals(100, assemblers.packetsDiscarded());
            assertThrows(java.util.NoSuchElementException.class, created.get(1)::next, "the refused assembler is closed");
            refuse.set(false);
            assemblers.insert(packet(98, 100), now + VideoAssemblers.REFUSAL_BACKOFF.toNanos());
            assertEquals(3, created.size(), "a packet after the backoff starts a new assembler");
            assertEquals(List.of(created.get(0), created.get(2)), List.copyOf(joined));
        } finally {
            running.set(false);
            assemblers.close();
        }
    }
}
