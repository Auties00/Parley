package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The released frames waiting for their hand-out time stay within [VideoAssemblerConfig#maxPackets()]: a peer that
/// sends the `playout-delay` extension with a 4 s minimum (the configured maximum, which a peer connection negotiates)
/// has every frame held 4 s after its arrival, so without the bound the frames it sends in 4 s would all be held at
/// once, a count and a memory that only depend on the rate the peer sends at.
@DisplayName("released frames held for a playout-delay minimum")
class ReadyFramesUnboundedTest {
    @Test
    @DisplayName("stay within the assembler's frame limit whatever rate a peer sends tiny frames at")
    void bounded() {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var config = VideoAssemblerConfig.defaults().withClock(clock)
                .withDepacketizer(DepacketizerConfig.none().withPlayoutDelayExtensionId(5));
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), config, FeedbackSink.NONE);
        // playout-delay minimum and maximum 4000 ms: 400 units of 10 ms each, two 12-bit fields
        var delay = new byte[]{(byte) (400 >> 4), (byte) ((400 & 0xF) << 4 | 400 >> 8), (byte) (400 & 0xFF)};
        var frames = 190_000;
        var handedOutEarly = 0;
        for (var index = 0; index < frames; index++) {
            var pictureId = index & 0x7FFF;
            // A VP8 descriptor with a 15-bit picture id and a 4-byte frame, a key frame first, then delta frames
            var payload = new byte[]{(byte) 0x90, (byte) 0x80, (byte) (0x80 | pictureId >> 8), (byte) pictureId,
                    (byte) (index == 0 ? 0x10 : 0x11), 0, 0, 0};
            assembler.insert(TestPackets.packet(96, true, index & 0xFFFF, index * 10L, 0x1234,
                    ByteBuffer.wrap(payload), Map.of(5, delay), List.of()), now.get());
            // 50,000 frames a second, polled as a decoder would
            now.addAndGet(20_000L);
            if (assembler.poll().isPresent()) {
                handedOutEarly++;
            }
        }
        assertEquals(0, handedOutEarly, "a frame was handed out before its 4 s minimum");
        // Every frame still held comes out once its minimum passed
        now.addAndGet(5_000_000_000L);
        var held = 0;
        while (assembler.poll().isPresent()) {
            held++;
        }
        var statistics = assembler.statistics();
        assertTrue(held <= config.maxPackets(), held + " released frames were held at once, for a limit of "
                + config.maxPackets() + "; " + statistics);
        assertEquals(frames - held, statistics.framesDropped(), "the frames past the limit are counted as dropped");
        assertTrue(statistics.keyFrameRequests() > 0, "dropping released frames asks for a key frame");
    }
}
