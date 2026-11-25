package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the video jitter buffer delay and emitted count run to the hand-out of a frame, as webrtc-stats counts
/// a frame's delay until it exits the jitter buffer, so the time a released frame waits for a late consumer counts.
@DisplayName("the video jitter buffer delay of frames a busy decoder takes late")
class VideoJitterBufferDelayHandOutTest {
    @Test
    @DisplayName("counts the time until they are handed out")
    void countsHandOut() {
        var now = new AtomicLong(1_000_000_000L);
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock((MonotonicClock) now::get), FeedbackSink.NONE);
        var packetizer = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(200));
        var sequence = 0;
        for (var index = 0; index < 3; index++) {
            var data = new byte[300];
            data[0] = (byte) (index == 0 ? 0x10 : 0x11);
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), index * 3000L, index == 0)
                    .withMetadata(Vp8FrameMetadata.none().withPictureId(10 + index));
            for (var payload : packetizer.packetize(frame)) {
                assembler.insert(TestPackets.packet(96, payload.marker(), sequence++, frame.rtpTimestamp(),
                        payload.payload()), now.get());
            }
        }
        // The decoding thread takes the three complete frames 200 ms after they arrived
        now.addAndGet(200_000_000L);
        var handedOut = 0;
        while (assembler.poll().isPresent()) {
            handedOut++;
        }
        var statistics = assembler.statistics();
        assertEquals(3, handedOut);
        assertEquals(3, statistics.jitterBufferEmittedCount());
        assertTrue(statistics.jitterBufferDelay().compareTo(Duration.ofMillis(600)) >= 0, "three frames handed out "
                + "200 ms after their arrival report a summed jitter buffer delay of " + statistics.jitterBufferDelay());
    }
}
