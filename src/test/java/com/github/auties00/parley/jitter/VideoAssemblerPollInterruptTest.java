package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.NoSuchElementException;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that `VideoFrameAssembler.poll()`, which never waits, ignores the interrupt status of the calling thread:
/// it still returns a ready frame and still reports a closed assembler with `NoSuchElementException`.
class VideoAssemblerPollInterruptTest {
    private static VideoFrameAssembler withReadyKeyFrame() {
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()), VideoAssemblerConfig.defaults(),
                FeedbackSink.NONE);
        var data = new byte[50];
        data[0] = 0x10;
        var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 3000L, true);
        var payloads = PayloadFormat.of(Codec.vp8()).packetizer().packetize(frame);
        TestPackets.packets(payloads, 96, 1, frame.rtpTimestamp())
                .forEach(packet -> assembler.insert(packet, System.nanoTime()));
        return assembler;
    }

    @Test
    @DisplayName("poll returns a ready frame on a thread whose interrupt status is set")
    void pollWithInterruptStatus() {
        var assembler = withReadyKeyFrame();
        Thread.currentThread().interrupt();
        try {
            assertTrue(assembler.poll().isPresent(), "poll hid a ready frame because the interrupt status was set");
        } finally {
            Thread.interrupted();
            assembler.close();
        }
    }

    @Test
    @DisplayName("poll reports a closed assembler with NoSuchElementException on a thread whose interrupt status is set")
    void pollAfterCloseWithInterruptStatus() {
        var assembler = withReadyKeyFrame();
        assembler.close();
        Thread.currentThread().interrupt();
        try {
            assertThrows(NoSuchElementException.class, assembler::poll,
                    "an empty result must never mean that the source ended");
        } finally {
            Thread.interrupted();
        }
    }
}
