package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertAll;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A VP8 sender restarts its sequence numbers and picture ids lower on one SSRC (timestamps continuing), starting the
/// new numbering with a key frame; the assembler follows the restart once two consecutive new numbers confirm it.
/// Right after, a late copy of the old numbering's last packet arrives (a retransmission or a network duplicate in
/// flight across the restart). That stale packet belongs to the old numbering: it must not be placed 599 numbers
/// ahead in the new one, which NACKs hundreds of numbers the sender has not sent yet and later discards the real
/// packet with that number as a duplicate. The sender answers every key frame request with a key frame (the first
/// packet of a restart is discarded until the next one confirms it, so the first key frame is lost by design).
@DisplayName("VideoFrameAssembler with a stale packet after a sequence number restart")
class VideoStragglerAfterSequenceRestartTest {
    private static RtpPacket packet(int sequence, long timestamp, int pictureId, boolean key) {
        return TestPackets.packet(96, true, sequence & 0xFFFF, timestamp & 0xFFFF_FFFFL, 0x1234_5678L,
                ByteBuffer.wrap(new byte[]{(byte) 0x90, (byte) 0x80, (byte) (0x80 | (pictureId >> 8 & 0x7F)),
                        (byte) pictureId, (byte) (key ? 0x10 : 0x11), (byte) (pictureId >> 8), (byte) pictureId, 0}),
                Map.of(), List.of());
    }

    @Test
    @DisplayName("ignores the stale packet: no NACK, and every frame of the new numbering is released")
    void straggler() {
        var now = new AtomicLong(1_000_000_000L);
        MonotonicClock clock = now::get;
        var nacked = new ArrayList<Integer>();
        var keyFrameRequests = new AtomicLong();
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock(clock), new FeedbackSink() {
                    @Override
                    public void requestKeyFrame() {
                        keyFrameRequests.incrementAndGet();
                    }

                    @Override
                    public void requestRetransmission(List<Integer> sequences) {
                        nacked.addAll(sequences);
                    }
                });
        var timestamp = 90_000L;
        // The old numbering: sequence numbers 1000..1099, picture ids 20,000..20,099
        for (var index = 0; index < 100; index++) {
            assembler.insert(packet(1_000 + index, timestamp += 3_000, 20_000 + index, index == 0), now.get());
            now.addAndGet(33_000_000L);
            while (assembler.poll().isPresent()) {
                // drained
            }
        }
        var stale = packet(1_099, timestamp, 20_099, false);
        // The new numbering: sequence numbers 500.., picture ids 5,000.., a key frame first
        // The sender answers every key frame request with a key frame
        var released = 0;
        var frames = 400;
        var answered = keyFrameRequests.get();
        for (var index = 0; index < frames; index++) {
            var key = index == 0 || keyFrameRequests.get() != answered;
            answered = keyFrameRequests.get();
            assembler.insert(packet(500 + index, timestamp += 3_000, 5_000 + index, key), now.get());
            if (index == 2) {
                assembler.insert(stale, now.get());
            }
            now.addAndGet(33_000_000L);
            while (assembler.poll().isPresent()) {
                released++;
            }
        }
        var count = released;
        assertAll(
                () -> assertTrue(nacked.isEmpty(), nacked.size() + " sequence numbers NACKed, from " +
                        (nacked.isEmpty() ? "" : nacked.getFirst())),
                () -> assertTrue(count >= frames - 10, count + " of " + frames
                        + " frames of the new numbering released, " + assembler.statistics()));
    }
}
