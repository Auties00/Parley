package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A packet missing below the first packet the assembler received is a skipped sequence number like any other, but
/// it is never requested: when the first packets of a stream arrive reordered and one of them is lost, the first key
/// frame never completes, every frame referencing it is dropped and a second key frame has to be asked for.
@DisplayName("a gap below the first packet received")
class NackBelowFirstPacketTest {
    private final AtomicLong now = new AtomicLong(5_000_000_000L);
    private final MonotonicClock clock = now::get;

    @Test
    @DisplayName("is requested with a NACK, so the first key frame completes once it is retransmitted")
    void nacked() {
        var nacked = Collections.synchronizedList(new ArrayList<Integer>());
        var keyFrames = new AtomicLong();
        var sink = new FeedbackSink() {
            @Override
            public void requestKeyFrame() {
                keyFrames.incrementAndGet();
            }

            @Override
            public void requestRetransmission(List<Integer> sequences) {
                nacked.addAll(sequences);
            }
        };
        var assembler = VideoFrameAssembler.create(PayloadFormat.of(Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock(clock), sink);
        var data = new byte[3000];
        data[0] = 0x10;
        var key = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), 9000, true)
                .withMetadata(Vp8FrameMetadata.none().withPictureId(100));
        var payloads = PayloadFormat.of(Codec.vp8()).packetizer(PacketizerConfig.defaults().withMaxPayloadSize(1100))
                .packetize(key);
        List<RtpPacket> packets = TestPackets.packets(payloads, 96, 1000, 9000);
        assertEquals(3, packets.size());
        // The last packet overtakes the first; the middle one is lost
        assembler.insert(packets.get(2), now.get());
        now.addAndGet(5_000_000L);
        assembler.insert(packets.get(0), now.get());
        for (var step = 0; step < 50; step++) {
            now.addAndGet(5_000_000L);
            assembler.poll();
        }
        assertTrue(nacked.contains(1001), "sequence 1001 was never requested; NACKed: " + nacked);
        // Retransmitted, it completes the key frame
        assembler.insert(packets.get(1), now.get());
        assertTrue(assembler.poll().isPresent(), "the key frame was not released after the retransmission");
        assertEquals(0, keyFrames.get(), "a key frame was requested");
    }
}
