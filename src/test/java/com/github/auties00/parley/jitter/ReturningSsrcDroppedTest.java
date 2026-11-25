package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.TestPackets;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// One stream switches its source twice: SSRC A for 2 s, then SSRC B for 2 s, then A again, its packets continuing
/// on from where A left off, as a media server or SIP gateway that switches back to the original source sends them.
/// Both jitter buffers drop the packets of a replaced SSRC only while they can be its late packets (soon after the
/// switch, or numbered behind its newest), and follow A when it comes back.
@DisplayName("a source that comes back after another replaced it")
class ReturningSsrcDroppedTest {
    private static final long A = 0x1111_1111L;
    private static final long B = 0x2222_2222L;

    private final AtomicLong now = new AtomicLong(1_000_000_000L);
    private final MonotonicClock clock = now::get;

    /// {@return the SSRC sending in the 20 ms tick `tick`: A, then B from 2 s, then A again from 4 s}
    private static long sourceAt(int tick) {
        return tick < 100 ? A : tick < 200 ? B : A;
    }

    @Test
    @DisplayName("plays the audio of the returning source")
    void audio() {
        var buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), AudioPlayoutConfig.defaults().withClock(clock));
        // A's sequence numbers and timestamps continue across its absence, B has its own
        var sequenceA = 100;
        var sequenceB = 40_000;
        var playedOfReturn = 0;
        for (var tick = 0; tick < 300; tick++) {
            var ssrc = sourceAt(tick);
            var payload = new byte[40];
            payload[0] = 0x48;
            ByteBuffer.wrap(payload).putShort(1, (short) tick);
            var sequence = ssrc == A ? sequenceA++ : sequenceB++;
            var timestamp = ssrc == A ? 10_000L + tick * 960L : 900_000_000L + tick * 960L;
            var packet = TestPackets.packet(111, tick == 0 || tick == 100 || tick == 200, sequence & 0xFFFF,
                    timestamp, ssrc, ByteBuffer.wrap(payload), Map.of(), List.of());
            buffer.insert(packet, now.get());
            for (var step = 0; step < 20; step++) {
                Optional<AudioPlayout> outcome;
                while ((outcome = buffer.poll()).isPresent()) {
                    if (outcome.get() instanceof AudioPlayout.Frame(var frame, var duration)
                            && frame.data().getShort(1) >= 200) {
                        playedOfReturn++;
                    }
                }
                now.addAndGet(1_000_000L);
            }
        }
        assertTrue(playedOfReturn > 80, "only " + playedOfReturn + " of the 100 frames the returning source sent "
                + "in its 2 s were played; " + buffer.statistics().packetsDiscarded() + " packets discarded");
        // B's newest packet again, long after the switch: numbered behind B's newest, a late packet of B
        var before = buffer.statistics().packetsDiscarded();
        buffer.insert(TestPackets.packet(111, false, (sequenceB - 1) & 0xFFFF, 900_000_000L + 199 * 960L, B,
                ByteBuffer.wrap(new byte[]{0x48, 0, 0}), Map.of(), List.of()), now.get());
        assertEquals(before + 1, buffer.statistics().packetsDiscarded(), "a late packet of the replaced source");
    }

    @Test
    @DisplayName("releases the video of the returning source")
    void video() {
        var format = PayloadFormat.of(Codec.vp8());
        var assembler = VideoFrameAssembler.create(format, VideoAssemblerConfig.defaults().withClock(clock),
                FeedbackSink.NONE);
        var packetizer = format.packetizer(PacketizerConfig.defaults());
        var sequenceA = 100;
        var sequenceB = 40_000;
        var releasedOfReturn = 0;
        // One frame per 20 ms tick, each source starting with a key frame, picture ids per source
        for (var tick = 0; tick < 300; tick++) {
            var ssrc = sourceAt(tick);
            var key = tick == 0 || tick == 100 || tick == 200;
            var data = new byte[200];
            data[0] = (byte) (key ? 0x10 : 0x11);
            ByteBuffer.wrap(data).putShort(10, (short) tick);
            var pictureId = ssrc == A ? (tick < 100 ? tick : tick - 100) : 5000 + tick;
            var timestamp = (ssrc == A ? 10_000L : 900_000_000L) + tick * 1800L;
            var frame = EncodedFrame.of(MediaKind.VIDEO, ByteBuffer.wrap(data), timestamp, key)
                    .withMetadata(Vp8FrameMetadata.none().withPictureId(pictureId));
            for (var payload : packetizer.packetize(frame)) {
                var body = ByteBuffer.allocate(payload.header().remaining() + payload.body().remaining());
                body.put(payload.header().duplicate()).put(payload.body().duplicate()).flip();
                var sequence = ssrc == A ? sequenceA++ : sequenceB++;
                assembler.insert(TestPackets.packet(96, payload.marker(), sequence & 0xFFFF, timestamp, ssrc, body,
                        Map.of(), List.of()), now.get());
            }
            now.addAndGet(20_000_000L);
            Optional<EncodedFrame> out;
            while ((out = assembler.poll()).isPresent()) {
                var data2 = out.get().toByteArray();
                if (ByteBuffer.wrap(data2).getShort(10) >= 200) {
                    releasedOfReturn++;
                }
            }
        }
        assertTrue(releasedOfReturn > 80, "only " + releasedOfReturn + " of the 100 frames the returning source "
                + "sent in its 2 s were released; " + assembler.statistics().packetsDiscarded()
                + " packets discarded, " + assembler.statistics().keyFrameRequests() + " key frame requests");
        assembler.close();
    }
}
