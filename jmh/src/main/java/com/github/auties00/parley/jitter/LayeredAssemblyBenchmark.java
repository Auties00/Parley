package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/// The video frame assembler fed a layered stream of single-packet layer frames, one per operation, each released
/// frame polled: VP8 with `TL0PICIDX` and `TID`, or non-flexible VP9 with its layer indices, in the `L1T1`, `L1T3`
/// and `L3T3` patterns. The warm-up runs far past the 512 `TL0PICIDX` groups the reference finder keeps, so the
/// figures are those of a long-running layered track, which must neither box nor scan its layer state per frame.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class LayeredAssemblyBenchmark {
    @Param({"vp8-L1T1", "vp8-L1T3", "vp9-L1T3", "vp9-L3T3"})
    public String stream;

    private static final int[] L1T3 = {0, 2, 1, 2};

    private long now = 1_000_000_000L;
    private final MonotonicClock clock = () -> now;
    private VideoFrameAssembler video;
    private ByteBuffer buffer;
    private boolean vp9;
    private int temporalLayers;
    private int spatialLayers;
    private int picture;
    private int spatial;
    private int tl0;
    private int sequence;
    private long timestamp;
    private long released;

    @Setup
    public void setup() {
        vp9 = stream.startsWith("vp9");
        spatialLayers = stream.charAt(stream.length() - 3) - '0';
        temporalLayers = stream.charAt(stream.length() - 1) - '0';
        video = VideoFrameAssembler.create(PayloadFormat.of(vp9 ? Codec.vp9() : Codec.vp8()),
                VideoAssemblerConfig.defaults().withClock(clock), FeedbackSink.NONE);
        buffer = ByteBuffer.allocate(1500);
    }

    /// Inserts the next layer frame and polls the frames it releases.
    @Benchmark
    public void insertLayer(Blackhole blackhole) throws RtpFormatException {
        var temporal = temporalLayers == 1 ? 0 : L1T3[picture % L1T3.length];
        if (spatial == 0) {
            timestamp += 3000;
            if (temporal == 0 && picture > 0) {
                tl0 = tl0 + 1 & 0xFF;
            }
        }
        var key = picture == 0;
        var last = spatial == spatialLayers - 1;
        var id = picture & 0x7FFF;
        buffer.clear();
        buffer.put((byte) 0x80).put((byte) (last ? 0x80 | 96 : 96)).putShort((short) sequence++)
                .putInt((int) timestamp).putInt(0x5678);
        if (vp9) {
            // I, P unless a key picture, L, B and E; a 15-bit picture id; TID, U, SID and D; TL0PICIDX
            buffer.put((byte) (0x80 | (key ? 0 : 0x40) | 0x20 | 0x08 | 0x04))
                    .put((byte) (0x80 | id >>> 8)).put((byte) id)
                    .put((byte) (temporal << 5 | (temporal == 2 ? 0x10 : 0) | spatial << 1 | (spatial > 0 ? 1 : 0)))
                    .put((byte) tl0)
                    .put((byte) 0x80);
        } else {
            // X and S; I, L and T; a 15-bit picture id; TL0PICIDX; TID and Y
            buffer.put((byte) 0x90).put((byte) 0xE0).put((byte) (0x80 | id >>> 8)).put((byte) id)
                    .put((byte) tl0).put((byte) (temporal << 6 | (temporal == 2 ? 0x20 : 0)))
                    .put((byte) (key ? 0x10 : 0x11));
        }
        buffer.position(300);
        video.insert(RtpPacket.parse(buffer.flip()), now);
        Optional<EncodedFrame> frame;
        while ((frame = video.poll()).isPresent()) {
            blackhole.consume(frame.get());
            released++;
        }
        if (last) {
            spatial = 0;
            picture++;
            now += 33_000_000L;
        } else {
            spatial++;
        }
    }

    /// Fails the run when the stream stopped resolving its references, so the figures are not those of frames
    /// waiting out their budget.
    @TearDown
    public void checkReleased() {
        var inserted = (long) picture * spatialLayers + spatial;
        if (released < inserted * 9 / 10) {
            throw new IllegalStateException("released " + released + " of " + inserted + " layer frames");
        }
    }
}
