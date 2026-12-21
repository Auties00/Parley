package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.OpusFormat;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/// The audio playout buffer of [JitterBenchmark#audioInsertPoll(Blackhole)] on its control-loop extension points:
/// one 20 ms Opus packet inserted and the outcomes due after 20 ms polled per operation, with a custom delay policy
/// that keeps a smoothed transit time in primitive fields and decides at every frame (`delayPolicy`), and with a
/// redundancy lookahead that reads a flag in each frame's first byte while one packet in 50 is lost, so the missing
/// frame is handed out with its successor (`fecLookahead`, at a 40 ms delay so the successor is held). Run with
/// `-prof gc`.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class PlayoutPolicyBenchmark {
    private static final long FRAME_NANOS = 20_000_000L;

    /// One packet in this many is lost on the `fecLookahead` stream.
    private static final int LOSS_INTERVAL = 50;

    @Param({"delayPolicy", "fecLookahead"})
    public String extension;

    /// A delay policy that targets twice a smoothed transit spread above the fastest transit seen, and adapts at
    /// every frame.
    static final class SmoothedPolicy implements CustomPlayoutDelayPolicy {
        private long fastest = Long.MAX_VALUE;
        private long spread;

        @Override
        public void onPacket(long transitNanos, long arrivalNanos, boolean marker) {
            fastest = Math.min(fastest, transitNanos);
            spread += (transitNanos - fastest - spread) >> 4;
        }

        @Override
        public long targetDelayNanos() {
            return 20_000_000L + 2 * spread;
        }

        @Override
        public Decision decide(long bufferedNanos, long targetNanos, long frameNanos) {
            return bufferedNanos - targetNanos > 2 * frameNanos ? Decision.ACCELERATE
                    : bufferedNanos < targetNanos ? Decision.DECELERATE : Decision.PLAY;
        }
    }

    /// Finds 20 ms of redundancy in a frame whose first byte has its top bit set.
    static final FecLookahead TOP_BIT = (frame, offset, length) ->
            length > 0 && (frame.get(offset) & 0x80) != 0 ? 960 : 0;

    private long now = 1_000_000_000L;
    private final MonotonicClock clock = () -> now;
    private AudioPlayoutBuffer buffer;
    private ByteBuffer packet;
    private ByteBuffer payload;
    private boolean lossy;
    private int sequence;

    @Setup
    public void setup() {
        var config = AudioPlayoutConfig.defaults().withClock(clock);
        switch (extension) {
            case "delayPolicy" -> config = config.withDelayPolicy(_ -> new SmoothedPolicy());
            case "fecLookahead" -> {
                // 40 ms of delay holds the successor of a lost frame when its instant comes
                config = config.withFecLookahead(TOP_BIT).withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(2));
                lossy = true;
            }
            default -> throw new IllegalArgumentException(extension);
        }
        buffer = AudioPlayoutBuffer.create(OpusFormat.defaults(), config);
        packet = ByteBuffer.allocate(200);
        payload = ByteBuffer.wrap(new byte[]{(byte) 0xF8, 1, 2, 3, 4, 5, 6, 7});
    }

    /// Inserts one packet, unless it is the lost one, and polls the playout outcomes due after 20 ms.
    @Benchmark
    public void insertPoll(Blackhole blackhole) throws RtpFormatException {
        var current = sequence++;
        if (!lossy || current % LOSS_INTERVAL != LOSS_INTERVAL / 2) {
            packet.clear();
            var written = RtpPacketWriter.into(packet).payloadType(111).sequence(current & 0xFFFF)
                    .timestamp(current * 960L & 0xFFFFFFFFL).ssrc(0x1234L).marker(false)
                    .payload(payload.duplicate()).finish();
            buffer.insert(RtpPacket.parse(written), now);
        }
        now += FRAME_NANOS;
        Optional<AudioPlayout> outcome;
        while ((outcome = buffer.poll()).isPresent()) {
            blackhole.consume(outcome.get());
        }
    }
}
