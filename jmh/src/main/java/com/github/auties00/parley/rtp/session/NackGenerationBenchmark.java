package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.Map;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The NACK rounds of a receive stream missing every second packet of a window of `2 * missing` packets: each
/// operation moves the clock 150 ms, past the retry interval, and ticks the session, which sends one NACK naming
/// every missing packet. The stream retries 255 times; every 250 operations a jump in the sequence numbers forgets
/// the window and the next window is received, a cost spread over those operations.
///
/// With `-prof gc` the allocation per operation is the session's fixed work for a round plus the NACK, a few bytes
/// per missing packet: the numbers are neither boxed nor packed more than once.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class NackGenerationBenchmark {
    private static final long SSRC = 0x11223344L;
    /// The rounds served per window, fewer than the 255 retries so no packet is given up.
    private static final int ROUNDS = 250;

    /// The missing packets of each window.
    @Param({"100", "400", "800"})
    public int missing;

    private long now = 1_000_000_000L;
    private RtpSession session;
    private PacketReceiver receiver;
    private final ByteBuffer packet = ByteBuffer.allocate(1200);
    private final ByteBuffer payload = ByteBuffer.wrap(new byte[100]);
    private final ByteBuffer mid = new Mid("0").encode();
    private int sequence;
    private int rounds = ROUNDS;

    @Setup
    public void setup() {
        var extensions = HeaderExtensionMap.of(Map.of(1, HeaderExtensionUris.MID));
        var transport = new SessionTransport() {
            @Override
            public void sendRtp(ByteBuffer plainRtp) {
            }

            @Override
            public void sendRtcp(ByteBuffer plainCompoundRtcp) {
            }

            @Override
            public void setRtpReceiver(PacketReceiver receiver) {
                NackGenerationBenchmark.this.receiver = receiver;
            }

            @Override
            public void setRtcpReceiver(PacketReceiver receiver) {
            }

            @Override
            public int protectionOverhead() {
                return 0;
            }
        };
        session = RtpSession.builder(transport).clock(() -> now).manualTimers().random(new SplittableRandom(1))
                .localSsrc(0x2000).cname("receiver").extensions(extensions).build();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).mid("0").extensions(extensions)
                .feedback(Set.of(FeedbackMechanism.NACK)).nackPolicy(NackPolicy.DEFAULT.withMaxRetries(255)).build());
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// Receives a new window with every second packet missing, after a jump that forgets the previous one.
    private void refill() {
        sequence += 2 * NackTracker.MAX_MISSING + 7;
        for (var index = 0; index <= 2 * missing; index += 2) {
            now += 1_000_000L;
            var current = (sequence + index) & 0xFFFF;
            var written = RtpPacketWriter.into(packet.clear()).ssrc(SSRC).payloadType(96).sequence(current)
                    .timestamp(3000L * current).extension(1, mid.duplicate()).payload(payload.duplicate()).finish();
            receiver.receive(written, now);
        }
        sequence += 2 * missing + 1;
        rounds = 0;
    }

    /// Runs one NACK round.
    @Benchmark
    public void round() {
        if (rounds == ROUNDS) {
            refill();
        }
        now += 150_000_000L;
        session.tick();
        rounds++;
    }
}
