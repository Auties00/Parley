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

/// The receive path of one video stream with NACK under 5% loss: every operation is one packet reaching the session
/// one millisecond after the previous, every twentieth sequence number is lost, and the session's timers run every
/// twenty packets. `wakeUps` counts, per operation, the timer wake-ups the packets asked for.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class ReceiveLossBenchmark {
    private static final long SSRC = 0x11223344L;

    /// The timer wake-ups the measured packets asked for.
    @State(Scope.Thread)
    @AuxCounters(AuxCounters.Type.EVENTS)
    public static class WakeUps {
        /// The wake-ups, counted per operation.
        public long wakeUps;
    }

    private long now = 1_000_000_000L;
    private RtpSession session;
    private PacketReceiver receiver;
    private ByteBuffer packet;
    private final ByteBuffer payload = ByteBuffer.wrap(new byte[1000]);
    private final ByteBuffer mid = new Mid("0").encode();
    private int sequence;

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
                ReceiveLossBenchmark.this.receiver = receiver;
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
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        packet = ByteBuffer.allocate(1200);
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// Receives the next packet, or loses it.
    @Benchmark
    public void receive(WakeUps counters) {
        now += 1_000_000L;
        var current = sequence++ & 0xFFFF;
        if (current % 20 != 10) {
            var before = session.timerWakeUps();
            var written = RtpPacketWriter.into(packet.clear()).ssrc(SSRC).payloadType(96).sequence(current)
                    .timestamp(3000L * current).extension(1, mid.duplicate()).payload(payload.duplicate()).finish();
            receiver.receive(written, now);
            counters.wakeUps += session.timerWakeUps() - before;
        }
        if (current % 20 == 19) {
            session.tick();
        }
    }
}
