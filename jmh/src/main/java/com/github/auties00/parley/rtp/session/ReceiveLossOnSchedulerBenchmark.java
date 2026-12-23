package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.DeterministicScheduler;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.rtp.extension.Mid;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.concurrent.TimeUnit;

/// The receive path of [ReceiveLossBenchmark], one video stream with NACK under 5% loss, with the session's timers
/// run as tasks of a deterministic [Scheduler] instead of by hand: every operation is one packet reaching the session
/// one millisecond after the previous, then the clock moving that millisecond, which runs the timer whenever a
/// packet woke it. Against [ReceiveLossBenchmark] it measures what the scheduled mode costs on the packet path: the
/// scheduler's task of each wake-up a loss asks for, and nothing for the packets that ask for none.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class ReceiveLossOnSchedulerBenchmark {
    private static final long SSRC = 0x11223344L;

    /// The step the clock moves per packet.
    private static final Duration STEP = Duration.ofMillis(1);

    private DeterministicScheduler scheduler;
    private RtpSession session;
    private PacketReceiver receiver;
    private ByteBuffer packet;
    private final ByteBuffer payload = ByteBuffer.wrap(new byte[1000]);
    private final ByteBuffer mid = new Mid("0").encode();
    private int sequence;

    @Setup
    public void setup() {
        scheduler = Scheduler.deterministic();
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
                ReceiveLossOnSchedulerBenchmark.this.receiver = receiver;
            }

            @Override
            public void setRtcpReceiver(PacketReceiver receiver) {
            }

            @Override
            public int protectionOverhead() {
                return 0;
            }
        };
        session = RtpSession.builder(transport).runtime(ParleyRuntime.builder().scheduler(scheduler).build())
                .random(new SplittableRandom(1)).localSsrc(0x2000).cname("receiver").extensions(extensions).build();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).mid("0").extensions(extensions)
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        packet = ByteBuffer.allocate(1200);
    }

    @TearDown
    public void tearDown() {
        session.close();
    }

    /// Receives the next packet, or loses it, and moves the clock one millisecond.
    @Benchmark
    public void receive() {
        var current = sequence++ & 0xFFFF;
        if (current % 20 != 10) {
            var written = RtpPacketWriter.into(packet.clear()).ssrc(SSRC).payloadType(96).sequence(current)
                    .timestamp(3000L * current).extension(1, mid.duplicate()).payload(payload.duplicate()).finish();
            receiver.receive(written, scheduler.nanos());
        }
        scheduler.advance(STEP);
    }
}
