package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.PacketSink;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/// The pacer driven by its process step on a manual clock: one 1,200-byte video packet scheduled and released per
/// operation at 10 Mbit/s, and a 20-packet frame at 20 Mbit/s with every wake-up 1.5 ms late, counting the wake-ups
/// a frame costs (`wakeUps`, per operation); and a 100-byte audio packet scheduled on a pacer whose own thread runs,
/// which the inline path sends on the scheduling thread (`audioThreaded`, and `audioInline` on the manual clock).
///
/// Run with `-prof com.github.auties00.parley.jmh.ThreadParkProfiler`: `audioThreaded` parks nothing per packet when
/// the audio leaves inline, where a hand-off to the pacer's thread costs a park of that thread per packet.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class PacerBenchmark {
    private long now = 1_000_000_000L;
    private final MonotonicClock clock = () -> now;
    private Pacer pacer;
    private ByteBuffer packet;
    private PacketSink sink;

    /// The audio packet, scheduled again on every operation: an inline send is done with it before `schedule`
    /// returns.
    private ByteBuffer audio;

    @Setup
    public void setup(Blackhole blackhole) {
        pacer = new Pacer(clock, 10_000_000, 2_000_000_000L, false, null, _ -> {
        });
        packet = ByteBuffer.allocate(1200);
        audio = ByteBuffer.allocate(100);
        sink = buffer -> blackhole.consume(buffer.remaining());
    }

    /// The wake-ups the pacer asked for, counted per operation.
    @State(Scope.Thread)
    @AuxCounters(AuxCounters.Type.EVENTS)
    public static class WakeUps {
        /// The wake-ups of the measured operations.
        public long wakeUps;
    }

    private Pacer burstPacer;

    /// Creates the 20 Mbit/s pacer of [#frameAt20Mbps(WakeUps)].
    @Setup
    public void setupBurst() {
        burstPacer = new Pacer(clock, 20_000_000, 2_000_000_000L, false, null, _ -> {
        });
    }

    /// Schedules a 20-packet frame and runs the pacer until it left, each wake-up 1.5 ms late as a timed wait on
    /// Windows is.
    @Benchmark
    public void frameAt20Mbps(WakeUps counters) {
        for (var index = 0; index < 20; index++) {
            burstPacer.schedule(packet.duplicate(), Priority.VIDEO, 0x1234, sink);
        }
        while (burstPacer.queuedPackets() > 0) {
            var next = burstPacer.process(now);
            counters.wakeUps++;
            now = Math.max(now + 1, next) + 1_500_000;
        }
    }

    /// A pacer running its own platform thread, as a session's congestion controller starts it.
    @State(Scope.Benchmark)
    public static class ThreadedPacer {
        /// The pacer.
        Pacer pacer;

        /// The audio packets the sink was handed.
        volatile long sent;

        /// The sink, which counts the packets.
        PacketSink sink;

        @Setup
        public void setup() {
            pacer = new Pacer(System::nanoTime, 2_000_000, 2_000_000_000L, false,
                    Thread.ofPlatform().daemon().name("bench-pacer-", 0).factory(), _ -> {
            });
            sink = _ -> sent++;
        }

        @TearDown
        public void tearDown() {
            pacer.close();
        }
    }

    /// Schedules an audio packet on a pacer whose thread runs, and waits by spinning until the sink had it.
    @Benchmark
    public long audioThreaded(ThreadedPacer state) {
        var target = state.sent + 1;
        state.pacer.schedule(audio.clear(), Priority.AUDIO, 0x1111, state.sink);
        while (state.sent < target) {
            Thread.onSpinWait();
        }
        return target;
    }

    /// Schedules an audio packet on the pacer driven by hand, which sends it inline.
    @Benchmark
    public void audioInline() {
        pacer.schedule(audio.clear(), Priority.AUDIO, 0x1111, sink);
    }

    /// Schedules a packet and runs the pacer until it leaves.
    @Benchmark
    public void scheduleAndSend() {
        pacer.schedule(packet.duplicate(), Priority.VIDEO, 0x1234, sink);
        while (pacer.queuedPackets() > 0) {
            var next = pacer.process(now);
            now = Math.max(now + 1, next);
        }
    }
}
