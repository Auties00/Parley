package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.DeterministicScheduler;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.PacketSink;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/// A pacer running on a deterministic [Scheduler] instead of a thread of its own: one 1,200-byte video packet
/// scheduled and released per operation at 10 Mbit/s, the clock moved by the packet's pacing interval
/// (`videoOnScheduler`), and the same with the pacer's task already armed, so the packet's wake-up is coalesced into it
/// (`videoCoalesced`). It measures what the scheduled mode costs per packet: the pacer's own queue entry, as on its
/// thread, plus the scheduler's task of a wake-up that finds none armed.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class PacerOnSchedulerBenchmark {
    private DeterministicScheduler scheduler;
    private Pacer pacer;
    private ByteBuffer packet;
    private ByteBuffer second;
    private PacketSink sink;

    @Setup
    public void setup(Blackhole blackhole) {
        scheduler = Scheduler.deterministic();
        pacer = new Pacer(scheduler.clock(), 10_000_000, 2_000_000_000L, false, null, scheduler, _ -> {
        });
        packet = ByteBuffer.allocate(1200);
        second = ByteBuffer.allocate(1200);
        sink = buffer -> blackhole.consume(buffer.remaining());
    }

    @TearDown
    public void tearDown() {
        pacer.close();
    }

    /// Schedules one video packet and moves the clock until it left.
    @Benchmark
    public void videoOnScheduler() {
        pacer.schedule(packet.clear(), Priority.VIDEO, 0x1234, sink);
        scheduler.advance(java.time.Duration.ofNanos(960_000));
    }

    /// Schedules two video packets in one step, the second finding the pacer's task armed, and moves the clock until
    /// they left.
    @Benchmark
    public void videoCoalesced() {
        pacer.schedule(packet.clear(), Priority.VIDEO, 0x1234, sink);
        pacer.schedule(second.clear(), Priority.VIDEO, 0x1234, sink);
        scheduler.advance(java.time.Duration.ofNanos(1_920_000));
    }
}
