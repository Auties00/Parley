package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;
import org.openjdk.jmh.annotations.*;

import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.TimeUnit;

/// Google congestion control per transport-wide feedback: 20 sent packets of 1,200 bytes 5 ms apart, then the
/// feedback reporting them received with a little jitter (`feedback`); and the bookkeeping of one sent packet alone
/// (`packetSent`), which the pacer thread runs for every packet and which must not take the pacer's lock while the
/// congestion window stays as it was.
///
/// `lostRunFeedback` matches a 32-byte transport-wide feedback reporting 32,766 packets lost in one run-length chunk
/// against a history of 40,000 sent packets, repeated: the history counts each packet once, so a repeat costs as
/// little as a feedback naming no packet, where it once walked and counted all 32,766 again under the controller's
/// lock.
///
/// `feedbackWithoutEscapeAnalysis` runs `feedback` with escape analysis off, so its allocation counts the objects the
/// path creates per reported packet (a capturing method reference once was one) on any runner;
/// `packetSentWithoutEscapeAnalysis` does the same for `packetSent`.
///
/// `packetSentRoundRobin` reports sent packets rotating over `ssrcs` SSRCs, as a forwarding endpoint's transport does:
/// past 64 SSRCs the history once dropped and reallocated a 37 KB ring on every packet.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class GccBenchmark {
    private static final long MS = 1_000_000L;

    private long now = 1_000 * MS;
    private final MonotonicClock clock = () -> now;
    private GoogleCongestionController controller;
    private int sequence;
    private int sentSequence;
    private int feedbackCount;
    private long referenceMicros;

    @Setup
    public void setup() {
        controller = new GoogleCongestionController(CongestionConfig.defaults().withClock(clock), false);
    }

    @TearDown
    public void tearDown() {
        controller.close();
    }

    /// Reports one sent packet, as the pacer thread does after each send.
    @Benchmark
    public void packetSent() {
        var seq = sentSequence++ & 0xFFFF;
        controller.onPacketSent(new SentPacket(seq, 1200, now, Priority.VIDEO, false, 1, seq));
        now += MS;
    }

    /// Reports one sent packet with escape analysis off.
    ///
    /// The figure counts every object the per-packet path creates, which in the full send pipeline the JIT does not
    /// inline far enough to eliminate, where `packetSent`, inlined whole, hides them: the caller's [SentPacket] and
    /// the record the send history keeps of it are left (a bound method reference and an empty list's iterator once
    /// were created per packet too).
    @Benchmark
    @Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
    public void packetSentWithoutEscapeAnalysis() {
        packetSent();
    }

    /// Reports 20 sent packets, then their feedback.
    @Benchmark
    public void feedback() {
        sendAndReport();
    }

    /// Reports 20 sent packets, then their feedback, with escape analysis off.
    ///
    /// The figure then counts every object the path creates, whatever the JIT would have eliminated, so it is the
    /// same on every runner and the allocation check gates it strictly: one more object per reported packet fails it,
    /// where the figure of `feedback`, which moves with the runner's JIT by more than such an object, cannot.
    @Benchmark
    @Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
    public void feedbackWithoutEscapeAnalysis() {
        sendAndReport();
    }

    private void sendAndReport() {
        var base = sequence & 0xFFFF;
        var results = new ArrayList<TransportFeedback.PacketResult>(20);
        for (var index = 0; index < 20; index++) {
            var seq = sequence++ & 0xFFFF;
            controller.onPacketSent(new SentPacket(seq, 1200, now, Priority.VIDEO, false, 1, seq));
            results.add(new TransportFeedback.PacketResult(seq,
                    OptionalLong.of(index == 0 ? 0 : 5000 + (index % 3) * 250)));
            now += 5 * MS;
        }
        referenceMicros += 100_000;
        controller.onTransportFeedback(new TransportFeedback(2, 1, base, referenceMicros / 64_000,
                feedbackCount++ & 0xFF, List.copyOf(results)), now);
    }

    /// A controller that sent 40,000 packets and the feedback reporting the last 32,766 of them lost, a state of its
    /// own so the other benchmarks' controller is not trained on its history.
    @State(Scope.Thread)
    public static class LostRun {
        private final MonotonicClock clock = () -> 1_000 * MS;
        private GoogleCongestionController controller;
        private TransportFeedback feedback;

        @Setup
        public void setup() {
            controller = new GoogleCongestionController(CongestionConfig.defaults().withClock(clock), false);
            for (var seq = 0; seq < 40_000; seq++) {
                controller.onPacketSent(new SentPacket(seq & 0xFFFF, 1200, clock.nanos(), Priority.VIDEO, false, 1,
                        seq & 0xFFFF));
            }
            var base = (40_000 - 32_766) & 0xFFFF;
            var results = new ArrayList<TransportFeedback.PacketResult>(32_766);
            for (var index = 0; index < 32_766; index++) {
                results.add(new TransportFeedback.PacketResult((base + index) & 0xFFFF, OptionalLong.empty()));
            }
            feedback = new TransportFeedback(2, 1, base, 1, 0, List.copyOf(results));
        }

        @TearDown
        public void tearDown() {
            controller.close();
        }
    }

    /// A controller whose sent packets rotate over `ssrcs` SSRCs.
    @State(Scope.Thread)
    public static class RoundRobin {
        @Param({"8", "64", "65", "128"})
        public int ssrcs;

        private long now = 1_000 * MS;
        private final MonotonicClock clock = () -> now;
        private GoogleCongestionController controller;
        private int sequence;

        @Setup
        public void setup() {
            controller = new GoogleCongestionController(CongestionConfig.defaults().withClock(clock), false);
        }

        @TearDown
        public void tearDown() {
            controller.close();
        }
    }

    /// Reports one sent packet of the next SSRC in turn.
    @Benchmark
    public void packetSentRoundRobin(RoundRobin state) {
        var index = state.sequence++;
        var seq = index & 0xFFFF;
        state.controller.onPacketSent(new SentPacket(seq, 1200, state.now, Priority.VIDEO, false,
                1 + index % state.ssrcs, (index / state.ssrcs) & 0xFFFF));
        state.now += 100_000;
    }

    /// Reports the same feedback of 32,766 lost packets again.
    @Benchmark
    public void lostRunFeedback(LostRun state) {
        state.controller.onTransportFeedback(state.feedback, state.clock.nanos());
    }
}
