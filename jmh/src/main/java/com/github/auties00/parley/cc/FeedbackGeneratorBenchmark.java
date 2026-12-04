package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.MonotonicClock;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.time.Instant;
import java.time.InstantSource;
import java.util.concurrent.TimeUnit;

/// The receive side of congestion control per received packet: two video SSRCs interleaved 1 ms apart, the RFC 8888
/// generator reporting every 256 packets and the REMB generator processing every 256 packets. The allocation gate
/// keeps recording a packet free of allocation; what a report allocates is shared by the 256 packets it covers.
///
/// The `Jumping` cases record packets of a peer whose sequence number jumps by the generator's whole window on every
/// packet, so every packet restarts the window (`ccfbJumping`, after the ring grew to the whole window) or starts
/// the transport-wide generator over (`twccJumping`); `twcc` is the orderly peer they compare with. A restart costs
/// as much as an orderly packet: clearing the ring instead made them 40 to 70 times slower.
///
/// `ccfbSsrcs` records packets rotating over `ssrcs` SSRCs, as a receiver of a large conference on one transport gets
/// them, reporting every 1,000 and checking the feedback reports every packet: past 64 SSRCs the generator once
/// forgot a stream on every packet, allocating 3 KB and reporting one packet in sixteen.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class FeedbackGeneratorBenchmark {
    private static final long MS = 1_000_000L;

    private long now = 1_000 * MS;
    private final MonotonicClock clock = () -> now;
    private CongestionControlFeedbackGenerator ccfb;
    private CongestionControlFeedbackGenerator ccfbJumping;
    private TransportFeedbackGenerator twcc;
    private TransportFeedbackGenerator twccJumping;
    private RembGenerator remb;
    private int sequence;
    private long sendNanos;

    @Setup
    public void setup(Blackhole blackhole) {
        ccfb = CongestionControlFeedbackGenerator.create(1, clock, InstantSource.fixed(Instant.EPOCH),
                blackhole::consume, CongestionControlFeedbackGenerator.DEFAULT_INTERVAL);
        remb = RembGenerator.create(1, clock, blackhole::consume);
        ccfbJumping = CongestionControlFeedbackGenerator.create(1, clock, InstantSource.fixed(Instant.EPOCH),
                blackhole::consume, CongestionControlFeedbackGenerator.DEFAULT_INTERVAL);
        // A window from 0 to 0x3FFF grows the ring to its largest
        ccfbJumping.onPacketReceived(0x1000, 0, now);
        ccfbJumping.onPacketReceived(0x1000, 0x3FFF, now);
        twcc = TransportFeedbackGenerator.create(1, clock, blackhole::consume);
        twccJumping = TransportFeedbackGenerator.create(1, clock, blackhole::consume);
    }

    @TearDown
    public void tearDown() {
        ccfb.close();
        ccfbJumping.close();
        twcc.close();
        twccJumping.close();
        remb.close();
    }

    /// Records one received packet in the RFC 8888 generator, reporting every 256.
    @Benchmark
    public void ccfb() {
        var index = sequence++;
        now += MS;
        ccfb.onPacketReceived(0x1000 + (index & 1), (index >> 1) & 0xFFFF, now);
        if ((index & 0xFF) == 0xFF) {
            ccfb.sendFeedback();
        }
    }

    /// Records one received packet in the REMB generator, processing its timer every 256.
    @Benchmark
    public void remb() {
        var index = sequence++;
        now += MS;
        sendNanos += MS;
        var absSendTime = (int) (((sendNanos << 18) / 1_000_000_000L) & 0xFFFFFF);
        remb.onPacketReceived(0x1000 + (index & 1), absSendTime, 1200, now);
        if ((index & 0xFF) == 0xFF) {
            remb.process();
        }
    }

    /// Records one received packet in the RFC 8888 generator from a peer whose sequence number jumps by the whole
    /// window, so every packet restarts it.
    @Benchmark
    public void ccfbJumping() {
        var index = sequence++;
        now += MS;
        ccfbJumping.onPacketReceived(0x1000, (0x3FFF + (index + 1) * CongestionControlFeedbackGenerator.MAX_WINDOW)
                & 0xFFFF, now);
    }

    /// Records one received packet in the transport-wide generator, reporting every 256.
    @Benchmark
    public void twcc() {
        var index = sequence++;
        now += MS;
        twcc.onPacketReceived(0x1000, index & 0xFFFF, 1200, now);
        if ((index & 0xFF) == 0xFF) {
            twcc.sendFeedback();
        }
    }

    /// An RFC 8888 generator fed by `ssrcs` SSRCs in turn, counting the packets its feedback reports received.
    @State(Scope.Thread)
    public static class Ssrcs {
        @Param({"1", "64", "65", "128"})
        public int ssrcs;

        private long now = 1_000 * MS;
        private int index;
        private long received;
        private long reported;
        private CongestionControlFeedbackGenerator generator;

        @Setup
        public void setup() {
            generator = CongestionControlFeedbackGenerator.create(1, () -> now, InstantSource.fixed(Instant.EPOCH),
                    packet -> {
                        for (var report : ((com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback) packet)
                                .reports()) {
                            for (var metric : report.metrics()) {
                                reported += metric.received() ? 1 : 0;
                            }
                        }
                    }, CongestionControlFeedbackGenerator.DEFAULT_INTERVAL);
        }

        @TearDown
        public void tearDown() {
            generator.sendFeedback();
            generator.close();
            if (reported != received) {
                throw new IllegalStateException("feedback reported " + reported + " of " + received + " packets");
            }
        }
    }

    /// Records one received packet of the next SSRC in turn in the RFC 8888 generator, reporting every 1,000.
    @Benchmark
    public void ccfbSsrcs(Ssrcs state) {
        var index = state.index++;
        state.now += 100_000;
        state.generator.onPacketReceived(0x1000 + index % state.ssrcs, (index / state.ssrcs) & 0xFFFF, state.now);
        state.received++;
        if (index % 1000 == 999) {
            state.generator.sendFeedback();
        }
    }

    /// Records one received packet in the transport-wide generator from a peer whose sequence number jumps past the
    /// restart limit on every packet, so every packet starts the generator over.
    @Benchmark
    public void twccJumping() {
        var index = sequence++;
        now += MS;
        twccJumping.onPacketReceived(0x1000, (index * 0x4001) & 0xFFFF, 1200, now);
    }
}
