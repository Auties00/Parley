package com.github.auties00.parley.datachannel;

import com.github.auties00.sctp.association.SctpOptions;
import com.github.auties00.sctp.receive.DataTracker;
import com.github.auties00.sctp.sequence.TransmissionSequenceNumber;
import com.github.auties00.sctp.transmit.RetransmissionTimeoutCalculator;
import org.openjdk.jmh.annotations.*;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/// Feeds the SCTP retransmission timeout estimator one RTT sample, as the association does for every SACK that
/// carries one: on a short path, whose RTO stays clamped to its minimum and so allocates nothing, and on a path whose
/// samples move the RTO, which allocates only the new RTO's `Duration`; and, as the association does next, hands the
/// RTO to the receive side's delayed ack timer, which on a short path allocates nothing either.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SctpRtoBenchmark {
    private static final Duration SHORT = Duration.ofMillis(1);
    private static final Duration[] VARYING = {Duration.ofMillis(180), Duration.ofMillis(420), Duration.ofMillis(260),
            Duration.ofMillis(610)};

    private RetransmissionTimeoutCalculator calculator;
    private DataTracker tracker;
    private int next;

    @Setup(Level.Iteration)
    public void setup() {
        calculator = new RetransmissionTimeoutCalculator(SctpOptions.defaults());
        tracker = new DataTracker(new TransmissionSequenceNumber(1), SctpOptions.defaults());
    }

    /// Observes a sample of a short path, whose RTO is clamped to the minimum.
    @Benchmark
    public Duration observeClamped() {
        calculator.observeRto(SHORT);
        return calculator.rto();
    }

    /// Observes a sample that moves the RTO.
    @Benchmark
    public Duration observeVarying() {
        calculator.observeRto(VARYING[next++ & 3]);
        return calculator.rto();
    }

    /// Observes a sample of a short path and updates the delayed ack timer from the clamped RTO, as every SACK that
    /// measures an RTT does.
    @Benchmark
    public Duration observeAndUpdate() {
        calculator.observeRto(SHORT);
        var rto = calculator.rto();
        tracker.updateRto(rto);
        return rto;
    }
}
