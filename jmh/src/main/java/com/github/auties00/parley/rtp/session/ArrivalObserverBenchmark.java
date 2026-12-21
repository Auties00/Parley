package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.bytes.PacketArrivalSink;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;

/// The `audio` path of [MediaPipelineBenchmark] with an arrival observer on the receiving session, with escape
/// analysis off, so the allocation per operation counts the objects the session builds to report each arrival
/// wherever the compiler does not inline the observer into the session's receive path, as in a peer connection.
///
/// - `primitive`: an observer that takes the arrival as primitives, as a peer connection's does; it allocates nothing
///   per packet.
/// - `record`: an application's observer, which is given a [PacketArrival] with its optional extension values.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
public class ArrivalObserverBenchmark {
    @Param({"primitive", "record"})
    public String observer;

    private final MediaPipelineBenchmark pipeline = new MediaPipelineBenchmark();
    private long arrivals;

    /// The observer of `primitive`.
    final class PrimitiveObserver implements Consumer<PacketArrival>, PacketArrivalSink {
        @Override
        public void onArrival(long ssrc, int payloadType, int sequence, int sizeBytes, int transportSequence,
                              int absSendTime, long rtpTimestamp, java.nio.ByteBuffer buffer, long element,
                              long arrivalNanos) {
            arrivals += transportSequence + absSendTime + sizeBytes;
        }

        @Override
        public void accept(PacketArrival arrival) {
            throw new IllegalStateException("the session built an arrival record for a primitive observer");
        }
    }

    @Setup
    public void setup() {
        pipeline.media = "audio";
        pipeline.setup(observer.equals("primitive") ? new PrimitiveObserver()
                : (Consumer<PacketArrival>) arrival -> arrivals += arrival.transportSequence().orElse(0)
                + arrival.absSendTime().orElse(0) + arrival.sizeBytes());
    }

    @TearDown
    public void tearDown() {
        pipeline.tearDown();
    }

    /// Sends one Opus frame through both sessions.
    @Benchmark
    public long sendReceive() throws IOException {
        return pipeline.sendReceive() + arrivals;
    }
}
