package com.github.auties00.parley.turn;

import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/// Frames one relayed datagram as a TURN ChannelData message into the reused buffer a link sends from, as every
/// datagram relayed over a bound channel is.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class ChannelDataBenchmark {
    @Param({"false", "true"})
    public boolean padded;

    private ByteBuffer frame;
    private ByteBuffer datagram;

    @Setup
    public void setup() {
        frame = ByteBuffer.allocateDirect(ChannelData.HEADER_LENGTH + 0xFFFF);
        datagram = ByteBuffer.allocate(1201);
    }

    /// Frames one 1201-byte datagram, which a stream pads to four bytes.
    @Benchmark
    public int encodeInto() {
        frame.clear();
        ChannelData.encodeInto(frame, 0x4000, datagram.clear(), padded);
        return frame.position();
    }
}
