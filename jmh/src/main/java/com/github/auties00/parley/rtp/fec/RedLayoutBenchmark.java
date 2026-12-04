package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.rtp.RtpFormatException;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.TimeUnit;

/// Parsing the block layout of one RED payload (RFC 2198) into a reused layout, as a receive stream does for every
/// RED packet:
///
/// - `single`: a 1,001-byte payload of one primary block, every media and FEC packet of ULPFEC in RED.
/// - `redundant`: an Opus primary of 120 bytes with one redundant copy of the previous frame.
///
/// With `-prof gc` both allocate nothing: the layout keeps the payload types, offsets and data places in arrays it
/// reuses, and the data are read where they lie.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class RedLayoutBenchmark {
    /// The payload's shape.
    @Param({"single", "redundant"})
    public String payload;

    private final Red.Layout layout = new Red.Layout();
    private ByteBuffer red;

    @Setup
    public void setup() {
        if (payload.equals("single")) {
            red = ByteBuffer.allocate(1001).put(0, (byte) 96);
        } else {
            red = Red.encode(List.of(new Red.Redundant(111, 960, ByteBuffer.allocate(120))), 111,
                    ByteBuffer.allocate(120));
        }
    }

    /// Parses the payload and returns the place of its primary block.
    @Benchmark
    public int parse() throws RtpFormatException {
        var count = layout.parse(red, 0, red.limit());
        return layout.start(count - 1) + layout.length(count - 1);
    }
}
