package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsVersion;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/// The one-way latency of one 1 KB data channel message over DTLS 1.2, sampled per message: from the send on one
/// side to its receive on the other, over the path of [DataChannelDtlsBenchmark], whose average hides the tail that
/// each wake-up of another thread on the way adds.
///
/// Run with `-prof com.github.auties00.parley.jmh.ThreadParkProfiler` to count the parks each message costs.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.SampleTime)
@OutputTimeUnit(TimeUnit.MICROSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DataChannelDtlsLatencyBenchmark {
    private DtlsDataChannels channels;
    private ByteBuffer payload;

    @Setup
    public void setup() throws Exception {
        channels = DtlsDataChannels.connect(DtlsVersion.DTLS_1_2);
        payload = ByteBuffer.allocate(1000);
    }

    @TearDown
    public void tearDown() {
        channels.close();
    }

    /// Sends a 1 KB binary message and takes it on the other side.
    @Benchmark
    public DataChannelMessage oneWay() throws Exception {
        channels.local().send(payload);
        return channels.remote().receive();
    }
}
