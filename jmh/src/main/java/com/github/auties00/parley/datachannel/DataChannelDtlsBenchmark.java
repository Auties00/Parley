package com.github.auties00.parley.datachannel;

import com.github.auties00.parley.dtls.DtlsVersion;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

/// One data channel message from a send to its receive on the other side of an SCTP association running over a
/// real DTLS association on an in-memory datagram path: the whole data channel path, with the DTLS record sealing
/// and opening, the hand-over of each decrypted datagram to the SCTP socket, and the RFC 9653 zero checksum the two
/// associations negotiate.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DataChannelDtlsBenchmark {
    /// The DTLS version both sides allow.
    @Param({"DTLS_1_2", "DTLS_1_3"})
    public DtlsVersion version;

    /// The size of one message, in bytes: below one packet, and above several.
    @Param({"1000", "16384"})
    public int size;

    private DtlsDataChannels channels;
    private ByteBuffer payload;

    @Setup
    public void setup() throws Exception {
        channels = DtlsDataChannels.connect(version);
        payload = ByteBuffer.allocate(size);
    }

    @TearDown
    public void tearDown() {
        channels.close();
    }

    /// Sends a binary message and takes it on the other side.
    @Benchmark
    public DataChannelMessage binary() throws Exception {
        channels.local().send(payload);
        return channels.remote().receive();
    }
}
