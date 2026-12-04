package com.github.auties00.parley.transport;

import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.util.Random;
import java.util.concurrent.TimeUnit;

/// The cost [SrtpSendIndexGuard] adds to every RTP packet [SrtpTransport] protects under an encrypting suite: the
/// admission and the record of a packet sent under a new index, which is every packet but a resend. It should not
/// grow with the payload, since the guard reads the header and the tag and never hashes the packet.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class SrtpSendIndexGuardBenchmark {
    @Param({"160", "1200"})
    public int payloadSize;

    private SrtpSendIndexGuard guard;
    private ByteBuffer packet;
    private int sequence;

    @Setup
    public void setup() {
        guard = new SrtpSendIndexGuard(10);
        packet = ByteBuffer.allocate(12 + payloadSize + 10);
        var bytes = new byte[packet.capacity()];
        new Random(3).nextBytes(bytes);
        packet.put(bytes).clear();
        packet.put(0, (byte) 0x80).put(1, (byte) 96).putInt(8, 0x11223344);
    }

    /// Admits a packet under the next index and records its tag, as a first send does.
    @Benchmark
    public SrtpSendIndexGuard.Admission newIndex() {
        packet.putShort(2, (short) sequence++);
        var admission = guard.admit(packet, 0);
        guard.commit(packet);
        return admission;
    }
}
