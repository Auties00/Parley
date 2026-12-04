package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/// SRTP protection through one [SrtpTransport] shared by two sending threads, each on its own SSRC, over a lower
/// path whose send spins for [#sendNanos] like a socket write.
///
/// Every SSRC, RTP and RTCP of a BUNDLE transport share one protection lock. While the lower send runs under it, the
/// total rate stays at one thread's `1/(protect + send)` whatever the thread count; with the send after it, one
/// thread's protection overlaps the other's send and the pair approaches `1/max(protect, send)`.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.Throughput)
@OutputTimeUnit(TimeUnit.SECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
@Threads(2)
public class SrtpContendedBenchmark {
    @Param({"AES_CM_128_HMAC_SHA1_80", "AEAD_AES_128_GCM"})
    public String suite;

    /// How long the lower send spins, in nanoseconds; `0` measures the protection alone.
    @Param({"0", "8000"})
    public long sendNanos;

    private SrtpTransport sender;

    private final AtomicInteger nextSsrc = new AtomicInteger(0x1000);

    /// A path that spins for [#sendNanos] per datagram and drops it.
    final class SpinningPath implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) {
            var end = System.nanoTime() + sendNanos;
            while (System.nanoTime() < end) {
                Thread.onSpinWait();
            }
            datagram.position(datagram.limit());
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
        }

        @Override
        public int maxDatagramSize() {
            return 1500;
        }

        @Override
        public void close() {
        }
    }

    /// The packet one sending thread protects, on an SSRC of its own.
    @State(Scope.Thread)
    public static class Sender {
        private ByteBuffer packet;
        private byte[] payload;
        private int ssrc;
        private int sequence;
        private long timestamp;

        @Setup
        public void setup(SrtpContendedBenchmark benchmark) {
            ssrc = benchmark.nextSsrc.getAndIncrement();
            packet = ByteBuffer.allocate(12 + 1200 + 64);
            payload = new byte[1200];
            new Random(ssrc).nextBytes(payload);
        }

        ByteBuffer next() {
            var seq = sequence++ & 0xFFFF;
            timestamp += 3000;
            packet.clear();
            packet.put((byte) 0x80).put((byte) 96).putShort((short) seq).putInt((int) timestamp).putInt(ssrc)
                    .put(payload);
            return packet.flip();
        }
    }

    @Setup
    public void setup() {
        var cryptoSuite = SrtpCryptoSuite.valueOf(suite);
        sender = SrtpTransport.sdes(new SpinningPath(), SrtpBenchmark.crypto(cryptoSuite, 1),
                SrtpBenchmark.crypto(cryptoSuite, 2));
    }

    @TearDown
    public void tearDown() {
        sender.close();
    }

    /// Protects and sends one packet of this thread's SSRC, in place.
    @Benchmark
    public void protectContended(Sender thread) throws IOException {
        sender.sendRtp(thread.next());
    }
}
