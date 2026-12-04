package com.github.auties00.parley.transport;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.openjdk.jmh.annotations.*;
import org.openjdk.jmh.infra.Blackhole;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Random;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/// SRTP unprotection by one [SrtpTransport] that several threads feed at once, each with its own source, as the
/// readers of several ICE sockets (or the RTP and RTCP readers) do: the shared per-packet state of the receive path
/// is what the threads contend on.
@State(Scope.Benchmark)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
@Threads(4)
public class SrtpSharedReceiveBenchmark {
    /// The receiving transport every thread delivers to.
    private SrtpTransport receiver;

    /// The receive callback of [#receiver]'s lower transport.
    private volatile PacketReceiver lower;

    /// The source of each thread's sender.
    private final AtomicInteger sources = new AtomicInteger();

    @Setup
    public void setup(Blackhole blackhole) {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        receiver = SrtpTransport.sdes(new Lower(), SrtpBenchmark.crypto(suite, 2), SrtpBenchmark.crypto(suite, 1));
        receiver.setRtpReceiver((datagram, _) -> blackhole.consume(datagram.get(datagram.position() + 12)));
    }

    @TearDown
    public void tearDown() {
        receiver.close();
    }

    /// The lower transport of [#receiver], which only records its receive callback.
    private final class Lower implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) {
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            lower = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1500;
        }

        @Override
        public void close() {
        }
    }

    /// One thread's sender, under the shared key but with a source of its own.
    @State(Scope.Thread)
    public static class Sender {
        private SrtpTransport sender;
        private ByteBuffer packet;
        private byte[] payload;
        private int ssrc;
        private int sequence;
        private long timestamp;

        @Setup
        public void setup(SrtpSharedReceiveBenchmark shared) {
            var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
            ssrc = 0x11223300 | shared.sources.incrementAndGet();
            sender = SrtpTransport.sdes(new DatagramTransport() {
                @Override
                public void send(ByteBuffer datagram) {
                    shared.lower.receive(datagram, 0);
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
            }, SrtpBenchmark.crypto(suite, 1), SrtpBenchmark.crypto(suite, 2));
            packet = ByteBuffer.allocate(12 + 1200 + 64);
            payload = new byte[1200];
            new Random(ssrc).nextBytes(payload);
        }

        @TearDown
        public void tearDown() {
            sender.close();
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

    /// Protects one packet on this thread's sender and unprotects it at the shared receiver.
    @Benchmark
    public void protectUnprotectShared(Sender sender) throws IOException {
        sender.sender.sendRtp(sender.next());
    }
}
