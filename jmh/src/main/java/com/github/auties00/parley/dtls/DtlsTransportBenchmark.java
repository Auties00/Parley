package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.openjdk.jmh.annotations.*;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.atomic.LongAdder;

/// Application data of 1,000 bytes (an SCTP packet) through two connected DTLS transports on an in-memory datagram
/// path that hands each datagram to the other side's receive path on the sending thread: sealed on one side, then
/// opened and delivered on the other. The `oneWay` group measures one direction, whose allocation per operation is the
/// sealed record, the opened payload and the delivery around them; the `contended` group sends in both directions at
/// once, so each transport seals on one thread while another thread opens a record under its lock.
@State(Scope.Group)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DtlsTransportBenchmark {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// The DTLS version both sides allow.
    @Param({"DTLS_1_2", "DTLS_1_3"})
    public DtlsVersion version;

    private DtlsTransport client;
    private DtlsTransport server;
    private final LongAdder delivered = new LongAdder();
    private byte[] payload;

    /// One end of an in-memory datagram path that hands each datagram to the other end's receiver on the sending
    /// thread, in a buffer the receiver may only read during the call, as a socket reader's would be.
    private static final class Pipe implements DatagramTransport {
        private volatile Pipe peer;
        private volatile PacketReceiver receiver = (_, _) -> {
        };

        @Override
        public void send(ByteBuffer datagram) {
            peer.receiver.receive(datagram, System.nanoTime());
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
        }
    }

    @Setup
    public void setup() throws Exception {
        var a = new Pipe();
        var b = new Pipe();
        a.peer = b;
        b.peer = a;
        var clientCertificate = DtlsCertificate.generateEcdsa();
        var serverCertificate = DtlsCertificate.generateEcdsa();
        client = DtlsTransport.over(a, DtlsConfig.of(clientCertificate).withVersions(Set.of(version)));
        server = DtlsTransport.over(b, DtlsConfig.of(serverCertificate).withVersions(Set.of(version)));
        var failure = new AtomicReference<Throwable>();
        var serverHandshake = Thread.ofVirtual().start(() -> {
            try {
                server.handshakeWithoutSrtp(DtlsRole.SERVER, clientCertificate.fingerprints(), TIMEOUT);
            } catch (Throwable throwable) {
                failure.set(throwable);
            }
        });
        client.handshakeWithoutSrtp(DtlsRole.CLIENT, serverCertificate.fingerprints(), TIMEOUT);
        serverHandshake.join();
        if (failure.get() != null) {
            throw new IllegalStateException(failure.get());
        }
        PacketReceiver count = (packet, _) -> delivered.increment();
        client.applicationData().setReceiver(count);
        server.applicationData().setReceiver(count);
        payload = new byte[1000];
    }

    @TearDown
    public void tearDown() {
        client.close();
        server.close();
    }

    /// Seals a record on the client and opens and delivers it on the server, the only thread of its group.
    @Benchmark
    @Group("oneWay")
    @GroupThreads(1)
    public void sendReceive() throws IOException {
        client.applicationData().send(ByteBuffer.wrap(payload));
    }

    /// Sends from the client to the server while the other thread of the group sends the other way.
    @Benchmark
    @Group("contended")
    @GroupThreads(1)
    public void clientToServer() throws IOException {
        client.applicationData().send(ByteBuffer.wrap(payload));
    }

    /// Sends from the server to the client while the other thread of the group sends the other way.
    @Benchmark
    @Group("contended")
    @GroupThreads(1)
    public void serverToClient() throws IOException {
        server.applicationData().send(ByteBuffer.wrap(payload));
    }
}
