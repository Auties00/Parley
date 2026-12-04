package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.openjdk.jmh.annotations.*;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/// The receive path of a connected DTLS transport alone: one application data datagram the client sealed, handed to
/// the server's receive path again on every operation as a network duplicate would be. The record layer parses the
/// datagram, selects its read epoch, unmasks the DTLS 1.3 record number and drops the record on its replay window
/// before any AEAD open, so the operation allocates nothing a received datagram does not need: the per-datagram record
/// handler, repeat flag, record list and its iterator, the epoch map iterator and the copy of the DTLS 1.3 header each
/// once added to it, before the record was even opened.
///
/// `replayedWithoutEscapeAnalysis` runs `replayed` with escape analysis off, so its allocation counts every object the
/// path creates per datagram on any runner.
@State(Scope.Thread)
@BenchmarkMode(Mode.AverageTime)
@OutputTimeUnit(TimeUnit.NANOSECONDS)
@Warmup(iterations = 3, time = 1)
@Measurement(iterations = 5, time = 1)
@Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector"})
public class DtlsReceiveBenchmark {
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// The DTLS version both sides allow.
    @Param({"DTLS_1_2", "DTLS_1_3"})
    public DtlsVersion version;

    private DtlsTransport client;
    private DtlsTransport server;
    private Pipe serverEnd;
    private ByteBuffer datagram;

    /// One end of an in-memory datagram path that hands each datagram to the other end's receiver on the sending
    /// thread, keeping a copy of the last one sent.
    private static final class Pipe implements DatagramTransport {
        private volatile Pipe peer;
        private volatile PacketReceiver receiver = (_, _) -> {
        };
        private volatile byte[] last;

        @Override
        public void send(ByteBuffer datagram) {
            var copy = new byte[datagram.remaining()];
            datagram.duplicate().get(copy);
            last = copy;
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
        serverEnd = b;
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
        var received = new AtomicReference<Boolean>(false);
        server.applicationData().setReceiver((_, _) -> received.set(true));
        client.applicationData().send(ByteBuffer.wrap(new byte[1000]));
        if (!received.get()) {
            throw new IllegalStateException("the record was not delivered");
        }
        datagram = ByteBuffer.wrap(a.last);
        server.applicationData().setReceiver((_, _) -> {
            throw new IllegalStateException("a replayed record was delivered");
        });
    }

    @TearDown
    public void tearDown() {
        client.close();
        server.close();
    }

    /// Hands the server the datagram it already received.
    @Benchmark
    public void replayed() {
        serverEnd.receiver.receive(datagram, 0);
    }

    /// Runs `replayed` with escape analysis off.
    @Benchmark
    @Fork(value = 1, jvmArgsAppend = {"--add-modules=jdk.incubator.vector", "-XX:-DoEscapeAnalysis"})
    public void replayedWithoutEscapeAnalysis() {
        replayed();
    }
}
