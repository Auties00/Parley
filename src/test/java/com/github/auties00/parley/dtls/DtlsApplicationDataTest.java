package com.github.auties00.parley.dtls;

import com.github.auties00.parley.bytes.OwnedPacketReceiver;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The application data view's buffers: sealed straight from an exact caller array that stays untouched, and each
/// decrypted payload handed to an owning receiver at the start of an array of its own, which the SCTP adapter keeps as
/// is.
@DisplayName("DTLS application data buffers")
class DtlsApplicationDataTest {
    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsVersion.class, names = {"DTLS_1_2", "DTLS_1_3"})
    @DisplayName("hands each decrypted payload over at the start of an array of its own and leaves the sender's array intact")
    void handsOverPlaintext(DtlsVersion version) throws Exception {
        try (var pair = DtlsSecurityTest.connect(version, Set.of(DtlsCipherSuite.values()))) {
            var owned = new LinkedBlockingQueue<ByteBuffer>();
            var borrowed = new LinkedBlockingQueue<ByteBuffer>();
            pair.server().applicationData().setReceiver(new OwnedPacketReceiver() {
                @Override
                public void receive(ByteBuffer packet, long arrivalNanos) {
                    borrowed.add(packet);
                }

                @Override
                public void receiveOwned(ByteBuffer packet, long arrivalNanos) {
                    owned.add(packet);
                }
            });
            var first = new byte[1000];
            Arrays.fill(first, (byte) 7);
            var second = new byte[1200];
            Arrays.fill(second, (byte) 9);
            pair.client().applicationData().send(ByteBuffer.wrap(first));
            pair.client().applicationData().send(ByteBuffer.wrap(second, 100, 500));
            var one = owned.poll(10, TimeUnit.SECONDS);
            var two = owned.poll(10, TimeUnit.SECONDS);
            assertNotNull(one);
            assertNotNull(two);
            assertTrue(borrowed.isEmpty(), "an owning receiver is never lent a buffer");
            assertTrue(one.hasArray() && one.arrayOffset() == 0 && one.position() == 0 && one.limit() == 1000,
                    "the payload starts its own array, so SCTP parses it without a copy");
            assertArrayEquals(first, Arrays.copyOf(one.array(), one.limit()));
            var expected = new byte[500];
            Arrays.fill(expected, (byte) 9);
            assertArrayEquals(expected, Arrays.copyOfRange(two.array(), two.position(), two.limit()));
            assertNotSame(one.array(), two.array());
            var untouched = new byte[1000];
            Arrays.fill(untouched, (byte) 7);
            assertArrayEquals(untouched, first, "sealing reads the caller's array without changing it");
        }
    }

    /// One end of an in-memory datagram path that hands each datagram to the other end's receiver on the sending
    /// thread, keeping a copy of the last one sent.
    private static final class SynchronousPipe implements DatagramTransport {
        private volatile SynchronousPipe peer;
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

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsVersion.class, names = {"DTLS_1_2", "DTLS_1_3"})
    @DisplayName("receives a datagram it drops as a replay without allocating a record handler, flag or list for it")
    void replayedDatagramAllocatesNothing(DtlsVersion version) throws Exception {
        var a = new SynchronousPipe();
        var b = new SynchronousPipe();
        a.peer = b;
        b.peer = a;
        var clientCertificate = DtlsCertificate.generateEcdsa();
        var serverCertificate = DtlsCertificate.generateEcdsa();
        var timeout = Duration.ofSeconds(20);
        try (var client = DtlsTransport.over(a, DtlsConfig.of(clientCertificate).withVersions(Set.of(version)));
             var server = DtlsTransport.over(b, DtlsConfig.of(serverCertificate).withVersions(Set.of(version)))) {
            var failure = new AtomicReference<Throwable>();
            var serverHandshake = Thread.ofVirtual().start(() -> {
                try {
                    server.handshakeWithoutSrtp(DtlsRole.SERVER, clientCertificate.fingerprints(), timeout);
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            client.handshakeWithoutSrtp(DtlsRole.CLIENT, serverCertificate.fingerprints(), timeout);
            serverHandshake.join();
            if (failure.get() != null) {
                throw new AssertionError(failure.get());
            }
            var delivered = new AtomicInteger();
            server.applicationData().setReceiver((_, _) -> delivered.incrementAndGet());
            client.applicationData().send(ByteBuffer.wrap(new byte[1000]));
            assertEquals(1, delivered.get());
            var datagram = ByteBuffer.wrap(a.last);
            var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
            var rounds = 20_000;
            for (var round = 0; round < rounds; round++) {
                b.receiver.receive(datagram, 0);
            }
            var before = threads.getCurrentThreadAllocatedBytes();
            for (var round = 0; round < rounds; round++) {
                b.receiver.receive(datagram, 0);
            }
            var perDatagram = (threads.getCurrentThreadAllocatedBytes() - before) / (double) rounds;
            assertEquals(1, delivered.get(), "a replayed record is never delivered");
            assertTrue(perDatagram < 1, "a replayed datagram allocates " + perDatagram + " bytes");
        }
    }
}
