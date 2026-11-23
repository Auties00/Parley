package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The application data view of a DTLS association promises, as every [DatagramTransport] does, that no receiver call
/// starts after its `close()` returns, including for payloads a second reader thread queued while the first one was
/// still inside the receiver.
@DisplayName("DTLS application data receiver after close")
@Timeout(60)
class DtlsApplicationReceiverAfterCloseTest {
    /// One end of an in-memory path that hands each datagram to the other end's receiver on the sending thread.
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

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsVersion.class, names = {"DTLS_1_2", "DTLS_1_3"})
    @DisplayName("no application data reaches the receiver once the application data view's close returned")
    void noDeliveryAfterClose(DtlsVersion version) throws Exception {
        var a = new Pipe();
        var b = new Pipe();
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
            // captures three application data records without delivering them
            var lowerReceiver = b.receiver;
            var records = new ArrayList<byte[]>();
            b.receiver = (packet, _) -> {
                var copy = new byte[packet.remaining()];
                packet.duplicate().get(copy);
                records.add(copy);
            };
            for (var index = 0; index < 3; index++) {
                client.applicationData().send(ByteBuffer.wrap(new byte[]{(byte) index, 1, 2, 3}));
            }
            b.receiver = lowerReceiver;
            assertEquals(3, records.size());

            var entered = new CountDownLatch(1);
            var release = new CountDownLatch(1);
            var closed = new AtomicBoolean();
            var afterClose = new AtomicInteger();
            var delivered = new AtomicInteger();
            var view = server.applicationData();
            view.setReceiver((packet, _) -> {
                if (closed.get()) {
                    afterClose.incrementAndGet();
                }
                if (delivered.getAndIncrement() == 0) {
                    entered.countDown();
                    try {
                        release.await();
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                }
            });
            // the first reader delivers the first record and stays in the receiver
            var firstReader = Thread.ofVirtual().start(() -> lowerReceiver.receive(ByteBuffer.wrap(records.get(0)),
                    System.nanoTime()));
            assertTrue(entered.await(10, TimeUnit.SECONDS));
            // a second reader (another socket of the same path) decrypts two more records while the first delivers
            lowerReceiver.receive(ByteBuffer.wrap(records.get(1)), System.nanoTime());
            lowerReceiver.receive(ByteBuffer.wrap(records.get(2)), System.nanoTime());
            // the close waits for the first reader's call, which started before it, so the call is released after a
            // moment either way
            var closer = Thread.ofVirtual().start(() -> {
                view.close();
                closed.set(true);
            });
            closer.join(Duration.ofMillis(200));
            release.countDown();
            closer.join(10_000);
            firstReader.join(10_000);
            assertTrue(closed.get(), "the close did not return");
            assertEquals(0, afterClose.get(), "receiver calls that started after close() returned (of "
                    + delivered.get() + " deliveries)");
        }
    }
}
