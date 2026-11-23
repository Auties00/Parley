package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that a `KeyUpdate` sent over a lower transport that delivers the peer's acknowledgement on the sending
/// thread still installs the new write keys: the acknowledgement is processed before the send returns, so the
/// flight must carry its action from the start, or the peer moves to the next read epoch while this side keeps
/// writing in the old one.
@DisplayName("A DTLS 1.3 key update over a path that delivers on the sending thread")
class KeyUpdateOverSynchronousPathTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    /// One end of an in-memory path that hands each datagram to the other end's receiver on the sending thread.
    private static final class SynchronousPipe implements DatagramTransport {
        private volatile SynchronousPipe peer;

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

    @Test
    @DisplayName("installs the new keys once acknowledged, and the association keeps carrying data through later updates")
    void updates() throws Exception {
        var a = new SynchronousPipe();
        var b = new SynchronousPipe();
        a.peer = b;
        b.peer = a;
        var timeout = Duration.ofSeconds(20);
        var client = new DtlsConnection(a, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
        var server = new DtlsConnection(b, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
        try {
            var failure = new AtomicReference<Throwable>();
            var serverHandshake = Thread.ofVirtual().start(() -> {
                try {
                    server.handshakeWithoutSrtp(DtlsRole.SERVER, CLIENT.fingerprints(), timeout);
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            client.handshakeWithoutSrtp(DtlsRole.CLIENT, SERVER.fingerprints(), timeout);
            serverHandshake.join();
            if (failure.get() != null) {
                throw new AssertionError(failure.get());
            }
            var deadline = System.nanoTime() + 5_000_000_000L;
            while (!(client.isIdle() && server.isIdle()) && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertTrue(client.isIdle() && server.isIdle(), "the handshake's last flight is still unacknowledged");
            var delivered = new AtomicInteger();
            server.applicationData().setReceiver((_, _) -> delivered.incrementAndGet());
            client.applicationData().setReceiver((_, _) -> delivered.incrementAndGet());
            for (var round = 0; round < 3; round++) {
                var request = round == 1;
                assertDoesNotThrow(() -> client.updateKeys(request), "the client's key update");
                client.applicationData().send(ByteBuffer.wrap(new byte[10]));
                assertDoesNotThrow(() -> server.updateKeys(false), "the server's key update");
                server.applicationData().send(ByteBuffer.wrap(new byte[10]));
            }
            assertEquals(6, delivered.get(), "application data sent after the updates");
            assertEquals(DtlsState.CONNECTED, client.state(), () -> "client failure " + client.failure());
            assertEquals(DtlsState.CONNECTED, server.state(), () -> "server failure " + server.failure());
        } finally {
            client.close();
            server.close();
        }
    }
}
