package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.time.Duration;
import java.util.Arrays;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A DTLS 1.3 peer that sends more handshake records before an acknowledgement is due than one `ACK` can list (its
/// record number list has a 16-bit length) gets an `ACK` of the newest records, and the handshake fails or completes
/// as it would otherwise, never with an `IllegalStateException` that leaves the transport `CONNECTING`.
@DisplayName("A DTLS 1.3 client whose peer sends thousands of handshake records before it acknowledges")
class AckOfManyRecordsTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("fails its handshake with a DtlsException and moves to FAILED, as for any other hostile flight")
    void handshakeFailsCleanly() throws Exception {
        try (var link = new MemoryLink()) {
            // a long retransmission timeout, so the acknowledgement of a partial flight is due 500 ms after it
            var client = new DtlsConnection(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_3))
                    .withInitialRetransmit(Duration.ofSeconds(2)));
            var server = new DtlsConnection(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_3))
                    .withCookieExchange(false).withInitialRetransmit(Duration.ofSeconds(30)));
            // only the ServerHello record of the server's flight reaches the client
            var helloSent = new AtomicBoolean();
            link.right.dropFilter = datagram -> {
                if (helloSent.compareAndSet(false, true)) {
                    var length = (datagram[11] & 0xFF) << 8 | (datagram[12] & 0xFF);
                    link.right.inject(Arrays.copyOf(datagram, 13 + length));
                }
                return true;
            };
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), Duration.ofSeconds(4));
                } catch (Exception ignored) {
                    // the server never sees the client's flight
                }
            });
            var failure = new AtomicReference<Throwable>();
            var clientThread = Thread.ofVirtual().start(() -> {
                try {
                    client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), Duration.ofSeconds(3));
                } catch (Throwable throwable) {
                    failure.set(throwable);
                }
            });
            var deadline = System.nanoTime() + 3_000_000_000L;
            while (client.negotiatedVersion().isEmpty() && System.nanoTime() < deadline) {
                Thread.sleep(5);
            }
            assertTrue(client.negotiatedVersion().isPresent(), "the client never took the ServerHello");
            // 4200 epoch 2 handshake records, each an empty fragment of the ServerHello the client already has: every
            // one is a repeated message, and every record number is new
            var fragment = new TlsWriter(12).u8(HandshakeMessage.SERVER_HELLO).u24(0).u16(0).u24(0).u24(0).toByteArray();
            for (var datagrams = 0; datagrams < 42; datagrams++) {
                var datagram = new ByteArrayOutputStream();
                for (var count = 0; count < 100; count++) {
                    datagram.writeBytes(server.records().encode(RecordLayer.HANDSHAKE, 2, fragment, 0xFEFD).bytes());
                }
                link.right.inject(datagram.toByteArray());
            }
            clientThread.join(10_000);
            serverThread.join(10_000);
            try {
                assertNotNull(failure.get(), "the handshake completed without the server's flight");
                assertInstanceOf(DtlsException.class, failure.get(), () -> "handshake() threw " + failure.get()
                        + " and left the transport " + client.state() + " with failure " + client.failure());
                assertEquals(DtlsState.FAILED, client.state());
            } finally {
                client.close();
                server.close();
            }
        }
    }
}
