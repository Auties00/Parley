package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// In DTLS 1.3 "the receipt of any record responding to a given flight MUST be taken as an implicit acknowledgement
/// for the entire flight to which it is responding", and "once all the messages in a flight have been acknowledged,
/// the implementation MUST cancel all retransmissions of that flight" (RFC 9147 section 7.2): a client stops sending its
/// `ClientHello` once it took the `ServerHello`, and a server stops sending its flight once part of the client's final
/// flight arrived; the rest of a peer's flight is recovered by ACKs and the peer's own retransmissions.
@DisplayName("A DTLS 1.3 flight answered in part by the peer")
class FlightImplicitAcknowledgement13Test {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    private static final Duration TIMEOUT = Duration.ofSeconds(10);

    @Test
    @DisplayName("is not retransmitted by a client that took the ServerHello but not the rest of the server's flight")
    void noClientHelloAfterServerHello() throws Exception {
        try (var link = new MemoryLink()) {
            // one record per datagram, so the ServerHello travels alone and its encrypted messages apart
            link.right.maxDatagramSize = 150;
            var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
            // the server's encrypted records (unified header, first byte 0b001xxxxx) are lost for the first second
            var start = System.nanoTime();
            link.right.dropFilter = datagram -> (datagram[0] & 0xE0) == 0x20
                    && System.nanoTime() - start < 1_000_000_000L;
            var hellosAfterServerHello = new AtomicInteger();
            link.left.dropFilter = datagram -> {
                // the client's epoch 0 handshake records, first one a ClientHello (13-byte record header)
                if (client.negotiatedVersion().isPresent() && datagram.length > 13
                        && datagram[0] == RecordLayer.HANDSHAKE && datagram[13] == HandshakeMessage.CLIENT_HELLO) {
                    hellosAfterServerHello.incrementAndGet();
                }
                return false;
            };
            var serverError = new AtomicReference<Throwable>();
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), TIMEOUT);
                } catch (Throwable throwable) {
                    serverError.set(throwable);
                }
            });
            try {
                client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
                serverThread.join(TIMEOUT.toMillis());
                assertNull(serverError.get(), "the server failed");
                assertTrue(client.negotiatedVersion().isPresent());
                assertEquals(0, hellosAfterServerHello.get(),
                        "the client sent its ClientHello again after it took the ServerHello");
            } finally {
                client.close();
                server.close();
            }
        }
    }

    @Test
    @DisplayName("is not retransmitted by a server that received part of the client's final flight")
    void noServerFlightAfterClientFinalFlight() throws Exception {
        try (var link = new MemoryLink()) {
            // one record per datagram, so the client's final flight arrives a record at a time
            link.left.maxDatagramSize = 150;
            var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
            // the client's first encrypted record (unified header, first byte 0b001xxxxx) arrives, the rest are lost
            // for the first second and a half
            var start = System.nanoTime();
            var firstPassed = new AtomicBoolean();
            link.left.dropFilter = datagram -> (datagram[0] & 0xE0) == 0x20 && !firstPassed.compareAndSet(false, true)
                    && System.nanoTime() - start < 1_500_000_000L;
            var serverHellosAfterClientRecord = new AtomicInteger();
            link.right.dropFilter = datagram -> {
                // the server's epoch 0 handshake records, the ServerHello among them (13-byte record header)
                if (firstPassed.get() && datagram.length > 13
                        && datagram[0] == RecordLayer.HANDSHAKE && datagram[13] == HandshakeMessage.SERVER_HELLO) {
                    serverHellosAfterClientRecord.incrementAndGet();
                }
                return false;
            };
            var serverError = new AtomicReference<Throwable>();
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), TIMEOUT);
                } catch (Throwable throwable) {
                    serverError.set(throwable);
                }
            });
            try {
                client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
                serverThread.join(TIMEOUT.toMillis());
                assertNull(serverError.get(), "the server failed");
                assertTrue(server.negotiatedVersion().isPresent());
                assertEquals(0, serverHellosAfterClientRecord.get(),
                        "the server sent its flight again after part of the client's final flight arrived");
            } finally {
                client.close();
                server.close();
            }
        }
    }
}
