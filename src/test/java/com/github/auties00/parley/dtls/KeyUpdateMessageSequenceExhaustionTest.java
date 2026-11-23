package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Every DTLS 1.3 `KeyUpdate` is a new handshake message, and RFC 9147 section 5.2 gives `message_seq` 16 bits and
/// never resets it. A wrapped number is taken by the peer for a retransmission and never processed, so the peer never
/// installs the next read epoch while the sender moves to it: the suite checks that the updates are refused once the
/// sequence is exhausted and the association keeps delivering application data.
@DisplayName("A DTLS 1.3 association whose client exhausts the 16-bit handshake message sequence with key updates")
class KeyUpdateMessageSequenceExhaustionTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    /// More updates than the 65,532 a client can send before its `message_seq` would pass 65,535.
    private static final int UPDATES = 65_540;

    @Test
    @Timeout(value = 10, unit = TimeUnit.MINUTES)
    @DisplayName("refuses the update once the message sequence is exhausted and keeps delivering application data")
    void refusesExhaustedSequence() throws Exception {
        try (var link = new MemoryLink()) {
            var client = new DtlsConnection(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
            var server = new DtlsConnection(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_3))
                    .withCookieExchange(false));
            try {
                var timeout = Duration.ofSeconds(20);
                var failure = new AtomicReference<Throwable>();
                var serverThread = Thread.ofVirtual().start(() -> {
                    try {
                        server.handshakeWithoutSrtp(DtlsRole.SERVER, CLIENT.fingerprints(), timeout);
                    } catch (Throwable throwable) {
                        failure.set(throwable);
                    }
                });
                client.handshakeWithoutSrtp(DtlsRole.CLIENT, SERVER.fingerprints(), timeout);
                serverThread.join();
                if (failure.get() != null) {
                    throw new AssertionError(failure.get());
                }
                awaitIdle(client, Duration.ofSeconds(5));
                var delivered = new AtomicInteger();
                server.applicationData().setReceiver((_, _) -> delivered.incrementAndGet());
                var performed = 0;
                String refusal = null;
                for (var update = 1; update <= UPDATES; update++) {
                    try {
                        client.updateKeys(false);
                    } catch (IllegalStateException | IOException exception) {
                        refusal = String.valueOf(exception);
                        break;
                    }
                    if (!awaitIdle(client, Duration.ofSeconds(3))) {
                        break;
                    }
                    performed = update;
                }
                assertTrue(refusal != null && refusal.contains("exhausted"),
                        "no update was refused after " + performed + " acknowledged key updates: " + refusal);
                assertEquals(DtlsState.CONNECTED, client.state());
                assertEquals(DtlsState.CONNECTED, server.state());
                client.applicationData().send(ByteBuffer.wrap(new byte[16]));
                var deadline = System.nanoTime() + 3_000_000_000L;
                while (delivered.get() == 0 && System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                var summary = "after " + performed + " key updates; the server's newest read epoch is "
                        + server.records().newestReadEpoch13() + ", server stats " + server.statistics();
                assertEquals(1, delivered.get(), "application data was not delivered " + summary);
                assertTrue(client.isIdle(), "a key update is stuck unacknowledged " + summary);
            } finally {
                client.close();
                server.close();
            }
        }
    }

    /// Waits until the connection has no flight awaiting acknowledgement.
    private static boolean awaitIdle(DtlsConnection connection, Duration timeout) {
        var deadline = System.nanoTime() + timeout.toNanos();
        while (!connection.isIdle()) {
            if (System.nanoTime() - deadline > 0) {
                return false;
            }
            Thread.onSpinWait();
        }
        return true;
    }
}
