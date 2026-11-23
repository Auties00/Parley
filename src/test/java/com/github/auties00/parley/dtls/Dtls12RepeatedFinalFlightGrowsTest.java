package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Field;
import java.time.Duration;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A connected DTLS 1.2 server keeps its last flight (`ChangeCipherSpec`, `Finished`) for the life of the association
/// and sends it again whenever an epoch 0 handshake record arrives, at most once every half retransmission timeout.
/// Nothing authenticates such a record, so anyone who can reach the address can trigger it for as long as the
/// association lives. Every one of those retransmissions adds an entry to the flight's map of sent record numbers,
/// which only DTLS 1.3 acknowledgements ever read and nothing ever removes: the association's memory grows without
/// bound, five entries a second at the default timeout.
@DisplayName("A connected DTLS 1.2 server that repeats its final flight")
class Dtls12RepeatedFinalFlightGrowsTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();

    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    private static final Duration RETRANSMIT = Duration.ofMillis(400);

    @Test
    @DisplayName("keeps a bounded record of what it sent, however many unauthenticated records make it repeat")
    void bounded() throws Exception {
        var time = new AtomicLong(1_000_000_000L);
        try (var link = new MemoryLink()) {
            var client = new DtlsConnection(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
            var server = new DtlsConnection(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_2))
                    .withInitialRetransmit(RETRANSMIT).withClock(time::get));
            var serverError = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), Duration.ofSeconds(10));
                } catch (Throwable throwable) {
                    serverError.set(throwable);
                }
            });
            client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), Duration.ofSeconds(10));
            thread.join(10_000);
            try {
                assertEquals(DtlsState.CONNECTED, server.state(), () -> "server failed: " + serverError.get());
                // an empty epoch 0 handshake fragment: 13-byte record header, 12-byte handshake header
                var forged = new TlsWriter(25).u8(RecordLayer.HANDSHAKE).u16(0xFEFD).u16(0).u48(0).u16(12)
                        .u8(HandshakeMessage.CLIENT_HELLO).u24(0).u16(0).u24(0).u24(0).toByteArray();
                var repeats = 500;
                var sentBefore = link.right.sent.size();
                for (var index = 0; index < repeats; index++) {
                    // half a retransmission timeout apart, the rate the server answers at
                    time.addAndGet(RETRANSMIT.toNanos() / 2);
                    var received = server.statistics().packetsReceived();
                    link.left.inject(forged);
                    var deadline = System.nanoTime() + 5_000_000_000L;
                    while (server.statistics().packetsReceived() == received && System.nanoTime() < deadline) {
                        Thread.onSpinWait();
                    }
                }
                assertEquals(DtlsState.CONNECTED, server.state());
                assertEquals(repeats, link.right.sent.size() - sentBefore, "the server repeats its flight for each");
                var entries = sentRecords(server).size();
                assertTrue(entries <= 16, "the flight of a DTLS 1.2 association, which nothing ever acknowledges, "
                        + "remembers " + entries + " sent record numbers after " + repeats + " forged records");
            } finally {
                client.close();
                server.close();
            }
        }
    }

    /// {@return the record numbers the connection's current flight remembers having sent}
    private static Map<?, ?> sentRecords(DtlsConnection connection) throws Exception {
        Field field = DtlsConnection.class.getDeclaredField("flight");
        field.setAccessible(true);
        var flight = field.get(connection);
        Field records = flight.getClass().getDeclaredField("sentRecords");
        records.setAccessible(true);
        return (Map<?, ?>) records.get(flight);
    }
}
