package com.github.auties00.parley.dtls;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.IntPredicate;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Flights and their acknowledgement and retransmission: unauthenticated DTLS 1.3 acknowledgements during the
/// handshake, post-handshake flights the lower transport fails to send, and the record sequence number of a DTLS 1.2
/// `HelloVerifyRequest`.
@DisplayName("DtlsTransport flights")
class DtlsFlightTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();
    private static final Duration TIMEOUT = Duration.ofSeconds(8);
    private static final Duration RETRANSMIT = Duration.ofMillis(150);

    /// A transport over a link endpoint whose sends fail, with an `IOException`, on the calls a predicate selects,
    /// numbered from 1 since the last [#arm(IntPredicate)].
    private static final class FailingTransport implements DatagramTransport {
        private final DatagramTransport delegate;
        private final AtomicInteger calls = new AtomicInteger();
        private volatile IntPredicate failing = _ -> false;

        private FailingTransport(DatagramTransport delegate) {
            this.delegate = delegate;
        }

        void arm(IntPredicate failing) {
            calls.set(0);
            this.failing = failing;
        }

        @Override
        public void send(ByteBuffer datagram) throws IOException {
            if (failing.test(calls.incrementAndGet())) {
                throw new IOException("no ICE candidate pair is selected");
            }
            delegate.send(datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            delegate.setReceiver(receiver);
        }

        @Override
        public int maxDatagramSize() {
            return delegate.maxDatagramSize();
        }

        @Override
        public void close() {
            delegate.close();
        }
    }

    /// The two ends of a completed handshake.
    private record Pair(DtlsConnection client, DtlsConnection server) implements AutoCloseable {
        @Override
        public void close() {
            client.close();
            server.close();
        }
    }

    private static DtlsConfig config(DtlsCertificate certificate, DtlsVersion version, boolean cookies,
                                     Duration retransmit) {
        return DtlsConfig.of(certificate).withVersions(Set.of(version)).withInitialRetransmit(retransmit)
                .withCookieExchange(cookies);
    }

    /// Runs a handshake over two lower transports, the server in the background.
    ///
    /// @throws DtlsException if the client's handshake fails
    private static Pair connect(DatagramTransport clientLower, DatagramTransport serverLower, DtlsVersion version,
                                boolean cookies) throws Exception {
        return connect(clientLower, serverLower, version, cookies, RETRANSMIT);
    }

    /// Runs a handshake over two lower transports with an initial retransmission timeout, the server in the
    /// background.
    ///
    /// @throws DtlsException if the client's handshake fails
    private static Pair connect(DatagramTransport clientLower, DatagramTransport serverLower, DtlsVersion version,
                                boolean cookies, Duration retransmit) throws Exception {
        var client = new DtlsConnection(clientLower, config(CLIENT, version, cookies, retransmit));
        var server = new DtlsConnection(serverLower, config(SERVER, version, cookies, retransmit));
        var serverError = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), TIMEOUT);
            } catch (Throwable throwable) {
                serverError.set(throwable);
            }
        });
        try {
            client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
        } catch (Exception exception) {
            client.close();
            server.close();
            throw exception;
        } finally {
            thread.join(TIMEOUT.toMillis());
        }
        if (serverError.get() != null) {
            throw new AssertionError("server failed", serverError.get());
        }
        return new Pair(client, server);
    }

    /// {@return a plaintext epoch 0 `ACK` record with a body of `body`}
    private static byte[] plaintextAck(long sequence, byte[] body) {
        var writer = new TlsWriter(13 + body.length).u8(RecordLayer.ACK).u16(0xFEFD).u16(0).u48(sequence)
                .vector16(body);
        return writer.toByteArray();
    }

    /// {@return an `ACK` body listing epoch 2 record numbers 0 to `count - 1`}
    private static byte[] epochTwoAck(int count) {
        var writer = new TlsWriter(2 + 16 * count);
        var list = writer.open16();
        for (var sequence = 0; sequence < count; sequence++) {
            writer.u64(2).u64(sequence);
        }
        writer.close(list);
        return writer.toByteArray();
    }

    /// {@return the 48-bit record sequence number of a record with a 13-byte header}
    private static long plaintextSequence(byte[] record) {
        var sequence = 0L;
        for (var index = 5; index < 11; index++) {
            sequence = sequence << 8 | (record[index] & 0xFF);
        }
        return sequence;
    }

    @Nested
    @DisplayName("unauthenticated DTLS 1.3 acknowledgements")
    class SpoofedAcks {
        @Test
        @DisplayName("ignores an epoch 0 ACK of the server's lost encrypted flight and retransmits it")
        void lostFlight() throws Exception {
            try (var link = new MemoryLink()) {
                var hellos = new AtomicInteger();
                link.right.dropFilter = datagram -> {
                    if (datagram[0] == RecordLayer.HANDSHAKE && hellos.incrementAndGet() == 1) {
                        link.left.inject(plaintextAck(0x100, epochTwoAck(16)));
                        return true;
                    }
                    // the rest of the first transmission is lost too
                    return hellos.get() == 1;
                };
                try (var pair = connect(link.left, link.right, DtlsVersion.DTLS_1_3, false)) {
                    assertEquals(DtlsState.CONNECTED, pair.client().state());
                    assertTrue(hellos.get() >= 2, "the server never retransmitted its flight");
                }
            }
        }

        @Test
        @DisplayName("drops a malformed epoch 0 ACK instead of failing the handshake")
        void malformedAck() throws Exception {
            try (var link = new MemoryLink()) {
                var injected = new AtomicBoolean();
                link.right.dropFilter = datagram -> {
                    if (injected.compareAndSet(false, true)) {
                        // the list claims 16 bytes and carries one
                        link.left.inject(plaintextAck(0x101, HexFormat.of().parseHex("001000")));
                        link.left.inject(plaintextAck(0x102, HexFormat.of().parseHex("0011" + "00".repeat(17))));
                    }
                    return false;
                };
                try (var pair = connect(link.left, link.right, DtlsVersion.DTLS_1_3, false)) {
                    assertEquals(DtlsState.CONNECTED, pair.server().state());
                    assertTrue(pair.server().statistics().recordsDropped() >= 2);
                }
            }
        }

        @Test
        @DisplayName("completes over a lossy link while forged ACKs of every shape arrive with each server datagram")
        void fuzz() throws Exception {
            var random = FuzzInputs.random(9147);
            for (var round = 0; round < Math.min(FuzzInputs.iterations(6), 60); round++) {
                try (var link = new MemoryLink(new MemoryLink.Conditions(0.1, 0.05, 0.1, round + 1))) {
                    var sequence = new AtomicInteger(0x200);
                    link.right.dropFilter = _ -> {
                        for (var index = 0; index < 4; index++) {
                            byte[] body;
                            synchronized (random) {
                                body = switch (random.nextInt(3)) {
                                    case 0 -> epochTwoAck(random.nextInt(24));
                                    case 1 -> {
                                        var bytes = new byte[random.nextInt(40)];
                                        random.nextBytes(bytes);
                                        yield bytes;
                                    }
                                    default -> {
                                        var bytes = epochTwoAck(1 + random.nextInt(8));
                                        bytes[random.nextInt(bytes.length)] ^= (byte) (1 << random.nextInt(8));
                                        yield java.util.Arrays.copyOf(bytes, random.nextInt(bytes.length + 1));
                                    }
                                };
                            }
                            link.left.inject(plaintextAck(sequence.incrementAndGet(), body));
                        }
                        return false;
                    };
                    try (var pair = connect(link.left, link.right, DtlsVersion.DTLS_1_3, false)) {
                        assertEquals(DtlsState.CONNECTED, pair.client().state(), "round " + round);
                    }
                }
            }
        }
    }

    @Nested
    @DisplayName("post-handshake flights the lower transport fails to send")
    class FailedSends {
        @Test
        @DisplayName("retransmits a KeyUpdate whose first send failed instead of throwing")
        void failedFirstSend() throws Exception {
            try (var link = new MemoryLink()) {
                var lower = new FailingTransport(link.left);
                try (var pair = connect(lower, link.right, DtlsVersion.DTLS_1_3, false)) {
                    lower.arm(call -> call == 1);
                    assertDoesNotThrow(() -> pair.client().updateKeys(false));
                    awaitUpdated(pair.client(), 4);
                    assertCarriesData(pair);
                }
            }
        }

        @Test
        @DisplayName("keeps retransmitting a lost KeyUpdate after a retransmission failed to send")
        void failedRetransmission() throws Exception {
            try (var link = new MemoryLink()) {
                var lower = new FailingTransport(link.left);
                try (var pair = connect(lower, link.right, DtlsVersion.DTLS_1_3, false)) {
                    var dropped = new AtomicBoolean();
                    link.left.dropFilter = _ -> dropped.compareAndSet(false, true);
                    lower.arm(call -> call == 2);
                    pair.client().updateKeys(false);
                    awaitUpdated(pair.client(), 4);
                    assertTrue(dropped.get());
                    assertCarriesData(pair);
                }
            }
        }

        @Test
        @DisplayName("still sends the application record when the automatic KeyUpdate before it fails to send")
        void failedAutomaticUpdate() throws Exception {
            try (var link = new MemoryLink()) {
                var lower = new FailingTransport(link.left);
                try (var pair = connect(lower, link.right, DtlsVersion.DTLS_1_3, false)) {
                    pair.client().records().limitsForTesting(5, RecordLayer.MAX_RECORDS_13, RecordLayer.INTEGRITY_LIMIT);
                    var received = new CountDownLatch(8);
                    pair.server().applicationData().setReceiver((packet, arrivalNanos) -> received.countDown());
                    // the fifth record reaches the update threshold: its send makes the KeyUpdate the fifth call
                    lower.arm(call -> call == 5);
                    for (var index = 0; index < 8; index++) {
                        var payload = ByteBuffer.wrap(new byte[]{(byte) index});
                        assertDoesNotThrow(() -> pair.client().applicationData().send(payload), "record " + index);
                    }
                    assertTrue(received.await(5, TimeUnit.SECONDS), "records lost: " + received.getCount());
                    awaitUpdated(pair.client(), 4);
                }
            }
        }

        /// Waits until a transport's KeyUpdate was acknowledged and its write epoch installed.
        private static void awaitUpdated(DtlsConnection transport, long epoch) throws InterruptedException {
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (System.nanoTime() < deadline && !(transport.isIdle() && transport.records().hasWriteEpoch(epoch))) {
                Thread.sleep(10);
            }
            assertTrue(transport.isIdle(), "the KeyUpdate was never acknowledged");
            assertTrue(transport.records().hasWriteEpoch(epoch), "write epoch " + epoch + " was never installed");
        }

        /// Checks that application data still flows from the client to the server.
        private static void assertCarriesData(Pair pair) throws Exception {
            var received = new CountDownLatch(1);
            pair.server().applicationData().setReceiver((packet, arrivalNanos) -> received.countDown());
            pair.client().applicationData().send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
            assertTrue(received.await(5, TimeUnit.SECONDS), "application data no longer flows");
        }
    }

    @Nested
    @DisplayName("DTLS 1.3 key updates while the client's Finished is unacknowledged")
    class KeyUpdatesBehindFinished {
        // the client retransmits its Finished, and the server acknowledges it again, only after this long
        private static final Duration SLOW_RETRANSMIT = Duration.ofSeconds(1);

        // the timer abandons a flight after 10 retransmissions, about 4 s after it was sent with this initial timeout
        private static final Duration ABANDONING_RETRANSMIT = Duration.ofMillis(2);

        // the retransmissions after which the timer abandons a post-handshake flight
        private static final int ABANDONING_RETRANSMISSIONS = 10;

        /// Drops every epoch 3 datagram the server sends while `blocked` is set: the first is its acknowledgement of
        /// the client's `Finished`. An encrypted DTLS 1.3 record starts 001CSLEE, `EE` the low epoch bits.
        private static void dropServerEpochThree(MemoryLink link, AtomicBoolean blocked) {
            link.right.dropFilter = datagram -> blocked.get() && (datagram[0] & 0xE3) == 0x23;
        }

        /// {@return the single datagram of a `KeyUpdate` flight, after checking the flight is one epoch 3 record}
        ///
        /// @param flight what the server's `updateKeys` sent
        private static byte[] onlyKeyUpdate(List<byte[]> flight) {
            assertEquals(1, flight.size(), "the server's KeyUpdate is not one datagram");
            var keyUpdate = flight.getFirst();
            assertEquals(0x23, keyUpdate[0] & 0xE3, "the server's KeyUpdate is not an epoch 3 record");
            return keyUpdate;
        }

        @Test
        @DisplayName("queues a caller's update behind the Finished instead of throwing, and sends it once acknowledged")
        void callerUpdate() throws Exception {
            try (var link = new MemoryLink()) {
                var blocked = new AtomicBoolean(true);
                dropServerEpochThree(link, blocked);
                try (var pair = connect(link.left, link.right, DtlsVersion.DTLS_1_3, false, SLOW_RETRANSMIT)) {
                    assertFalse(pair.client().isIdle(), "the client's Finished was acknowledged");
                    assertDoesNotThrow(() -> pair.client().updateKeys(false));
                    assertThrows(IllegalStateException.class, () -> pair.client().updateKeys(false),
                            "a second update while the first is queued");
                    assertFalse(pair.client().records().hasWriteEpoch(4), "the update went out before the Finished");
                    blocked.set(false);
                    FailedSends.awaitUpdated(pair.client(), 4);
                    FailedSends.assertCarriesData(pair);
                }
            }
        }

        @Test
        @DisplayName("answers the peer's update_requested once the Finished is acknowledged")
        void peerRequest() throws Exception {
            try (var link = new MemoryLink()) {
                var blocked = new AtomicBoolean(true);
                dropServerEpochThree(link, blocked);
                try (var pair = connect(link.left, link.right, DtlsVersion.DTLS_1_3, false, SLOW_RETRANSMIT)) {
                    assertFalse(pair.client().isIdle(), "the client's Finished was acknowledged");
                    // the server answers each retransmission of the Finished with a dropped acknowledgement on its
                    // receiving thread; waiting for one makes sure the KeyUpdate is not the next datagram it sent
                    awaitSent(link.right, link.right.sent.size(), datagram -> (datagram[0] & 0xE3) == 0x23,
                            "the server never acknowledged a retransmitted Finished");
                    var keyUpdate = onlyKeyUpdate(link.right.sentDuring(() -> pair.server().updateKeys(true)));
                    // the KeyUpdate overtakes the lost acknowledgement of the Finished
                    link.right.inject(keyUpdate);
                    var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                    while (System.nanoTime() < deadline && !pair.client().records().hasReadEpoch(4)) {
                        Thread.sleep(5);
                    }
                    assertTrue(pair.client().records().hasReadEpoch(4), "the client never took the KeyUpdate");
                    assertFalse(pair.client().records().hasWriteEpoch(4), "the answer went out before the Finished");
                    blocked.set(false);
                    FailedSends.awaitUpdated(pair.client(), 4);
                    FailedSends.assertCarriesData(pair);
                }
            }
        }

        @Test
        @DisplayName("sends a queued update once the timer abandons the unacknowledged Finished")
        void abandonedFinished() throws Exception {
            try (var link = new MemoryLink()) {
                var blocked = new AtomicBoolean(true);
                dropServerEpochThree(link, blocked);
                try (var pair = connect(link.left, link.right, DtlsVersion.DTLS_1_3, false, ABANDONING_RETRANSMIT)) {
                    assertFalse(pair.client().isIdle(), "the client's Finished was acknowledged");
                    var before = link.left.sent.size();
                    pair.client().updateKeys(false);
                    // the Finished is an epoch 2 record, so the first epoch 3 datagram is the queued KeyUpdate
                    awaitSent(link.left, before, datagram -> (datagram[0] & 0xE3) == 0x23,
                            "the queued update never went out after the timer abandoned the Finished");
                    blocked.set(false);
                    awaitUpdated(pair.client(), 4);
                    assertDoesNotThrow(() -> pair.client().updateKeys(false));
                    awaitUpdated(pair.client(), 5);
                    FailedSends.assertCarriesData(pair);
                }
            }
        }

        @Test
        @DisplayName("answers the peer's update_requested once the timer abandons the unacknowledged Finished")
        void abandonedFinishedAnswer() throws Exception {
            try (var link = new MemoryLink()) {
                var blocked = new AtomicBoolean(true);
                // every protected record of the server, since its acknowledgements move to epoch 4 once it updated
                link.right.dropFilter = datagram -> blocked.get() && (datagram[0] & 0xE0) == 0x20;
                try (var pair = connect(link.left, link.right, DtlsVersion.DTLS_1_3, false, ABANDONING_RETRANSMIT)) {
                    assertFalse(pair.client().isIdle(), "the client's Finished was acknowledged");
                    // the client retransmits its Finished every few milliseconds and the server acknowledges each
                    // copy on its receiving thread; waiting for one makes sure the KeyUpdate is not the next datagram
                    // the server sent, so only the datagram updateKeys itself sent is injected
                    awaitSent(link.right, link.right.sent.size(), datagram -> (datagram[0] & 0xE0) == 0x20,
                            "the server never acknowledged a retransmitted Finished");
                    var clientBefore = link.left.sent.size();
                    link.right.inject(onlyKeyUpdate(link.right.sentDuring(() -> pair.server().updateKeys(true))));
                    // the client acknowledges the KeyUpdate in epoch 3 at once; only its answer follows the abandon,
                    // and the server's records are dropped, so the next epoch 3 datagram after that acknowledgement is
                    // the answer (counting from the abandon instead would miss an answer sent before this thread saw
                    // the last retransmission)
                    var acknowledgement = awaitSent(link.left, clientBefore, datagram -> (datagram[0] & 0xE3) == 0x23,
                            "the client never acknowledged the KeyUpdate");
                    var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
                    while (System.nanoTime() < deadline
                            && pair.client().statistics().retransmissions() < ABANDONING_RETRANSMISSIONS) {
                        Thread.sleep(10);
                    }
                    awaitSent(link.left, acknowledgement + 1, datagram -> (datagram[0] & 0xE3) == 0x23,
                            "the answer never went out after the timer abandoned the Finished");
                    blocked.set(false);
                    awaitUpdated(pair.client(), 4);
                    FailedSends.assertCarriesData(pair);
                }
            }
        }

        @Test
        @DisplayName("sends an abandoned update again before a later one, so a peer that took it keeps the association")
        void abandonedUpdate() throws Exception {
            try (var link = new MemoryLink()) {
                var blocked = new AtomicBoolean();
                dropServerEpochThree(link, blocked);
                try (var pair = connect(link.left, link.right, DtlsVersion.DTLS_1_3, false, ABANDONING_RETRANSMIT)) {
                    awaitUpdated(pair.client(), 3);
                    // the server takes the KeyUpdate and moves its read epoch to 4; every acknowledgement of it is lost
                    blocked.set(true);
                    pair.client().updateKeys(false);
                    var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
                    while (System.nanoTime() < deadline && !pair.client().isIdle()) {
                        Thread.sleep(10);
                    }
                    assertTrue(pair.client().isIdle(), "the timer never abandoned the KeyUpdate");
                    assertTrue(pair.server().records().hasReadEpoch(4), "the server never took the KeyUpdate");
                    assertFalse(pair.client().records().hasWriteEpoch(4), "the KeyUpdate was acknowledged");
                    blocked.set(false);
                    pair.client().updateKeys(false);
                    awaitUpdated(pair.client(), 5);
                    assertEquals(DtlsState.CONNECTED, pair.server().state());
                    FailedSends.assertCarriesData(pair);
                }
            }
        }

        /// Waits for a datagram matching `matcher` among those `endpoint` sent from index `from` on, and returns
        /// its index.
        private static int awaitSent(MemoryLink.Endpoint endpoint, int from, Predicate<byte[]> matcher,
                                      String failure) throws InterruptedException {
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
            while (System.nanoTime() < deadline) {
                synchronized (endpoint.sent) {
                    for (var index = from; index < endpoint.sent.size(); index++) {
                        if (matcher.test(endpoint.sent.get(index))) {
                            return index;
                        }
                    }
                }
                Thread.sleep(10);
            }
            var headers = new StringBuilder();
            synchronized (endpoint.sent) {
                for (var index = from; index < endpoint.sent.size(); index++) {
                    headers.append(String.format(" %02x/%d", endpoint.sent.get(index)[0], endpoint.sent.get(index).length));
                }
            }
            throw new AssertionError(failure + "; first byte and length of each datagram sent since:" + headers);
        }

        /// Waits up to 10 seconds for a transport to be idle with a write epoch installed.
        private static void awaitUpdated(DtlsConnection transport, long epoch) throws InterruptedException {
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (System.nanoTime() < deadline && !(transport.isIdle() && transport.records().hasWriteEpoch(epoch))) {
                Thread.sleep(10);
            }
            assertTrue(transport.isIdle(), "the KeyUpdate was never acknowledged");
            assertTrue(transport.records().hasWriteEpoch(epoch), "write epoch " + epoch + " was never installed");
        }
    }

    @Nested
    @DisplayName("DTLS 1.2 HelloVerifyRequest")
    class HelloVerifyRequest {
        @Test
        @DisplayName("repeats the record sequence number of the ClientHello it answers, after a lost first hello")
        void echoesSequence() throws Exception {
            try (var link = new MemoryLink()) {
                var dropped = new AtomicBoolean();
                link.left.dropFilter = _ -> dropped.compareAndSet(false, true);
                try (var pair = connect(link.left, link.right, DtlsVersion.DTLS_1_2, true)) {
                    assertEquals(DtlsState.CONNECTED, pair.client().state());
                }
                List<byte[]> clientSent;
                List<byte[]> serverSent;
                synchronized (link.left.sent) {
                    clientSent = new ArrayList<>(link.left.sent);
                }
                synchronized (link.right.sent) {
                    serverSent = new ArrayList<>(link.right.sent);
                }
                var request = serverSent.getFirst();
                assertEquals(RecordLayer.HANDSHAKE, request[0]);
                assertEquals(HandshakeMessage.HELLO_VERIFY_REQUEST, request[13]);
                // the first ClientHello (sequence 0) was lost; the server answered the retransmission (sequence 1)
                var answered = clientSent.get(1);
                assertEquals(HandshakeMessage.CLIENT_HELLO, answered[13]);
                assertEquals(1, plaintextSequence(answered));
                assertEquals(plaintextSequence(answered), plaintextSequence(request));
                var serverHello = serverSent.get(1);
                assertEquals(HandshakeMessage.SERVER_HELLO, serverHello[13]);
                assertTrue(plaintextSequence(serverHello) > plaintextSequence(request),
                        "the ServerHello reuses the HelloVerifyRequest's sequence number");
            }
        }

        @Test
        @DisplayName("labels its record with the hello's sequence number without moving the epoch's next one")
        void encodeAt() throws Exception {
            var records = new RecordLayer();
            var echoed = records.encodePlaintextAt(RecordLayer.HANDSHAKE, new byte[]{1}, 0xFEFF, 7);
            assertEquals(7, echoed.sequence());
            assertEquals(7, plaintextSequence(echoed.bytes()));
            assertEquals(0, records.encode(RecordLayer.HANDSHAKE, 0, new byte[]{2}, 0xFEFD).sequence());
            var last = records.encodePlaintextAt(RecordLayer.HANDSHAKE, new byte[]{3}, 0xFEFF, RecordLayer.MAX_RECORDS_12 - 1);
            assertEquals((1L << 48) - 1, plaintextSequence(last.bytes())); // RFC 6347 section 4.1: a 48-bit sequence number
            assertEquals(1, records.encode(RecordLayer.HANDSHAKE, 0, new byte[]{4}, 0xFEFD).sequence());
        }

        @Test
        @DisplayName("continues the epoch from an accepted hello, ignoring a number that leaves no room for the flights")
        void continueAt() throws Exception {
            var records = new RecordLayer();
            records.continuePlaintextAt(5);
            assertEquals(5, records.encode(RecordLayer.HANDSHAKE, 0, new byte[]{1}, 0xFEFD).sequence());
            records.continuePlaintextAt(2);
            assertEquals(6, records.encode(RecordLayer.HANDSHAKE, 0, new byte[]{1}, 0xFEFD).sequence());
            records.continuePlaintextAt(RecordLayer.MAX_RECORDS_12 - 1);
            assertEquals(7, records.encode(RecordLayer.HANDSHAKE, 0, new byte[]{1}, 0xFEFD).sequence());
        }
    }
}
