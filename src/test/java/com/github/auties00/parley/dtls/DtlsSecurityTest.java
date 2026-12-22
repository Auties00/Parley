package com.github.auties00.parley.dtls;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Probes the DTLS 1.3 record protection of each cipher suite end to end, the refusal of a DTLS 1.2 renegotiation,
/// the record and integrity limits of RFC 9147 section 4.5.3, and a server choosing a suite the client did not
/// offer, with this library on both sides of an in-memory link.
@DisplayName("DtlsTransport security limits")
class DtlsSecurityTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    /// Connects a client offering only `suites` to a server of `version`.
    static DtlsTransportTest.Pair connect(DtlsVersion version, Set<DtlsCipherSuite> suites) throws Exception {
        var link = new MemoryLink();
        var clientConfig = DtlsConfig.of(CLIENT).withVersions(Set.of(version))
                .withCipherSuites(java.util.Arrays.stream(DtlsCipherSuite.values()).filter(suites::contains).toList());
        var serverConfig = DtlsConfig.of(SERVER).withVersions(Set.of(version));
        var client = new DtlsConnection(link.left, clientConfig);
        var server = DtlsTransport.over(link.right, serverConfig);
        var serverKeys = new AtomicReference<DtlsSrtpKeys>();
        var serverError = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                serverKeys.set(server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), TIMEOUT));
            } catch (Throwable throwable) {
                serverError.set(throwable);
            }
        });
        DtlsSrtpKeys clientKeys;
        try {
            clientKeys = client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
        } finally {
            thread.join(TIMEOUT.toMillis());
        }
        if (serverError.get() != null) {
            throw new AssertionError("server failed", serverError.get());
        }
        return new DtlsTransportTest.Pair(client, server, clientKeys, serverKeys.get(), link);
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsCipherSuite.class, names = {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256"})
    @DisplayName("negotiates each DTLS 1.3 suite, encrypting record numbers with its cipher, across key updates")
    void suites13(DtlsCipherSuite suite) throws Exception {
        try (var pair = connect(DtlsVersion.DTLS_1_3, Set.of(suite))) {
            assertEquals(suite.name(), pair.client().statistics().cipherSuite().orElseThrow());
            assertEquals(suite.name(), pair.server().statistics().cipherSuite().orElseThrow());
            DtlsTransportTest.assertMirrored(pair.clientKeys(), pair.serverKeys());
            exchange(pair, 300);
            for (var update = 0; update < 6; update++) {
                DtlsTransportTest.awaitIdle(pair.client());
                pair.client().updateKeys(true);
                DtlsTransportTest.awaitIdle(pair.client());
                exchange(pair, 3);
            }
        }
    }

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = DtlsCipherSuite.class, names = {"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"})
    @DisplayName("negotiates each DTLS 1.2 suite of an ECDSA certificate")
    void suites12(DtlsCipherSuite suite) throws Exception {
        try (var pair = connect(DtlsVersion.DTLS_1_2, Set.of(suite))) {
            assertEquals(suite.name(), pair.server().statistics().cipherSuite().orElseThrow());
            exchange(pair, 50);
        }
    }

    @Test
    @DisplayName("answers a DTLS 1.2 renegotiation, even one restarting the message sequence, with no_renegotiation")
    void refusesRenegotiation() throws Exception {
        try (var pair = connect(DtlsVersion.DTLS_1_2, Set.of(DtlsCipherSuite.values()))) {
            var client = (DtlsConnection) pair.client();
            var hello = new byte[12 + 40];
            hello[0] = HandshakeMessage.CLIENT_HELLO;
            hello[3] = 40;
            hello[11] = 40;
            var serverSentBefore = pair.link().right.sent.size();
            // the client's own epoch-1 keys protect the record, as a peer starting a renegotiation would
            var record = client.records().encode(RecordLayer.HANDSHAKE, 1, hello, DtlsVersion.DTLS_1_2.wireValue()).bytes();
            pair.link().left.inject(record);
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (pair.link().right.sent.size() == serverSentBefore && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            Thread.sleep(100);
            var answers = pair.link().right.sent.subList(serverSentBefore, pair.link().right.sent.size());
            assertEquals(1, answers.size(), "the server should answer with one alert record");
            assertEquals(RecordLayer.ALERT, answers.getFirst()[0] & 0xFF);
            assertEquals(DtlsState.CONNECTED, pair.server().state());
            assertEquals(DtlsState.CONNECTED, pair.client().state());
            exchange(pair, 3);
        }
    }

    @Nested
    @DisplayName("record limits")
    class RecordLimits {
        @Test
        @DisplayName("updates DTLS 1.3 keys on its own before an epoch protects too many records")
        void automaticKeyUpdate() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3, Set.of(DtlsCipherSuite.values()))) {
                var client = (DtlsConnection) pair.client();
                client.records().limitsForTesting(40, 1_000_000, RecordLayer.INTEGRITY_LIMIT);
                for (var round = 0; round < 10; round++) {
                    exchange(pair, 30);
                    DtlsTransportTest.awaitIdle(client);
                }
                var writeEpoch = DtlsConnection.class.getDeclaredField("writeEpoch");
                writeEpoch.setAccessible(true);
                var epoch = (long) writeEpoch.get(client);
                assertTrue(epoch >= 6, "the client should have updated its keys several times, epoch " + epoch);
                assertEquals(DtlsState.CONNECTED, pair.server().state());
            }
        }

        @Test
        @DisplayName("refuses to protect past an epoch's last record when its keys could not be updated")
        void hardLimit() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3, Set.of(DtlsCipherSuite.values()))) {
                var client = (DtlsConnection) pair.client();
                // the peer never acknowledges, so no key update completes
                pair.link().left.dropFilter = _ -> true;
                client.records().limitsForTesting(Long.MAX_VALUE, 20, RecordLayer.INTEGRITY_LIMIT);
                var sent = 0;
                var failure = (Exception) null;
                while (sent < 50) {
                    try {
                        client.applicationData().send(ByteBuffer.wrap(new byte[]{1}));
                        sent++;
                    } catch (Exception exception) {
                        failure = exception;
                        break;
                    }
                }
                assertTrue(failure instanceof DtlsException, "expected a DtlsException, got " + failure);
                assertTrue(sent <= 20, "sent " + sent + " records");
            }
        }

        @Test
        @DisplayName("never ends a DTLS 1.2 association over records that fail authentication")
        void noIntegrityLimit12() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_2, Set.of(DtlsCipherSuite.values()))) {
                var server = (DtlsConnection) pair.server();
                server.records().limitsForTesting(RecordLayer.KEY_UPDATE_RECORDS, RecordLayer.MAX_RECORDS_13, 5);
                // seed: the forged records fail authentication whatever their content; the count is the contract
                var random = new Random(2);
                for (var forged = 0; forged < 1000; forged++) {
                    deliver(server, forgedRecord(DtlsVersion.DTLS_1_2, random));
                }
                assertEquals(DtlsState.CONNECTED, server.state());
                assertEquals(1000, server.statistics().authenticationFailures());
                exchange(pair, 2);
            }
        }

        @Test
        @DisplayName("ends a DTLS 1.3 association once the current key reached the integrity limit")
        void integrityLimit13() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3, Set.of(DtlsCipherSuite.values()))) {
                var server = (DtlsConnection) pair.server();
                // the client's answers are lost, so the key update the server asks for never completes
                pair.link().left.dropFilter = _ -> true;
                server.records().limitsForTesting(RecordLayer.KEY_UPDATE_RECORDS, RecordLayer.MAX_RECORDS_13, 20);
                // seed: the forged records fail authentication whatever their content; the count is the contract
                var random = new Random(4);
                // a forged record whose decrypted sequence number lands outside the window is dropped before
                // authentication, so more than the limit are sent
                for (var forged = 0; forged < 2000 && server.state() != DtlsState.FAILED; forged++) {
                    deliver(server, forgedRecord13(3, random));
                }
                assertEquals(DtlsState.FAILED, server.state());
                assertEquals(20L, locked(server, () -> server.records().authenticationFailures(3)));
            }
        }

        @Test
        @DisplayName("asks the peer for new DTLS 1.3 keys before the integrity limit and forgets an exhausted old key")
        void integrityKeyUpdate13() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3, Set.of(DtlsCipherSuite.values()))) {
                var server = (DtlsConnection) pair.server();
                server.records().limitsForTesting(RecordLayer.KEY_UPDATE_RECORDS, RecordLayer.MAX_RECORDS_13, 20);
                var random = FuzzInputs.random(5);
                for (var round = 0; round < 5; round++) {
                    var epoch = readEpoch(server);
                    while (locked(server, () -> server.records().authenticationFailures(epoch)) < 15 && server.state() == DtlsState.CONNECTED) {
                        deliver(server, forgedRecord13((int) (epoch & 3), random));
                    }
                    var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
                    while (readEpoch(server) == epoch && System.nanoTime() < deadline) {
                        Thread.sleep(5);
                    }
                    assertEquals(epoch + 1, readEpoch(server), "the client should have updated its keys");
                    // the replaced key may now be forged against until it is exhausted, which forgets it
                    while (locked(server, () -> server.records().hasReadEpoch(epoch)) && server.state() == DtlsState.CONNECTED) {
                        deliver(server, forgedRecord13((int) (epoch & 3), random));
                    }
                    assertEquals(DtlsState.CONNECTED, server.state());
                }
                // each of the five keys took the limit of 20 failures, five times what one key tolerates
                assertEquals(100, server.statistics().authenticationFailures());
                exchange(pair, 2);
                assertEquals(DtlsState.CONNECTED, server.state());
            }
        }

        @Test
        @DisplayName("tolerates forged DTLS 1.3 records below the integrity limit")
        void belowIntegrityLimit() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3, Set.of(DtlsCipherSuite.values()))) {
                var server = (DtlsConnection) pair.server();
                server.records().limitsForTesting(RecordLayer.KEY_UPDATE_RECORDS, RecordLayer.MAX_RECORDS_13, 50);
                var random = FuzzInputs.random(3);
                for (var forged = 0; forged < 40; forged++) {
                    deliver(server, forgedRecord13(3, random));
                }
                assertEquals(DtlsState.CONNECTED, server.state());
                exchange(pair, 2);
            }
        }
    }

    /// {@return the current DTLS 1.3 read epoch of a connection}
    private static long readEpoch(DtlsConnection connection) throws Exception {
        var field = DtlsConnection.class.getDeclaredField("readEpoch");
        field.setAccessible(true);
        return locked(connection, () -> (long) field.get(connection));
    }

    /// {@return the result of `query`, run under the connection's lock so its delivery thread cannot change the record
    /// layer meanwhile}
    private static <T> T locked(DtlsConnection connection, java.util.concurrent.Callable<T> query) throws Exception {
        var lock = DtlsConnection.class.getDeclaredField("lock");
        lock.setAccessible(true);
        var guard = (java.util.concurrent.locks.Lock) lock.get(connection);
        guard.lock();
        try {
            return query.call();
        } finally {
            guard.unlock();
        }
    }

    /// {@return a DTLS 1.3 record whose low epoch bits are `bits` and whose authentication tag cannot verify}
    private static byte[] forgedRecord13(int bits, Random random) {
        var body = new byte[48];
        random.nextBytes(body);
        var record = new byte[5 + body.length];
        record[0] = (byte) (0x2C | bits);
        record[4] = (byte) body.length;
        System.arraycopy(body, 0, record, 5, body.length);
        return record;
    }

    /// {@return a record of the current protected epoch whose authentication tag cannot verify}
    private static byte[] forgedRecord(DtlsVersion version, Random random) {
        var body = new byte[48];
        random.nextBytes(body);
        if (version == DtlsVersion.DTLS_1_3) {
            // unified header: fixed bits, 16-bit sequence, length, epoch 3 in the low two bits
            var record = new byte[5 + body.length];
            record[0] = (byte) (0x2C | 3);
            record[3] = 0;
            record[4] = (byte) body.length;
            System.arraycopy(body, 0, record, 5, body.length);
            return record;
        }
        var record = new byte[13 + body.length];
        record[0] = 23;
        record[1] = (byte) 0xFE;
        record[2] = (byte) 0xFD;
        record[4] = 1;
        record[10] = (byte) (100 + random.nextInt(100));
        record[12] = (byte) body.length;
        System.arraycopy(body, 0, record, 13, body.length);
        return record;
    }

    /// Hands a datagram to a transport as if its lower transport delivered it, on the calling thread.
    private static void deliver(DtlsTransport transport, byte[] datagram) throws Exception {
        Method method = DtlsConnection.class.getDeclaredMethod("onLowerPacket", ByteBuffer.class, long.class);
        method.setAccessible(true);
        method.invoke(transport, ByteBuffer.wrap(datagram), System.nanoTime());
    }

    /// Sends `count` messages each way and checks they all arrive, in a datagram each.
    private static void exchange(DtlsTransportTest.Pair pair, int count) throws Exception {
        var atServer = new LinkedBlockingQueue<String>();
        var atClient = new LinkedBlockingQueue<String>();
        pair.server().applicationData().setReceiver((packet, _) -> atServer.add(DtlsTransportTest.utf8(packet)));
        pair.client().applicationData().setReceiver((packet, _) -> atClient.add(DtlsTransportTest.utf8(packet)));
        for (var index = 0; index < count; index++) {
            pair.client().applicationData().send(ByteBuffer.wrap(("c" + index).getBytes(StandardCharsets.UTF_8)));
            pair.server().applicationData().send(ByteBuffer.wrap(("s" + index).getBytes(StandardCharsets.UTF_8)));
        }
        var seenAtServer = new java.util.HashSet<String>();
        var seenAtClient = new java.util.HashSet<String>();
        var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while ((seenAtServer.size() < count || seenAtClient.size() < count) && System.nanoTime() < deadline) {
            var message = atServer.poll(10, TimeUnit.MILLISECONDS);
            if (message != null) {
                seenAtServer.add(message);
            }
            message = atClient.poll(1, TimeUnit.MILLISECONDS);
            if (message != null) {
                seenAtClient.add(message);
            }
        }
        assertEquals(count, seenAtServer.size(), "messages at the server");
        assertEquals(count, seenAtClient.size(), "messages at the client");
    }

    @Test
    @DisplayName("as a client, refuses a server that picks a suite the client did not offer")
    void unofferedSuite() throws Exception {
        var link = new MemoryLink();
        var client = new DtlsConnection(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_3))
                .withCipherSuites(List.of(DtlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256)));
        // a server that prefers AES-128-GCM sees only ChaCha20 in the hello and picks it, so the refusal is driven
        // by rewriting the ServerHello's suite on the wire
        var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
        link.right.dropFilter = datagram -> {
            // ServerHello: plaintext handshake record, type 2; its cipher suite follows version, random and session id
            // every copy is rewritten (inject bypasses this filter): the client drops a refused hello and waits for
            // another, failing only once it gives up
            if (datagram.length > 13 + 12 + 2 + 32 + 1 + 2 && datagram[0] == 22 && datagram[13] == 2) {
                var suiteOffset = 13 + 12 + 2 + 32 + 1 + (datagram[13 + 12 + 2 + 32] & 0xFF);
                datagram[suiteOffset] = 0x13;
                datagram[suiteOffset + 1] = 0x01;
                link.right.inject(datagram);
                return true;
            }
            return false;
        };
        Thread.ofVirtual().start(() -> {
            try {
                server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), Duration.ofSeconds(5));
            } catch (Exception ignored) {
                // the server fails once the client aborts
            }
        });
        var exception = assertThrows(DtlsException.class,
                () -> client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), Duration.ofSeconds(3)));
        assertEquals(DtlsAlert.ILLEGAL_PARAMETER, exception.alert().orElseThrow());
        client.close();
        server.close();
        link.close();
    }
}
