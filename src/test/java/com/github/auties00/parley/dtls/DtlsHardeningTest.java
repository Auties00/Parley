package com.github.auties00.parley.dtls;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Regression tests for unauthenticated input reaching a DTLS association (spoofed epoch-0 records after and before
/// the handshake, pre-verification allocation), DTLS 1.3 epoch retention and partial-flight acknowledgements, the
/// alerts a peer gets for a malformed or unexpected DTLS 1.3 post-handshake message or acknowledgement it protected
/// (forged with the client's own write keys, so they pass the record layer), and the threading of application data
/// delivery and close.
@DisplayName("DtlsTransport hardening")
class DtlsHardeningTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();
    private static final Duration TIMEOUT = Duration.ofSeconds(20);

    private static DtlsTransportTest.Pair connect(DtlsVersion version) throws Exception {
        return DtlsTransportTest.connect(new MemoryLink(), DtlsConfig.of(CLIENT).withVersions(Set.of(version)),
                DtlsConfig.of(SERVER).withVersions(Set.of(version)));
    }

    /// The versions crossed with the alert codes a forger sends: `close_notify`, `unexpected_message`,
    /// `handshake_failure` and `internal_error`.
    static Stream<Arguments> plaintextAlerts() {
        return Stream.of(DtlsVersion.values())
                .flatMap(version -> Stream.of(0, 10, 40, 80).map(code -> Arguments.of(version, code)));
    }

    /// Hands a datagram to a transport as if its lower transport delivered it, on the calling thread.
    private static void deliver(DtlsTransport transport, byte[] datagram) throws Exception {
        Method method = DtlsConnection.class.getDeclaredMethod("onLowerPacket", ByteBuffer.class, long.class);
        method.setAccessible(true);
        method.invoke(transport, ByteBuffer.wrap(datagram), System.nanoTime());
    }

    /// Checks that application data still flows from the client to the server.
    private static void assertCarriesData(DtlsTransportTest.Pair pair) throws Exception {
        var received = new CountDownLatch(1);
        pair.server().applicationData().setReceiver((packet, arrivalNanos) -> received.countDown());
        pair.client().applicationData().send(ByteBuffer.wrap(new byte[]{1, 2, 3}));
        assertTrue(received.await(5, TimeUnit.SECONDS), "application data no longer flows");
    }

    @Nested
    @DisplayName("spoofed epoch-0 records after the handshake")
    class AfterHandshake {
        @ParameterizedTest
        @EnumSource(DtlsVersion.class)
        @DisplayName("ignores a plaintext close_notify or fatal alert")
        void plaintextAlert(DtlsVersion version) throws Exception {
            for (var code : List.of("00", "28")) {
                try (var pair = connect(version)) {
                    pair.link().left.inject(HexFormat.of().parseHex("15fefd0000000000001000" + "0002" + "02" + code));
                    Thread.sleep(100);
                    assertEquals(DtlsState.CONNECTED, pair.server().state(), "alert " + code);
                    assertCarriesData(pair);
                }
            }
        }

        @ParameterizedTest
        @EnumSource(DtlsVersion.class)
        @DisplayName("ignores a plaintext handshake record with an impossible length")
        void plaintextHandshake(DtlsVersion version) throws Exception {
            try (var pair = connect(version)) {
                pair.link().left.inject(HexFormat.of()
                        .parseHex("16fefd0000000000002000" + "000c" + "01ffffff" + "0009" + "000000" + "000000"));
                Thread.sleep(100);
                assertEquals(DtlsState.CONNECTED, pair.server().state());
                assertCarriesData(pair);
            }
        }

        @ParameterizedTest
        @EnumSource(DtlsVersion.class)
        @DisplayName("stays connected through mutated copies of captured records")
        void fuzzEstablished(DtlsVersion version) throws Exception {
            try (var pair = connect(version)) {
                var link = pair.link();
                for (var index = 0; index < 5; index++) {
                    pair.client().applicationData().send(ByteBuffer.wrap(new byte[]{(byte) index, 2, 3}));
                }
                Thread.sleep(100);
                List<byte[]> seeds;
                synchronized (link.left.sent) {
                    seeds = new ArrayList<>(link.left.sent);
                }
                var random = FuzzInputs.random(25);
                for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
                    var datagram = seeds.get(random.nextInt(seeds.size())).clone();
                    switch (random.nextInt(4)) {
                        case 0 -> datagram[random.nextInt(datagram.length)] ^= (byte) (1 << random.nextInt(8));
                        case 1 -> datagram[random.nextInt(datagram.length)] = (byte) random.nextInt(256);
                        case 2 -> datagram = java.util.Arrays.copyOf(datagram, random.nextInt(datagram.length + 1));
                        default -> {
                            datagram[0] = (byte) (20 + random.nextInt(7));
                            datagram[3] = 0;
                            datagram[4] = 0;
                        }
                    }
                    deliver(pair.server(), datagram);
                }
                assertEquals(DtlsState.CONNECTED, pair.server().state());
                assertCarriesData(pair);
            }
        }

        @Test
        @DisplayName("keeps at most two DTLS 1.3 read epochs across many key updates without data")
        void keyUpdateFlood() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                for (var update = 0; update < 20; update++) {
                    DtlsTransportTest.awaitIdle(pair.client());
                    pair.client().updateKeys(false);
                }
                DtlsTransportTest.awaitIdle(pair.client());
                var records = ((DtlsConnection) pair.server()).records();
                assertTrue(records.readEpochCount() <= 3, "read epochs kept: " + records.readEpochCount());
                assertCarriesData(pair);
            }
        }

        @Test
        @DisplayName("keeps one DTLS 1.3 write epoch however many key updates the peer requests")
        void requestedKeyUpdateFlood() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                var client = (DtlsConnection) pair.client();
                var server = (DtlsConnection) pair.server();
                DtlsTransportTest.awaitIdle(client);
                DtlsTransportTest.awaitIdle(server);
                // the handshake epoch is gone once each side's last handshake flight is done
                assertFalse(client.records().hasWriteEpoch(2), "client kept the handshake write epoch");
                assertFalse(server.records().hasWriteEpoch(2), "server kept the handshake write epoch");
                for (var update = 0; update < 50; update++) {
                    DtlsTransportTest.awaitIdle(client);
                    DtlsTransportTest.awaitIdle(server);
                    client.updateKeys(true);
                }
                DtlsTransportTest.awaitIdle(client);
                DtlsTransportTest.awaitIdle(server);
                // epoch 0 and the current epoch only
                assertEquals(2, server.records().writeEpochCount(), "server write epochs");
                assertEquals(2, client.records().writeEpochCount(), "client write epochs");
                assertTrue(server.records().hasWriteEpoch(53), "server write epoch after 50 requested updates");
                assertCarriesData(pair);
                var reply = new CountDownLatch(1);
                pair.client().applicationData().setReceiver((packet, arrivalNanos) -> reply.countDown());
                pair.server().applicationData().send(ByteBuffer.wrap(new byte[]{4}));
                assertTrue(reply.await(5, TimeUnit.SECONDS), "server data no longer flows");
            }
        }

        @Test
        @DisplayName("delivers every record sent while key updates retire the epochs it was read in")
        void sendDuringRetirement() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                var count = 2_000;
                var received = new CountDownLatch(count);
                pair.server().applicationData().setReceiver((packet, arrivalNanos) -> received.countDown());
                var sender = Thread.ofVirtual().start(() -> {
                    try {
                        for (var index = 0; index < count; index++) {
                            pair.client().applicationData().send(ByteBuffer.wrap(new byte[]{(byte) index}));
                        }
                    } catch (Exception exception) {
                        throw new IllegalStateException(exception);
                    }
                });
                var failure = new AtomicReference<Throwable>();
                sender.setUncaughtExceptionHandler((_, throwable) -> failure.set(throwable));
                while (sender.isAlive()) {
                    DtlsTransportTest.awaitIdle(pair.client());
                    pair.client().updateKeys(false);
                }
                sender.join();
                assertEquals(null, failure.get());
                assertTrue(received.await(10, TimeUnit.SECONDS), "records lost: " + received.getCount());
            }
        }

        @Test
        @DisplayName("zeroes a retired epoch's keys")
        void retiredKeysDestroyed() throws Exception {
            var layer = new RecordLayer();
            layer.setVersion(DtlsVersion.DTLS_1_3);
            var secret = new byte[32];
            var retired = Dtls13RecordCipher.fromSecret(DtlsCipherSuite.TLS_AES_128_GCM_SHA256, secret);
            var current = Dtls13RecordCipher.fromSecret(DtlsCipherSuite.TLS_AES_128_GCM_SHA256, secret);
            layer.installWrite(3, retired);
            layer.installWrite(4, current);
            layer.retireWriteEpochsBelow(4);
            assertTrue(retired.isDestroyed());
            assertFalse(current.isDestroyed());
            assertFalse(layer.hasWriteEpoch(3));
            assertTrue(layer.hasWriteEpoch(0));
            assertEquals(null, layer.encodeIfInstalled(RecordLayer.APPLICATION_DATA, 3, new byte[1], 0xFEFD));
            assertEquals(4, layer.encode(RecordLayer.APPLICATION_DATA, 4, new byte[1], 0xFEFD).epoch());
            assertThrows(DtlsException.class, () -> retired.seal(0, new byte[5], new byte[2]));
        }
    }

    @Nested
    @DisplayName("authenticated DTLS 1.3 post-handshake records")
    class PostHandshake {
        /// The alerts a post-handshake message or acknowledgement the peer protected may end the association with.
        private static final Set<DtlsAlert> POST_HANDSHAKE_ALERTS =
                Set.of(DtlsAlert.UNEXPECTED_MESSAGE, DtlsAlert.ILLEGAL_PARAMETER, DtlsAlert.DECODE_ERROR);

        /// {@return the value of a private field of a connection}
        private static Object field(DtlsTransport transport, String name) throws Exception {
            var field = DtlsConnection.class.getDeclaredField(name);
            field.setAccessible(true);
            return field.get(transport);
        }

        /// {@return the message sequence number the server expects next}
        private static int nextReceiveSeq(DtlsTransport server) throws Exception {
            return ((HandshakeReassembler) field(server, "reassembler")).nextReceiveSeq();
        }

        /// {@return a handshake fragment carrying a whole message}
        private static byte[] handshake(int type, int messageSeq, byte[] body) {
            var fragment = ByteBuffer.allocate(HandshakeMessage.DTLS_HEADER_LENGTH + body.length);
            fragment.put((byte) type).put((byte) (body.length >>> 16)).putShort((short) body.length)
                    .putShort((short) messageSeq)
                    .put((byte) 0).putShort((short) 0)
                    .put((byte) (body.length >>> 16)).putShort((short) body.length)
                    .put(body);
            return fragment.array();
        }

        /// Protects a record in the client's current write epoch, as the genuine client would, so it passes the
        /// server's record layer and reaches the post-handshake dispatch.
        private static byte[] protect(DtlsTransport client, int contentType, byte[] payload) throws Exception {
            var epoch = (long) field(client, "writeEpoch");
            return ((DtlsConnection) client).records()
                    .encode(contentType, epoch, payload, DtlsVersion.DTLS_1_2.wireValue()).bytes();
        }

        /// Checks that the server ended the association with an alert of its own and that the client received it.
        private static void assertRejected(DtlsTransportTest.Pair pair, DtlsAlert alert) throws Exception {
            assertEquals(DtlsState.FAILED, pair.server().state());
            var local = pair.server().failure().orElseThrow();
            assertEquals(alert, local.alert().orElseThrow(), local.getMessage());
            assertFalse(local.isRemote());
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (pair.client().state() != DtlsState.FAILED && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(DtlsState.FAILED, pair.client().state(), "the client never received the alert");
            var remote = pair.client().failure().orElseThrow();
            assertTrue(remote.isRemote(), "the client records the alert the server sent");
            assertEquals(alert, remote.alert().orElseThrow());
        }

        @Test
        @DisplayName("rejects a new KeyUpdate in the epoch the previous one replaced with unexpected_message")
        void keyUpdateInOldEpoch() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                DtlsTransportTest.awaitIdle(pair.client());
                DtlsTransportTest.awaitIdle(pair.server());
                var next = nextReceiveSeq(pair.server());
                // protected in epoch 3 before the update below retires it: the message after the genuine KeyUpdate
                var forged = protect(pair.client(), RecordLayer.HANDSHAKE,
                        handshake(HandshakeMessage.KEY_UPDATE, next + 1, new byte[]{0}));
                pair.client().updateKeys(false);
                DtlsTransportTest.awaitIdle(pair.client());
                assertCarriesData(pair);
                assertEquals(next + 1, nextReceiveSeq(pair.server()), "the genuine KeyUpdate was not taken");
                assertTrue(((DtlsConnection) pair.server()).records().hasReadEpoch(3), "epoch 3 is no longer read");
                deliver(pair.server(), forged);
                assertRejected(pair, DtlsAlert.UNEXPECTED_MESSAGE);
            }
        }

        @Test
        @DisplayName("acknowledges and skips a KeyUpdate retransmitted in the epoch it replaced")
        void keyUpdateRetransmittedInOldEpoch() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                DtlsTransportTest.awaitIdle(pair.client());
                DtlsTransportTest.awaitIdle(pair.server());
                var next = nextReceiveSeq(pair.server());
                // the same message as the genuine KeyUpdate below, in a new record of epoch 3 as a retransmission is
                var retransmission = protect(pair.client(), RecordLayer.HANDSHAKE,
                        handshake(HandshakeMessage.KEY_UPDATE, next, new byte[]{0}));
                pair.client().updateKeys(false);
                DtlsTransportTest.awaitIdle(pair.client());
                assertCarriesData(pair);
                deliver(pair.server(), retransmission);
                assertEquals(DtlsState.CONNECTED, pair.server().state(), pair.server().failure().toString());
                assertEquals(next + 1, nextReceiveSeq(pair.server()));
                assertCarriesData(pair);
            }
        }

        @ParameterizedTest
        @ValueSource(ints = {2, 3, 0x80, 0xFF})
        @DisplayName("rejects a KeyUpdate whose request is neither update_not_requested nor update_requested")
        void invalidKeyUpdate(int request) throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                DtlsTransportTest.awaitIdle(pair.client());
                var forged = protect(pair.client(), RecordLayer.HANDSHAKE, handshake(HandshakeMessage.KEY_UPDATE,
                        nextReceiveSeq(pair.server()), new byte[]{(byte) request}));
                deliver(pair.server(), forged);
                assertRejected(pair, DtlsAlert.ILLEGAL_PARAMETER);
            }
        }

        @Test
        @DisplayName("rejects a KeyUpdate whose body is not one byte with decode_error")
        void keyUpdateLength() throws Exception {
            for (var body : List.of(new byte[0], new byte[]{0, 0})) {
                try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                    DtlsTransportTest.awaitIdle(pair.client());
                    deliver(pair.server(), protect(pair.client(), RecordLayer.HANDSHAKE,
                            handshake(HandshakeMessage.KEY_UPDATE, nextReceiveSeq(pair.server()), body)));
                    assertRejected(pair, DtlsAlert.DECODE_ERROR);
                }
            }
        }

        @ParameterizedTest
        @ValueSource(ints = {0, 1, 2, 8, 11, 13, 15, 20, 254})
        @DisplayName("rejects a post-handshake message other than KeyUpdate and NewSessionTicket")
        void unexpectedPostHandshakeMessage(int type) throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                DtlsTransportTest.awaitIdle(pair.client());
                deliver(pair.server(), protect(pair.client(), RecordLayer.HANDSHAKE,
                        handshake(type, nextReceiveSeq(pair.server()), new byte[]{0, 0, 0, 0})));
                assertRejected(pair, DtlsAlert.UNEXPECTED_MESSAGE);
            }
        }

        @Test
        @DisplayName("ignores a NewSessionTicket")
        void newSessionTicket() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                DtlsTransportTest.awaitIdle(pair.client());
                var next = nextReceiveSeq(pair.server());
                deliver(pair.server(), protect(pair.client(), RecordLayer.HANDSHAKE,
                        handshake(HandshakeMessage.NEW_SESSION_TICKET, next, new byte[]{1, 2, 3, 4, 5})));
                assertEquals(DtlsState.CONNECTED, pair.server().state(), pair.server().failure().toString());
                assertEquals(next + 1, nextReceiveSeq(pair.server()));
                assertCarriesData(pair);
            }
        }

        @ParameterizedTest
        @ValueSource(ints = {1, 8, 15, 17, 31, 40})
        @DisplayName("rejects an ACK whose record numbers are not a multiple of 16 bytes with decode_error")
        void truncatedAck(int length) throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                DtlsTransportTest.awaitIdle(pair.client());
                var ack = ByteBuffer.allocate(2 + length).putShort((short) length).array();
                deliver(pair.server(), protect(pair.client(), RecordLayer.ACK, ack));
                assertRejected(pair, DtlsAlert.DECODE_ERROR);
            }
        }

        @Test
        @DisplayName("stays connected, or ends with an alert of its own, through mutated post-handshake records")
        void fuzzPostHandshake() throws Exception {
            var pair = connect(DtlsVersion.DTLS_1_3);
            try {
                var random = FuzzInputs.random(26);
                var rounds = FuzzInputs.iterations(1_000);
                var reconnects = 0;
                for (var round = 0; round < rounds; round++) {
                    if (pair.server().state() != DtlsState.CONNECTED) {
                        pair.close();
                        pair = connect(DtlsVersion.DTLS_1_3);
                        reconnects++;
                    }
                    DtlsTransportTest.awaitIdle(pair.client());
                    var contentType = random.nextInt(8) == 0 ? RecordLayer.ACK : RecordLayer.HANDSHAKE;
                    var payload = contentType == RecordLayer.ACK
                            ? mutatedAck(random)
                            : mutatedHandshake(random, nextReceiveSeq(pair.server()));
                    deliver(pair.server(), protect(pair.client(), contentType, payload));
                    if (pair.server().state() == DtlsState.FAILED) {
                        var failure = pair.server().failure().orElseThrow();
                        assertFalse(failure.isRemote(), failure.getMessage());
                        assertTrue(failure.alert().isPresent(), "failed without an alert: " + failure.getMessage());
                        assertTrue(POST_HANDSHAKE_ALERTS.contains(failure.alert().get()),
                                "unexpected alert " + failure.alert().get() + ": " + failure.getMessage());
                    } else {
                        assertEquals(DtlsState.CONNECTED, pair.server().state());
                    }
                }
                if (pair.server().state() == DtlsState.CONNECTED) {
                    assertCarriesData(pair);
                }
                assertTrue(reconnects < rounds, "every round ended the association");
            } finally {
                pair.close();
            }
        }

        /// {@return the plaintext of an ACK record: a well-formed, truncated, overlong or garbled record number list}
        private static byte[] mutatedAck(Random random) {
            var entries = random.nextInt(4);
            var list = ByteBuffer.allocate(entries * 16);
            for (var entry = 0; entry < entries; entry++) {
                list.putLong(random.nextInt(6)).putLong(random.nextInt(64));
            }
            var length = switch (random.nextInt(4)) {
                case 0 -> list.capacity();
                case 1 -> random.nextInt(list.capacity() + 17);
                case 2 -> list.capacity() + 1 + random.nextInt(8);
                default -> random.nextInt(1 << 16);
            };
            var body = Arrays.copyOf(list.array(), random.nextInt(4) == 0 ? random.nextInt(64) : length);
            return ByteBuffer.allocate(2 + body.length).putShort((short) length).put(body).array();
        }

        /// {@return the plaintext of a handshake record: one or two post-handshake messages around the expected
        /// message sequence number, whole or fragmented, with mutated headers and bodies}
        private static byte[] mutatedHandshake(Random random, int next) {
            var out = new ByteArrayOutputStream();
            var messages = 1 + random.nextInt(2);
            for (var index = 0; index < messages; index++) {
                var type = switch (random.nextInt(10)) {
                    case 0, 1, 2, 3 -> HandshakeMessage.NEW_SESSION_TICKET;
                    case 4, 5 -> HandshakeMessage.KEY_UPDATE;
                    default -> random.nextInt(256);
                };
                var body = type == HandshakeMessage.KEY_UPDATE && random.nextBoolean()
                        ? new byte[]{(byte) random.nextInt(3)}
                        : randomBytes(random, random.nextInt(48));
                var messageSeq = random.nextInt(4) == 0
                        ? random.nextInt(1 << 16)
                        : next + index - 1 + random.nextInt(4);
                var fragment = handshake(type, messageSeq, body);
                if (body.length > 1 && random.nextInt(3) == 0) {
                    // one fragment of the message, at an offset and with a length inside it
                    var offset = random.nextInt(body.length);
                    var length = random.nextInt(body.length - offset + 1);
                    var cut = ByteBuffer.allocate(HandshakeMessage.DTLS_HEADER_LENGTH + length);
                    cut.put(fragment, 0, 6).put((byte) 0).putShort((short) offset).put((byte) 0)
                            .putShort((short) length).put(body, offset, length);
                    fragment = cut.array();
                }
                switch (random.nextInt(5)) {
                    case 0 -> fragment[random.nextInt(fragment.length)] ^= (byte) (1 << random.nextInt(8));
                    case 1 -> fragment[random.nextInt(fragment.length)] = (byte) random.nextInt(256);
                    case 2 -> fragment = Arrays.copyOf(fragment, random.nextInt(fragment.length + 1));
                    default -> {
                    }
                }
                out.writeBytes(fragment);
            }
            return out.toByteArray();
        }

        /// {@return random bytes}
        private static byte[] randomBytes(Random random, int length) {
            var bytes = new byte[length];
            random.nextBytes(bytes);
            return bytes;
        }
    }

    @Nested
    @DisplayName("before the handshake completes")
    class BeforeHandshake {
        @ParameterizedTest
        @EnumSource(DtlsVersion.class)
        @DisplayName("drops a malformed epoch-0 fragment instead of failing the handshake")
        void malformedFragment(DtlsVersion version) throws Exception {
            var link = new MemoryLink();
            var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(version)));
            link.left.inject(HexFormat.of().parseHex("16fefd0000000000000000" + "0010" + "01000100" + "0000" + "000000"
                    + "000004" + "aabbccdd"));
            link.left.inject(HexFormat.of().parseHex("16fefd0000000000000001" + "000c" + "01ffffff" + "0000" + "000000"
                    + "000000"));
            var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(version)));
            var serverError = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), TIMEOUT);
                } catch (Throwable throwable) {
                    serverError.set(throwable);
                }
            });
            client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
            thread.join(TIMEOUT.toMillis());
            assertEquals(null, serverError.get());
            assertEquals(DtlsState.CONNECTED, server.state());
            assertTrue(server.statistics().recordsDropped() >= 1);
            client.close();
            server.close();
            link.close();
        }

        @ParameterizedTest
        @EnumSource(DtlsVersion.class)
        @DisplayName("completes after forged epoch-0 records with high sequence numbers reach both sides first")
        void highEpochZeroSequence(DtlsVersion version) throws Exception {
            var link = new MemoryLink();
            var random = FuzzInputs.random(11);
            var forged = new ArrayList<byte[]>();
            forged.add(HexFormat.of().parseHex("16fefd0000ffffffffffff000100"));
            for (var index = 0; index < 8; index++) {
                var record = HexFormat.of().parseHex("16fefd0000000000000000000100");
                var sequence = random.nextLong() & 0xFFFF_FFFF_FFFFL;
                for (var position = 0; position < 6; position++) {
                    record[5 + position] = (byte) (sequence >>> (40 - 8 * position));
                }
                forged.add(record);
            }
            for (var record : forged) {
                link.left.inject(record);
                link.right.inject(record);
            }
            try (var pair = DtlsTransportTest.connect(link, DtlsConfig.of(CLIENT).withVersions(Set.of(version)),
                    DtlsConfig.of(SERVER).withVersions(Set.of(version)))) {
                assertEquals(DtlsState.CONNECTED, pair.server().state());
                assertCarriesData(pair);
            }
        }

        @ParameterizedTest(name = "{0}, alert {1}")
        @MethodSource("com.github.auties00.parley.dtls.DtlsHardeningTest#plaintextAlerts")
        @DisplayName("completes after a plaintext alert forged toward either side before or during the handshake")
        void plaintextAlert(DtlsVersion version, int code) throws Exception {
            // sequence 32: far enough from the real hellos' numbers to never be taken for a replay of them
            var alert = HexFormat.of().parseHex("15fefd0000000000000020" + "0002" + "02" + "%02x".formatted(code));
            for (var toClient : List.of(true, false)) {
                for (var sends = 0; sends <= 2; sends++) {
                    var link = new MemoryLink();
                    // inject on one endpoint delivers to the other, so the forger stands where the target's peer is
                    var forger = toClient ? link.right : link.left;
                    var target = toClient ? link.left : link.right;
                    if (sends == 0) {
                        forger.inject(alert);
                    } else {
                        var sent = new AtomicInteger();
                        var at = sends;
                        target.dropFilter = datagram -> {
                            if (sent.incrementAndGet() == at) {
                                forger.inject(alert);
                            }
                            return false;
                        };
                    }
                    var where = (toClient ? "client" : "server") + " after " + sends + " datagrams";
                    try (var pair = DtlsTransportTest.connect(link, DtlsConfig.of(CLIENT).withVersions(Set.of(version)),
                            DtlsConfig.of(SERVER).withVersions(Set.of(version)))) {
                        assertEquals(DtlsState.CONNECTED, pair.client().state(), where);
                        assertEquals(DtlsState.CONNECTED, pair.server().state(), where);
                        assertCarriesData(pair);
                    }
                }
            }
        }

        @ParameterizedTest
        @EnumSource(DtlsVersion.class)
        @DisplayName("fails with a plaintext alert once the peer answers no retransmission after it")
        void plaintextAlertConfirmedBySilence(DtlsVersion version) throws Exception {
            var link = new MemoryLink();
            var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(version))
                    .withInitialRetransmit(Duration.ofMillis(100)));
            link.right.inject(HexFormat.of().parseHex("15fefd0000000000000000" + "0002" + "0228"));
            var start = System.nanoTime();
            var exception = assertThrows(DtlsException.class,
                    () -> client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT));
            assertEquals(DtlsAlert.HANDSHAKE_FAILURE, exception.alert().orElseThrow());
            assertTrue(exception.isRemote());
            assertTrue(System.nanoTime() - start < TIMEOUT.toNanos() / 2, "the silence was not taken as confirmation");
            assertEquals(DtlsState.FAILED, client.state());
            link.close();
        }

        @Test
        @DisplayName("buffers only the next message, and no oversized hello, before the peer is verified")
        void preVerificationBound() throws Exception {
            var reassembler = new HandshakeReassembler();
            assertEquals(HandshakeReassembler.Result.DROPPED,
                    reassembler.offer(HandshakeMessage.CERTIFICATE, 100_000, 3, 0, new byte[16], 0));
            assertEquals(HandshakeReassembler.Result.DROPPED,
                    reassembler.offer(HandshakeMessage.CLIENT_HELLO, HandshakeReassembler.MAX_HELLO_LENGTH + 1, 0, 0,
                            new byte[16], 0));
            assertEquals(HandshakeReassembler.Result.ACCEPTED,
                    reassembler.offer(HandshakeMessage.CLIENT_HELLO, 120_000 / 10, 0, 0, new byte[16], 0));
            assertEquals(16, reassembler.bufferedBytes());
            reassembler.relax();
            assertEquals(HandshakeReassembler.Result.ACCEPTED,
                    reassembler.offer(HandshakeMessage.CERTIFICATE, 100_000, 3, 50, new byte[8], 0));
            assertEquals(24, reassembler.bufferedBytes());
        }

        @Test
        @DisplayName("holds only received bytes for overlapping fragments and assembles them in place")
        void lazyBodies() throws Exception {
            var reassembler = new HandshakeReassembler();
            reassembler.relax();
            var body = new byte[64];
            for (var index = 0; index < body.length; index++) {
                body[index] = (byte) index;
            }
            reassembler.offer(HandshakeMessage.CERTIFICATE, 64, 0, 10, java.util.Arrays.copyOfRange(body, 10, 40), 0);
            reassembler.offer(HandshakeMessage.CERTIFICATE, 64, 0, 0, java.util.Arrays.copyOfRange(body, 0, 30), 0);
            reassembler.offer(HandshakeMessage.CERTIFICATE, 64, 0, 0, java.util.Arrays.copyOfRange(body, 0, 30), 0);
            assertEquals(40, reassembler.bufferedBytes());
            assertTrue(reassembler.poll().isEmpty());
            reassembler.offer(HandshakeMessage.CERTIFICATE, 64, 0, 35, java.util.Arrays.copyOfRange(body, 35, 64), 0);
            var message = reassembler.poll().orElseThrow();
            assertTrue(java.util.Arrays.equals(body, message.message().body()));
        }

        @Test
        @DisplayName("sends application data only once connected, failing with ClosedChannelException otherwise")
        void sendBeforeConnected() throws Exception {
            var link = new MemoryLink();
            var transport = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT));
            assertThrows(ClosedChannelException.class,
                    () -> transport.applicationData().send(ByteBuffer.wrap(new byte[]{1})));
            transport.close();
            assertThrows(ClosedChannelException.class,
                    () -> transport.applicationData().send(ByteBuffer.wrap(new byte[]{1})));
            link.close();
        }

        @Test
        @DisplayName("acknowledges a partially received DTLS 1.3 flight before the peer retransmits it")
        void acknowledgesPartialFlight() throws Exception {
            var link = new MemoryLink();
            link.right.maxDatagramSize = 300;
            var serverDatagrams = new AtomicInteger();
            link.right.dropFilter = bytes -> (bytes[0] & 0xE0) == 0x20 && serverDatagrams.incrementAndGet() == 2;
            var config13 = Set.of(DtlsVersion.DTLS_1_3);
            var retransmit = Duration.ofSeconds(2);
            try (var pair = DtlsTransportTest.connect(link,
                    DtlsConfig.of(CLIENT).withVersions(config13).withInitialRetransmit(retransmit).withCookieExchange(false),
                    DtlsConfig.of(SERVER).withVersions(config13).withInitialRetransmit(retransmit).withCookieExchange(false))) {
                var acknowledgements = 0;
                synchronized (link.left.sent) {
                    for (var datagram : link.left.sent) {
                        if ((datagram[0] & 0xE0) == 0x20 && datagram.length < 120) {
                            acknowledgements++;
                        }
                    }
                }
                assertTrue(acknowledgements >= 1, "the client sent no acknowledgement of the partial flight");
                assertEquals(DtlsState.CONNECTED, pair.client().state());
            }
        }
    }

    @Nested
    @DisplayName("secrets")
    class Secrets {
        /// {@return the handshake a transport ran}
        private static Handshake handshakeOf(DtlsTransport transport) throws Exception {
            var field = DtlsConnection.class.getDeclaredField("handshake");
            field.setAccessible(true);
            return (Handshake) field.get(transport);
        }

        private static boolean wiped(byte[] secret) {
            for (var value : secret) {
                if (value != 0) {
                    return false;
                }
            }
            return true;
        }

        @ParameterizedTest
        @EnumSource(DtlsVersion.class)
        @DisplayName("forgets the master, handshake and exporter secrets once connected and every secret once closed")
        void forgetsSecrets(DtlsVersion version) throws Exception {
            var pair = connect(version);
            var client = handshakeOf(pair.client());
            var server = handshakeOf(pair.server());
            for (var handshake : List.of(client, server)) {
                assertEquals(null, handshake.masterSecret);
                assertEquals(null, handshake.clientHandshakeSecret);
                assertEquals(null, handshake.serverHandshakeSecret);
                assertEquals(null, handshake.exporterSecret);
            }
            var applicationSecret = client.clientApplicationSecret;
            assertEquals(version == DtlsVersion.DTLS_1_3, applicationSecret != null);
            assertCarriesData(pair);
            pair.close();
            assertEquals(null, client.clientApplicationSecret);
            assertEquals(null, client.serverApplicationSecret);
            if (applicationSecret != null) {
                assertTrue(wiped(applicationSecret), "the application secret outlived close()");
            }
        }

        @Test
        @DisplayName("wipes the replaced application secret on both sides of a DTLS 1.3 key update")
        void wipesOnKeyUpdate() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_3)) {
                var client = handshakeOf(pair.client());
                var server = handshakeOf(pair.server());
                var sent = client.clientApplicationSecret;
                var received = server.clientApplicationSecret;
                pair.client().updateKeys(false);
                DtlsTransportTest.awaitIdle(pair.client());
                assertCarriesData(pair);
                assertTrue(wiped(sent), "the sender kept its previous secret");
                assertTrue(wiped(received), "the receiver kept the previous secret");
                assertFalse(wiped(client.clientApplicationSecret));
            }
        }
    }

    @Nested
    @DisplayName("threading")
    class Threading {
        @Test
        @DisplayName("reports state changes one at a time and in order, even when another thread closes meanwhile")
        void orderedStates() throws Exception {
            var link = new MemoryLink();
            var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT));
            var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER));
            var states = new CopyOnWriteArrayList<DtlsState>();
            var inFlight = new AtomicInteger();
            var overlaps = new AtomicInteger();
            var inConnected = new CountDownLatch(1);
            var closeCalled = new CountDownLatch(1);
            client.setStateListener(state -> {
                if (inFlight.incrementAndGet() > 1) {
                    overlaps.incrementAndGet();
                }
                states.add(state);
                if (state == DtlsState.CONNECTED) {
                    inConnected.countDown();
                    try {
                        // hold the CONNECTED report until another thread closed the transport
                        closeCalled.await(5, TimeUnit.SECONDS);
                        Thread.sleep(50);
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                }
                inFlight.decrementAndGet();
            });
            var serverThread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), TIMEOUT);
                } catch (Exception exception) {
                    throw new RuntimeException(exception);
                }
            });
            var clientThread = Thread.ofVirtual().start(() -> {
                try {
                    client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), TIMEOUT);
                } catch (Exception exception) {
                    throw new RuntimeException(exception);
                }
            });
            assertTrue(inConnected.await(10, TimeUnit.SECONDS));
            client.close();
            closeCalled.countDown();
            clientThread.join(TIMEOUT.toMillis());
            serverThread.join(TIMEOUT.toMillis());
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (!states.contains(DtlsState.CLOSED) && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            assertEquals(0, overlaps.get(), "the listener ran on two threads at once");
            assertEquals(List.of(DtlsState.CONNECTING, DtlsState.CONNECTED, DtlsState.CLOSED), states);
            server.close();
            link.close();
        }

        @Test
        @DisplayName("delivers application data from two reader threads one at a time")
        void singleDrainer() throws Exception {
            try (var pair = connect(DtlsVersion.DTLS_1_2)) {
                var link = pair.link();
                var mark = link.left.sent.size();
                link.right.setReceiver((packet, arrivalNanos) -> {
                });
                var count = 60;
                for (var index = 0; index < count; index++) {
                    pair.client().applicationData().send(ByteBuffer.wrap(new byte[]{(byte) index}));
                }
                List<byte[]> records;
                synchronized (link.left.sent) {
                    records = new ArrayList<>(link.left.sent.subList(mark, link.left.sent.size()));
                }
                var inFlight = new AtomicInteger();
                var overlap = new AtomicInteger();
                var received = Collections.synchronizedList(new ArrayList<Integer>());
                pair.server().applicationData().setReceiver((packet, arrivalNanos) -> {
                    if (inFlight.incrementAndGet() > 1) {
                        overlap.incrementAndGet();
                    }
                    received.add(packet.get(packet.position()) & 0xFF);
                    try {
                        Thread.sleep(0, 200_000);
                    } catch (InterruptedException exception) {
                        Thread.currentThread().interrupt();
                    }
                    inFlight.decrementAndGet();
                });
                var start = new CountDownLatch(1);
                var threads = new ArrayList<Thread>();
                for (var reader = 0; reader < 2; reader++) {
                    var parity = reader;
                    threads.add(Thread.ofPlatform().start(() -> {
                        try {
                            start.await();
                            for (var index = parity; index < records.size(); index += 2) {
                                deliver(pair.server(), records.get(index));
                            }
                        } catch (Exception exception) {
                            throw new RuntimeException(exception);
                        }
                    }));
                }
                start.countDown();
                for (var thread : threads) {
                    thread.join();
                }
                var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
                while (received.size() < count && System.nanoTime() < deadline) {
                    Thread.sleep(10);
                }
                assertEquals(count, received.size());
                assertEquals(0, overlap.get(), "the receiver ran on two threads at once");
            }
        }

        @Test
        @DisplayName("wakes a blocked handshake on close even after a flood filled the inbound queue")
        void closeAfterFlood() throws Exception {
            var silent = new DatagramTransport() {
                private final List<PacketReceiver> receivers = new CopyOnWriteArrayList<>();

                @Override
                public void send(ByteBuffer datagram) {
                }

                @Override
                public void setReceiver(PacketReceiver receiver) {
                    receivers.add(receiver);
                }

                @Override
                public int maxDatagramSize() {
                    return 1500;
                }

                @Override
                public void close() {
                }
            };
            var server = DtlsTransport.over(silent, DtlsConfig.of(SERVER).withInitialRetransmit(Duration.ofSeconds(30)));
            var failed = new CountDownLatch(1);
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), Duration.ofSeconds(60));
                } catch (DtlsException | InterruptedException exception) {
                    failed.countDown();
                }
            });
            Thread.sleep(50);
            var garbage = HexFormat.of().parseHex("17fefd000100000000000000020000");
            for (var index = 0; index < 2_000; index++) {
                deliver(server, garbage);
            }
            server.close();
            assertTrue(failed.await(2, TimeUnit.SECONDS), "the handshake did not notice the close");
            thread.join();
            assertFalse(thread.isAlive());
        }
    }

    /// Restarts an association in both roles and versions, the new transport taking the opposite role.
    @ParameterizedTest
    @EnumSource(DtlsVersion.class)
    @DisplayName("restarts in both versions with the roles swapped")
    void restartSwapsRoles(DtlsVersion version) throws Exception {
        try (var pair = connect(version)) {
            var newClient = pair.server().restart();
            var newServer = pair.client().restart();
            var serverKeys = new AtomicReference<DtlsSrtpKeys>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    serverKeys.set(newServer.handshake(DtlsRole.SERVER, SERVER.fingerprints(), TIMEOUT));
                } catch (Exception exception) {
                    throw new RuntimeException(exception);
                }
            });
            var clientKeys = newClient.handshake(DtlsRole.CLIENT, CLIENT.fingerprints(), TIMEOUT);
            thread.join(TIMEOUT.toMillis());
            DtlsTransportTest.assertMirrored(clientKeys, serverKeys.get());
            assertEquals(version, newClient.negotiatedVersion().orElseThrow());
            newClient.close();
            newServer.close();
        }
    }
}
