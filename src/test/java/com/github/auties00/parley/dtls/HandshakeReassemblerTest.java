package com.github.auties00.parley.dtls;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.lang.management.ManagementFactory;
import java.lang.ref.Reference;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Regression and fuzz tests for the handshake reassembler against an off-path sender: the memory it retains when
/// flooded with tiny epoch-0 fragments of messages that never complete, and the bytes it releases when forged
/// fragments of a genuine message's type and length reach it before the genuine ones.
@DisplayName("HandshakeReassembler against forged fragments")
class HandshakeReassemblerTest {
    /// {@return the heap in use after a full collection}
    private static long usedHeap() throws InterruptedException {
        var memory = ManagementFactory.getMemoryMXBean();
        for (var round = 0; round < 3; round++) {
            System.gc();
            Thread.sleep(50);
        }
        return memory.getHeapMemoryUsage().getUsed();
    }

    /// Offers 1-byte fragments at every odd offset of `messages` messages of [HandshakeReassembler#MAX_MESSAGE_LENGTH]
    /// bytes, from message sequence `first` on.
    private static void flood(HandshakeReassembler reassembler, int first, int messages) throws DtlsException {
        var length = HandshakeReassembler.MAX_MESSAGE_LENGTH;
        var fragment = new byte[]{1};
        for (var seq = first; seq < first + messages; seq++) {
            for (var offset = 1; offset < length; offset += 2) {
                reassembler.offer(HandshakeMessage.CERTIFICATE, length, seq, offset, fragment, 0);
            }
        }
    }

    @Test

    @Tag("heap")
    @DisplayName("retains a few hundred KiB, not tens of MiB, for a million 1-byte fragments over 16 messages")
    void floodHeap() throws Exception {
        var before = usedHeap();
        var reassembler = new HandshakeReassembler();
        reassembler.relax();
        flood(reassembler, 0, HandshakeReassembler.MAX_LOOKAHEAD);
        var retained = usedHeap() - before;
        Reference.reachabilityFence(reassembler);
        // the probe of the finding measured 80 MiB here
        assertTrue(retained < 8L << 20, "retained " + (retained >> 20) + " MiB");
    }

    @Test
    @DisplayName("frees forged epoch-0 messages beyond the peer's flight once a DTLS 1.2 handshake completed")
    void clearedAfterHandshake() throws Exception {
        var clientConfig = DtlsConfig.of(DtlsCertificate.generateEcdsa()).withVersions(Set.of(DtlsVersion.DTLS_1_2));
        var serverConfig = DtlsConfig.of(DtlsCertificate.generateEcdsa()).withVersions(Set.of(DtlsVersion.DTLS_1_2))
                .withCookieExchange(false);
        try (var link = new MemoryLink()) {
            var client = DtlsTransport.over(link.left, clientConfig);
            var server = DtlsTransport.over(link.right, serverConfig);
            var field = DtlsConnection.class.getDeclaredField("reassembler");
            field.setAccessible(true);
            var reassembler = (HandshakeReassembler) field.get(server);
            // what forged fragments past the client's flight (message sequences 1 to 4) leave once the hello is
            // accepted; the hello itself, at sequence 0, is still the next one released
            reassembler.relax();
            flood(reassembler, 6, 2);
            assertTrue(reassembler.hasPending());
            var serverDone = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    server.handshake(DtlsRole.SERVER, DtlsTransportTest.fingerprints(clientConfig), Duration.ofSeconds(20));
                } catch (Throwable throwable) {
                    serverDone.set(throwable);
                }
            });
            client.handshake(DtlsRole.CLIENT, DtlsTransportTest.fingerprints(serverConfig), Duration.ofSeconds(20));
            thread.join(20_000);
            if (serverDone.get() != null) {
                throw new AssertionError("server failed", serverDone.get());
            }
            assertEquals(DtlsState.CONNECTED, server.state());
            assertFalse(reassembler.hasPending(), "forged partial messages outlive the handshake");
            client.close();
            server.close();
        }
    }

    @Nested
    @DisplayName("budget")
    class Budget {
        @Test
        @DisplayName("keeps the retained memory within the budget, whatever the fragment pattern")
        void fuzzBudget() throws Exception {
            var random = FuzzInputs.random(97);
            for (var round = 0; round < 40; round++) {
                var reassembler = new HandshakeReassembler();
                reassembler.relax();
                for (var count = 0; count < 4_000; count++) {
                    var seq = random.nextInt(HandshakeReassembler.MAX_LOOKAHEAD);
                    var length = random.nextBoolean() ? HandshakeReassembler.MAX_MESSAGE_LENGTH
                            : 1 + random.nextInt(HandshakeReassembler.MAX_MESSAGE_LENGTH);
                    var size = random.nextInt(4) == 0 ? random.nextInt(Math.min(length, 1200)) : random.nextInt(2);
                    var offset = random.nextInt(length - size + 1);
                    var type = random.nextBoolean() ? HandshakeMessage.CERTIFICATE : HandshakeMessage.SERVER_KEY_EXCHANGE;
                    reassembler.offer(type, length, seq, offset, new byte[size], 0);
                    assertTrue(reassembler.retainedBytes() <= HandshakeReassembler.MAX_RETAINED_BYTES,
                            "retained " + reassembler.retainedBytes());
                    assertTrue(reassembler.bufferedBytes() <= reassembler.retainedBytes());
                }
            }
        }

        @Test
        @DisplayName("still assembles the next expected message after forged ones ahead of it filled the budget")
        void evictsAhead() throws Exception {
            var reassembler = new HandshakeReassembler();
            reassembler.relax();
            flood(reassembler, 1, HandshakeReassembler.MAX_LOOKAHEAD - 1);
            assertTrue(reassembler.retainedBytes() <= HandshakeReassembler.MAX_RETAINED_BYTES);
            var body = new byte[HandshakeReassembler.MAX_MESSAGE_LENGTH];
            // seed: the body's content does not change what the reassembler keeps
            new Random(3).nextBytes(body);
            for (var offset = 0; offset < body.length; offset += 1000) {
                var end = Math.min(body.length, offset + 1000);
                assertEquals(HandshakeReassembler.Result.ACCEPTED, reassembler.offer(HandshakeMessage.CERTIFICATE,
                        body.length, 0, offset, Arrays.copyOfRange(body, offset, end), 0));
            }
            var message = reassembler.poll().orElseThrow();
            assertEquals(0, message.message().messageSeq());
            assertArrayEquals(body, message.message().body());
        }

        @Test
        @DisplayName("drops a fragment ahead of a full budget instead of evicting the messages before it")
        void dropsBeyond() throws Exception {
            var reassembler = new HandshakeReassembler();
            reassembler.relax();
            flood(reassembler, 0, 2);
            var retained = reassembler.retainedBytes();
            assertEquals(HandshakeReassembler.Result.DROPPED, reassembler.offer(HandshakeMessage.CERTIFICATE,
                    HandshakeReassembler.MAX_MESSAGE_LENGTH, 5, 0, new byte[1000], 0));
            assertEquals(retained, reassembler.retainedBytes());
        }

        @Test
        @DisplayName("frees every partial message of the handshake epochs once the handshake completed")
        void dropsHandshakeEpochs() throws Exception {
            var reassembler = new HandshakeReassembler();
            reassembler.relax();
            flood(reassembler, 3, 4);
            reassembler.offer(HandshakeMessage.KEY_UPDATE, 1, 8, 0, new byte[0], 3);
            assertTrue(reassembler.retainedBytes() > 0);
            reassembler.dropEpochsBelow(3);
            assertTrue(reassembler.hasPending(), "the epoch 3 message stays");
            reassembler.dropEpochsBelow(Long.MAX_VALUE);
            assertFalse(reassembler.hasPending());
            assertEquals(0, reassembler.retainedBytes());
        }
    }
    @Nested
    @DisplayName("forged fragments")
    class ForgedFragments {
        /// Offers a fragment of `body` and polls, as the connection does after every fragment, adding what it
        /// releases to `released`.
        private static void offer(HandshakeReassembler reassembler, int type, int seq, byte[] body, int offset,
                                  int end, List<byte[]> released) throws DtlsException {
            reassembler.offer(type, body.length, seq, offset, Arrays.copyOfRange(body, offset, end), 0);
            reassembler.poll().ifPresent(received -> released.add(received.message().body()));
        }

        @Test
        @DisplayName("releases the genuine hello after a 1-byte forged fragment of its type, length and sequence")
        void oneByteBeforeHello() throws Exception {
            var reassembler = new HandshakeReassembler();
            assertEquals(HandshakeReassembler.Result.ACCEPTED,
                    reassembler.offer(HandshakeMessage.CLIENT_HELLO, 8, 1, 0, new byte[]{(byte) 0xFF}, 0));
            assertTrue(reassembler.poll().isEmpty());
            var genuine = HexFormat.of().parseHex("fefd010203040506");
            assertEquals(HandshakeReassembler.Result.ACCEPTED,
                    reassembler.offer(HandshakeMessage.CLIENT_HELLO, 8, 1, 0, genuine, 0));
            // the finding released fffd010203040506
            assertArrayEquals(genuine, reassembler.poll().orElseThrow().message().body());
        }

        @Test
        @DisplayName("drops what a forged fragment overlapping a genuine one left, so the retransmission completes intact")
        void forgedAfterGenuine() throws Exception {
            var reassembler = new HandshakeReassembler();
            reassembler.relax();
            var body = new byte[600];
            // seed: the body's content does not change what the reassembler keeps
            new Random(11).nextBytes(body);
            var released = new ArrayList<byte[]>();
            offer(reassembler, HandshakeMessage.CERTIFICATE, 0, body, 0, 300, released);
            var forged = new byte[]{(byte) ~body[299], (byte) ~body[300]};
            reassembler.offer(HandshakeMessage.CERTIFICATE, body.length, 0, 299, forged, 0);
            offer(reassembler, HandshakeMessage.CERTIFICATE, 0, body, 300, 600, released);
            assertTrue(released.isEmpty(), "a message merged with a forged byte was released");
            offer(reassembler, HandshakeMessage.CERTIFICATE, 0, body, 0, 300, released);
            assertEquals(1, released.size());
            assertArrayEquals(body, released.getFirst());
        }

        @Test
        @DisplayName("keeps a complete message waiting for an earlier one against a disagreeing partial fragment")
        void completeKept() throws Exception {
            var reassembler = new HandshakeReassembler();
            reassembler.relax();
            var first = new byte[]{1, 2, 3};
            var second = new byte[]{4, 5, 6, 7};
            reassembler.offer(HandshakeMessage.SERVER_KEY_EXCHANGE, second.length, 1, 0, second, 0);
            assertEquals(HandshakeReassembler.Result.DROPPED,
                    reassembler.offer(HandshakeMessage.SERVER_KEY_EXCHANGE, second.length, 1, 2, new byte[]{9}, 0));
            reassembler.offer(HandshakeMessage.CERTIFICATE, first.length, 0, 0, first, 0);
            assertArrayEquals(first, reassembler.poll().orElseThrow().message().body());
            assertArrayEquals(second, reassembler.poll().orElseThrow().message().body());
        }

        /// {@return whether the one message released is `body`}
        private static boolean genuine(List<byte[]> released, byte[] body) {
            return released.size() == 1 && Arrays.equals(released.getFirst(), body);
        }

        @Test
        @DisplayName("releases the genuine message intact when it arrives in one fragment, and by its second "
                + "transmission when it arrives in several, whatever forged fragments of its type, length and sequence "
                + "came first")
        void fuzzForgeries() throws Exception {
            var random = FuzzInputs.random(131);
            for (var round = 0; round < FuzzInputs.iterations(2_000); round++) {
                var relaxed = random.nextBoolean();
                var type = relaxed ? HandshakeMessage.CERTIFICATE : HandshakeMessage.CLIENT_HELLO;
                var seq = random.nextInt(relaxed ? 1 : HandshakeReassembler.HELLO_WINDOW);
                var body = new byte[1 + random.nextInt(relaxed ? 3_000 : 400)];
                random.nextBytes(body);
                var reassembler = new HandshakeReassembler();
                if (relaxed) {
                    reassembler.relax();
                }
                var released = new ArrayList<byte[]>();
                for (var count = random.nextInt(6); count > 0; count--) {
                    var size = 1 + random.nextInt(Math.min(body.length, random.nextBoolean() ? 4 : 600));
                    var offset = random.nextInt(body.length - size + 1);
                    var forged = new byte[size];
                    random.nextBytes(forged);
                    reassembler.offer(type, body.length, seq, offset, forged, 0);
                    reassembler.poll().ifPresent(received -> released.add(received.message().body()));
                }
                if (!released.isEmpty()) {
                    // a forged message of the full length completes on its own; the connection refuses it and expects
                    // its message sequence again
                    released.clear();
                    reassembler.rewind(0);
                }
                var cuts = new ArrayList<Integer>();
                cuts.add(0);
                for (var cut = random.nextInt(4); cut > 0; cut--) {
                    cuts.add(random.nextInt(body.length));
                }
                cuts.add(body.length);
                cuts.sort(null);
                var refused = 0;
                for (var pass = 0; pass < 2 && !genuine(released, body); pass++) {
                    for (var index = 0; index + 1 < cuts.size() && !genuine(released, body); index++) {
                        if (cuts.get(index) < cuts.get(index + 1)) {
                            offer(reassembler, type, seq, body, cuts.get(index), cuts.get(index + 1), released);
                        }
                        if (!released.isEmpty() && !genuine(released, body)) {
                            // a forged fragment no genuine one overlapped yet completed the message: the connection
                            // refuses it and expects its message sequence again
                            refused++;
                            released.clear();
                            reassembler.rewind(0);
                        }
                    }
                }
                assertTrue(refused <= (cuts.size() > 2 ? 1 : 0), "round " + round + ": refused " + refused);
                assertEquals(1, released.size(), "round " + round);
                assertArrayEquals(body, released.getFirst(), "round " + round);
            }
        }
    }
}
