package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the hello extensions of the application's own between two endpoints of this library: the offer and the
/// answer round-trip in both versions, through cookie exchanges, an absent offer or answer is reported as `null`, a
/// callback's refusal ends the handshake with its alert, and a server can never answer what was not offered.
@DisplayName("DtlsExtension between two endpoints of this library")
class DtlsExtensionTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();
    private static final int TYPE = 0xFE02;
    private static final byte[] OFFER = "client data".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ANSWER = "server data".getBytes(StandardCharsets.US_ASCII);

    /// An extension that records its calls and returns fixed data.
    static class Recording implements DtlsExtension {
        private final int type;
        private final byte[] offer;
        private final byte[] answer;
        final AtomicInteger encodes = new AtomicInteger();
        final AtomicInteger negotiations = new AtomicInteger();
        final AtomicInteger decodes = new AtomicInteger();
        volatile Set<DtlsVersion> encodeVersions;
        volatile byte[] offered;
        volatile DtlsVersion negotiatedVersion;
        volatile byte[] answered;
        volatile DtlsVersion decodedVersion;

        Recording(int type, byte[] offer, byte[] answer) {
            this.type = type;
            this.offer = offer;
            this.answer = answer;
        }

        @Override
        public int type() {
            return type;
        }

        @Override
        public byte[] encodeClientHello(Set<DtlsVersion> versions) throws DtlsException {
            encodes.incrementAndGet();
            encodeVersions = versions;
            return offer;
        }

        @Override
        public byte[] negotiate(DtlsVersion version, byte[] offered) throws DtlsException {
            negotiations.incrementAndGet();
            this.offered = offered;
            negotiatedVersion = version;
            return offered == null ? null : answer;
        }

        @Override
        public void decodeServerResponse(DtlsVersion version, byte[] answered) throws DtlsException {
            decodes.incrementAndGet();
            this.answered = answered;
            decodedVersion = version;
        }
    }

    private static DtlsTransportTest.Pair connect(DtlsVersion version, boolean cookies, DtlsExtension client,
                                                  DtlsExtension server) throws Exception {
        return DtlsTransportTest.connect(new MemoryLink(),
                DtlsConfig.of(CLIENT).withVersions(Set.of(version)).withExtensions(List.of(client)),
                DtlsConfig.of(SERVER).withVersions(Set.of(version)).withCookieExchange(cookies)
                        .withExtensions(List.of(server)));
    }

    /// The failures of a handshake expected to fail on both sides.
    private record Failures(DtlsException client, DtlsException server) {
    }

    private static Failures fail(DtlsVersion version, DtlsExtension client, DtlsExtension server) throws Exception {
        var link = new MemoryLink();
        var clientTransport = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(version))
                .withInitialRetransmit(Duration.ofMillis(100)).withExtensions(List.of(client)));
        var serverTransport = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(version))
                .withInitialRetransmit(Duration.ofMillis(100)).withExtensions(List.of(server)));
        var serverFailure = new AtomicReference<Throwable>();
        var thread = Thread.ofVirtual().start(() -> {
            try {
                serverTransport.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), Duration.ofMillis(1500));
            } catch (Throwable throwable) {
                serverFailure.set(throwable);
            }
        });
        var clientFailure = assertThrows(DtlsException.class,
                () -> clientTransport.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), Duration.ofMillis(3000)));
        thread.join(10_000);
        clientTransport.close();
        serverTransport.close();
        link.close();
        return new Failures(clientFailure, assertInstanceOf(DtlsException.class, serverFailure.get()));
    }

    @Nested
    @DisplayName("round-trips")
    class RoundTrip {
        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("an offer and its answer, each callback called once with the negotiated version")
        void offerAndAnswer(DtlsVersion version) throws Exception {
            var client = new Recording(TYPE, OFFER, null);
            var server = new Recording(TYPE, null, ANSWER);
            try (var _ = connect(version, false, client, server)) {
                assertEquals(1, client.encodes.get());
                assertEquals(Set.of(version), client.encodeVersions);
                assertEquals(1, server.negotiations.get());
                assertArrayEquals(OFFER, server.offered);
                assertEquals(version, server.negotiatedVersion);
                assertEquals(1, client.decodes.get());
                assertArrayEquals(ANSWER, client.answered);
                assertEquals(version, client.decodedVersion);
                assertEquals(0, server.encodes.get());
                assertEquals(0, client.negotiations.get());
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("the same offer through a cookie exchange, encoded once and negotiated only on the accepted hello")
        void throughCookieExchange(DtlsVersion version) throws Exception {
            var client = new Recording(TYPE, OFFER, null);
            var server = new Recording(TYPE, null, ANSWER);
            try (var _ = connect(version, true, client, server)) {
                assertEquals(1, client.encodes.get());
                assertEquals(1, server.negotiations.get());
                assertArrayEquals(OFFER, server.offered);
                assertArrayEquals(ANSWER, client.answered);
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("an empty offer and an empty answer")
        void empty(DtlsVersion version) throws Exception {
            var client = new Recording(TYPE, new byte[0], null);
            var server = new Recording(TYPE, null, new byte[0]);
            try (var _ = connect(version, false, client, server)) {
                assertArrayEquals(new byte[0], server.offered);
                assertArrayEquals(new byte[0], client.answered);
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("several extensions, each to its own callbacks")
        void several(DtlsVersion version) throws Exception {
            var firstClient = new Recording(TYPE, OFFER, null);
            var secondClient = new Recording(TYPE + 1, ANSWER, null);
            var firstServer = new Recording(TYPE, null, ANSWER);
            var secondServer = new Recording(TYPE + 1, null, OFFER);
            try (var _ = DtlsTransportTest.connect(new MemoryLink(),
                    DtlsConfig.of(CLIENT).withVersions(Set.of(version)).withExtensions(List.of(firstClient, secondClient)),
                    DtlsConfig.of(SERVER).withVersions(Set.of(version))
                            .withExtensions(List.of(secondServer, firstServer)))) {
                assertArrayEquals(OFFER, firstServer.offered);
                assertArrayEquals(ANSWER, secondServer.offered);
                assertArrayEquals(ANSWER, firstClient.answered);
                assertArrayEquals(OFFER, secondClient.answered);
            }
        }

        @Test
        @DisplayName("a large offer that spreads the ClientHello over several records")
        void large() throws Exception {
            var large = new byte[4000];
            // seed: the bytes are opaque to the handshake, only their size matters
            new java.util.Random(7).nextBytes(large);
            var client = new Recording(TYPE, large, null);
            var server = new Recording(TYPE, null, ANSWER);
            try (var _ = connect(DtlsVersion.DTLS_1_3, true, client, server)) {
                assertArrayEquals(large, server.offered);
            }
        }
    }

    @Nested
    @DisplayName("reports")
    class Absence {
        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("no answer as null when the server declines or has no such extension")
        void declined(DtlsVersion version) throws Exception {
            var client = new Recording(TYPE, OFFER, null);
            try (var _ = connect(version, false, client, new Recording(TYPE, null, null))) {
                assertEquals(1, client.decodes.get());
                assertNull(client.answered);
            }
            var unknown = new Recording(TYPE, OFFER, null);
            try (var _ = connect(version, false, unknown, new Recording(TYPE + 7, null, ANSWER))) {
                assertEquals(1, unknown.decodes.get());
                assertNull(unknown.answered);
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("no offer as null to the server, and never asks a client that offered nothing for an answer")
        void notOffered(DtlsVersion version) throws Exception {
            var client = new Recording(TYPE, null, null);
            var server = new Recording(TYPE, null, ANSWER);
            try (var _ = connect(version, false, client, server)) {
                assertEquals(1, server.negotiations.get());
                assertNull(server.offered);
                assertEquals(0, client.decodes.get());
            }
        }
    }

    @Nested
    @DisplayName("ends the handshake when")
    class Refusal {
        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("the server answers an extension the client did not offer, with internal_error on the server")
        void unsolicitedAnswer(DtlsVersion version) throws Exception {
            var rogue = new DtlsExtension() {
                @Override
                public int type() {
                    return TYPE;
                }

                @Override
                public byte[] negotiate(DtlsVersion negotiated, byte[] offered) {
                    return ANSWER;
                }
            };
            var failures = fail(version, new Recording(TYPE + 1, null, null), rogue);
            assertEquals(DtlsAlert.INTERNAL_ERROR, failures.server().alert().orElseThrow());
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("the server refuses the offer, with its alert or handshake_failure")
        void serverRefuses(DtlsVersion version) throws Exception {
            for (var alert : new DtlsAlert[]{DtlsAlert.NO_APPLICATION_PROTOCOL, null}) {
                var refusing = new Recording(TYPE, null, null) {
                    @Override
                    public byte[] negotiate(DtlsVersion negotiated, byte[] offered) throws DtlsException {
                        throw alert == null ? new DtlsException("no") : new DtlsException(alert, "no");
                    }
                };
                var failures = fail(version, new Recording(TYPE, OFFER, null), refusing);
                var expected = alert == null ? DtlsAlert.HANDSHAKE_FAILURE : alert;
                assertEquals(expected, failures.server().alert().orElseThrow());
                assertEquals(expected, failures.client().alert().orElseThrow());
                assertTrue(failures.client().isRemote());
            }
        }

        @Test
        @DisplayName("the DTLS 1.3 client refuses the encrypted answer, at once and with its alert")
        void clientRefuses13() throws Exception {
            var refusing = new Recording(TYPE, OFFER, null) {
                @Override
                public void decodeServerResponse(DtlsVersion version, byte[] answered) throws DtlsException {
                    throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "bad answer");
                }
            };
            var failures = fail(DtlsVersion.DTLS_1_3, refusing, new Recording(TYPE, null, ANSWER));
            assertEquals(DtlsAlert.ILLEGAL_PARAMETER, failures.client().alert().orElseThrow());
            assertFalse(failures.client().isRemote());
            assertEquals(DtlsAlert.ILLEGAL_PARAMETER, failures.server().alert().orElseThrow());
            assertTrue(failures.server().isRemote());
        }

        @Test
        @DisplayName("the DTLS 1.2 client refuses the answer, once its timeout elapses since the answer is unprotected")
        void clientRefuses12() throws Exception {
            var refusing = new Recording(TYPE, OFFER, null) {
                @Override
                public void decodeServerResponse(DtlsVersion version, byte[] answered) throws DtlsException {
                    throw new DtlsException("bad answer");
                }
            };
            var failures = fail(DtlsVersion.DTLS_1_2, refusing, new Recording(TYPE, null, ANSWER));
            assertEquals(DtlsAlert.HANDSHAKE_FAILURE, failures.client().alert().orElseThrow());
            assertTrue(failures.client().getMessage().contains("refused"), failures.client().getMessage());
        }

        @ParameterizedTest(name = "{0}")
        @ValueSource(booleans = {true, false})
        @DisplayName("a callback returns more data than a 16-bit length holds, with internal_error")
        void oversized(boolean client) throws Exception {
            var oversized = new byte[DtlsExtension.MAX_DATA_LENGTH + 1];
            var failures = client
                    ? fail(DtlsVersion.DTLS_1_3, new Recording(TYPE, oversized, null), new Recording(TYPE, null, null))
                    : fail(DtlsVersion.DTLS_1_3, new Recording(TYPE, OFFER, null), new Recording(TYPE, null, oversized));
            assertEquals(DtlsAlert.INTERNAL_ERROR, (client ? failures.client() : failures.server()).alert().orElseThrow());
        }

        @Test
        @DisplayName("the client refuses to offer anything, before any hello is sent")
        void clientRefusesToOffer() throws Exception {
            var link = new MemoryLink();
            var refusing = new Recording(TYPE, null, null) {
                @Override
                public byte[] encodeClientHello(Set<DtlsVersion> versions) throws DtlsException {
                    throw new DtlsException(DtlsAlert.USER_CANCELED, "not now");
                }
            };
            var transport = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withExtensions(List.of(refusing)));
            var failure = assertThrows(DtlsException.class,
                    () -> transport.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), Duration.ofSeconds(5)));
            assertEquals(DtlsAlert.USER_CANCELED, failure.alert().orElseThrow());
            assertEquals(DtlsState.FAILED, transport.state());
            link.close();
        }
    }

    @Nested
    @DisplayName("is refused by the configuration when its type")
    class Configuration {
        @ParameterizedTest(name = "type {0}")
        @ValueSource(ints = {5, 10, 11, 13, 14, 17, 18, 23, 25, 35, 41, 42, 43, 44, 45, 49, 50, 51, 0xFF01})
        @DisplayName("is processed by this library or needs messages it does not implement")
        void reserved(int type) {
            assertTrue(DtlsExtension.isReserved(type));
            assertThrows(IllegalArgumentException.class,
                    () -> DtlsConfig.of(CLIENT).withExtensions(List.of(new Recording(type, null, null))));
        }

        @Test
        @DisplayName("repeats, or lies outside 0 to 65535")
        void invalid() {
            var config = DtlsConfig.of(CLIENT);
            assertThrows(IllegalArgumentException.class, () -> config.withExtensions(
                    List.of(new Recording(TYPE, null, null), new Recording(TYPE, null, null))));
            assertThrows(IllegalArgumentException.class,
                    () -> config.withExtensions(List.of(new Recording(-1, null, null))));
            assertThrows(IllegalArgumentException.class,
                    () -> config.withExtensions(List.of(new Recording(0x10000, null, null))));
            for (var type : new int[]{0, 16, 21, 28, 53, 54, 0xFFFF}) {
                assertDoesNotThrow(() -> config.withExtensions(List.of(new Recording(type, null, null))));
            }
        }
    }
}
