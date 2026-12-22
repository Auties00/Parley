package com.github.auties00.parley.dtls;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the cipher suite, group and signature scheme policy: the defaults put on the wire exactly what this
/// library always offered, a restriction changes what is offered, chosen and accepted, and a handshake whose two
/// policies share nothing fails on both sides with `handshake_failure`.
@DisplayName("DtlsConfig cipher suite, group and signature scheme policy")
class DtlsPolicyTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    /// The `ClientHello` a client of `config` sends first, as its cipher suite codes and extensions.
    private record Hello(List<Integer> suites, Map<Integer, byte[]> extensions) {
        List<Integer> u16List(int extension) throws DtlsException {
            var reader = new TlsReader(extensions.get(extension));
            var list = reader.sub16();
            reader.expectEnd();
            return Handshake.readU16List(list);
        }

        int firstShareGroup() throws DtlsException {
            var reader = new TlsReader(extensions.get(Handshake.EXT_KEY_SHARE));
            return reader.sub16().u16();
        }
    }

    private static Hello hello(DtlsConfig config) throws Exception {
        var link = new MemoryLink();
        var connection = new DtlsConnection(link.left, config);
        var client = new ClientHandshake(connection, DtlsCertificateVerifier.fingerprints(SERVER.fingerprints()), false);
        client.start();
        var message = HandshakeDriver.flight(connection).getFirst().message();
        connection.close();
        link.close();
        var reader = new TlsReader(message.body());
        reader.u16();
        reader.bytes(32);
        reader.vector8();
        reader.vector8();
        var suites = Handshake.readU16List(reader.sub16());
        reader.vector8();
        return new Hello(suites, Handshake.readExtensions(reader));
    }

    /// {@return the group of the `key_share` the server's first answer names: the share of a `ServerHello`, or the
    /// group a `HelloRetryRequest` asks for}
    private static int serverShareGroup(DtlsConfig clientConfig, DtlsConfig serverConfig) throws Exception {
        var clientLink = new MemoryLink();
        var serverLink = new MemoryLink();
        var clientConnection = new DtlsConnection(clientLink.left, clientConfig);
        var serverConnection = new DtlsConnection(serverLink.left, serverConfig.withCookieExchange(false));
        var client = new ClientHandshake(clientConnection, DtlsCertificateVerifier.fingerprints(SERVER.fingerprints()),
                false);
        var server = new ServerHandshake(serverConnection, DtlsCertificateVerifier.fingerprints(CLIENT.fingerprints()),
                false);
        client.start();
        for (var item : HandshakeDriver.flight(clientConnection)) {
            server.onMessage(item.message(), item.epoch());
        }
        var answer = HandshakeDriver.flight(serverConnection).getFirst().message();
        clientConnection.close();
        serverConnection.close();
        clientLink.close();
        serverLink.close();
        var reader = new TlsReader(answer.body());
        reader.u16();
        reader.bytes(32);
        reader.vector8();
        reader.u16();
        reader.u8();
        var share = new TlsReader(Handshake.readExtensions(reader).get(Handshake.EXT_KEY_SHARE));
        return share.u16();
    }

    @Nested
    @DisplayName("by default")
    class Defaults {
        @Test
        @DisplayName("lists every suite, group and scheme in declaration order, no exporter label and no extension")
        void values() {
            var config = DtlsConfig.of(CLIENT);
            assertEquals(List.of(DtlsCipherSuite.values()), config.cipherSuites());
            assertEquals(List.of(DtlsNamedGroup.values()), config.namedGroups());
            assertEquals(List.of(DtlsSignatureScheme.values()), config.signatureSchemes());
            assertEquals(Set.of(), config.exporterLabels());
            assertEquals(List.of(), config.extensions());
        }

        @Test
        @DisplayName("sends the ClientHello lists this library always sent")
        void wire() throws Exception {
            var hello = hello(DtlsConfig.of(CLIENT));
            assertEquals(List.of(0x1301, 0x1302, 0x1303, 0xC02B, 0xC02C, 0xCCA9, 0xC02F, 0xC030, 0xCCA8),
                    hello.suites());
            assertEquals(List.of(29, 23, 24, 25), hello.u16List(Handshake.EXT_SUPPORTED_GROUPS));
            assertEquals(List.of(0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601),
                    hello.u16List(Handshake.EXT_SIGNATURE_ALGORITHMS));
            assertEquals(29, hello.firstShareGroup());
        }

        @Test
        @DisplayName("lists only the DTLS 1.3 schemes when only DTLS 1.3 is offered")
        void schemes13() throws Exception {
            var hello = hello(DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_3)));
            assertEquals(List.of(0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806),
                    hello.u16List(Handshake.EXT_SIGNATURE_ALGORITHMS));
        }
    }

    @Nested
    @DisplayName("a restriction")
    class Restriction {
        @Test
        @DisplayName("offers only the listed values, DTLS 1.3 suites first, each list in the given order")
        void offered() throws Exception {
            var hello = hello(DtlsConfig.of(CLIENT)
                    .withCipherSuites(List.of(DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                            DtlsCipherSuite.TLS_AES_256_GCM_SHA384, DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256))
                    .withNamedGroups(List.of(DtlsNamedGroup.SECP384R1, DtlsNamedGroup.SECP256R1))
                    .withSignatureSchemes(List.of(DtlsSignatureScheme.RSA_PSS_RSAE_SHA256,
                            DtlsSignatureScheme.RSA_PKCS1_SHA256, DtlsSignatureScheme.ECDSA_SECP256R1_SHA256)));
            assertEquals(List.of(0x1302, 0xC02C, 0xC02B), hello.suites());
            assertEquals(List.of(24, 23), hello.u16List(Handshake.EXT_SUPPORTED_GROUPS));
            assertEquals(List.of(0x0804, 0x0401, 0x0403), hello.u16List(Handshake.EXT_SIGNATURE_ALGORITHMS));
            assertEquals(24, hello.firstShareGroup());
        }

        @Test
        @DisplayName("of the suites to one version offers only that version")
        void oneVersion() throws Exception {
            var hello = hello(DtlsConfig.of(CLIENT).withCipherSuites(List.of(DtlsCipherSuite.TLS_AES_128_GCM_SHA256)));
            assertEquals(List.of(0x1301), hello.suites());
            var versions = new TlsReader(hello.extensions().get(Handshake.EXT_SUPPORTED_VERSIONS));
            assertEquals(List.of(DtlsVersion.DTLS_1_3.wireValue()), Handshake.readU16List(versions.sub8()));
            assertFalse(hello.extensions().containsKey(Handshake.EXT_EC_POINT_FORMATS));
            assertFalse(hello.extensions().containsKey(Handshake.EXT_EXTENDED_MASTER_SECRET));
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(value = DtlsCipherSuite.class, names = {"TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"})
        @DisplayName("of the server picks its first listed suite the client offers")
        void serverPreference(DtlsCipherSuite preferred) throws Exception {
            var fallback = preferred.version() == DtlsVersion.DTLS_1_3 ? DtlsCipherSuite.TLS_AES_128_GCM_SHA256
                    : DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256;
            var server = DtlsConfig.of(SERVER).withVersions(Set.of(preferred.version()))
                    .withCipherSuites(List.of(preferred, fallback));
            try (var pair = DtlsTransportTest.connect(new MemoryLink(), DtlsConfig.of(CLIENT), server)) {
                assertEquals(preferred.name(), pair.client().statistics().cipherSuite().orElseThrow());
                assertEquals(preferred.name(), pair.server().statistics().cipherSuite().orElseThrow());
                assertEquals(preferred.version(), pair.client().negotiatedVersion().orElseThrow());
            }
        }

        @Test
        @DisplayName("of the server's groups takes a listed share, or asks a DTLS 1.3 client for its first listed group")
        void retryForGroup() throws Exception {
            var server = DtlsConfig.of(SERVER).withNamedGroups(List.of(DtlsNamedGroup.SECP521R1, DtlsNamedGroup.SECP384R1));
            // the client shares X25519, which the server refuses: a HelloRetryRequest names the server's first group
            // the client supports
            assertEquals(24, serverShareGroup(DtlsConfig.of(CLIENT).withNamedGroups(
                    List.of(DtlsNamedGroup.X25519, DtlsNamedGroup.SECP384R1)), server));
            // a client that shares a group the server lists gets a ServerHello for it at once
            assertEquals(24, serverShareGroup(DtlsConfig.of(CLIENT).withNamedGroups(
                    List.of(DtlsNamedGroup.SECP384R1)), server));
            // a server that also accepts X25519 takes the client's share rather than asking for its first group
            assertEquals(29, serverShareGroup(DtlsConfig.of(CLIENT), DtlsConfig.of(SERVER)
                    .withNamedGroups(List.of(DtlsNamedGroup.SECP384R1, DtlsNamedGroup.X25519))));
            try (var pair = DtlsTransportTest.connect(new MemoryLink(), DtlsConfig.of(CLIENT), server)) {
                assertEquals(DtlsVersion.DTLS_1_3, pair.client().negotiatedVersion().orElseThrow());
            }
        }

        @ParameterizedTest(name = "{0}")
        @EnumSource(DtlsVersion.class)
        @DisplayName("of the groups and schemes still completes when one value is shared")
        void narrowed(DtlsVersion version) throws Exception {
            var client = DtlsConfig.of(CLIENT).withVersions(Set.of(version))
                    .withNamedGroups(List.of(DtlsNamedGroup.SECP256R1))
                    .withSignatureSchemes(List.of(DtlsSignatureScheme.ECDSA_SECP256R1_SHA256));
            var server = DtlsConfig.of(SERVER).withVersions(Set.of(version))
                    .withNamedGroups(List.of(DtlsNamedGroup.SECP521R1, DtlsNamedGroup.SECP256R1))
                    .withSignatureSchemes(List.of(DtlsSignatureScheme.ECDSA_SECP256R1_SHA256));
            try (var pair = DtlsTransportTest.connect(new MemoryLink(), client, server)) {
                DtlsTransportTest.assertMirrored(pair.clientKeys(), pair.serverKeys());
            }
        }
    }

    @Nested
    @DisplayName("with nothing in common")
    class NoOverlap {
        static java.util.stream.Stream<Object[]> cases() {
            var cases = new java.util.ArrayList<Object[]>();
            for (var version : DtlsVersion.values()) {
                var suites = version == DtlsVersion.DTLS_1_3
                        ? List.of(List.of(DtlsCipherSuite.TLS_AES_128_GCM_SHA256), List.of(DtlsCipherSuite.TLS_AES_256_GCM_SHA384))
                        : List.of(List.of(DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
                        List.of(DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384));
                cases.add(new Object[]{version, "suites",
                        DtlsConfig.of(CLIENT).withVersions(Set.of(version)).withCipherSuites(suites.get(0)),
                        DtlsConfig.of(SERVER).withVersions(Set.of(version)).withCipherSuites(suites.get(1))});
                cases.add(new Object[]{version, "groups",
                        DtlsConfig.of(CLIENT).withVersions(Set.of(version)).withNamedGroups(List.of(DtlsNamedGroup.X25519)),
                        DtlsConfig.of(SERVER).withVersions(Set.of(version)).withNamedGroups(List.of(DtlsNamedGroup.SECP384R1))});
                cases.add(new Object[]{version, "schemes",
                        DtlsConfig.of(CLIENT).withVersions(Set.of(version))
                                .withSignatureSchemes(List.of(DtlsSignatureScheme.RSA_PSS_RSAE_SHA256)),
                        DtlsConfig.of(SERVER).withVersions(Set.of(version))});
            }
            return cases.stream();
        }

        @ParameterizedTest(name = "{0}, {1}")
        @org.junit.jupiter.params.provider.MethodSource("cases")
        @DisplayName("fails on both sides with handshake_failure, and neither hangs past its timeout")
        void fails(DtlsVersion version, String what, DtlsConfig client, DtlsConfig server) throws Exception {
            var link = new MemoryLink();
            var clientTransport = DtlsTransport.over(link.left, client.withInitialRetransmit(Duration.ofMillis(100)));
            var serverTransport = DtlsTransport.over(link.right, server.withInitialRetransmit(Duration.ofMillis(100)));
            var serverFailure = new AtomicReference<Throwable>();
            var thread = Thread.ofVirtual().start(() -> {
                try {
                    serverTransport.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), Duration.ofMillis(1500));
                } catch (Throwable throwable) {
                    serverFailure.set(throwable);
                }
            });
            var started = System.nanoTime();
            var clientFailure = assertThrows(DtlsException.class,
                    () -> clientTransport.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), Duration.ofSeconds(10)));
            thread.join(10_000);
            assertTrue(Duration.ofNanos(System.nanoTime() - started).compareTo(Duration.ofSeconds(8)) < 0);
            var serverException = assertInstanceOf(DtlsException.class, serverFailure.get());
            assertEquals(DtlsAlert.HANDSHAKE_FAILURE, serverException.alert().orElseThrow(), serverException::toString);
            assertEquals(DtlsAlert.HANDSHAKE_FAILURE, clientFailure.alert().orElseThrow(), clientFailure::toString);
            assertTrue(clientFailure.isRemote());
            assertEquals(DtlsState.FAILED, clientTransport.state());
            assertEquals(DtlsState.FAILED, serverTransport.state());
            link.close();
        }
    }

    @Nested
    @DisplayName("refuses a configuration that")
    class Validation {
        @Test
        @DisplayName("lists no value, repeats one, or leaves the configured versions without a suite")
        void invalid() {
            var config = DtlsConfig.of(CLIENT);
            assertThrows(IllegalArgumentException.class, () -> config.withCipherSuites(List.of()));
            assertThrows(IllegalArgumentException.class, () -> config.withNamedGroups(List.of()));
            assertThrows(IllegalArgumentException.class, () -> config.withSignatureSchemes(List.of()));
            assertThrows(IllegalArgumentException.class, () -> config.withCipherSuites(
                    List.of(DtlsCipherSuite.TLS_AES_128_GCM_SHA256, DtlsCipherSuite.TLS_AES_128_GCM_SHA256)));
            assertThrows(IllegalArgumentException.class, () -> config.withNamedGroups(
                    List.of(DtlsNamedGroup.X25519, DtlsNamedGroup.X25519)));
            assertThrows(IllegalArgumentException.class, () -> config.withSignatureSchemes(
                    List.of(DtlsSignatureScheme.ED25519, DtlsSignatureScheme.ED25519)));
            assertThrows(IllegalArgumentException.class, () -> config.withVersions(Set.of(DtlsVersion.DTLS_1_2))
                    .withCipherSuites(List.of(DtlsCipherSuite.TLS_AES_128_GCM_SHA256)));
            assertThrows(IllegalArgumentException.class, () -> config.withCipherSuites(
                    List.of(DtlsCipherSuite.TLS_AES_128_GCM_SHA256)).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
            assertThrows(NullPointerException.class, () -> config.withCipherSuites(null));
            assertThrows(NullPointerException.class, () -> config.withNamedGroups(java.util.Arrays.asList(
                    DtlsNamedGroup.X25519, null)));
        }

        @Test
        @DisplayName("is copied, so changing the caller's list later changes nothing")
        void copied() {
            var groups = new java.util.ArrayList<>(List.of(DtlsNamedGroup.X25519));
            var config = DtlsConfig.of(CLIENT).withNamedGroups(groups);
            groups.add(DtlsNamedGroup.SECP256R1);
            assertEquals(List.of(DtlsNamedGroup.X25519), config.namedGroups());
            assertThrows(UnsupportedOperationException.class, () -> config.namedGroups().add(DtlsNamedGroup.SECP256R1));
        }
    }

    @Test
    @DisplayName("exposes the IANA codes of every value")
    void codes() {
        assertEquals(0xC02B, DtlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.id());
        assertEquals(DtlsVersion.DTLS_1_3, DtlsCipherSuite.TLS_AES_128_GCM_SHA256.version());
        assertEquals(29, DtlsNamedGroup.X25519.id());
        assertEquals(0x0804, DtlsSignatureScheme.RSA_PSS_RSAE_SHA256.id());
        assertFalse(DtlsSignatureScheme.RSA_PKCS1_SHA256.allowedInDtls13());
        assertTrue(DtlsSignatureScheme.ED25519.allowedInDtls13());
        assertNotNull(DtlsCipherSuite.valueOf("TLS_CHACHA20_POLY1305_SHA256"));
    }
}
