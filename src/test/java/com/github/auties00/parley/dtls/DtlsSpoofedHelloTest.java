package com.github.auties00.parley.dtls;

import com.github.auties00.parley.fuzz.FuzzInputs;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Regression tests for unauthenticated epoch-0 records that reach a side during its handshake: one forged record
/// with a high sequence number and forged hellos (`ServerHello`, `HelloVerifyRequest`, `HelloRetryRequest`,
/// `ClientHello`) queued before the handshake starts, and forged messages that fill the message slots a side keeps
/// open after the hello, injected while the handshake runs. The genuine peer never sent any of them, so the
/// handshake must still complete.
@DisplayName("DtlsTransport against spoofed epoch-0 hellos")
class DtlsSpoofedHelloTest {
    private static final DtlsCertificate CLIENT = DtlsCertificate.generateEcdsa();
    private static final DtlsCertificate SERVER = DtlsCertificate.generateEcdsa();

    /// The configurations both sides use: both versions with and without the cookie exchange, and each version
    /// alone.
    private enum Setup {
        BOTH(Set.of(DtlsVersion.DTLS_1_2, DtlsVersion.DTLS_1_3), true),
        BOTH_WITHOUT_COOKIES(Set.of(DtlsVersion.DTLS_1_2, DtlsVersion.DTLS_1_3), false),
        DTLS_1_2(Set.of(DtlsVersion.DTLS_1_2), true),
        DTLS_1_2_WITHOUT_COOKIES(Set.of(DtlsVersion.DTLS_1_2), false),
        DTLS_1_3(Set.of(DtlsVersion.DTLS_1_3), true);

        private final Set<DtlsVersion> versions;
        private final boolean cookies;

        Setup(Set<DtlsVersion> versions, boolean cookies) {
            this.versions = versions;
            this.cookies = cookies;
        }

        private DtlsConfig config(DtlsCertificate certificate) {
            return DtlsConfig.of(certificate).withVersions(versions).withCookieExchange(cookies);
        }
    }

    /// Which side a forged datagram is sent to.
    private enum Target {
        CLIENT, SERVER
    }

    /// A forged datagram and the side it is sent to.
    private record Forged(String name, Target target, byte[] datagram) {
        @Override
        public String toString() {
            return name;
        }
    }

    /// Queues the forged datagrams on the link, then runs both handshakes, and fails unless both connect.
    private static void assertConnectsDespite(Setup setup, List<Forged> forged) throws Exception {
        var link = new MemoryLink();
        for (var datagram : forged) {
            // inject sends from an endpoint to its peer: the client is on the left
            (datagram.target() == Target.SERVER ? link.left : link.right).inject(datagram.datagram());
        }
        try (var pair = DtlsTransportTest.connect(link, setup.config(CLIENT), setup.config(SERVER))) {
            assertEquals(DtlsState.CONNECTED, pair.client().state(), forged.toString());
            assertEquals(DtlsState.CONNECTED, pair.server().state(), forged.toString());
            DtlsTransportTest.assertMirrored(pair.clientKeys(), pair.serverKeys());
        }
    }

    /// {@return a plaintext epoch-0 record}
    private static byte[] record(int type, long sequence, byte[] fragment) {
        return new TlsWriter(13 + fragment.length).u8(type).u16(0xFEFD).u16(0).u16((int) (sequence >>> 32) & 0xFFFF)
                .u16((int) (sequence >>> 16) & 0xFFFF).u16((int) sequence & 0xFFFF).vector16(fragment).toByteArray();
    }

    /// {@return an epoch-0 record carrying one unfragmented handshake message}
    private static byte[] handshake(int type, int messageSeq, long recordSequence, byte[] body) {
        return record(RecordLayer.HANDSHAKE, recordSequence, new HandshakeMessage(type, messageSeq, body).dtlsEncoding());
    }

    /// {@return a `ServerHello` body}
    private static byte[] serverHello(int legacyVersion, byte[] random, int suite, byte[] extensions) {
        var writer = new TlsWriter(64).u16(legacyVersion).bytes(random).vector8(new byte[0]).u16(suite).u8(0);
        if (extensions != null) {
            writer.vector16(extensions);
        }
        return writer.toByteArray();
    }

    /// {@return an extension}
    private static byte[] extension(int type, byte[] data) {
        return new TlsWriter(4 + data.length).u16(type).vector16(data).toByteArray();
    }

    /// {@return the forged hellos the probes of the finding sent, and variants a genuine peer never sends}
    private static List<Forged> probes() {
        // seed: the fixed probe set of the finding, not generated input
        var random = new Random(7);
        var bytes32 = new byte[32];
        random.nextBytes(bytes32);
        var versions13 = extension(Handshake.EXT_SUPPORTED_VERSIONS, new byte[]{(byte) 0xFE, (byte) 0xFC});
        var list = new ArrayList<Forged>();
        list.add(new Forged("an epoch-0 record with sequence 2^48-1 to the server", Target.SERVER,
                HexFormat.of().parseHex("16fefd0000ffffffffffff000100")));
        list.add(new Forged("an epoch-0 record with sequence 2^48-1 to the client", Target.CLIENT,
                HexFormat.of().parseHex("16fefd0000ffffffffffff000100")));
        list.add(new Forged("a ServerHello choosing ECDHE-ECDSA-AES128-GCM without use_srtp", Target.CLIENT,
                handshake(HandshakeMessage.SERVER_HELLO, 0, 0, serverHello(0xFEFD, bytes32, 0xC02B, new byte[0]))));
        list.add(new Forged("a ServerHello choosing an unknown suite", Target.CLIENT,
                handshake(HandshakeMessage.SERVER_HELLO, 0, 0, serverHello(0xFEFD, bytes32, 0x00FF, null))));
        list.add(new Forged("a DTLS 1.3 ServerHello sharing an unoffered group", Target.CLIENT,
                handshake(HandshakeMessage.SERVER_HELLO, 0, 0, serverHello(0xFEFD, bytes32, 0x1301,
                        TlsPrf.concat(versions13, extension(Handshake.EXT_KEY_SHARE,
                                new TlsWriter().u16(DtlsNamedGroup.SECP384R1.id()).vector16(new byte[97]).toByteArray()))))));
        list.add(new Forged("a HelloVerifyRequest", Target.CLIENT, handshake(HandshakeMessage.HELLO_VERIFY_REQUEST, 0, 0,
                new TlsWriter().u16(0xFEFF).vector8(HexFormat.of().parseHex("deadbeef")).toByteArray())));
        list.add(new Forged("a HelloRetryRequest with a cookie", Target.CLIENT,
                handshake(HandshakeMessage.SERVER_HELLO, 0, 0, serverHello(0xFEFD, Handshake.HELLO_RETRY_REQUEST_RANDOM,
                        0x1301, TlsPrf.concat(versions13, extension(Handshake.EXT_COOKIE,
                                new TlsWriter().vector16(bytes32).toByteArray()))))));
        list.add(new Forged("a HelloRetryRequest for P-256", Target.CLIENT,
                handshake(HandshakeMessage.SERVER_HELLO, 0, 0, serverHello(0xFEFD, Handshake.HELLO_RETRY_REQUEST_RANDOM,
                        0x1301, TlsPrf.concat(versions13, extension(Handshake.EXT_KEY_SHARE,
                                new TlsWriter().u16(DtlsNamedGroup.SECP256R1.id()).toByteArray()))))));
        list.add(new Forged("a DTLS 1.2-only ClientHello offering no suite", Target.SERVER,
                handshake(HandshakeMessage.CLIENT_HELLO, 0, 0, clientHello(bytes32, false, List.of(0x0000), random))));
        return list;
    }

    /// {@return a `ClientHello` body offering both versions or only DTLS 1.2, with an X25519 share of random bytes}
    private static byte[] clientHello(byte[] random, boolean offer13, List<Integer> suites, Random source) {
        var writer = new TlsWriter(256).u16(0xFEFD).bytes(random).vector8(new byte[0]).vector8(new byte[0]);
        var list = writer.open16();
        for (var suite : suites) {
            writer.u16(suite);
        }
        writer.close(list);
        writer.vector8(new byte[]{0});
        var extensions = writer.open16();
        writer.u16(Handshake.EXT_SIGNATURE_ALGORITHMS).vector16(new TlsWriter().u16(4).u16(0x0403).u16(0x0804).toByteArray());
        writer.u16(Handshake.EXT_SUPPORTED_GROUPS).vector16(new TlsWriter().u16(4).u16(29).u16(23).toByteArray());
        writer.u16(Handshake.EXT_USE_SRTP).vector16(new TlsWriter().u16(2).u16(1).u8(0).toByteArray());
        if (offer13) {
            writer.u16(Handshake.EXT_SUPPORTED_VERSIONS).vector16(new byte[]{4, (byte) 0xFE, (byte) 0xFC, (byte) 0xFE,
                    (byte) 0xFD});
            var share = new byte[32];
            source.nextBytes(share);
            writer.u16(Handshake.EXT_KEY_SHARE).vector16(new TlsWriter().u16(36).u16(29).vector16(share).toByteArray());
        }
        writer.close(extensions);
        return writer.toByteArray();
    }

    static Stream<Arguments> probeCases() {
        var cases = new ArrayList<Arguments>();
        for (var setup : Setup.values()) {
            for (var forged : probes()) {
                cases.add(Arguments.of(setup, forged));
            }
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0}: {1}")
    @MethodSource("probeCases")
    @DisplayName("completes the handshake after a forged epoch-0 record or hello")
    void probe(Setup setup, Forged forged) throws Exception {
        assertConnectsDespite(setup, List.of(forged));
    }

    @Nested
    @DisplayName("fuzzing")
    class Fuzzing {
        /// {@return a random forged hello that the genuine peer never sends and that the receiving side can tell from
        /// a genuine one only by its content, never by its address}
        private static Forged randomForged(Random random, Setup setup) {
            var messageSeq = random.nextInt(3);
            var recordSequence = random.nextInt(4) == 0 ? random.nextLong() & 0xFFFF_FFFF_FFFFL : random.nextInt(8);
            var bytes32 = new byte[32];
            random.nextBytes(bytes32);
            var versions13 = extension(Handshake.EXT_SUPPORTED_VERSIONS, new byte[]{(byte) 0xFE, (byte) 0xFC});
            var choice = random.nextInt(setup.cookies ? 7 : 6);
            return switch (choice) {
                case 0 -> new Forged("ServerHello 1.2 without use_srtp", Target.CLIENT,
                        handshake(HandshakeMessage.SERVER_HELLO, messageSeq, recordSequence,
                                serverHello(0xFEFD, bytes32, random.nextBoolean() ? 0xC02B : 0xCCA9, new byte[0])));
                case 1 -> new Forged("ServerHello with an unoffered suite", Target.CLIENT,
                        handshake(HandshakeMessage.SERVER_HELLO, messageSeq, recordSequence,
                                serverHello(0xFEFD, bytes32, 0x0001 + random.nextInt(0xFF), null)));
                case 2 -> new Forged("DTLS 1.3 ServerHello with an unoffered group", Target.CLIENT,
                        handshake(HandshakeMessage.SERVER_HELLO, messageSeq, recordSequence,
                                serverHello(0xFEFD, bytes32, 0x1301 + random.nextInt(3),
                                        TlsPrf.concat(versions13, extension(Handshake.EXT_KEY_SHARE,
                                                new TlsWriter().u16(DtlsNamedGroup.SECP384R1.id()).vector16(new byte[97])
                                                        .toByteArray())))));
                case 3 -> {
                    var cookie = new byte[1 + random.nextInt(64)];
                    random.nextBytes(cookie);
                    yield new Forged("HelloVerifyRequest", Target.CLIENT, handshake(HandshakeMessage.HELLO_VERIFY_REQUEST,
                            messageSeq, recordSequence, new TlsWriter().u16(0xFEFF).vector8(cookie).toByteArray()));
                }
                case 4 -> {
                    var cookie = new byte[1 + random.nextInt(96)];
                    random.nextBytes(cookie);
                    var extensions = TlsPrf.concat(versions13, extension(Handshake.EXT_COOKIE,
                            new TlsWriter().vector16(cookie).toByteArray()));
                    if (random.nextBoolean()) {
                        extensions = TlsPrf.concat(extensions, extension(Handshake.EXT_KEY_SHARE,
                                new TlsWriter().u16(random.nextBoolean() ? 23 : 24).toByteArray()));
                    }
                    yield new Forged("HelloRetryRequest", Target.CLIENT, handshake(HandshakeMessage.SERVER_HELLO,
                            messageSeq, recordSequence, serverHello(0xFEFD, Handshake.HELLO_RETRY_REQUEST_RANDOM,
                                    0x1301 + random.nextInt(3), extensions)));
                }
                case 5 -> new Forged("epoch-0 record with a random sequence", random.nextBoolean() ? Target.CLIENT
                        : Target.SERVER, record(RecordLayer.HANDSHAKE, random.nextLong() & 0xFFFF_FFFF_FFFFL,
                        new byte[]{(byte) random.nextInt(256)}));
                default -> new Forged("ClientHello", Target.SERVER, handshake(HandshakeMessage.CLIENT_HELLO, messageSeq,
                        recordSequence, clientHello(bytes32, random.nextBoolean(),
                                List.of(0x1301, 0x1302, 0x1303, 0xC02B, 0xC02C, 0xCCA9).subList(0, 1 + random.nextInt(6)),
                                random)));
            };
        }

        @Test
        @DisplayName("completes the handshake after a cookie-less, acceptable DTLS 1.2 ClientHello with a random 48-bit "
                + "record sequence, which a server exchanging cookies answers statelessly")
        void spoofedHelloSequence() throws Exception {
            var random = FuzzInputs.random(53);
            for (var round = 0; round < FuzzInputs.iterations(12); round++) {
                var setup = round % 2 == 0 ? Setup.DTLS_1_2 : Setup.BOTH;
                var bytes32 = new byte[32];
                random.nextBytes(bytes32);
                var sequence = round < 2 ? 0xFFFF_FFFF_FFFFL : random.nextInt(3) == 0
                        ? 0xFFFF_FFFF_FFFFL - random.nextInt(1 << 16) : random.nextLong() & 0xFFFF_FFFF_FFFFL;
                assertConnectsDespite(setup, List.of(new Forged("ClientHello at " + sequence, Target.SERVER,
                        handshake(HandshakeMessage.CLIENT_HELLO, 0, sequence,
                                clientHello(bytes32, false, List.of(0xC02B, 0xCCA9), random)))));
            }
        }

        @Test
        @DisplayName("completes the handshake after random forged hellos towards either side")
        void randomHellos() throws Exception {
            var random = FuzzInputs.random(41);
            for (var round = 0; round < FuzzInputs.iterations(40); round++) {
                var setup = Setup.values()[random.nextInt(Setup.values().length)];
                var forged = new ArrayList<Forged>();
                var count = 1 + random.nextInt(3);
                for (var index = 0; index < count; index++) {
                    forged.add(randomForged(random, setup));
                }
                assertConnectsDespite(setup, forged);
            }
        }
    }

    /// A forged epoch-0 handshake message that the receiving side can tell from the genuine peer's only by its
    /// content: it fails a check the genuine message passes, or the peer never sends its type in epoch 0.
    ///
    /// @param name the description
    /// @param type the handshake type
    /// @param body the body, drawn from a random source
    private record Kind(String name, int type, Function<Random, byte[]> body) {
        @Override
        public String toString() {
            return name;
        }
    }

    /// {@return `length` random bytes}
    private static byte[] randomBytes(Random random, int length) {
        var bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    /// A certificate neither side signals.
    private static final DtlsCertificate OTHER = DtlsCertificate.generateEcdsa();

    /// The forged messages a DTLS 1.2 side receives in its open message slots after the hello. Left out are the
    /// unauthenticated messages a forgery can pass for the genuine one (a well-formed `CertificateRequest`, an
    /// empty `ServerHelloDone`, a valid `ClientKeyExchange` point): DTLS 1.2 authenticates its epoch 0 messages
    /// only through the `Finished` that covers them.
    private static final List<Kind> KINDS = List.of(
            new Kind("an empty Certificate", HandshakeMessage.CERTIFICATE, _ -> new byte[]{0, 0, 0}),
            new Kind("a Certificate matching no fingerprint", HandshakeMessage.CERTIFICATE,
                    _ -> Handshake.certificate12(OTHER)),
            new Kind("a ServerKeyExchange with a bad signature", HandshakeMessage.SERVER_KEY_EXCHANGE,
                    random -> {
                        var point = randomBytes(random, 65);
                        point[0] = 4;
                        return new TlsWriter(160).u8(3).u16(DtlsNamedGroup.SECP256R1.id()).vector8(point).u16(0x0403)
                                .vector16(randomBytes(random, 70)).toByteArray();
                    }),
            new Kind("a malformed CertificateRequest", HandshakeMessage.CERTIFICATE_REQUEST,
                    random -> TlsPrf.concat(new byte[]{(byte) 0xFF}, randomBytes(random, random.nextInt(16)))),
            new Kind("a ServerHelloDone with a body", HandshakeMessage.SERVER_HELLO_DONE,
                    random -> randomBytes(random, 1 + random.nextInt(8))),
            new Kind("a CertificateVerify with a bad signature", HandshakeMessage.CERTIFICATE_VERIFY,
                    random -> new TlsWriter(80).u16(0x0403).vector16(randomBytes(random, 70)).toByteArray()),
            new Kind("a ClientKeyExchange with a malformed point", HandshakeMessage.CLIENT_KEY_EXCHANGE,
                    random -> new TlsWriter(80).vector8(randomBytes(random, List.of(0, 1, 31, 33, 64, 66)
                            .get(random.nextInt(6)))).toByteArray()),
            new Kind("an epoch-0 Finished", HandshakeMessage.FINISHED, random -> randomBytes(random, 12)),
            new Kind("a HelloRequest", HandshakeMessage.HELLO_REQUEST, _ -> new byte[0]),
            new Kind("a KeyUpdate", HandshakeMessage.KEY_UPDATE, _ -> new byte[]{1}),
            new Kind("a message of an unknown type", 254, random -> randomBytes(random, random.nextInt(24))));

    /// {@return the forged message of a handshake type}
    private static Kind kind(int type) {
        return KINDS.stream().filter(kind -> kind.type() == type).findFirst().orElseThrow();
    }

    /// What a test injects while the handshake runs: called for every datagram either side sends, before the peer
    /// receives it, with the side that sent it.
    @FunctionalInterface
    private interface Forger {
        void onSent(Target sender, byte[] datagram, Injector injector);
    }

    /// Hands forged datagrams to a side of a link, as an off-path sender with the peer's address does.
    ///
    /// @param link the link
    private record Injector(MemoryLink link) {
        /// Queues a datagram for `target`, ahead of what the peer sends it next.
        void to(Target target, byte[] datagram) {
            // inject sends from an endpoint to its peer: the client is on the left
            (target == Target.SERVER ? link.left : link.right).inject(datagram);
        }

        /// Queues, for `target`, one forged message of `kind` for each message sequence number below `seqs`.
        void slots(Target target, Kind kind, Random random, int seqs) {
            for (var seq = 0; seq < seqs; seq++) {
                to(target, handshake(kind.type(), seq, 2_000 + seq, kind.body().apply(random)));
            }
        }
    }

    /// Runs both handshakes while `forger` injects datagrams, and fails unless both connect with mirrored keys.
    private static void assertConnectsWhileForging(Setup setup, int serverDatagramSize, Forger forger)
            throws Exception {
        var link = new MemoryLink();
        link.right.maxDatagramSize = serverDatagramSize;
        var injector = new Injector(link);
        link.left.dropFilter = datagram -> {
            forger.onSent(Target.CLIENT, datagram, injector);
            return false;
        };
        link.right.dropFilter = datagram -> {
            forger.onSent(Target.SERVER, datagram, injector);
            return false;
        };
        var timing = Duration.ofMillis(100);
        try (var pair = DtlsTransportTest.connect(link, setup.config(CLIENT).withInitialRetransmit(timing),
                setup.config(SERVER).withInitialRetransmit(timing))) {
            assertEquals(DtlsState.CONNECTED, pair.client().state());
            assertEquals(DtlsState.CONNECTED, pair.server().state());
            DtlsTransportTest.assertMirrored(pair.clientKeys(), pair.serverKeys());
        }
    }

    /// {@return whether a datagram carries a plaintext record of `contentType`}
    private static boolean carries(byte[] datagram, int contentType) {
        var offset = 0;
        while (offset + 13 <= datagram.length) {
            var type = datagram[offset] & 0xFF;
            if (type < RecordLayer.CHANGE_CIPHER_SPEC || type > RecordLayer.APPLICATION_DATA) {
                // a DTLS 1.3 unified header
                return false;
            }
            if (type == contentType) {
                return true;
            }
            offset += 13 + ((datagram[offset + 11] & 0xFF) << 8 | datagram[offset + 12] & 0xFF);
        }
        return false;
    }

    /// {@return whether a datagram starts with a plaintext record carrying a handshake message of `type`}
    private static boolean startsWith(byte[] datagram, int type) {
        return datagram.length > 13 && (datagram[0] & 0xFF) == RecordLayer.HANDSHAKE && (datagram[13] & 0xFF) == type;
    }

    /// An epoch-0 handshake fragment a datagram carries.
    ///
    /// @param type   the handshake type
    /// @param length the message length
    /// @param seq    the message sequence number
    /// @param offset the fragment offset
    /// @param bytes  the fragment bytes
    private record Fragment(int type, int length, int seq, int offset, byte[] bytes) {
    }

    /// {@return the epoch-0 handshake fragments of the plaintext records of a datagram}
    private static List<Fragment> fragments(byte[] datagram) {
        var fragments = new ArrayList<Fragment>();
        var offset = 0;
        while (offset + 13 <= datagram.length) {
            var type = datagram[offset] & 0xFF;
            if (type < RecordLayer.CHANGE_CIPHER_SPEC || type > RecordLayer.APPLICATION_DATA) {
                break;
            }
            var epoch = (datagram[offset + 3] & 0xFF) << 8 | datagram[offset + 4] & 0xFF;
            var length = (datagram[offset + 11] & 0xFF) << 8 | datagram[offset + 12] & 0xFF;
            if (type == RecordLayer.HANDSHAKE && epoch == 0 && offset + 13 + length <= datagram.length) {
                var reader = new TlsReader(Arrays.copyOfRange(datagram, offset + 13, offset + 13 + length));
                try {
                    while (reader.remaining() >= HandshakeMessage.DTLS_HEADER_LENGTH) {
                        var messageType = reader.u8();
                        var messageLength = reader.u24();
                        var seq = reader.u16();
                        var fragmentOffset = reader.u24();
                        fragments.add(new Fragment(messageType, messageLength, seq, fragmentOffset, reader.vector24()));
                    }
                } catch (DtlsException ignored) {
                    // not a well-formed handshake record
                }
            }
            offset += 13 + length;
        }
        return fragments;
    }

    /// {@return an epoch-0 record carrying `size` forged bytes of a genuine fragment's message at `offset` within the
    /// fragment, each differing from the genuine byte}
    private static byte[] poisoned(Fragment fragment, int offset, int size, long recordSequence) {
        var forged = new byte[size];
        for (var index = 0; index < size; index++) {
            forged[index] = (byte) ~fragment.bytes()[offset + index];
        }
        var body = new TlsWriter(HandshakeMessage.DTLS_HEADER_LENGTH + size).u8(fragment.type()).u24(fragment.length())
                .u16(fragment.seq()).u24(fragment.offset() + offset).u24(size).bytes(forged).toByteArray();
        return record(RecordLayer.HANDSHAKE, recordSequence, body);
    }

    static Stream<Arguments> poisonCases() {
        var cases = new ArrayList<Arguments>();
        for (var setup : Setup.values()) {
            for (var datagramSize : List.of(1500, 300)) {
                cases.add(Arguments.of(setup, datagramSize));
            }
        }
        return cases.stream();
    }

    static Stream<Arguments> dtls12Kinds() {
        var cases = new ArrayList<Arguments>();
        for (var setup : List.of(Setup.DTLS_1_2, Setup.DTLS_1_2_WITHOUT_COOKIES)) {
            for (var kind : KINDS) {
                cases.add(Arguments.of(setup, kind));
            }
        }
        return cases.stream();
    }

    @Nested
    @DisplayName("after the hello")
    class AfterTheHello {
        @ParameterizedTest(name = "{0}")
        @EnumSource(value = Setup.class, names = {"DTLS_1_2", "DTLS_1_2_WITHOUT_COOKIES"})
        @DisplayName("completes when an epoch-0 Finished reaches the client before the server's, in every slot")
        void finishedToClient(Setup setup) throws Exception {
            var random = FuzzInputs.random(3);
            var injected = new AtomicBoolean();
            assertConnectsWhileForging(setup, 1500, (sender, datagram, injector) -> {
                // the client's second flight: from now until the server's Finished its Finished slot is open
                if (sender == Target.CLIENT && carries(datagram, RecordLayer.CHANGE_CIPHER_SPEC)
                        && injected.compareAndSet(false, true)) {
                    injector.slots(Target.CLIENT, kind(HandshakeMessage.FINISHED), random, 10);
                }
            });
            assertTrue(injected.get());
        }

        @ParameterizedTest(name = "{0}: {1}")
        @MethodSource("com.github.auties00.parley.dtls.DtlsSpoofedHelloTest#dtls12Kinds")
        @DisplayName("completes when a forged message fills every slot of the client's second flight a round trip "
                + "before it reaches the server")
        void secondFlightSlots(Setup setup, Kind kind) throws Exception {
            var random = FuzzInputs.random(5);
            var injected = new AtomicBoolean();
            assertConnectsWhileForging(setup, 1500, (sender, datagram, injector) -> {
                if (sender == Target.SERVER && startsWith(datagram, HandshakeMessage.SERVER_HELLO)
                        && injected.compareAndSet(false, true)) {
                    injector.slots(Target.SERVER, kind, random, 10);
                }
            });
            assertTrue(injected.get());
        }

        @ParameterizedTest(name = "{0}: {1}")
        @MethodSource("com.github.auties00.parley.dtls.DtlsSpoofedHelloTest#dtls12Kinds")
        @DisplayName("completes when a forged message overtakes the rest of the server's first flight, split over "
                + "datagrams after the ServerHello")
        void firstFlightSlots(Setup setup, Kind kind) throws Exception {
            var random = FuzzInputs.random(9);
            var helloSent = new AtomicBoolean();
            var injections = new AtomicInteger();
            assertConnectsWhileForging(setup, 300, (sender, datagram, injector) -> {
                if (sender != Target.SERVER) {
                    return;
                }
                if (startsWith(datagram, HandshakeMessage.SERVER_HELLO)) {
                    helloSent.set(true);
                } else if (helloSent.get() && injections.getAndIncrement() < 3) {
                    injector.slots(Target.CLIENT, kind, random, 10);
                }
            });
            assertTrue(injections.get() > 0);
        }

        @ParameterizedTest(name = "{0}, {1}-byte datagrams")
        @MethodSource("com.github.auties00.parley.dtls.DtlsSpoofedHelloTest#poisonCases")
        @DisplayName("completes when a 1-byte forged fragment of the same message, at offset 0 and then inside it, "
                + "reaches the receiver before every epoch-0 fragment either side sends")
        void poisonedFragments(Setup setup, int datagramSize) throws Exception {
            var poisoned = new AtomicInteger();
            var sequence = new AtomicInteger(3_000);
            assertConnectsWhileForging(setup, datagramSize, (sender, datagram, injector) -> {
                var target = sender == Target.CLIENT ? Target.SERVER : Target.CLIENT;
                for (var fragment : fragments(datagram)) {
                    if (fragment.bytes().length == 0) {
                        continue;
                    }
                    injector.to(target, poisoned(fragment, 0, 1, sequence.getAndIncrement()));
                    injector.to(target, poisoned(fragment, fragment.bytes().length / 2, 1, sequence.getAndIncrement()));
                    poisoned.incrementAndGet();
                }
            });
            // the finding poisoned the second ClientHello, the Certificate and the ClientKeyExchange this way
            assertTrue(poisoned.get() >= (setup.cookies ? 3 : 2), "poisoned " + poisoned.get());
        }

        @Test
        @DisplayName("completes while random forged epoch-0 messages reach either side throughout the handshake")
        void randomForgeries() throws Exception {
            var random = FuzzInputs.random(61);
            var injected = new AtomicInteger();
            for (var round = 0; round < FuzzInputs.iterations(24); round++) {
                var setup = Setup.values()[random.nextInt(Setup.values().length)];
                var datagramSize = random.nextBoolean() ? 1500 : 300;
                var budget = new AtomicInteger(8 + random.nextInt(24));
                var seed = random.nextLong();
                // seed: drawn from the campaign source of the round
                var source = new Random(seed);
                try {
                    assertConnectsWhileForging(setup, datagramSize, (sender, datagram, injector) -> {
                        synchronized (source) {
                            if (source.nextInt(3) != 0 || budget.decrementAndGet() < 0) {
                                return;
                            }
                            var target = source.nextBoolean() ? sender : sender == Target.CLIENT ? Target.SERVER
                                    : Target.CLIENT;
                            var records = 1 + source.nextInt(3);
                            injected.addAndGet(records);
                            var genuine = fragments(datagram);
                            if (!genuine.isEmpty() && source.nextBoolean()) {
                                // a few forged bytes of a message the datagram carries, at a random offset
                                var fragment = genuine.get(source.nextInt(genuine.size()));
                                if (fragment.bytes().length > 0) {
                                    var offset = source.nextInt(fragment.bytes().length);
                                    var size = 1 + source.nextInt(Math.min(8, fragment.bytes().length - offset));
                                    injector.to(sender == Target.CLIENT ? Target.SERVER : Target.CLIENT,
                                            poisoned(fragment, offset, size, 1_000 + source.nextInt(1_000)));
                                }
                            }
                            for (var index = 0; index < records; index++) {
                                var kind = KINDS.get(source.nextInt(KINDS.size()));
                                var recordSequence = source.nextInt(8) == 0 ? source.nextLong() & 0xFFFF_FFFF_FFFFL
                                        : 1_000 + source.nextInt(1_000);
                                injector.to(target, handshake(kind.type(), source.nextInt(11), recordSequence,
                                        kind.body().apply(source)));
                            }
                        }
                    });
                } catch (AssertionError | Exception failure) {
                    throw new AssertionError("round " + round + " (" + setup + ", " + datagramSize + "-byte datagrams, "
                            + "seed " + seed + ")", failure);
                }
            }
            assertTrue(injected.get() > 0);
        }
    }

    /// {@return a `HelloVerifyRequest` (DTLS 1.2) or a cookie-only `HelloRetryRequest` (DTLS 1.3) with a random
    /// cookie, in an epoch-0 record with a random sequence number}
    private static byte[] forgedRetry(DtlsVersion version, int messageSeq, Random random) {
        var cookie = randomBytes(random, 32);
        var recordSequence = random.nextInt(60_000);
        if (version == DtlsVersion.DTLS_1_2) {
            return handshake(HandshakeMessage.HELLO_VERIFY_REQUEST, messageSeq, recordSequence,
                    new TlsWriter(40).u16(0xFEFF).vector8(cookie).toByteArray());
        }
        var versions13 = extension(Handshake.EXT_SUPPORTED_VERSIONS, new byte[]{(byte) 0xFE, (byte) 0xFC});
        return handshake(HandshakeMessage.SERVER_HELLO, messageSeq, recordSequence,
                serverHello(0xFEFD, Handshake.HELLO_RETRY_REQUEST_RANDOM, 0x1301, TlsPrf.concat(versions13,
                        extension(Handshake.EXT_COOKIE, new TlsWriter().vector16(cookie).toByteArray()))));
    }

    static Stream<Arguments> retrySprayCases() {
        var cases = new ArrayList<Arguments>();
        for (var version : DtlsVersion.values()) {
            for (var latency : List.of(2, 50)) {
                cases.add(Arguments.of(version, latency));
            }
        }
        return cases.stream();
    }

    @ParameterizedTest(name = "{0}, {1} ms each way")
    @MethodSource("retrySprayCases")
    @DisplayName("completes while a blind sender sprays the client with random-cookie retry requests for message "
            + "sequences 0 to 3, one every 200 us, and sends a bounded number of ClientHellos")
    void retrySpray(DtlsVersion version, int latency) throws Exception {
        var link = new MemoryLink();
        var delay = java.util.concurrent.Executors.newSingleThreadScheduledExecutor();
        // every datagram takes `latency` ms to arrive, in order
        link.left.dropFilter = datagram -> {
            delay.schedule(() -> link.left.inject(datagram), latency, java.util.concurrent.TimeUnit.MILLISECONDS);
            return true;
        };
        link.right.dropFilter = datagram -> {
            delay.schedule(() -> link.right.inject(datagram), latency, java.util.concurrent.TimeUnit.MILLISECONDS);
            return true;
        };
        var stop = new AtomicBoolean();
        var sprayed = new AtomicInteger();
        var sprayer = Thread.ofPlatform().daemon().start(() -> {
            var random = FuzzInputs.random(version.ordinal() * 100L + latency);
            // one every 200 us, spinning, since a parked thread wakes only every few milliseconds on some systems
            var next = System.nanoTime();
            while (!stop.get()) {
                link.right.inject(forgedRetry(version, random.nextInt(4), random));
                sprayed.incrementAndGet();
                next += 200_000;
                while (System.nanoTime() < next && !stop.get()) {
                    Thread.onSpinWait();
                }
            }
        });
        // a handshake can end in a few hundred milliseconds, before a loaded host first schedules the sprayer: start
        // it only once the spray has begun, so the handshake always runs under it
        var sprayStart = System.nanoTime();
        while (sprayed.get() == 0 && System.nanoTime() - sprayStart < Duration.ofSeconds(30).toNanos()) {
            Thread.onSpinWait();
        }
        var config = (Function<DtlsCertificate, DtlsConfig>) certificate -> DtlsConfig.of(certificate)
                .withVersions(Set.of(version)).withCookieExchange(true);
        var client = DtlsTransport.over(link.left, config.apply(CLIENT));
        var server = DtlsTransport.over(link.right, config.apply(SERVER));
        var timeout = Duration.ofSeconds(8);
        var serverError = new java.util.concurrent.atomic.AtomicReference<Throwable>();
        var serverThread = Thread.ofVirtual().start(() -> {
            try {
                server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), timeout);
            } catch (Throwable throwable) {
                serverError.set(throwable);
            }
        });
        try {
            client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), timeout);
            serverThread.join(timeout.toMillis() + 2_000);
            if (serverError.get() != null) {
                throw new AssertionError("server failed", serverError.get());
            }
            assertEquals(DtlsState.CONNECTED, server.state());
        } finally {
            stop.set(true);
            sprayer.join();
            delay.shutdownNow();
            client.close();
            server.close();
            link.close();
        }
        assertTrue(sprayed.get() > 50, "sprayed " + sprayed.get());
        var hellos = new java.util.TreeSet<Integer>();
        var helloDatagrams = 0;
        synchronized (link.left.sent) {
            for (var datagram : link.left.sent) {
                var carried = false;
                for (var fragment : fragments(datagram)) {
                    if (fragment.type() == HandshakeMessage.CLIENT_HELLO) {
                        hellos.add(fragment.seq());
                        carried = true;
                    }
                }
                helloDatagrams += carried ? 1 : 0;
            }
        }
        // the first hello, the one answering the first (forged) retry request, the one answering the server's
        assertTrue(hellos.size() <= 3, "the client sent the hellos " + hellos);
        assertTrue(helloDatagrams <= 24, "the client sent " + helloDatagrams + " datagrams with a hello");
    }

    @Test
    @DisplayName("reports a refused DTLS 1.2 certificate when the handshake times out because of it")
    void certificateRefusalAtTimeout() throws Exception {
        var link = new MemoryLink();
        var config = DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_2));
        var client = DtlsTransport.over(link.left, config);
        var server = DtlsTransport.over(link.right, DtlsConfig.of(SERVER).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
        var serverThread = Thread.ofVirtual().start(() -> {
            try {
                server.handshake(DtlsRole.SERVER, CLIENT.fingerprints(), Duration.ofMillis(1500));
            } catch (Exception ignored) {
                // times out, as the client never answers
            }
        });
        var failure = assertThrows(DtlsException.class,
                () -> client.handshake(DtlsRole.CLIENT, OTHER.fingerprints(), Duration.ofMillis(1500)));
        assertEquals(DtlsAlert.BAD_CERTIFICATE, failure.alert().orElseThrow());
        assertTrue(failure.getMessage().contains("matches no signalled fingerprint"), failure.getMessage());
        assertTrue(client.statistics().recordsDropped() >= 1);
        serverThread.join(3000);
        assertEquals(DtlsState.FAILED, server.state());
        client.close();
        server.close();
        link.close();
    }

    @Test
    @DisplayName("reports the refused hello when the handshake times out because of it")
    void refusalAtTimeout() throws Exception {
        var link = new MemoryLink();
        var client = DtlsTransport.over(link.left, DtlsConfig.of(CLIENT).withVersions(Set.of(DtlsVersion.DTLS_1_2)));
        link.right.inject(handshake(HandshakeMessage.SERVER_HELLO, 0, 0,
                serverHello(0xFEFD, new byte[32], 0xC02B, new byte[0])));
        var failure = assertThrows(DtlsException.class,
                () -> client.handshake(DtlsRole.CLIENT, SERVER.fingerprints(), Duration.ofMillis(1500)));
        assertEquals(DtlsAlert.HANDSHAKE_FAILURE, failure.alert().orElseThrow());
        assertTrue(failure.getMessage().contains("no SRTP profile was agreed"), failure.getMessage());
        assertTrue(client.statistics().recordsDropped() >= 1);
        client.close();
        link.close();
    }
}
