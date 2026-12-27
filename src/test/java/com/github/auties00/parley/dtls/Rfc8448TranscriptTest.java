package com.github.auties00.parley.dtls;

import com.github.auties00.parley.harness.CaseLedger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// The RFC 8448 simple 1-RTT transcript (section 3) driven through this library's [Handshake], not only its HKDF: the
/// RFC's messages fill the transcript, the RFC's X25519 keys go through the library's group, and every secret the
/// handshake derives is compared with an independent key schedule.
///
/// The independent schedule is written here on the JDK's HMAC alone (RFC 5869 and RFC 8446 section 7.1). It is first
/// proven against every published value of RFC 8448 with the TLS 1.3 label prefix `tls13 `, then run with the DTLS 1.3
/// prefix `dtls13` that RFC 9147 section 5.9 prescribes, which changes every secret after the early secret: those
/// values are the expectation for the library, which runs DTLS 1.3 only. The parts of the transcript that do not depend
/// on the prefix are checked against the RFC directly: the transcript hashes, the X25519 shared secret, and the
/// server's `CertificateVerify` (RFC 8446 section 4.4.3), which the library must accept as the RFC's server signed it
/// and refuse with one bit changed. Both roles run, since each installs its own keys from the same secrets. The run is
/// accounted by [CaseLedger] (`target/harness/dtls-rfc8448.tsv`).
@Tag("harness")
@DisplayName("The RFC 8448 simple 1-RTT transcript through the DTLS 1.3 handshake")
class Rfc8448TranscriptTest {
    /// The account of the cases.
    private static final CaseLedger LEDGER = new CaseLedger("dtls-rfc8448");

    /// The label prefix of TLS 1.3 (RFC 8446 section 7.1).
    private static final String TLS13 = "tls13 ";

    /// The label prefix of DTLS 1.3 (RFC 9147 section 5.9).
    private static final String DTLS13 = "dtls13";

    /// The hash of the empty string under SHA-256.
    private static final byte[] EMPTY_HASH = sha256();

    /// RFC 8448 section 3, `private key` of "client: create an ephemeral x25519 key pair:" (32 octets).
    static final byte[] CLIENT_PRIVATE = hex("49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005");

    /// RFC 8448 section 3, `public key` of "client: create an ephemeral x25519 key pair:" (32 octets).
    static final byte[] CLIENT_PUBLIC = hex("99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c");

    /// RFC 8448 section 3, `private key` of "server: create an ephemeral x25519 key pair:" (32 octets).
    static final byte[] SERVER_PRIVATE = hex("b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e");

    /// RFC 8448 section 3, `public key` of "server: create an ephemeral x25519 key pair:" (32 octets).
    static final byte[] SERVER_PUBLIC = hex("c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f");

    /// RFC 8448 section 3, `ClientHello` of "client: construct a ClientHello handshake message:" (196 octets).
    static final byte[] CLIENT_HELLO = hex("010000c00303cb34ecb1e78163ba1c38c6dacb196a6dffa21a8d9912ec18a2ef6283024dece700000613011303130201"
            + "0000910000000b0009000006736572766572ff01000100000a00140012001d0017001800190100010101020103010400"
            + "230000003300260024001d002099381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c002b00"
            + "03020304000d0020001e040305030603020308040805080604010501060102010402050206020202002d00020101001c"
            + "00024001");

    /// RFC 8448 section 3, `ServerHello` of "server: construct a ServerHello handshake message:" (90 octets).
    static final byte[] SERVER_HELLO = hex("020000560303a6af06a4121860dc5e6e60249cd34c95930c8ac5cb1434dac155772ed3e2692800130100002e00330024"
            + "001d0020c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f002b00020304");

    /// RFC 8448 section 3, `EncryptedExtensions` of "server: construct an EncryptedExtensions handshake message:" (40 octets).
    static final byte[] ENCRYPTED_EXTENSIONS = hex("080000240022000a00140012001d00170018001901000101010201030104001c0002400100000000");

    /// RFC 8448 section 3, `Certificate` of "server: construct a Certificate handshake message:" (445 octets).
    static final byte[] CERTIFICATE = hex("0b0001b9000001b50001b0308201ac30820115a003020102020102300d06092a864886f70d01010b0500300e310c300a"
            + "06035504031303727361301e170d3136303733303031323335395a170d3236303733303031323335395a300e310c300a"
            + "0603550403130372736130819f300d06092a864886f70d010101050003818d0030818902818100b4bb498f8279303d98"
            + "0836399b36c6988c0c68de55e1bdb826d3901a2461eafd2de49a91d015abbc9a95137ace6c1af19eaa6af98c7ced4312"
            + "0998e187a80ee0ccb0524b1b018c3e0b63264d449a6d38e22a5fda430846748030530ef0461c8ca9d9efbfae8ea6d1d0"
            + "3e2bd193eff0ab9a8002c47428a6d35a8d88d79f7f1e3f0203010001a31a301830090603551d1304023000300b060355"
            + "1d0f0404030205a0300d06092a864886f70d01010b05000381810085aad2a0e5b9276b908c65f73a7267170618a54c5f"
            + "8a7b337d2df7a594365417f2eae8f8a58c8f8172f9319cf36b7fd6c55b80f21a03015156726096fd335e5e67f2dbf102"
            + "702e608ccae6bec1fc63a42a99be5c3eb7107c3c54e9b9eb2bd5203b1c3b84e0a8b2f759409ba3eac9d91d402dcc0cc8"
            + "f8961229ac9187b42b4de10000");

    /// RFC 8448 section 3, `CertificateVerify` of "server: construct a CertificateVerify handshake message:" (136 octets).
    static final byte[] CERTIFICATE_VERIFY = hex("0f000084080400805a747c5d88fa9bd2e55ab085a61015b7211f824cd484145ab3ff52f1fda8477b0b7abc90db78e2d3"
            + "3a5c141a078653fa6bef780c5ea248eeaaa785c4f394cab6d30bbe8d4859ee511f602957b15411ac027671459e46445c"
            + "9ea58c181e818e95b8c3fb0bf3278409d3be152a3da5043e063dda65cdf5aea20d53dfacd42f74f3");

    /// RFC 8448 section 3, `Finished` of "server: construct a Finished handshake message:" (36 octets).
    static final byte[] SERVER_FINISHED = hex("140000209b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718");

    /// RFC 8448 section 3, `Finished` of "client: construct a Finished handshake message:" (36 octets).
    static final byte[] CLIENT_FINISHED = hex("14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61");

    /// RFC 8448 section 3, `secret` of "server: extract secret "early":" (32 octets).
    static final byte[] EARLY_SECRET = hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");

    /// RFC 8448 section 3, `expanded` of "server: derive secret for handshake "tls13 derived":" (32 octets).
    static final byte[] HANDSHAKE_DERIVED = hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");

    /// RFC 8448 section 3, `IKM` of "server: extract secret "handshake":" (32 octets).
    static final byte[] SHARED_SECRET = hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");

    /// RFC 8448 section 3, `secret` of "server: extract secret "handshake":" (32 octets).
    static final byte[] HANDSHAKE_SECRET = hex("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac");

    /// RFC 8448 section 3, `hash` of "server: derive secret "tls13 c hs traffic":" (32 octets).
    static final byte[] HELLO_HASH = hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");

    /// RFC 8448 section 3, `expanded` of "server: derive secret "tls13 c hs traffic":" (32 octets).
    static final byte[] CLIENT_HANDSHAKE_TRAFFIC = hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21");

    /// RFC 8448 section 3, `expanded` of "server: derive secret "tls13 s hs traffic":" (32 octets).
    static final byte[] SERVER_HANDSHAKE_TRAFFIC = hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");

    /// RFC 8448 section 3, `expanded` of "server: derive secret for master "tls13 derived":" (32 octets).
    static final byte[] MASTER_DERIVED = hex("43de77e0c77713859a944db9db2590b53190a65b3ee2e4f12dd7a0bb7ce254b4");

    /// RFC 8448 section 3, `secret` of "server: extract secret "master":" (32 octets).
    static final byte[] MASTER_SECRET = hex("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919");

    /// RFC 8448 section 3, `expanded` of "server: calculate finished "tls13 finished":" (32 octets).
    static final byte[] SERVER_FINISHED_KEY = hex("008d3b66f816ea559f96b537e885c31fc068bf492c652f01f288a1d8cdc19fc8");

    /// RFC 8448 section 3, `finished` of "server: calculate finished "tls13 finished":" (32 octets).
    static final byte[] SERVER_VERIFY_DATA = hex("9b9b141d906337fbd2cbdce71df4deda4ab42c309572cb7fffee5454b78f0718");

    /// RFC 8448 section 3, `hash` of "server: derive secret "tls13 c ap traffic":" (32 octets).
    static final byte[] SERVER_FINISHED_HASH = hex("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");

    /// RFC 8448 section 3, `expanded` of "server: derive secret "tls13 c ap traffic":" (32 octets).
    static final byte[] CLIENT_APPLICATION_TRAFFIC = hex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5");

    /// RFC 8448 section 3, `expanded` of "server: derive secret "tls13 s ap traffic":" (32 octets).
    static final byte[] SERVER_APPLICATION_TRAFFIC = hex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643");

    /// RFC 8448 section 3, `expanded` of "server: derive secret "tls13 exp master":" (32 octets).
    static final byte[] EXPORTER_MASTER = hex("fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50");

    /// RFC 8448 section 3, `key expanded` of "server: derive write traffic keys for handshake data:" (16 octets).
    static final byte[] SERVER_HANDSHAKE_KEY = hex("3fce516009c21727d0f2e4e86ee403bc");

    /// RFC 8448 section 3, `iv expanded` of "server: derive write traffic keys for handshake data:" (12 octets).
    static final byte[] SERVER_HANDSHAKE_IV = hex("5d313eb2671276ee13000b30");

    /// RFC 8448 section 3, `expanded` of "client: calculate finished "tls13 finished":" (32 octets).
    static final byte[] CLIENT_FINISHED_KEY = hex("b80ad01015fb2f0bd65ff7d4da5d6bf83f84821d1f87fdc7d3c75b5a7b42d9c4");

    /// RFC 8448 section 3, `finished` of "client: calculate finished "tls13 finished":" (32 octets).
    static final byte[] CLIENT_VERIFY_DATA = hex("a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61");


    @AfterAll
    static void account() {
        LEDGER.verify();
    }

    /// {@return the bytes of a hex string}
    private static byte[] hex(String hex) {
        return HexFormat.of().parseHex(hex);
    }

    /// {@return the SHA-256 of the concatenation of `parts`}
    private static byte[] sha256(byte[]... parts) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            for (var part : parts) {
                digest.update(part);
            }
            return digest.digest();
        } catch (java.security.NoSuchAlgorithmException exception) {
            throw new AssertionError(exception);
        }
    }

    /// {@return the HMAC-SHA256 of `data` under `key`}
    private static byte[] hmac(byte[] key, byte[] data) {
        try {
            var mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key.length == 0 ? new byte[32] : key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (java.security.GeneralSecurityException exception) {
            throw new AssertionError(exception);
        }
    }

    /// An independent TLS 1.3 key schedule over SHA-256 under one label prefix (RFC 5869, RFC 8446 section 7.1).
    ///
    /// @param prefix the label prefix
    private record Schedule(String prefix) {
        /// {@return HKDF-Extract}
        byte[] extract(byte[] salt, byte[] ikm) {
            return hmac(salt, ikm);
        }

        /// {@return HKDF-Expand-Label}
        byte[] expandLabel(byte[] secret, String label, byte[] context, int length) {
            var full = (prefix + label).getBytes(StandardCharsets.US_ASCII);
            var info = new ByteArrayOutputStream();
            info.write(length >>> 8);
            info.write(length);
            info.write(full.length);
            info.writeBytes(full);
            info.write(context.length);
            info.writeBytes(context);
            var output = new ByteArrayOutputStream();
            var previous = new byte[0];
            for (var counter = 1; output.size() < length; counter++) {
                var block = new ByteArrayOutputStream();
                block.writeBytes(previous);
                block.writeBytes(info.toByteArray());
                block.write(counter);
                previous = hmac(secret, block.toByteArray());
                output.writeBytes(previous);
            }
            return Arrays.copyOf(output.toByteArray(), length);
        }

        /// {@return Derive-Secret over a transcript hash}
        byte[] deriveSecret(byte[] secret, String label, byte[] transcriptHash) {
            return expandLabel(secret, label, transcriptHash, 32);
        }

        /// {@return the early secret: HKDF-Extract over a zero salt and zero key, which no prefix changes}
        byte[] early() {
            return extract(new byte[0], new byte[32]);
        }

        /// {@return the handshake secret}
        byte[] handshake(byte[] shared) {
            return extract(deriveSecret(early(), "derived", EMPTY_HASH), shared);
        }

        /// {@return the master secret}
        byte[] master(byte[] shared) {
            return extract(deriveSecret(handshake(shared), "derived", EMPTY_HASH), new byte[32]);
        }

        /// {@return the `Finished` value of a handshake traffic secret over a transcript hash}
        byte[] finished(byte[] trafficSecret, byte[] transcriptHash) {
            return hmac(expandLabel(trafficSecret, "finished", new byte[0], 32), transcriptHash);
        }

        /// {@return the TLS-Exporter value of RFC 8446 section 7.5 with an empty context}
        byte[] exporter(byte[] exporterMaster, String label, int length) {
            return expandLabel(deriveSecret(exporterMaster, label, EMPTY_HASH), "exporter", EMPTY_HASH, length);
        }
    }

    /// The transcript hash after the `ServerHello`.
    private static final byte[] HELLOS = sha256(CLIENT_HELLO, SERVER_HELLO);

    /// The transcript hash after the server's `Finished`.
    private static final byte[] THROUGH_SERVER_FINISHED = sha256(CLIENT_HELLO, SERVER_HELLO, ENCRYPTED_EXTENSIONS,
            CERTIFICATE, CERTIFICATE_VERIFY, SERVER_FINISHED);

    /// {@return a handshake message of the RFC, given with its 4-byte header, as the library holds it}
    private static HandshakeMessage message(byte[] encoded, int sequence) {
        return new HandshakeMessage(encoded[0] & 0xFF, sequence, Arrays.copyOfRange(encoded, 4, encoded.length));
    }

    /// {@return the RFC's server certificate, the only entry of its Certificate message}
    private static X509Certificate certificate() throws Exception {
        var chain = Handshake.readCertificate13(message(CERTIFICATE, 2).body(), new byte[0]);
        assertEquals(1, chain.size(), "one certificate");
        return (X509Certificate) CertificateFactory.getInstance("X.509")
                .generateCertificate(new ByteArrayInputStream(chain.getFirst()));
    }

    /// {@return a handshake of `role` with the RFC's version and suite, and the RFC's hellos in its transcript}
    private static Handshake handshake(DtlsRole role) {
        var connection = new DtlsConnection(new LyingPeer.Sink(), DtlsConfig.of(LyingPeer.honest(role))
                .withVersions(java.util.Set.of(DtlsVersion.DTLS_1_3)));
        var verifier = DtlsCertificateVerifier.fingerprints(LyingPeer.honest(role).fingerprints());
        Handshake handshake = role == DtlsRole.CLIENT ? new ClientHandshake(connection, verifier, true)
                : new ServerHandshake(connection, verifier, true);
        handshake.version = DtlsVersion.DTLS_1_3;
        handshake.suite = DtlsCipherSuite.TLS_AES_128_GCM_SHA256;
        handshake.transcript.add(message(CLIENT_HELLO, 0));
        handshake.transcript.add(message(SERVER_HELLO, 0));
        return handshake;
    }

    /// {@return the X25519 secret of `role`'s key from the RFC and the peer's public key, through the library's
    /// group}
    private static byte[] shared(DtlsRole role) throws Exception {
        var group = DtlsNamedGroup.X25519;
        var ownPrivate = role == DtlsRole.CLIENT ? CLIENT_PRIVATE : SERVER_PRIVATE;
        var ownPublic = role == DtlsRole.CLIENT ? CLIENT_PUBLIC : SERVER_PUBLIC;
        var peerPublic = role == DtlsRole.CLIENT ? SERVER_PUBLIC : CLIENT_PUBLIC;
        var privateKey = KeyFactory.getInstance("XDH")
                .generatePrivate(new XECPrivateKeySpec(NamedParameterSpec.X25519, ownPrivate));
        return group.agree(new KeyPair(group.decode(ownPublic), privateKey), group.decode(peerPublic));
    }

    @TestFactory
    @DisplayName("the independent schedule reproduces RFC 8448 with the TLS 1.3 prefix")
    Stream<DynamicTest> reference() {
        var tls = new Schedule(TLS13);
        var tests = new ArrayList<DynamicTest>();
        tests.add(LEDGER.test("reference/transcript-hashes", () -> {
            assertArrayEquals(HELLO_HASH, HELLOS, "the hash of ClientHello..ServerHello");
            assertArrayEquals(SERVER_FINISHED_HASH, THROUGH_SERVER_FINISHED, "the hash of ClientHello..server Finished");
        }));
        tests.add(LEDGER.test("reference/schedule", () -> {
            assertArrayEquals(EARLY_SECRET, tls.early(), "early secret");
            assertArrayEquals(HANDSHAKE_DERIVED, tls.deriveSecret(tls.early(), "derived", EMPTY_HASH), "derived");
            assertArrayEquals(HANDSHAKE_SECRET, tls.handshake(SHARED_SECRET), "handshake secret");
            var handshake = tls.handshake(SHARED_SECRET);
            assertArrayEquals(CLIENT_HANDSHAKE_TRAFFIC, tls.deriveSecret(handshake, "c hs traffic", HELLOS), "c hs");
            assertArrayEquals(SERVER_HANDSHAKE_TRAFFIC, tls.deriveSecret(handshake, "s hs traffic", HELLOS), "s hs");
            assertArrayEquals(MASTER_DERIVED, tls.deriveSecret(handshake, "derived", EMPTY_HASH), "master derived");
            assertArrayEquals(MASTER_SECRET, tls.master(SHARED_SECRET), "master secret");
            var master = tls.master(SHARED_SECRET);
            assertArrayEquals(CLIENT_APPLICATION_TRAFFIC, tls.deriveSecret(master, "c ap traffic",
                    THROUGH_SERVER_FINISHED), "c ap");
            assertArrayEquals(SERVER_APPLICATION_TRAFFIC, tls.deriveSecret(master, "s ap traffic",
                    THROUGH_SERVER_FINISHED), "s ap");
            assertArrayEquals(EXPORTER_MASTER, tls.deriveSecret(master, "exp master", THROUGH_SERVER_FINISHED),
                    "exp master");
            assertArrayEquals(SERVER_HANDSHAKE_KEY, tls.expandLabel(SERVER_HANDSHAKE_TRAFFIC, "key", new byte[0], 16),
                    "server handshake key");
            assertArrayEquals(SERVER_HANDSHAKE_IV, tls.expandLabel(SERVER_HANDSHAKE_TRAFFIC, "iv", new byte[0], 12),
                    "server handshake iv");
            assertArrayEquals(SERVER_FINISHED_KEY, tls.expandLabel(SERVER_HANDSHAKE_TRAFFIC, "finished", new byte[0],
                    32), "server finished key");
            assertArrayEquals(SERVER_VERIFY_DATA, tls.finished(SERVER_HANDSHAKE_TRAFFIC, sha256(CLIENT_HELLO,
                    SERVER_HELLO, ENCRYPTED_EXTENSIONS, CERTIFICATE, CERTIFICATE_VERIFY)), "server verify data");
            assertArrayEquals(Arrays.copyOfRange(SERVER_FINISHED, 4, 36), SERVER_VERIFY_DATA, "server Finished body");
            assertArrayEquals(CLIENT_FINISHED_KEY, tls.expandLabel(CLIENT_HANDSHAKE_TRAFFIC, "finished", new byte[0],
                    32), "client finished key");
            assertArrayEquals(CLIENT_VERIFY_DATA, tls.finished(CLIENT_HANDSHAKE_TRAFFIC, THROUGH_SERVER_FINISHED),
                    "client verify data");
        }));
        return tests.stream();
    }

    @TestFactory
    @DisplayName("the handshake derives the DTLS 1.3 schedule of the RFC 8448 transcript")
    Stream<DynamicTest> handshake() {
        var dtls = new Schedule(DTLS13);
        var tests = new ArrayList<DynamicTest>();
        for (var role : DtlsRole.values()) {
            var name = role.name().toLowerCase(Locale.ROOT);
            tests.add(LEDGER.test("handshake/transcript-encoding/" + name, () -> {
                var handshake = handshake(role);
                var expected = new ByteArrayOutputStream();
                expected.writeBytes(CLIENT_HELLO);
                expected.writeBytes(SERVER_HELLO);
                assertArrayEquals(expected.toByteArray(), handshake.transcript.bytes(DtlsVersion.DTLS_1_3),
                        "DTLS 1.3 hashes the TLS encoding of the messages (RFC 9147 section 5.2)");
            }));
            tests.add(LEDGER.test("handshake/shared-secret/" + name, () ->
                    assertArrayEquals(SHARED_SECRET, shared(role), "the X25519 secret (RFC 7748)")));
            tests.add(LEDGER.test("handshake/secrets/" + name, () -> {
                var handshake = handshake(role);
                handshake.deriveHandshakeSecrets13(shared(role));
                var handshakeSecret = dtls.handshake(SHARED_SECRET);
                assertArrayEquals(handshakeSecret, handshake.masterSecret, "handshake secret");
                assertArrayEquals(dtls.deriveSecret(handshakeSecret, "c hs traffic", HELLOS),
                        handshake.clientHandshakeSecret, "client handshake traffic secret");
                assertArrayEquals(dtls.deriveSecret(handshakeSecret, "s hs traffic", HELLOS),
                        handshake.serverHandshakeSecret, "server handshake traffic secret");
                handshake.transcript.add(message(ENCRYPTED_EXTENSIONS, 1));
                handshake.transcript.add(message(CERTIFICATE, 2));
                handshake.transcript.add(message(CERTIFICATE_VERIFY, 3));
                var serverFinished = dtls.finished(dtls.deriveSecret(handshakeSecret, "s hs traffic", HELLOS),
                        sha256(CLIENT_HELLO, SERVER_HELLO, ENCRYPTED_EXTENSIONS, CERTIFICATE, CERTIFICATE_VERIFY));
                assertArrayEquals(serverFinished, handshake.finished13(handshake.serverHandshakeSecret),
                        "server Finished");
                assertDoesNotThrow(() -> handshake.verifyFinished13(handshake.serverHandshakeSecret, serverFinished));
                var changed = serverFinished.clone();
                changed[changed.length - 1] ^= 1;
                var refusal = assertThrows(DtlsException.class,
                        () -> handshake.verifyFinished13(handshake.serverHandshakeSecret, changed));
                assertEquals(51, refusal.alert().orElseThrow().code(), "decrypt_error (RFC 8446 section 4.4.4)");
                handshake.transcript.add(message(SERVER_FINISHED, 4));
                handshake.deriveApplicationSecrets13();
                var master = dtls.master(SHARED_SECRET);
                assertArrayEquals(master, handshake.masterSecret, "master secret");
                assertArrayEquals(dtls.deriveSecret(master, "c ap traffic", THROUGH_SERVER_FINISHED),
                        handshake.clientApplicationSecret, "client application traffic secret");
                assertArrayEquals(dtls.deriveSecret(master, "s ap traffic", THROUGH_SERVER_FINISHED),
                        handshake.serverApplicationSecret, "server application traffic secret");
                var exporterMaster = dtls.deriveSecret(master, "exp master", THROUGH_SERVER_FINISHED);
                assertArrayEquals(exporterMaster, handshake.exporterSecret, "exporter master secret");
                assertArrayEquals(dtls.exporter(exporterMaster, "EXTRACTOR-dtls_srtp", 60),
                        handshake.export("EXTRACTOR-dtls_srtp", 60), "EXTRACTOR-dtls_srtp (RFC 5764, RFC 8446 7.5)");
                handshake.profile = SrtpProfile.AES128_CM_HMAC_SHA1_80;
                var material = dtls.exporter(exporterMaster, "EXTRACTOR-dtls_srtp", 60);
                // RFC 5764 section 4.2: client_write_key(16) server_write_key(16) client_write_salt(14)
                // server_write_salt(14)
                var clientKey = Arrays.copyOfRange(material, 0, 16);
                var serverKey = Arrays.copyOfRange(material, 16, 32);
                var clientSalt = Arrays.copyOfRange(material, 32, 46);
                var serverSalt = Arrays.copyOfRange(material, 46, 60);
                var keys = handshake.srtpKeys();
                var client = role == DtlsRole.CLIENT;
                assertArrayEquals(client ? clientKey : serverKey, keys.localKey(), "local key");
                assertArrayEquals(client ? clientSalt : serverSalt, keys.localSalt(), "local salt");
                assertArrayEquals(client ? serverKey : clientKey, keys.remoteKey(), "remote key");
                assertArrayEquals(client ? serverSalt : clientSalt, keys.remoteSalt(), "remote salt");
                var clientFinished = dtls.finished(dtls.deriveSecret(handshakeSecret, "c hs traffic", HELLOS),
                        THROUGH_SERVER_FINISHED);
                assertArrayEquals(clientFinished, handshake.finished13(handshake.clientHandshakeSecret),
                        "client Finished");
            }));
            tests.add(LEDGER.test("handshake/certificate-verify/" + name, () -> {
                var handshake = handshake(role);
                handshake.transcript.add(message(ENCRYPTED_EXTENSIONS, 1));
                handshake.transcript.add(message(CERTIFICATE, 2));
                handshake.peerCertificate = certificate();
                var body = message(CERTIFICATE_VERIFY, 3).body();
                var offered = List.of(0x0804);
                assertDoesNotThrow(() -> handshake.verifySignature(new TlsReader(body),
                        handshake.certificateVerifyContent13(true), offered), "the RFC's server signature");
                var changed = body.clone();
                changed[changed.length - 1] ^= 1;
                var refusal = assertThrows(DtlsException.class, () -> handshake.verifySignature(new TlsReader(changed),
                        handshake.certificateVerifyContent13(true), offered));
                assertEquals(51, refusal.alert().orElseThrow().code(), "decrypt_error (RFC 8446 section 4.4.3)");
                var asClient = assertThrows(DtlsException.class, () -> handshake.verifySignature(new TlsReader(body),
                        handshake.certificateVerifyContent13(false), offered));
                assertEquals(51, asClient.alert().orElseThrow().code(),
                        "the server's signature does not verify as a client's: the context strings differ");
            }));
        }
        return tests.stream();
    }
}
