package com.github.auties00.parley.harness.trace.subjects;

import org.bouncycastle.tls.PRFAlgorithm;
import org.bouncycastle.tls.crypto.CryptoHashAlgorithm;
import org.bouncycastle.tls.crypto.TlsCryptoUtils;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import javax.crypto.KeyAgreement;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPublicKeySpec;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The readings [DtlsSrtpSubject] judges by, checked on hand-built headers, on the cases RFC 3711 Appendix A and RFC
/// 9147 section 4.2.2 spell out, on the published vectors of RFC 8448 and RFC 9001, and on BouncyCastle's PRF and
/// `HKDF-Expand-Label`, never on Parley's output.
@DisplayName("trace harness: the DTLS and SRTP oracles")
class DtlsSrtpOraclesTest {
    @Nested
    @DisplayName("record headers")
    class Headers {
        @Test
        @DisplayName("reads two plaintext records: type, epoch and the 48-bit sequence number (RFC 6347 4.1)")
        void plaintext() {
            var datagram = new byte[]{
                    22, (byte) 0xFE, (byte) 0xFD, 0, 0, 0, 0, 0, 0, 0, 5, 0, 2, 1, 2,
                    23, (byte) 0xFE, (byte) 0xFD, 0, 1, 0x12, 0x34, 0x56, 0x78, (byte) 0x9A, (byte) 0xBC, 0, 1, 9};
            var headers = DtlsSrtpOracles.headers(datagram);
            assertEquals(2, headers.size());
            assertEquals(new DtlsSrtpOracles.Header(false, 22, 0, 5), headers.get(0));
            assertEquals(new DtlsSrtpOracles.Header(false, 23, 1, 0x123456789ABCL), headers.get(1));
        }

        @Test
        @DisplayName("reads a unified header with a length and one without, which runs to the end (RFC 9147 4)")
        void unified() {
            // 0b00101111: S (16-bit sequence), L (length), epoch bits 3; then 0b00100000: 8-bit sequence, no length
            var datagram = new byte[]{0x2F, 0x00, 0x07, 0x00, 0x02, 1, 2, 0x20, 0x09, 7, 7, 7};
            var headers = DtlsSrtpOracles.headers(datagram);
            assertEquals(2, headers.size());
            assertEquals(new DtlsSrtpOracles.Header(true, -1, 3, -1), headers.get(0));
            assertEquals(new DtlsSrtpOracles.Header(true, -1, 0, -1), headers.get(1));
        }

        @Test
        @DisplayName("refuses a length past the end, a connection id and a byte that opens no record")
        void malformed() {
            assertNull(DtlsSrtpOracles.headers(new byte[]{23, (byte) 0xFE, (byte) 0xFD, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5,
                    1}));
            assertNull(DtlsSrtpOracles.headers(new byte[]{0x3C, 0, 0, 1, 0}));
            assertNull(DtlsSrtpOracles.headers(new byte[]{64, 1, 2}));
        }
    }

    @ParameterizedTest(name = "low bits {0} after epoch {1} name epoch {2}")
    @CsvSource({"2, 2, 2", "3, 2, 3", "3, 3, 3", "0, 3, 4", "2, 3, 2", "1, 4, 5", "3, 4, 3", "0, 7, 8", "3, 8, 7"})
    @DisplayName("reconstructs a DTLS 1.3 epoch from its two low bits: the closest, at most one past the newest")
    void epoch(int lowBits, long current, long expected) {
        assertEquals(expected, DtlsSrtpOracles.epoch(lowBits, current));
    }

    @ParameterizedTest(name = "highest {0}, sequence {1}: index {2}")
    @CsvSource({
            // no packet yet: the rollover counter is 0 (RFC 3711 3.3.1)
            "-1, 1000, 1000",
            // s_l < 2^15: a sequence more than 2^15 above is the previous rollover
            "100, 200, 200", "100, 40000, -1", "65636, 40000, 40000", "65636, 300, 65836",
            // s_l >= 2^15: a sequence more than 2^15 below is the next rollover
            "60000, 10, 65546", "60000, 30000, 30000", "60000, 65535, 65535", "131000, 5, 131077"})
    @DisplayName("estimates an SRTP index as RFC 3711 Appendix A does")
    void estimate(long highest, int sequence, long expected) {
        assertEquals(expected, DtlsSrtpOracles.estimate(highest, sequence));
    }

    @Test
    @DisplayName("bounds a handshake on a clean quick path by twice its trips, and adds a doubling timer per loss")
    void bound() {
        var ms = 1_000_000L;
        assertEquals(2 * 6 * ms, DtlsSrtpOracles.handshakeBound(6, ms, 0, 400 * ms, 60_000 * ms));
        assertEquals(2 * (6 * ms + 400 * ms + 800 * ms + 1600 * ms),
                DtlsSrtpOracles.handshakeBound(6, ms, 3, 400 * ms, 60_000 * ms));
        // a trip of 300 ms makes a 600 ms round trip, past the 400 ms timer: one expiry per trip before it doubles
        assertEquals(2 * (6 * 300 * ms + 400 * ms + 800 * ms + 1600 * ms + 3200 * ms + 6400 * ms + 12_800 * ms),
                DtlsSrtpOracles.handshakeBound(6, 300 * ms, 0, 400 * ms, 60_000 * ms));
        assertTrue(DtlsSrtpOracles.handshakeBound(6, ms, 40, 400 * ms, 60_000 * ms) < 2 * (6 * ms + 40 * 60_000 * ms));
    }

    @Nested
    @DisplayName("handshake fragments")
    class Fragments {
        @Test
        @DisplayName("reads the fragments of an epoch-0 handshake record, a hello's random and a ServerHello's suite")
        void hellos() {
            var random = new byte[32];
            Arrays.fill(random, (byte) 0x5A);
            // ServerHello body: version, random, session id of 2 bytes, suite 0xC02F, compression 0
            var body = new byte[2 + 32 + 1 + 2 + 2 + 1];
            body[0] = (byte) 0xFE;
            body[1] = (byte) 0xFD;
            System.arraycopy(random, 0, body, 2, 32);
            body[34] = 2;
            body[37] = (byte) 0xC0;
            body[38] = 0x2F;
            var message = new byte[12 + body.length];
            message[0] = 2;
            message[3] = (byte) body.length;
            message[5] = 1;
            message[11] = (byte) body.length;
            System.arraycopy(body, 0, message, 12, body.length);
            var record = new byte[13 + message.length];
            record[0] = 22;
            record[1] = (byte) 0xFE;
            record[2] = (byte) 0xFD;
            record[12] = (byte) message.length;
            System.arraycopy(message, 0, record, 13, message.length);
            var fragments = DtlsSrtpOracles.fragments(record);
            assertEquals(1, fragments.size());
            var fragment = fragments.getFirst();
            assertEquals(DtlsSrtpOracles.SERVER_HELLO, fragment.type());
            assertEquals(1, fragment.sequence());
            assertEquals(0, fragment.offset());
            assertEquals(body.length, fragment.length());
            assertArrayEquals(random, DtlsSrtpOracles.helloRandom(fragment));
            assertEquals(0xC02F, DtlsSrtpOracles.serverHelloSuite(fragment));
        }

        @Test
        @DisplayName("reads no fragment from a record of another epoch or type, nor a random from a later fragment")
        void others() {
            var record = new byte[]{22, (byte) 0xFE, (byte) 0xFD, 0, 1, 0, 0, 0, 0, 0, 0, 0, 12,
                    20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
            assertTrue(DtlsSrtpOracles.fragments(record).isEmpty());
            var later = new DtlsSrtpOracles.Fragment(1, 100, 0, 40, new byte[60]);
            assertNull(DtlsSrtpOracles.helloRandom(later));
            assertEquals(-1, DtlsSrtpOracles.serverHelloSuite(later));
        }
    }

    @Nested
    @DisplayName("key derivations")
    class Derivations {
        private static final JcaTlsCrypto CRYPTO = new JcaTlsCryptoProvider()
                .setProvider(new org.bouncycastle.jce.provider.BouncyCastleProvider()).create(new SecureRandom());

        @ParameterizedTest(name = "{0}")
        @CsvSource({"HmacSHA256", "HmacSHA384"})
        @DisplayName("computes the TLS 1.2 PRF as BouncyCastle does (RFC 5246 5)")
        void prf(String mac) {
            var secret = HexFormat.of().parseHex("9bbe436ba940f017b17652849a71db35");
            var seed = HexFormat.of().parseHex("a0ba9f936cda311827a6f796ffd5198c");
            var algorithm = mac.equals("HmacSHA256") ? PRFAlgorithm.tls_prf_sha256 : PRFAlgorithm.tls_prf_sha384;
            for (var length : new int[]{1, 32, 100, 160}) {
                var expected = CRYPTO.createSecret(secret).deriveUsingPRF(algorithm, "test label", seed, length)
                        .extract();
                assertArrayEquals(expected, DtlsSrtpOracles.prf(mac, secret, "test label", seed, length));
            }
        }

        @Test
        @DisplayName("matches the 100-byte TLS 1.2 SHA-256 PRF vector of the TLS working group")
        void prfVector() {
            var expected = HexFormat.of().parseHex("e3f229ba727be17b8d122620557cd453c2aab21d07c3d495329b52d4e61edb5a"
                    + "6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab4fbc91666e9def9b97fce34f796789"
                    + "baa48082d122ee42c5a72e5a5110fff70187347b66");
            assertArrayEquals(expected, DtlsSrtpOracles.prf("HmacSHA256",
                    HexFormat.of().parseHex("9bbe436ba940f017b17652849a71db35"), "test label",
                    HexFormat.of().parseHex("a0ba9f936cda311827a6f796ffd5198c"), 100));
        }

        @Test
        @DisplayName("derives the RFC 8448 handshake 'derived' secret with HKDF-Expand-Label (RFC 8446 7.1)")
        void expandLabelVector() throws Exception {
            var early = HexFormat.of().parseHex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a");
            var expected = HexFormat.of().parseHex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba");
            var empty = MessageDigest.getInstance("SHA-256").digest(new byte[0]);
            assertArrayEquals(expected, DtlsSrtpOracles.expandLabel("HmacSHA256", "tls13 ", early, "derived", empty,
                    32));
        }

        @ParameterizedTest(name = "{0}")
        @CsvSource({"HmacSHA256", "HmacSHA384"})
        @DisplayName("expands labels as BouncyCastle's TLS 1.3 HKDF-Expand-Label does, for the labels the subject uses")
        void expandLabel(String mac) throws IOException {
            var secret = new byte[mac.equals("HmacSHA256") ? 32 : 48];
            for (var i = 0; i < secret.length; i++) {
                secret[i] = (byte) (i * 7 + 3);
            }
            var hash = mac.equals("HmacSHA256") ? CryptoHashAlgorithm.sha256 : CryptoHashAlgorithm.sha384;
            var context = "context".getBytes(StandardCharsets.US_ASCII);
            for (var label : new String[]{"exporter", "traffic upd", "sn", "EXTRACTOR-dtls_srtp"}) {
                for (var length : new int[]{12, 16, 32, 48, 60}) {
                    var expected = TlsCryptoUtils.hkdfExpandLabel(CRYPTO.createSecret(secret), hash, label, context,
                            length).extract();
                    assertArrayEquals(expected, DtlsSrtpOracles.expandLabel(mac, "tls13 ", secret, label, context,
                            length), label + " " + length);
                }
            }
        }

        @Test
        @DisplayName("prefixes DTLS 1.3 labels with dtls13, not tls13 (RFC 9147 5.9)")
        void dtls13Prefix() {
            var secret = new byte[32];
            var expected = DtlsSrtpOracles.expandLabel("HmacSHA256", "dtls13", secret, "sn", new byte[0], 16);
            assertArrayEquals(expected, DtlsSrtpOracles.snKey("HmacSHA256", secret, 16));
            assertArrayEquals(DtlsSrtpOracles.expandLabel("HmacSHA256", "dtls13", secret, "traffic upd", new byte[0],
                    32), DtlsSrtpOracles.nextTrafficSecret("HmacSHA256", secret));
            assertTrue(!Arrays.equals(expected, DtlsSrtpOracles.expandLabel("HmacSHA256", "tls13 ", secret, "sn",
                    new byte[0], 16)));
        }

        @Test
        @DisplayName("splits DTLS-SRTP material as client key, server key, client salt, server salt (RFC 5764 4.2)")
        void srtpOrder() {
            var material = new byte[2 * (16 + 14)];
            for (var i = 0; i < material.length; i++) {
                material[i] = (byte) i;
            }
            var keys = DtlsSrtpOracles.srtpKeys(material, 16, 14);
            assertArrayEquals(Arrays.copyOfRange(material, 0, 16), keys.clientKey());
            assertArrayEquals(Arrays.copyOfRange(material, 16, 32), keys.serverKey());
            assertArrayEquals(Arrays.copyOfRange(material, 32, 46), keys.clientSalt());
            assertArrayEquals(Arrays.copyOfRange(material, 46, 60), keys.serverSalt());
            assertArrayEquals(new int[]{16, 14}, DtlsSrtpOracles.srtpMasterLengths("SRTP_AES128_CM_HMAC_SHA1_80"));
            assertArrayEquals(new int[]{32, 12}, DtlsSrtpOracles.srtpMasterLengths("SRTP_AEAD_AES_256_GCM"));
        }
    }

    @Nested
    @DisplayName("key schedules")
    class Schedules {
        private static byte[] hex(String value) {
            return HexFormat.of().parseHex(value.replace(" ", ""));
        }

        @Test
        @DisplayName("derives the handshake, traffic, master and exporter secrets of RFC 8448 section 3 (RFC 8446 7.1)")
        void rfc8448() {
            var mac = "HmacSHA256";
            var shared = hex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");
            var handshake = DtlsSrtpOracles.handshakeSecret13(mac, "tls13 ", shared);
            assertArrayEquals(hex("1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"), handshake);
            var helloHash = hex("860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8");
            var clientHandshake = DtlsSrtpOracles.deriveSecret(mac, "tls13 ", handshake, "c hs traffic", helloHash);
            assertArrayEquals(hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21"),
                    clientHandshake);
            var serverHandshake = DtlsSrtpOracles.deriveSecret(mac, "tls13 ", handshake, "s hs traffic", helloHash);
            assertArrayEquals(hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38"),
                    serverHandshake);
            assertArrayEquals(hex("3fce516009c21727d0f2e4e86ee403bc"),
                    DtlsSrtpOracles.trafficKey(mac, "tls13 ", serverHandshake, 16));
            assertArrayEquals(hex("5d313eb2671276ee13000b30"), DtlsSrtpOracles.trafficIv(mac, "tls13 ",
                    serverHandshake));
            assertArrayEquals(hex("dbfaa693d1762c5b666af5d950258d01"),
                    DtlsSrtpOracles.trafficKey(mac, "tls13 ", clientHandshake, 16));
            assertArrayEquals(hex("5bd3c71b836e0b76bb73265f"), DtlsSrtpOracles.trafficIv(mac, "tls13 ",
                    clientHandshake));
            var master = DtlsSrtpOracles.masterSecret13(mac, "tls13 ", handshake);
            assertArrayEquals(hex("18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919"), master);
            var finishedHash = hex("9608102a0f1ccc6db6250b7b7e417b1a000eaada3daae4777a7686c9ff83df13");
            assertArrayEquals(hex("9e40646ce79a7f9dc05af8889bce6552875afa0b06df0087f792ebb7c17504a5"),
                    DtlsSrtpOracles.deriveSecret(mac, "tls13 ", master, "c ap traffic", finishedHash));
            assertArrayEquals(hex("a11af9f05531f856ad47116b45a950328204b4f44bfb6b3a4b4f1f3fcb631643"),
                    DtlsSrtpOracles.deriveSecret(mac, "tls13 ", master, "s ap traffic", finishedHash));
            assertArrayEquals(hex("fe22f881176eda18eb8f44529e6792c50c9a3f89452f68d8ae311b4309d3cf50"),
                    DtlsSrtpOracles.deriveSecret(mac, "tls13 ", master, "exp master", finishedHash));
        }

        @Test
        @DisplayName("opens the client's Finished record of RFC 8448 section 3: AEAD, nonce, header (RFC 8446 5.2)")
        void openRecord() {
            var record = hex("1703030035 75ec4dc238cce60b298044 a71e219c56cc77b0517fe9b93c7a4bfc"
                    + "44d87f38f80338ac98fc46deb384bd1c aeacab6867d726c40546");
            var header = Arrays.copyOf(record, 5);
            var ciphertext = Arrays.copyOfRange(record, 5, record.length);
            var key = hex("dbfaa693d1762c5b666af5d950258d01");
            var iv = hex("5bd3c71b836e0b76bb73265f");
            var inner = DtlsSrtpOracles.open13(0x1301, key, iv, header, 0, ciphertext);
            assertEquals(22, inner.type());
            assertArrayEquals(hex("14000020a8ec436d677634ae525ac1fcebe11a039ec17694fac6e98527b642f2edd5ce61"),
                    inner.content());
            assertNull(DtlsSrtpOracles.open13(0x1301, key, iv, header, 1, ciphertext), "another sequence number");
            header[4] ^= 1;
            assertNull(DtlsSrtpOracles.open13(0x1301, key, iv, header, 0, ciphertext), "another header");
        }

        @Test
        @DisplayName("forms the nonce from the 64-bit sequence number alone, XORed into the IV's end (RFC 8446 5.3)")
        void nonce() {
            var iv = hex("000102030405060708090a0b");
            assertArrayEquals(hex("00010203 0405060708090a0b"), DtlsSrtpOracles.nonce13(iv, 0));
            assertArrayEquals(hex("00010203 0405060708090b0a"), DtlsSrtpOracles.nonce13(iv, 0x0101));
            assertArrayEquals(hex("00010203 fb050607 08090a0b"), DtlsSrtpOracles.nonce13(iv, 0xFF00000000000000L));
        }

        @Test
        @DisplayName("takes the DTLS 1.2 master secret over the session hash only when extended (RFC 7627 4)")
        void masterSecret12() {
            var preMaster = hex("0102030405060708090a0b0c0d0e0f10");
            var hash = hex("aa".repeat(32));
            var clientRandom = hex("11".repeat(32));
            var serverRandom = hex("22".repeat(32));
            assertArrayEquals(DtlsSrtpOracles.prf("HmacSHA256", preMaster, "extended master secret", hash, 48),
                    DtlsSrtpOracles.masterSecret12("HmacSHA256", preMaster, true, hash, clientRandom, serverRandom));
            var randoms = Arrays.copyOf(clientRandom, 64);
            System.arraycopy(serverRandom, 0, randoms, 32, 32);
            assertArrayEquals(DtlsSrtpOracles.prf("HmacSHA256", preMaster, "master secret", randoms, 48),
                    DtlsSrtpOracles.masterSecret12("HmacSHA256", preMaster, false, hash, clientRandom, serverRandom));
        }

        @Test
        @DisplayName("reassembles a message from overlapping fragments, and refuses one whose copies differ")
        void reassemble() {
            var messages = new DtlsSrtpOracles.Messages();
            messages.add(new DtlsSrtpOracles.Fragment(11, 6, 3, 0, hex("010203")));
            assertTrue(messages.complete().isEmpty());
            messages.add(new DtlsSrtpOracles.Fragment(11, 6, 3, 2, hex("030405")));
            messages.add(new DtlsSrtpOracles.Fragment(11, 6, 3, 5, hex("06")));
            var complete = messages.complete();
            assertEquals(1, complete.size());
            assertArrayEquals(hex("010203040506"), complete.getFirst().body());
            assertArrayEquals(hex("0b000006 0003 000000 000006 010203040506"),
                    DtlsSrtpOracles.dtlsMessage(complete.getFirst()));
            assertArrayEquals(hex("0b000006 010203040506"), DtlsSrtpOracles.tlsMessage(11, hex("010203040506")));
            messages.add(new DtlsSrtpOracles.Fragment(11, 6, 3, 1, hex("ff")));
            assertTrue(messages.complete().isEmpty());
        }

        @Test
        @DisplayName("reads the extensions and key shares of hand-built hellos (RFC 6347 4.2.1, RFC 8446 4.1.2, 4.2.8)")
        void hellos() {
            var random = "33".repeat(32);
            // version, random, session id of 1 byte, cookie of 2 bytes, 2 suites, 1 compression method, extensions:
            // extended_master_secret (empty) and key_share with one X25519 share of 2 bytes
            var clientHello = hex("fefd" + random + "01aa" + "02bbcc" + "0004c02b1301" + "0100"
                    + "0010" + "00170000" + "0033" + "0008" + "0006" + "001d0002abcd");
            var extensions = DtlsSrtpOracles.helloExtensions(DtlsSrtpOracles.CLIENT_HELLO, clientHello);
            assertEquals(List.of(23, 51), List.copyOf(extensions.keySet()));
            var shares = DtlsSrtpOracles.clientKeyShares(extensions.get(51));
            assertEquals(1, shares.size());
            assertEquals(0x1d, shares.getFirst().group());
            assertArrayEquals(hex("abcd"), shares.getFirst().key());
            var serverHello = hex("fefd" + random + "00" + "1301" + "00" + "000a" + "0033" + "0006" + "001d0002ef01");
            var share = DtlsSrtpOracles.serverKeyShare(DtlsSrtpOracles.helloExtensions(DtlsSrtpOracles.SERVER_HELLO,
                    serverHello).get(51));
            assertEquals(0x1d, share.group());
            assertArrayEquals(hex("ef01"), share.key());
            assertNull(DtlsSrtpOracles.helloExtensions(DtlsSrtpOracles.SERVER_HELLO, Arrays.copyOf(serverHello,
                    serverHello.length - 1)));
            assertArrayEquals(hex("0401"), DtlsSrtpOracles.serverKeyExchangePoint(hex("030017020401" + "0403")));
            assertArrayEquals(hex("0401"), DtlsSrtpOracles.clientKeyExchangePoint(hex("020401")));
            assertNull(DtlsSrtpOracles.clientKeyExchangePoint(hex("030401")));
        }

        @Test
        @DisplayName("records the key pairs the JDK generates and agrees on the secret the JDK computes (RFC 7748 6.1)")
        void recordedKeyPairs() throws Exception {
            RecordedKeyPairs.install();
            for (var algorithm : new String[]{"XDH", "EC"}) {
                var generator = KeyPairGenerator.getInstance(algorithm);
                assertEquals(RecordedKeyPairs.PROVIDER, generator.getProvider().getName());
                if (algorithm.equals("XDH")) {
                    generator.initialize(NamedParameterSpec.X25519);
                } else {
                    generator.initialize(new ECGenParameterSpec("secp256r1"));
                }
                var first = generator.generateKeyPair();
                var second = generator.generateKeyPair();
                var agreement = KeyAgreement.getInstance(algorithm.equals("EC") ? "ECDH" : "XDH");
                agreement.init(first.getPrivate());
                agreement.doPhase(second.getPublic(), true);
                assertArrayEquals(agreement.generateSecret(), RecordedKeyPairs.agree(
                        RecordedKeyPairs.wire(first.getPublic()), RecordedKeyPairs.wire(second.getPublic())));
                assertEquals(algorithm.equals("EC") ? 65 : 32, RecordedKeyPairs.wire(first.getPublic()).length);
            }
            assertNull(RecordedKeyPairs.agree(new byte[32], new byte[32]));
            // RFC 7748 section 6.1: Alice's public key, little-endian on the wire
            var wire = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
            var bigEndian = new byte[32];
            for (var i = 0; i < 32; i++) {
                bigEndian[i] = wire[31 - i];
            }
            var key = KeyFactory.getInstance("XDH").generatePublic(new XECPublicKeySpec(
                    NamedParameterSpec.X25519, new BigInteger(1, bigEndian)));
            assertArrayEquals(wire, RecordedKeyPairs.wire(key));
        }
    }

    @Nested
    @DisplayName("DTLS 1.3 record numbers")
    class RecordNumbers {
        @Test
        @DisplayName("masks with AES-ECB as the AES header protection vector of RFC 9001 A.2 does")
        void aesMask() {
            var mask = DtlsSrtpOracles.snMask(0x1301, HexFormat.of().parseHex("9f50449e04a0e810283a1e9933adedd2"),
                    HexFormat.of().parseHex("d1b1c98dd7689fb8ec11d242b123dc9b"));
            assertEquals("437b9aec36", HexFormat.of().formatHex(mask, 0, 5));
        }

        @Test
        @DisplayName("masks with ChaCha20 as the ChaCha20 header protection vector of RFC 9001 A.5 does")
        void chachaMask() {
            var mask = DtlsSrtpOracles.snMask(0x1303,
                    HexFormat.of().parseHex("25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4"),
                    HexFormat.of().parseHex("5e5cd55c41f69080575d7999c25a5bfb"));
            assertEquals("aefefe7d03", HexFormat.of().formatHex(mask, 0, 5));
        }

        @ParameterizedTest(name = "low {0} of {1} bits after {2}: {3}")
        @CsvSource({"0, 8, 0, 0", "5, 8, 4, 5", "4, 8, 5, 4", "0, 8, 255, 256", "255, 8, 256, 255", "1, 16, 65535, 65537",
                "3, 8, 1000, 1027", "250, 8, 1030, 1018"})
        @DisplayName("reconstructs a record number as the closest to the expected one (RFC 9147 4.2.2)")
        void reconstruct(int low, int bits, long expected, long number) {
            assertEquals(number, DtlsSrtpOracles.recordNumber(low, bits, expected));
        }
    }

    @ParameterizedTest(name = "expiry {0} in a row: at least {1} ms")
    @CsvSource({"1, 400", "2, 800", "3, 1600", "8, 51200", "9, 60000", "40, 60000"})
    @DisplayName("waits at least the doubling timer before each expiry in a row (RFC 6347 4.2.4.1, RFC 9147 5.8.2)")
    void retransmitFloor(int expiries, long millis) {
        assertEquals(millis * 1_000_000L, DtlsSrtpOracles.retransmitFloor(expiries, 400_000_000L, 60_000_000_000L));
    }
}
