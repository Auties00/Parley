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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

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
