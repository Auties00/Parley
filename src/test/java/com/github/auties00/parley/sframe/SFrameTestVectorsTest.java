package com.github.auties00.parley.sframe;

import com.github.auties00.parley.rtp.session.FrameTransform;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Every test vector of RFC 9605 Appendix C: the 289 header encodings of C.1 (copied from the RFC text into
/// `rfc9605-header-vectors.txt`), the AES-CTR and HMAC AEAD of C.2, and the full encryption and decryption of C.3,
/// with the key schedule's intermediate values, for all five suites.
@DisplayName("RFC 9605 Appendix C test vectors")
class SFrameTestVectorsTest {
    private static final HexFormat HEX = HexFormat.of();

    private static byte[] hex(String value) {
        return HEX.parseHex(value);
    }

    @TestFactory
    @DisplayName("C.1: encodes and decodes every header")
    Stream<DynamicTest> headers() throws IOException {
        var codec = SFrameHeaderCodec.rfc9605();
        var cases = new ArrayList<String[]>();
        try (var reader = new BufferedReader(new InputStreamReader(Objects.requireNonNull(
                SFrameTestVectorsTest.class.getResourceAsStream("rfc9605-header-vectors.txt")),
                StandardCharsets.US_ASCII))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.isBlank() && !line.startsWith("#")) {
                    cases.add(line.trim().split(" "));
                }
            }
        }
        assertEquals(289, cases.size(), "every vector of Appendix C.1");
        return cases.stream().map(fields -> DynamicTest.dynamicTest("kid " + fields[0] + " ctr " + fields[1], () -> {
            var kid = Long.parseUnsignedLong(fields[0], 16);
            var ctr = Long.parseUnsignedLong(fields[1], 16);
            var expected = hex(fields[2]);
            assertEquals(expected.length, codec.encodedLength(kid, ctr));
            var out = new byte[expected.length + 4];
            assertEquals(expected.length, codec.encode(kid, ctr, out, 2));
            assertArrayEquals(expected, Arrays.copyOfRange(out, 2, 2 + expected.length));
            var in = new byte[expected.length + 3];
            System.arraycopy(expected, 0, in, 1, expected.length);
            assertEquals(expected.length, codec.decodedLength(in, 1, expected.length + 2));
            assertEquals(kid, codec.keyId(in, 1));
            assertEquals(ctr, codec.counter(in, 1));
            assertEquals(-1, codec.decodedLength(in, 1, expected.length - 1), "one byte short");
        }));
    }

    /// One vector of Appendix C.2.
    record AeadVector(SFrameCipherSuite.Standard suite, String key, String nonce, String aad, String pt, String ct) {
    }

    static Stream<AeadVector> aeadVectors() {
        var key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
        var nonce = "101112131415161718191a1b";
        var aad = "4945544620534672616d65205747";
        var pt = "64726166742d696574662d736672616d652d656e63";
        return Stream.of(
                new AeadVector(SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_80, key, nonce, aad, pt,
                        "6339af04ada1d064688a442b8dc69d5b6bfa40f4bef0583e8081069cc60705"),
                new AeadVector(SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_64, key, nonce, aad, pt,
                        "6339af04ada1d064688a442b8dc69d5b6bfa40f4be6e93b7da076927bb"),
                new AeadVector(SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_32, key, nonce, aad, pt,
                        "6339af04ada1d064688a442b8dc69d5b6bfa40f4be09480509"));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("aeadVectors")
    @DisplayName("C.2: seals and opens the AES-CTR and HMAC AEAD")
    void aead(AeadVector vector) {
        var cipher = vector.suite().newCipher(SFrameDerivedKey.of(hex(vector.key()), new byte[12]));
        var aad = hex(vector.aad());
        var pt = hex(vector.pt());
        var ct = hex(vector.ct());
        // The associated data sits where the header would, right before the plaintext
        var buffer = new byte[aad.length + ct.length];
        System.arraycopy(aad, 0, buffer, 0, aad.length);
        System.arraycopy(pt, 0, buffer, aad.length, pt.length);
        cipher.seal(hex(vector.nonce()), buffer, 0, aad.length, pt.length, new byte[0], 0, 0);
        assertArrayEquals(ct, Arrays.copyOfRange(buffer, aad.length, buffer.length));
        assertTrue(cipher.open(hex(vector.nonce()), buffer, 0, aad.length, ct.length, new byte[0], 0, 0));
        assertArrayEquals(pt, Arrays.copyOfRange(buffer, aad.length, aad.length + pt.length));

        // The same associated data passed as metadata after an empty header authenticates the same way
        System.arraycopy(ct, 0, buffer, aad.length, ct.length);
        assertTrue(cipher.open(hex(vector.nonce()), buffer, aad.length, 0, ct.length, aad, 0, aad.length));
        assertArrayEquals(pt, Arrays.copyOfRange(buffer, aad.length, aad.length + pt.length));

        System.arraycopy(ct, 0, buffer, aad.length, ct.length);
        buffer[buffer.length - 1] ^= 1;
        assertFalse(cipher.open(hex(vector.nonce()), buffer, 0, aad.length, ct.length, new byte[0], 0, 0));
    }

    /// One vector of Appendix C.3.
    record SFrameVector(SFrameCipherSuite.Standard suite, String secret, String key, String salt, String ct) {
        @Override
        public String toString() {
            return suite.name();
        }
    }

    static List<SFrameVector> sframeVectors() {
        var secret256 = "d926952ca8b7ec4a95941d1ada3a5203ceff8cceee34f574d23909eb314c40c0";
        return List.of(
                new SFrameVector(SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_80, secret256,
                        "3f7d9a7c83ae8e1c8a11ae695ab59314b367e359fadac7b9c46b2bc6f81f46e16b96f0811868d59402b7e870102720b3",
                        "50b29329a04dc0f184ac3168",
                        "9901234567449408b6f490086165b9d6f62b24ae1a59a56486b4ae8ed036b88912e24f11"),
                new SFrameVector(SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_64, secret256,
                        "e2ec5c797540310483b16bf6e7a570d2a27d192fe869c7ccd8584a8d9dab91549fbe553f5113461ec6aa83bf3865553e",
                        "e68ac8dd3d02fbcd368c5577",
                        "99012345673f31438db4d09434e43afa0f8a2f00867a2be085046a9f5cb4f101d607"),
                new SFrameVector(SFrameCipherSuite.Standard.AES_128_CTR_HMAC_SHA256_32, secret256,
                        "2c5703089cbb8c583475e4fc461d97d18809df79b6d550f78eb6d50ffa80d89211d57909934f46f5405e38cd583c69fe",
                        "38c16e4f5159700c00c7f350",
                        "990123456717fc8af28a5a695afcfc6c8df6358a17e26b2fcb3bae32e443"),
                new SFrameVector(SFrameCipherSuite.Standard.AES_128_GCM_SHA256_128, secret256,
                        "d34f547f4ca4f9a7447006fe7fcbf768",
                        "75234edefe07819026751816",
                        "9901234567b7412c2513a1b66dbb48841bbaf17f598751176ad847681a69c6d0b091c07018ce4adb34eb"),
                new SFrameVector(SFrameCipherSuite.Standard.AES_256_GCM_SHA512_128,
                        "0fc3ea6de6aac97a35f194cf9bed94d4b5230f1cb45a785c9fe5dce9c188938ab6ba005bc4c0a19181599e9d1bcf7b74"
                                + "aca48b60bf5e254e546d809313e083a3",
                        "d3e27b0d4a5ae9e55df01a70e6d4d28d969b246e2936f4b7a5d9b494da6b9633",
                        "84991c167b8cd23c93708ec7",
                        "990123456794f509d36e9beacb0e261d99c7d1e972f1fed787d4049f17ca21353c1cc24d56ceabced279"));
    }

    private static final long KID = 0x123;
    private static final long CTR = 0x4567;
    private static final String BASE_KEY = "000102030405060708090a0b0c0d0e0f";
    private static final String METADATA = "4945544620534672616d65205747";
    private static final String PLAINTEXT = "64726166742d696574662d736672616d652d656e63";

    @ParameterizedTest(name = "{0}")
    @MethodSource("sframeVectors")
    @DisplayName("C.3: derives the key schedule's secret, key and salt")
    void keySchedule(SFrameVector vector) {
        var suite = vector.suite();
        assertArrayEquals(hex(vector.secret()), Hkdf.extract(suite.hmacAlgorithm(), suite.hashLength(),
                hex(BASE_KEY)));
        var derived = SFrameKeySchedule.rfc9605().derive(suite, KID, SFrameBaseKey.of(hex(BASE_KEY)));
        assertArrayEquals(hex(vector.key()), derived.key());
        assertArrayEquals(hex(vector.salt()), derived.salt());
        var suffix = "0000000000000123" + "%04x".formatted(suite.id());
        assertArrayEquals(hex("534672616d6520312e3020536563726574206b657920" + suffix),
                Rfc9605KeySchedule.label("SFrame 1.0 Secret key ".getBytes(StandardCharsets.US_ASCII), KID,
                        suite.id()));
        assertArrayEquals(hex("534672616d6520312e30205365637265742073616c7420" + suffix),
                Rfc9605KeySchedule.label("SFrame 1.0 Secret salt ".getBytes(StandardCharsets.US_ASCII), KID,
                        suite.id()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("sframeVectors")
    @DisplayName("C.3: encrypts to the vector's ciphertext and decrypts it back")
    void encryptDecrypt(SFrameVector vector) {
        var sender = SFrameContext.of(vector.suite());
        sender.addEncryptionKey(KID, SFrameBaseKey.of(hex(BASE_KEY)), CTR);
        var pt = hex(PLAINTEXT);
        var expected = hex(vector.ct());
        var buffer = ByteBuffer.allocate(sender.headroom() + pt.length + sender.tailroom());
        buffer.put(sender.headroom(), pt);
        var metadata = ByteBuffer.wrap(hex(METADATA));
        var range = sender.encrypt(KID, buffer, sender.headroom(), pt.length, metadata, 0, metadata.capacity());
        var sealed = new byte[FrameTransform.lengthOf(range)];
        buffer.get(FrameTransform.offsetOf(range), sealed);
        assertArrayEquals(expected, sealed);

        var receiver = SFrameContext.of(vector.suite());
        receiver.addDecryptionKey(KID, SFrameBaseKey.of(hex(BASE_KEY)));
        var incoming = ByteBuffer.wrap(expected.clone());
        var opened = receiver.decrypt(incoming, 0, expected.length, metadata, 0, metadata.capacity());
        assertEquals(5, FrameTransform.offsetOf(opened), "the plaintext starts after the 5-byte header");
        var plain = new byte[FrameTransform.lengthOf(opened)];
        incoming.get(FrameTransform.offsetOf(opened), plain);
        assertArrayEquals(pt, plain);

        var noMetadata = ByteBuffer.wrap(expected.clone());
        assertEquals(FrameTransform.DROP, receiver.decrypt(noMetadata, 0, expected.length),
                "the metadata is authenticated");
    }
}
