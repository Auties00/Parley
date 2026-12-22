package com.github.auties00.parley.sframe;

import java.util.Objects;
import java.util.Optional;

/// An SFrame cipher suite: the hash the key schedule runs on and the AEAD that encrypts each frame, with the sizes
/// RFC 9605 section 4.4 names (`Nh`, `Nk`, `Nn`, `Nt`).
///
/// [Standard] holds the five suites of RFC 9605 section 4.5. [CustomSFrameCipherSuite] is for a suite the IANA
/// registry adds later, or one in its private-use range (`0xF000` to `0xFFFF`).
///
/// # Short tags
///
/// The AES-CTR suites with 64-bit and 32-bit tags trade forgery resistance for bandwidth: an attacker that can reach
/// the receiver guesses a 32-bit tag once in about 2^32 attempts, so at a million packets a second it forges about one
/// frame an hour (RFC 9605 section 7.5). Use them only under hop-by-hop protection (SRTP or a DTLS or QUIC
/// connection), which keeps attackers off the path, and with the replay window on, which makes each forgery single-use:
/// [SFrameContext.Builder#build()] refuses to turn it off under them unless
/// [SFrameContext.Builder#disableReplayProtectionWithShortTag()] chose so explicitly.
/// The 128-bit GCM suites and the 80-bit CTR suite have no such caveat.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.5 RFC 9605 section 4.5: Cipher Suites
public sealed interface SFrameCipherSuite permits SFrameCipherSuite.Standard, CustomSFrameCipherSuite {
    /// {@return the cipher suite identifier of the IANA registry, from `0x0001` to `0xFFFF`, which the key schedule
    /// mixes into the labels it derives keys with}
    int id();

    /// {@return the name of the suite}
    String name();

    /// {@return the length in bytes of an AEAD key, `AEAD.Nk`}
    int keyLength();

    /// {@return the length in bytes of a nonce, `AEAD.Nn`, at least 8 so the whole 64-bit counter enters the nonce}
    int nonceLength();

    /// {@return the bytes the AEAD adds to a plaintext, its tag, `AEAD.Nt`}
    int tagLength();

    /// {@return the name of the HMAC algorithm of the suite's hash, which runs HKDF, such as `HmacSHA256`}
    String hmacAlgorithm();

    /// {@return the output length of the suite's hash in bytes, `Hash.Nh`}
    int hashLength();

    /// {@return a new AEAD keyed with the key of `key`, which copies what it needs}
    ///
    /// @param key the derived key; its salt is not the cipher's, the context forms nonces from it
    /// @throws IllegalArgumentException if the key has the wrong length for the suite
    SFrameCipher newCipher(SFrameDerivedKey key);

    /// {@return the standard suite with the identifier `id`, or empty if RFC 9605 defines none}
    ///
    /// @param id the identifier
    static Optional<Standard> ofId(int id) {
        for (var suite : Standard.values()) {
            if (suite.id() == id) {
                return Optional.of(suite);
            }
        }
        return Optional.empty();
    }

    /// The cipher suites of RFC 9605 section 4.5.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.5 RFC 9605 section 4.5: Cipher Suites
    enum Standard implements SFrameCipherSuite {
        /// AES-128 in counter mode with HMAC-SHA256 truncated to 80 bits, identifier `0x0001`.
        AES_128_CTR_HMAC_SHA256_80(0x0001, 48, 10, "HmacSHA256", 32),
        /// AES-128 in counter mode with HMAC-SHA256 truncated to 64 bits, identifier `0x0002`; a short tag (see
        /// [SFrameCipherSuite]).
        AES_128_CTR_HMAC_SHA256_64(0x0002, 48, 8, "HmacSHA256", 32),
        /// AES-128 in counter mode with HMAC-SHA256 truncated to 32 bits, identifier `0x0003`; a short tag (see
        /// [SFrameCipherSuite]).
        AES_128_CTR_HMAC_SHA256_32(0x0003, 48, 4, "HmacSHA256", 32),
        /// AES-128 in Galois/Counter mode with a 128-bit tag and HKDF-SHA256, identifier `0x0004`.
        AES_128_GCM_SHA256_128(0x0004, 16, 16, "HmacSHA256", 32),
        /// AES-256 in Galois/Counter mode with a 128-bit tag and HKDF-SHA512, identifier `0x0005`.
        AES_256_GCM_SHA512_128(0x0005, 32, 16, "HmacSHA512", 64);

        /// The nonce length of every standard suite.
        private static final int NONCE_LENGTH = 12;

        /// The AES key length of the counter-mode suites, `Nka`; the rest of their key is the HMAC key.
        static final int CTR_AES_KEY_LENGTH = 16;

        /// The registry identifier.
        private final int id;

        /// `Nk`.
        private final int keyLength;

        /// `Nt`.
        private final int tagLength;

        /// The HMAC of the suite's hash.
        private final String hmacAlgorithm;

        /// `Nh`.
        private final int hashLength;

        Standard(int id, int keyLength, int tagLength, String hmacAlgorithm, int hashLength) {
            this.id = id;
            this.keyLength = keyLength;
            this.tagLength = tagLength;
            this.hmacAlgorithm = hmacAlgorithm;
            this.hashLength = hashLength;
        }

        @Override
        public int id() {
            return id;
        }

        @Override
        public int keyLength() {
            return keyLength;
        }

        @Override
        public int nonceLength() {
            return NONCE_LENGTH;
        }

        @Override
        public int tagLength() {
            return tagLength;
        }

        @Override
        public String hmacAlgorithm() {
            return hmacAlgorithm;
        }

        @Override
        public int hashLength() {
            return hashLength;
        }

        /// {@return whether the suite is one of the AES-CTR and HMAC suites of RFC 9605 section 4.5.1}
        public boolean isCounterMode() {
            return this != AES_128_GCM_SHA256_128 && this != AES_256_GCM_SHA512_128;
        }

        @Override
        public SFrameCipher newCipher(SFrameDerivedKey key) {
            Objects.requireNonNull(key, "key cannot be null");
            if (key.keyLength() != keyLength) {
                throw new IllegalArgumentException(name() + " needs a " + keyLength + "-byte key, not "
                        + key.keyLength());
            }
            return isCounterMode()
                    ? new AesCtrHmacSFrameCipher(key.keyBytes(), CTR_AES_KEY_LENGTH, "SHA-256", tagLength)
                    : new AesGcmSFrameCipher(key.keyBytes());
        }
    }
}
