package com.github.auties00.parley.sframe;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;

/// The key schedule of RFC 9605 section 4.4.2.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.4.2 RFC 9605 section 4.4.2: Key Derivation
final class Rfc9605KeySchedule implements SFrameKeySchedule {
    /// The single instance.
    static final Rfc9605KeySchedule INSTANCE = new Rfc9605KeySchedule();

    /// The label prefix of the key, with its trailing space.
    private static final byte[] KEY_LABEL = "SFrame 1.0 Secret key ".getBytes(StandardCharsets.US_ASCII);

    /// The label prefix of the salt, with its trailing space.
    private static final byte[] SALT_LABEL = "SFrame 1.0 Secret salt ".getBytes(StandardCharsets.US_ASCII);

    private Rfc9605KeySchedule() {
    }

    @Override
    public SFrameDerivedKey derive(SFrameCipherSuite suite, long keyId, SFrameBaseKey baseKey) {
        Objects.requireNonNull(suite, "suite cannot be null");
        Objects.requireNonNull(baseKey, "baseKey cannot be null");
        var algorithm = suite.hmacAlgorithm();
        var secret = Hkdf.extract(algorithm, suite.hashLength(), baseKey.materialBytes());
        byte[] key = null;
        byte[] salt = null;
        try {
            key = Hkdf.expand(algorithm, secret, label(KEY_LABEL, keyId, suite.id()), suite.keyLength());
            salt = Hkdf.expand(algorithm, secret, label(SALT_LABEL, keyId, suite.id()), suite.nonceLength());
            return SFrameDerivedKey.of(key, salt);
        } finally {
            Arrays.fill(secret, (byte) 0);
            if (key != null) {
                Arrays.fill(key, (byte) 0);
            }
            if (salt != null) {
                Arrays.fill(salt, (byte) 0);
            }
        }
    }

    /// {@return `prefix + KID + cipher_suite`, the key identifier as 8 and the suite as 2 big-endian bytes}
    static byte[] label(byte[] prefix, long keyId, int suite) {
        var label = Arrays.copyOf(prefix, prefix.length + 10);
        for (var index = 0; index < 8; index++) {
            label[prefix.length + index] = (byte) (keyId >>> 56 - 8 * index);
        }
        label[prefix.length + 8] = (byte) (suite >>> 8);
        label[prefix.length + 9] = (byte) suite;
        return label;
    }

    @Override
    public String toString() {
        return "SFrameKeySchedule.rfc9605()";
    }
}
