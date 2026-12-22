package com.github.auties00.parley.sframe;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;

/// The `sframe_key` and `sframe_salt` a [key schedule][SFrameKeySchedule] derives for one key identifier: the AEAD key
/// a [cipher][SFrameCipher] encrypts with, and the salt the counter is XORed into to form each nonce (RFC 9605
/// sections 4.4.2 and 4.4.3).
///
/// The material is secret: the class copies it in and out, compares it in constant time and leaves it out of
/// [#hashCode()] and [#toString()]. A context copies what it needs from an instance, so the instance stays its
/// creator's, who calls [#wipe()] once it is done with it.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.4.2 RFC 9605 section 4.4.2: Key Derivation
public final class SFrameDerivedKey {
    /// The AEAD key, `AEAD.Nk` bytes of the suite.
    private final byte[] key;

    /// The salt, `AEAD.Nn` bytes of the suite.
    private final byte[] salt;

    /// Creates a derived key over copies of `key` and `salt`.
    private SFrameDerivedKey(byte[] key, byte[] salt) {
        this.key = key.clone();
        this.salt = salt.clone();
    }

    /// {@return a derived key holding copies of `key` and `salt`}
    ///
    /// @param key  the AEAD key, at least one byte
    /// @param salt the nonce salt, at least one byte
    /// @throws IllegalArgumentException if either is empty
    public static SFrameDerivedKey of(byte[] key, byte[] salt) {
        Objects.requireNonNull(key, "key cannot be null");
        Objects.requireNonNull(salt, "salt cannot be null");
        if (key.length == 0 || salt.length == 0) {
            throw new IllegalArgumentException("the key and the salt need at least one byte each");
        }
        return new SFrameDerivedKey(key, salt);
    }

    /// {@return a copy of the AEAD key}
    public byte[] key() {
        return key.clone();
    }

    /// {@return a copy of the nonce salt}
    public byte[] salt() {
        return salt.clone();
    }

    /// {@return the AEAD key without a copy, for the ciphers of this package}
    byte[] keyBytes() {
        return key;
    }

    /// {@return the salt without a copy, for the context that forms the nonces}
    byte[] saltBytes() {
        return salt;
    }

    /// {@return the length of the AEAD key in bytes}
    public int keyLength() {
        return key.length;
    }

    /// {@return the length of the salt in bytes}
    public int saltLength() {
        return salt.length;
    }

    /// Overwrites the key and salt this instance holds with zeros; a second call has no effect.
    public void wipe() {
        Arrays.fill(key, (byte) 0);
        Arrays.fill(salt, (byte) 0);
    }

    /// {@return whether another object holds the same key and salt}; compared in constant time
    ///
    /// @param other the object to compare with
    @Override
    public boolean equals(Object other) {
        if (!(other instanceof SFrameDerivedKey that)) {
            return false;
        }
        var sameKey = MessageDigest.isEqual(key, that.key);
        var sameSalt = MessageDigest.isEqual(salt, that.salt);
        return sameKey & sameSalt;
    }

    /// {@return a hash of the lengths alone, so nothing of the material leaks through it}
    @Override
    public int hashCode() {
        return 31 * key.length + salt.length;
    }

    /// {@return the lengths, without the material}
    @Override
    public String toString() {
        return "SFrameDerivedKey[keyLength=" + key.length + ", saltLength=" + salt.length + "]";
    }
}
