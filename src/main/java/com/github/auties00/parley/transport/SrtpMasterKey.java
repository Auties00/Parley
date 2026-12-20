package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;

/// One SRTP master key and salt with the suite they belong to, the input of an [SrtpKeying].
///
/// The master key and salt come from wherever the application negotiated them: a key management protocol, a key
/// server, a key derivation of its own, or a test fixture. [SrtpTransport#keyed(com.github.auties00.parley.net.DatagramTransport,SrtpKeying,SrtpOptions)]
/// derives the session keys from them (RFC 3711 section 4.3) and never needs them again.
///
/// The key material is secret: the record copies it in and out, compares it by content in constant time, and
/// [#hashCode()] and [#toString()] leave it out. A transport keyed with a master key copies the material into its own
/// contexts, so the instance stays the caller's, who calls [#wipe()] once nothing will key a transport with it again.
///
/// A master key identifier (MKI) is not supported: the transports of this library protect without one, as
/// [com.github.auties00.parley.sdp.SdesCrypto] describes.
///
/// @param suite             the crypto suite the key and salt are for
/// @param key               the master key, exactly [SrtpCryptoSuite#masterKeyLength()] bytes
/// @param salt              the master salt, exactly [SrtpCryptoSuite#masterSaltLength()] bytes
/// @param keyDerivationRate the key derivation rate in packets: `0` to derive the session keys once, as DTLS-SRTP and
///                          almost every SDES session do, or a power of two from `2` to `2^24`, which re-derives them
///                          every that many packets (RFC 3711 section 4.3.1, the `KDR` of RFC 4568 section 6.3.1)
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
public record SrtpMasterKey(SrtpCryptoSuite suite, byte[] key, byte[] salt, long keyDerivationRate) {
    /// The largest key derivation rate, `2^24` packets, the largest `KDR` RFC 4568 section 6.3.1 lets SDES name.
    public static final long MAX_KEY_DERIVATION_RATE = 1L << 24;

    /// Creates a master key, copying the key material.
    ///
    /// @param suite             the crypto suite
    /// @param key               the master key
    /// @param salt              the master salt
    /// @param keyDerivationRate the key derivation rate, `0` or a power of two from `2` to [#MAX_KEY_DERIVATION_RATE]
    /// @throws IllegalArgumentException if the key or the salt does not have the length the suite fixes, or the key
    ///                                  derivation rate is neither `0` nor such a power of two
    public SrtpMasterKey {
        Objects.requireNonNull(suite, "suite cannot be null");
        Objects.requireNonNull(key, "key cannot be null");
        Objects.requireNonNull(salt, "salt cannot be null");
        if (key.length != suite.masterKeyLength() || salt.length != suite.masterSaltLength()) {
            throw new IllegalArgumentException(suite + " needs a " + suite.masterKeyLength() + "-byte key and a "
                    + suite.masterSaltLength() + "-byte salt");
        }
        if (keyDerivationRate != 0 && (keyDerivationRate < 2 || keyDerivationRate > MAX_KEY_DERIVATION_RATE
                || Long.bitCount(keyDerivationRate) != 1)) {
            throw new IllegalArgumentException("the key derivation rate must be 0 or a power of two from 2 to "
                    + MAX_KEY_DERIVATION_RATE + ": " + keyDerivationRate);
        }
        key = key.clone();
        salt = salt.clone();
    }

    /// {@return a master key whose session keys are derived once}
    ///
    /// @param suite the crypto suite
    /// @param key   the master key, copied
    /// @param salt  the master salt, copied
    /// @throws IllegalArgumentException if the key or the salt does not have the length the suite fixes
    public static SrtpMasterKey of(SrtpCryptoSuite suite, byte[] key, byte[] salt) {
        return new SrtpMasterKey(suite, key, salt, 0);
    }

    /// {@return a copy of the master key}
    @Override
    public byte[] key() {
        return key.clone();
    }

    /// {@return a copy of the master salt}
    @Override
    public byte[] salt() {
        return salt.clone();
    }

    /// {@return the master key without a copy, for the transport that derives its session keys from it}
    byte[] keyBytes() {
        return key;
    }

    /// {@return the master salt without a copy, for the transport that derives its session keys from it}
    byte[] saltBytes() {
        return salt;
    }

    /// {@return whether this key and `other` have the same master key and the same master salt}; compared in constant
    /// time
    ///
    /// Only both equalities together derive the same session keys: the KDF of RFC 3711 section 4.3 keys its PRF with
    /// the master key over an input mixed with the master salt, so keys that differ in either part derive independent
    /// session keys and keystreams.
    ///
    /// @param other the other key
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html#section-4.3 RFC 3711 section 4.3: Key Derivation
    boolean sameMaterialAs(SrtpMasterKey other) {
        var sameKey = MessageDigest.isEqual(key, other.key);
        var sameSalt = MessageDigest.isEqual(salt, other.salt);
        return sameKey & sameSalt;
    }

    /// Overwrites the key material this instance holds with zeros, for an owner done with the key; the accessors
    /// return zeros afterwards, and a second call has no effect. Copies taken earlier through the accessors are their
    /// holders' to wipe.
    public void wipe() {
        Arrays.fill(key, (byte) 0);
        Arrays.fill(salt, (byte) 0);
    }

    /// {@return whether another object holds the same suite, key material and key derivation rate}
    ///
    /// @param other the object to compare with
    @Override
    public boolean equals(Object other) {
        return other instanceof SrtpMasterKey that && suite == that.suite
                && keyDerivationRate == that.keyDerivationRate
                && MessageDigest.isEqual(key, that.key) && MessageDigest.isEqual(salt, that.salt);
    }

    /// {@return a hash of the suite and the key derivation rate alone}
    ///
    /// The key material stays out of it, so a hash that reaches a log or a map's layout reveals nothing of the key.
    @Override
    public int hashCode() {
        return 31 * suite.hashCode() + Long.hashCode(keyDerivationRate);
    }

    /// {@return the suite and the key derivation rate, without the key material}
    @Override
    public String toString() {
        return "SrtpMasterKey[suite=" + suite + ", keyDerivationRate=" + keyDerivationRate + "]";
    }
}
