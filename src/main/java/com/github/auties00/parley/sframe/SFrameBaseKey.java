package com.github.auties00.parley.sframe;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;

/// The secret `base_key` of one SFrame key identifier, from which the [key schedule][SFrameKeySchedule] derives the
/// key and salt that encrypt or decrypt under it (RFC 9605 section 4.4.1).
///
/// The base key comes from the application's key management: a key sent over an end-to-end secure channel (the sender
/// keys of RFC 9605 section 5.1), an MLS exporter (section 5.2), or any other agreement. The class copies the material
/// in and out, compares it in constant time, and leaves it out of [#hashCode()] and [#toString()]. A context that
/// derives keys from it copies what it needs, so the instance stays the caller's, who calls [#wipe()] once nothing
/// will derive from it again.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html RFC 9605: Secure Frame (SFrame): Lightweight Authenticated Encryption for Real-Time Media
public final class SFrameBaseKey {
    /// The label of the sender-key ratchet, RFC 9605 section 5.1.
    private static final byte[] RATCHET_LABEL = "SFrame 1.0 Ratchet".getBytes(StandardCharsets.US_ASCII);

    /// The key material; zeros once wiped.
    private final byte[] material;

    /// Creates a base key over a copy of `material`.
    private SFrameBaseKey(byte[] material) {
        this.material = material.clone();
    }

    /// {@return a base key holding a copy of `material`}
    ///
    /// @param material the key material, at least one byte
    /// @throws IllegalArgumentException if `material` is empty
    public static SFrameBaseKey of(byte[] material) {
        Objects.requireNonNull(material, "material cannot be null");
        if (material.length == 0) {
            throw new IllegalArgumentException("a base key needs at least one byte");
        }
        return new SFrameBaseKey(material);
    }

    /// {@return a copy of the key material}
    public byte[] material() {
        return material.clone();
    }

    /// {@return the key material without a copy, for the key schedules of this package}
    byte[] materialBytes() {
        return material;
    }

    /// {@return the length of the key material in bytes}
    public int length() {
        return material.length;
    }

    /// {@return the next base key of the sender-key ratchet, `HKDF-Expand(HKDF-Extract("", base_key), "SFrame 1.0
    /// Ratchet", Nh)` under the hash of `suite`}
    ///
    /// A sender that ratchets its key forward signals it with a key identifier whose ratchet step was incremented
    /// (RFC 9605 section 5.1); a receiver that sees one derives the new key with this method. A ratchet gives forward
    /// secrecy against receivers added later, not against receivers removed, which need a fresh key. This instance is
    /// left unchanged, and the caller wipes it when the old key is no longer needed.
    ///
    /// @param suite the cipher suite whose hash the ratchet runs on
    /// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-5.1 RFC 9605 section 5.1: Sender Keys
    /// @spec https://www.rfc-editor.org/rfc/rfc5869.html RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
    public SFrameBaseKey ratchet(SFrameCipherSuite suite) {
        Objects.requireNonNull(suite, "suite cannot be null");
        var secret = Hkdf.extract(suite.hmacAlgorithm(), suite.hashLength(), material);
        try {
            var next = Hkdf.expand(suite.hmacAlgorithm(), secret, RATCHET_LABEL, suite.hashLength());
            try {
                return new SFrameBaseKey(next);
            } finally {
                Arrays.fill(next, (byte) 0);
            }
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }

    /// Overwrites the key material this instance holds with zeros; [#material()] returns zeros afterwards, and a
    /// second call has no effect. Copies taken earlier are their holders' to wipe.
    public void wipe() {
        Arrays.fill(material, (byte) 0);
    }

    /// {@return whether another object is a base key with the same material}; compared in constant time
    ///
    /// @param other the object to compare with
    @Override
    public boolean equals(Object other) {
        return other instanceof SFrameBaseKey that && MessageDigest.isEqual(material, that.material);
    }

    /// {@return a hash of the length of the material alone, so a hash that reaches a log or a map's layout reveals
    /// nothing of the key}
    @Override
    public int hashCode() {
        return material.length;
    }

    /// {@return the length of the key, without the key material}
    @Override
    public String toString() {
        return "SFrameBaseKey[length=" + material.length + "]";
    }
}
