package com.github.auties00.parley.sframe;

import javax.crypto.SecretKey;
import java.io.Serial;
import java.util.Arrays;

/// A raw secret key that can be wiped, which [javax.crypto.spec.SecretKeySpec] cannot: its copy of the key stays in
/// memory for as long as the spec is reachable. Once [#destroy()] has run, [#getEncoded()] throws, so a cipher or MAC
/// is never initialized with the wiped, all-zero key.
final class WipeableKey implements SecretKey {
    @Serial
    private static final long serialVersionUID = 1L;

    /// The algorithm the key is for, such as `AES` or `HmacSHA256`.
    private final String algorithm;

    /// The key; zeros once destroyed.
    private final byte[] key;

    /// Whether [#destroy()] ran.
    private volatile boolean destroyed;

    /// Creates a key over a copy of `key`.
    ///
    /// @param algorithm the algorithm the key is for
    /// @param key       the raw key, copied
    WipeableKey(String algorithm, byte[] key) {
        this.algorithm = algorithm;
        this.key = key.clone();
    }

    /// Creates a key over a copy of `length` bytes of `key` from `offset`.
    WipeableKey(String algorithm, byte[] key, int offset, int length) {
        this.algorithm = algorithm;
        this.key = Arrays.copyOfRange(key, offset, offset + length);
    }

    @Override
    public String getAlgorithm() {
        return algorithm;
    }

    @Override
    public String getFormat() {
        return "RAW";
    }

    /// {@return a copy of the key}
    ///
    /// @throws IllegalStateException if the key was destroyed
    @Override
    public byte[] getEncoded() {
        if (destroyed) {
            throw new IllegalStateException("the key was destroyed");
        }
        return key.clone();
    }

    /// {@return the length of the key in bytes}
    int length() {
        return key.length;
    }

    /// Overwrites the key with zeros.
    @Override
    public void destroy() {
        destroyed = true;
        Arrays.fill(key, (byte) 0);
    }

    @Override
    public boolean isDestroyed() {
        return destroyed;
    }
}
