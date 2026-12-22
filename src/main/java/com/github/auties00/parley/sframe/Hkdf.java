package com.github.auties00.parley.sframe;

import javax.crypto.Mac;
import java.security.GeneralSecurityException;
import java.util.Arrays;

/// HKDF over the platform's HMAC, for the key schedule and the sender-key ratchet. Every call creates its own MAC and
/// wipes it, and the key objects it made, before returning, so no key derived here stays in the MAC's state.
///
/// @spec https://www.rfc-editor.org/rfc/rfc5869.html RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)
final class Hkdf {
    /// Not instantiable.
    private Hkdf() {
    }

    /// {@return `HKDF-Extract("", ikm)`: the pseudorandom key, `hashLength` bytes}
    ///
    /// The empty salt is `hashLength` zero bytes, which RFC 5869 section 2.2 makes the default and HMAC pads to the same
    /// block as an empty key.
    ///
    /// @param algorithm  the HMAC algorithm, such as `HmacSHA256`
    /// @param hashLength the output length of its hash
    /// @param ikm        the input keying material
    static byte[] extract(String algorithm, int hashLength, byte[] ikm) {
        var salt = new WipeableKey(algorithm, new byte[hashLength]);
        var mac = mac(algorithm);
        try {
            mac.init(salt);
            return mac.doFinal(ikm);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException(algorithm + " cannot key HKDF", exception);
        } finally {
            clear(mac, algorithm, hashLength);
            salt.destroy();
        }
    }

    /// {@return `HKDF-Expand(prk, info, length)`}
    ///
    /// @param algorithm the HMAC algorithm
    /// @param prk       the pseudorandom key
    /// @param info      the context information
    /// @param length    the output length, at most 255 times the hash length
    static byte[] expand(String algorithm, byte[] prk, byte[] info, int length) {
        var key = new WipeableKey(algorithm, prk);
        var mac = mac(algorithm);
        try {
            mac.init(key);
            var hashLength = mac.getMacLength();
            if (length < 0 || length > 255 * hashLength) {
                throw new IllegalArgumentException("HKDF cannot expand to " + length + " bytes with " + algorithm);
            }
            var out = new byte[length];
            var block = new byte[0];
            var written = 0;
            for (var counter = 1; written < length; counter++) {
                mac.update(block);
                mac.update(info);
                mac.update((byte) counter);
                Arrays.fill(block, (byte) 0);
                block = mac.doFinal();
                var take = Math.min(block.length, length - written);
                System.arraycopy(block, 0, out, written, take);
                written += take;
            }
            Arrays.fill(block, (byte) 0);
            return out;
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException(algorithm + " cannot key HKDF", exception);
        } finally {
            clear(mac, algorithm, prk.length);
            key.destroy();
        }
    }

    /// {@return a new MAC of `algorithm`}
    ///
    /// @throws IllegalStateException if the platform has no such MAC
    static Mac mac(String algorithm) {
        try {
            return Mac.getInstance(algorithm);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException(algorithm + " is not available", exception);
        }
    }

    /// Re-keys `mac` with zeros, so the padded key blocks it derived from the last key are overwritten.
    private static void clear(Mac mac, String algorithm, int length) {
        var zero = new WipeableKey(algorithm, new byte[Math.max(1, length)]);
        try {
            mac.init(zero);
        } catch (GeneralSecurityException ignored) {
            // the MAC is dropped either way
        } finally {
            zero.destroy();
        }
    }
}
