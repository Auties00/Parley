package com.github.auties00.parley.sframe;

import com.github.auties00.parley.kernel.ByteKernels;

import javax.crypto.Cipher;
import java.security.DigestException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;

/// The AES-CTR and HMAC AEAD of RFC 9605 section 4.5.1: encrypt-then-MAC, with the AES key the first `Nka` bytes of the
/// SFrame key and the HMAC key the rest, the counter blocks the 12-byte nonce followed by a 32-bit block counter from
/// zero, and the tag the first `Nt` bytes of
/// `HMAC(auth_key, len(aad) || len(ct) || Nt || nonce || aad || ct)`, each length a 64-bit big-endian integer.
///
/// @implNote This implementation allocates nothing per frame. The keystream comes from an `AES/ECB/NoPadding` cipher
/// keyed once, encrypting a chunk of counter blocks at a time, rather than from `AES/CTR/NoPadding`, which the
/// platform re-initializes, and allocates, for every nonce. The HMAC runs over a [MessageDigest] with the padded key
/// blocks kept here rather than through [javax.crypto.Mac], whose final step returns a new array: both cost the same
/// two extra compressions per frame.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.5.1 RFC 9605 section 4.5.1: AES-CTR with SHA2
/// @spec https://www.rfc-editor.org/rfc/rfc2104.html RFC 2104: HMAC: Keyed-Hashing for Message Authentication
final class AesCtrHmacSFrameCipher implements SFrameCipher {
    /// The bytes of one AES block.
    private static final int BLOCK = 16;

    /// The counter blocks encrypted per call of the block cipher.
    private static final int CHUNK_BLOCKS = 64;

    /// The length of the nonce, the first part of every counter block.
    private static final int NONCE_LENGTH = 12;

    /// The bytes of the HMAC prefix: three 64-bit lengths and the nonce.
    private static final int PREFIX_LENGTH = 24 + NONCE_LENGTH;

    /// The block size of the hash, in bytes, the length of the padded HMAC keys.
    private static final int HASH_BLOCK = 64;

    /// The block cipher, keyed once with the AES key.
    private final Cipher blocks;

    /// The AES key, wiped by [#wipe()].
    private final WipeableKey aesKey;

    /// The hash under the HMAC.
    private final MessageDigest digest;

    /// The HMAC key XORed with `0x36`, padded to a hash block.
    private final byte[] innerPad = new byte[HASH_BLOCK];

    /// The HMAC key XORed with `0x5C`, padded to a hash block.
    private final byte[] outerPad = new byte[HASH_BLOCK];

    /// The counter blocks of one chunk; the nonce part is rewritten per frame, the block counter per chunk.
    private final byte[] counters = new byte[CHUNK_BLOCKS * BLOCK];

    /// The keystream of one chunk.
    private final byte[] keystream = new byte[CHUNK_BLOCKS * BLOCK];

    /// The HMAC prefix of one frame.
    private final byte[] prefix = new byte[PREFIX_LENGTH];

    /// The full HMAC of one frame, the tag before truncation.
    private final byte[] mac;

    /// `Nt`.
    private final int tagLength;

    /// Whether [#wipe()] ran.
    private boolean wiped;

    /// Keys the AEAD.
    ///
    /// @param key             the SFrame key: `aesKeyLength` bytes of AES key, then the HMAC key
    /// @param aesKeyLength    `Nka`
    /// @param digestAlgorithm the hash of the HMAC
    /// @param tagLength       `Nt`, at most the hash's output length
    AesCtrHmacSFrameCipher(byte[] key, int aesKeyLength, String digestAlgorithm, int tagLength) {
        try {
            this.blocks = Cipher.getInstance("AES/ECB/NoPadding");
            this.digest = MessageDigest.getInstance(digestAlgorithm);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("AES/ECB or " + digestAlgorithm + " is not available", exception);
        }
        this.mac = new byte[digest.getDigestLength()];
        if (tagLength < 1 || tagLength > mac.length) {
            throw new IllegalArgumentException("a tag of " + tagLength + " bytes does not fit " + digestAlgorithm);
        }
        this.tagLength = tagLength;
        this.aesKey = new WipeableKey("AES", key, 0, aesKeyLength);
        try {
            blocks.init(Cipher.ENCRYPT_MODE, aesKey);
        } catch (GeneralSecurityException exception) {
            aesKey.destroy();
            throw new IllegalArgumentException("not an AES key of " + aesKeyLength + " bytes", exception);
        }
        var authKey = Arrays.copyOfRange(key, aesKeyLength, key.length);
        if (authKey.length > HASH_BLOCK) {
            var hashed = digest.digest(authKey);
            Arrays.fill(authKey, (byte) 0);
            authKey = hashed;
        }
        for (var index = 0; index < HASH_BLOCK; index++) {
            var keyByte = index < authKey.length ? authKey[index] : 0;
            innerPad[index] = (byte) (keyByte ^ 0x36);
            outerPad[index] = (byte) (keyByte ^ 0x5C);
        }
        Arrays.fill(authKey, (byte) 0);
    }

    @Override
    public int tagLength() {
        return tagLength;
    }

    @Override
    public void seal(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int plaintextLength,
                     byte[] metadata, int metadataOffset, int metadataLength) {
        checkUsable();
        var start = headerOffset + headerLength;
        crypt(nonce, buffer, start, plaintextLength);
        authenticate(nonce, buffer, headerOffset, headerLength, plaintextLength, metadata, metadataOffset,
                metadataLength);
        System.arraycopy(mac, 0, buffer, start + plaintextLength, tagLength);
    }

    @Override
    public boolean open(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int ciphertextLength,
                        byte[] metadata, int metadataOffset, int metadataLength) {
        checkUsable();
        var length = ciphertextLength - tagLength;
        if (length < 0) {
            return false;
        }
        var start = headerOffset + headerLength;
        authenticate(nonce, buffer, headerOffset, headerLength, length, metadata, metadataOffset, metadataLength);
        var difference = 0;
        for (var index = 0; index < tagLength; index++) {
            difference |= mac[index] ^ buffer[start + length + index];
        }
        if (difference != 0) {
            return false;
        }
        crypt(nonce, buffer, start, length);
        return true;
    }

    /// XORs the keystream of `nonce` into `length` bytes of `buffer` from `offset`.
    private void crypt(byte[] nonce, byte[] buffer, int offset, int length) {
        var chunkBlocks = Math.min(CHUNK_BLOCKS, (length + BLOCK - 1) / BLOCK);
        for (var block = 0; block < chunkBlocks; block++) {
            System.arraycopy(nonce, 0, counters, block * BLOCK, NONCE_LENGTH);
        }
        var counter = 0;
        var done = 0;
        while (done < length) {
            var bytes = Math.min(length - done, CHUNK_BLOCKS * BLOCK);
            var count = (bytes + BLOCK - 1) / BLOCK;
            for (var block = 0; block < count; block++) {
                var at = block * BLOCK + NONCE_LENGTH;
                var value = counter + block;
                counters[at] = (byte) (value >>> 24);
                counters[at + 1] = (byte) (value >>> 16);
                counters[at + 2] = (byte) (value >>> 8);
                counters[at + 3] = (byte) value;
            }
            try {
                blocks.update(counters, 0, count * BLOCK, keystream, 0);
            } catch (GeneralSecurityException exception) {
                throw new IllegalStateException("AES keystream failed", exception);
            }
            ByteKernels.xor(buffer, offset + done, keystream, 0, bytes);
            counter += count;
            done += bytes;
        }
    }

    /// Computes the HMAC of RFC 9605 section 4.5.1 into [#mac].
    private void authenticate(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int ciphertextLength,
                              byte[] metadata, int metadataOffset, int metadataLength) {
        putLong(prefix, 0, (long) headerLength + metadataLength);
        putLong(prefix, 8, ciphertextLength);
        putLong(prefix, 16, tagLength);
        System.arraycopy(nonce, 0, prefix, 24, NONCE_LENGTH);
        try {
            digest.update(innerPad, 0, HASH_BLOCK);
            digest.update(prefix, 0, PREFIX_LENGTH);
            digest.update(buffer, headerOffset, headerLength);
            if (metadataLength > 0) {
                digest.update(metadata, metadataOffset, metadataLength);
            }
            digest.update(buffer, headerOffset + headerLength, ciphertextLength);
            digest.digest(mac, 0, mac.length);
            digest.update(outerPad, 0, HASH_BLOCK);
            digest.update(mac, 0, mac.length);
            digest.digest(mac, 0, mac.length);
        } catch (DigestException exception) {
            throw new IllegalStateException("HMAC failed", exception);
        }
    }

    /// Writes `value` big-endian into eight bytes of `target` from `offset`.
    private static void putLong(byte[] target, int offset, long value) {
        for (var index = 7; index >= 0; index--) {
            target[offset + index] = (byte) value;
            value >>>= 8;
        }
    }

    /// Throws if the key was wiped.
    private void checkUsable() {
        if (wiped) {
            throw new IllegalStateException("the cipher was wiped");
        }
    }

    @Override
    public void wipe() {
        if (wiped) {
            return;
        }
        wiped = true;
        var zero = new WipeableKey("AES", new byte[aesKey.length()]);
        try {
            blocks.init(Cipher.ENCRYPT_MODE, zero);
        } catch (GeneralSecurityException ignored) {
            // the key is wiped below either way
        } finally {
            zero.destroy();
        }
        aesKey.destroy();
        digest.reset();
        Arrays.fill(innerPad, (byte) 0);
        Arrays.fill(outerPad, (byte) 0);
        Arrays.fill(keystream, (byte) 0);
        Arrays.fill(mac, (byte) 0);
        Arrays.fill(prefix, (byte) 0);
    }
}
