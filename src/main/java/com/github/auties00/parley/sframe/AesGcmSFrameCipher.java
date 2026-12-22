package com.github.auties00.parley.sframe;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import java.security.GeneralSecurityException;

/// AES in Galois/Counter mode with a 128-bit tag, the AEAD of the GCM suites of RFC 9605 section 4.5.
///
/// @implNote This implementation runs on the platform's `AES/GCM/NoPadding`, whose GHASH uses the carry-less multiply
/// intrinsic and runs in constant time. The platform rebuilds its GCM engine on every initialization, so each frame
/// leaves about a kilobyte of short-lived garbage; an allocation-free GHASH in plain Java would cost several times the
/// CPU of the whole platform operation, or leak timing through table lookups. The counter-mode suites allocate nothing.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9605.html#section-4.5 RFC 9605 section 4.5: Cipher Suites
/// @spec https://www.rfc-editor.org/rfc/rfc5116.html RFC 5116: An Interface and Algorithms for Authenticated Encryption
final class AesGcmSFrameCipher implements SFrameCipher {
    /// The tag length of the GCM suites.
    private static final int TAG_LENGTH = 16;

    /// The nonce length of the GCM suites.
    private static final int NONCE_LENGTH = 12;

    /// The platform AEAD, re-initialized per frame.
    private final Cipher cipher;

    /// The AES key, wiped by [#wipe()].
    private final WipeableKey key;

    /// Whether [#wipe()] ran.
    private boolean wiped;

    /// Keys the AEAD with an AES key of 16 or 32 bytes.
    AesGcmSFrameCipher(byte[] keyBytes) {
        try {
            this.cipher = Cipher.getInstance("AES/GCM/NoPadding");
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("AES/GCM is not available", exception);
        }
        this.key = new WipeableKey("AES", keyBytes);
    }

    @Override
    public int tagLength() {
        return TAG_LENGTH;
    }

    @Override
    public void seal(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int plaintextLength,
                     byte[] metadata, int metadataOffset, int metadataLength) {
        init(Cipher.ENCRYPT_MODE, nonce, buffer, headerOffset, headerLength, metadata, metadataOffset, metadataLength);
        var start = headerOffset + headerLength;
        try {
            cipher.doFinal(buffer, start, plaintextLength, buffer, start);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("AES/GCM encryption failed", exception);
        }
    }

    @Override
    public boolean open(byte[] nonce, byte[] buffer, int headerOffset, int headerLength, int ciphertextLength,
                        byte[] metadata, int metadataOffset, int metadataLength) {
        if (ciphertextLength < TAG_LENGTH) {
            return false;
        }
        init(Cipher.DECRYPT_MODE, nonce, buffer, headerOffset, headerLength, metadata, metadataOffset, metadataLength);
        var start = headerOffset + headerLength;
        try {
            cipher.doFinal(buffer, start, ciphertextLength, buffer, start);
            return true;
        } catch (AEADBadTagException exception) {
            return false;
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("AES/GCM decryption failed", exception);
        }
    }

    /// Initializes the cipher for one frame and feeds it the associated data.
    private void init(int mode, byte[] nonce, byte[] buffer, int headerOffset, int headerLength, byte[] metadata,
                      int metadataOffset, int metadataLength) {
        if (wiped) {
            throw new IllegalStateException("the cipher was wiped");
        }
        try {
            cipher.init(mode, key, new GCMParameterSpec(TAG_LENGTH * 8, nonce, 0, NONCE_LENGTH));
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("AES/GCM initialization failed", exception);
        }
        cipher.updateAAD(buffer, headerOffset, headerLength);
        if (metadataLength > 0) {
            cipher.updateAAD(metadata, metadataOffset, metadataLength);
        }
    }

    @Override
    public void wipe() {
        if (wiped) {
            return;
        }
        wiped = true;
        var zero = new WipeableKey("AES", new byte[key.length()]);
        try {
            cipher.init(Cipher.ENCRYPT_MODE, zero, new GCMParameterSpec(TAG_LENGTH * 8, new byte[NONCE_LENGTH]));
        } catch (GeneralSecurityException ignored) {
            // the key is wiped below either way
        } finally {
            zero.destroy();
        }
        key.destroy();
    }
}
