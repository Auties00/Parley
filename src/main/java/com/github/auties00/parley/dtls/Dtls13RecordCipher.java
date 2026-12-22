package com.github.auties00.parley.dtls;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import java.security.GeneralSecurityException;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Arrays;

/// Protects the records of one direction of a DTLS 1.3 epoch, and computes the mask that encrypts their record
/// numbers.
///
/// The per-record nonce is the write IV XORed with the 64-bit record sequence number, without the epoch; the
/// additional data is the unified header exactly as sent but with the sequence number in the clear. The record number
/// mask comes from the first 16 bytes of the ciphertext: AES-ECB under the `sn` key for the AES suites, or the ChaCha20
/// block whose counter is the first four bytes (little-endian) and whose nonce is the next twelve:
///
/// ```text
/// nonce = iv XOR (0(4) || sequence(8))
/// mask  = AES-ECB(sn_key, ciphertext[0..15])                        AES suites
/// mask  = ChaCha20(sn_key, ciphertext[0..3], ciphertext[4..15])     ChaCha20 suite
/// ```
///
/// Instances are not thread-safe; the record layer uses each under its lock. Once an epoch is retired, [#destroy()]
/// zeroes the key material the instance holds, so a key update leaves nothing of the replaced keys reachable.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
/// @spec https://www.rfc-editor.org/rfc/rfc8446.html RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
final class Dtls13RecordCipher {
    /// The number of ciphertext bytes the record number mask is computed from.
    static final int MASK_SAMPLE = 16;

    /// The algorithm.
    private final Aead aead;

    /// The write key.
    private final RawKey key;

    /// The 12-byte write IV.
    private final byte[] iv;

    /// The record number key.
    private final RawKey snKey;

    /// The record cipher, re-initialized per record.
    private final Cipher cipher;

    /// The AES-ECB cipher of the record number mask, or `null` for ChaCha20.
    private final Cipher maskCipher;

    /// The output of [#maskCipher], reused for every record.
    private final byte[] maskBlock;

    /// The record number key as eight little-endian words, the key of the ChaCha20 block function, or `null` for AES.
    private final int[] chachaKey;

    /// Creates the protection of one direction of an epoch.
    ///
    /// @param aead  the algorithm
    /// @param key   the write key, copied
    /// @param iv    the 12-byte write IV, copied
    /// @param snKey the record number key, copied
    /// @throws IllegalStateException if the JDK lacks the algorithm
    Dtls13RecordCipher(Aead aead, byte[] key, byte[] iv, byte[] snKey) {
        this.aead = aead;
        this.key = new RawKey(key, aead.keyAlgorithm());
        this.iv = iv.clone();
        this.snKey = new RawKey(snKey, aead.keyAlgorithm());
        try {
            this.cipher = Cipher.getInstance(aead.transformation());
            if (aead.isAes()) {
                this.maskCipher = Cipher.getInstance("AES/ECB/NoPadding");
                this.maskCipher.init(Cipher.ENCRYPT_MODE, this.snKey);
                this.maskBlock = new byte[MASK_SAMPLE];
                this.chachaKey = null;
            } else {
                this.maskCipher = null;
                this.maskBlock = null;
                this.chachaKey = new int[8];
                for (var index = 0; index < chachaKey.length; index++) {
                    chachaKey[index] = littleEndian(snKey, 4 * index);
                }
            }
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException(aead + " unavailable", exception);
        }
    }

    /// {@return the cipher of an epoch's traffic secret: its key, IV and record number key}
    ///
    /// @param suite  the negotiated suite
    /// @param secret the traffic secret
    static Dtls13RecordCipher fromSecret(DtlsCipherSuite suite, byte[] secret) {
        var hash = suite.hash();
        var aead = suite.aead();
        var key = Hkdf.expandLabel(hash, secret, "key", new byte[0], aead.keyLength());
        var iv = Hkdf.expandLabel(hash, secret, "iv", new byte[0], Aead.NONCE_LENGTH);
        var sn = Hkdf.expandLabel(hash, secret, "sn", new byte[0], aead.keyLength());
        try {
            return new Dtls13RecordCipher(aead, key, iv, sn);
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(iv, (byte) 0);
            Arrays.fill(sn, (byte) 0);
        }
    }

    /// Zeroes the key material: the keys, the IV and the ChaCha20 record number key, and the key schedules of the JDK
    /// ciphers, which are initialised again under an all-zero key. The instance protects and opens nothing afterwards.
    void destroy() {
        try {
            var zero = new RawKey(new byte[key.bytes.length], aead.keyAlgorithm());
            cipher.init(Cipher.DECRYPT_MODE, zero, parameters(0));
            if (maskCipher != null) {
                maskCipher.init(Cipher.ENCRYPT_MODE, zero);
            }
        } catch (GeneralSecurityException | RuntimeException _) {
            // the JDK keeps the old schedule; the references are dropped with this instance either way
        }
        key.destroy();
        snKey.destroy();
        Arrays.fill(iv, (byte) 0);
        if (maskBlock != null) {
            Arrays.fill(maskBlock, (byte) 0);
        }
        if (chachaKey != null) {
            Arrays.fill(chachaKey, 0);
        }
    }

    /// {@return whether [#destroy()] ran}
    boolean isDestroyed() {
        return key.isDestroyed();
    }

    /// Encrypts a `DTLSInnerPlaintext`.
    ///
    /// @param sequence the 64-bit record sequence number
    /// @param aad      the unified header with the plaintext sequence number
    /// @param inner    the content followed by the content type
    /// @return the ciphertext with its tag
    /// @throws DtlsException if the cipher fails
    byte[] seal(long sequence, byte[] aad, byte[] inner) throws DtlsException {
        try {
            cipher.init(Cipher.ENCRYPT_MODE, key, parameters(sequence));
            cipher.updateAAD(aad);
            return cipher.doFinal(inner);
        } catch (GeneralSecurityException exception) {
            throw new DtlsException(DtlsAlert.INTERNAL_ERROR, false, "record encryption failed", exception);
        }
    }

    /// Encrypts a `DTLSInnerPlaintext` in place, in the array of its record: the bytes before `offset` are the
    /// unified header, authenticated as the additional data, and the ciphertext and its tag replace the inner
    /// plaintext, so [Aead#TAG_LENGTH] bytes must follow it.
    ///
    /// @param sequence    the 64-bit record sequence number
    /// @param record      the record, header first
    /// @param offset      the length of the header, and the first byte of the inner plaintext
    /// @param innerLength the length of the inner plaintext
    /// @throws DtlsException if the cipher fails
    void sealInPlace(long sequence, byte[] record, int offset, int innerLength) throws DtlsException {
        try {
            cipher.init(Cipher.ENCRYPT_MODE, key, parameters(sequence));
            cipher.updateAAD(record, 0, offset);
            cipher.doFinal(record, offset, innerLength, record, offset);
        } catch (GeneralSecurityException exception) {
            throw new DtlsException(DtlsAlert.INTERNAL_ERROR, false, "record encryption failed", exception);
        }
    }

    /// Decrypts a record into its `DTLSInnerPlaintext`.
    ///
    /// @param sequence  the reconstructed 64-bit record sequence number
    /// @param aad       the array starting with the unified header with the plaintext sequence number
    /// @param aadLength the length of that header
    /// @param source    the source array
    /// @param offset    the first ciphertext byte
    /// @param length    the ciphertext length, tag included
    /// @return the inner plaintext
    /// @throws DtlsException if the record does not authenticate
    byte[] open(long sequence, byte[] aad, int aadLength, byte[] source, int offset, int length)
            throws DtlsException {
        if (length < Aead.TAG_LENGTH) {
            throw new DtlsException(DtlsAlert.BAD_RECORD_MAC, "protected record too short");
        }
        try {
            cipher.init(Cipher.DECRYPT_MODE, key, parameters(sequence));
            cipher.updateAAD(aad, 0, aadLength);
            return cipher.doFinal(source, offset, length);
        } catch (GeneralSecurityException exception) {
            throw new DtlsException(DtlsAlert.BAD_RECORD_MAC, "record authentication failed");
        }
    }

    /// Computes the first two bytes of the record number mask from a ciphertext sample: the bytes that encrypt a
    /// 16-bit sequence number, or the first of them an 8-bit one.
    ///
    /// The ChaCha20 mask is computed by the block function itself rather than through a JDK `Cipher`, which would
    /// need a provider lookup and a new instance per record: the JDK refuses to initialise a ChaCha20 cipher again
    /// with the key and nonce it last used, and two records may share a sample. Neither path allocates.
    ///
    /// @param source the array holding the ciphertext
    /// @param offset the first ciphertext byte; [#MASK_SAMPLE] bytes must follow it
    /// @return the first mask byte in bits 8 to 15 and the second in bits 0 to 7
    /// @throws DtlsException if the cipher fails
    /// @spec https://www.rfc-editor.org/rfc/rfc8439.html RFC 8439: ChaCha20 and Poly1305 for IETF Protocols
    int mask(byte[] source, int offset) throws DtlsException {
        if (maskCipher == null) {
            var word = chacha20FirstWord(littleEndian(source, offset), littleEndian(source, offset + 4),
                    littleEndian(source, offset + 8), littleEndian(source, offset + 12));
            return (word & 0xFF) << 8 | (word >>> 8 & 0xFF);
        }
        try {
            maskCipher.doFinal(source, offset, MASK_SAMPLE, maskBlock, 0);
        } catch (GeneralSecurityException exception) {
            throw new DtlsException(DtlsAlert.INTERNAL_ERROR, false, "record number mask failed", exception);
        }
        return (maskBlock[0] & 0xFF) << 8 | (maskBlock[1] & 0xFF);
    }

    /// {@return the first little-endian word of the ChaCha20 block of the record number key}
    ///
    /// The block function runs its 20 rounds over the state of RFC 8439 section 2.3; only the first output word is
    /// kept, since the mask needs at most two bytes.
    ///
    /// @param counter the block counter
    /// @param nonce0  the first nonce word
    /// @param nonce1  the second nonce word
    /// @param nonce2  the third nonce word
    private int chacha20FirstWord(int counter, int nonce0, int nonce1, int nonce2) {
        var key = chachaKey;
        int x0 = 0x61707865, x1 = 0x3320646E, x2 = 0x79622D32, x3 = 0x6B206574;
        int x4 = key[0], x5 = key[1], x6 = key[2], x7 = key[3];
        int x8 = key[4], x9 = key[5], x10 = key[6], x11 = key[7];
        int x12 = counter, x13 = nonce0, x14 = nonce1, x15 = nonce2;
        for (var round = 0; round < 10; round++) {
            x0 += x4; x12 = Integer.rotateLeft(x12 ^ x0, 16);
            x8 += x12; x4 = Integer.rotateLeft(x4 ^ x8, 12);
            x0 += x4; x12 = Integer.rotateLeft(x12 ^ x0, 8);
            x8 += x12; x4 = Integer.rotateLeft(x4 ^ x8, 7);
            x1 += x5; x13 = Integer.rotateLeft(x13 ^ x1, 16);
            x9 += x13; x5 = Integer.rotateLeft(x5 ^ x9, 12);
            x1 += x5; x13 = Integer.rotateLeft(x13 ^ x1, 8);
            x9 += x13; x5 = Integer.rotateLeft(x5 ^ x9, 7);
            x2 += x6; x14 = Integer.rotateLeft(x14 ^ x2, 16);
            x10 += x14; x6 = Integer.rotateLeft(x6 ^ x10, 12);
            x2 += x6; x14 = Integer.rotateLeft(x14 ^ x2, 8);
            x10 += x14; x6 = Integer.rotateLeft(x6 ^ x10, 7);
            x3 += x7; x15 = Integer.rotateLeft(x15 ^ x3, 16);
            x11 += x15; x7 = Integer.rotateLeft(x7 ^ x11, 12);
            x3 += x7; x15 = Integer.rotateLeft(x15 ^ x3, 8);
            x11 += x15; x7 = Integer.rotateLeft(x7 ^ x11, 7);
            x0 += x5; x15 = Integer.rotateLeft(x15 ^ x0, 16);
            x10 += x15; x5 = Integer.rotateLeft(x5 ^ x10, 12);
            x0 += x5; x15 = Integer.rotateLeft(x15 ^ x0, 8);
            x10 += x15; x5 = Integer.rotateLeft(x5 ^ x10, 7);
            x1 += x6; x12 = Integer.rotateLeft(x12 ^ x1, 16);
            x11 += x12; x6 = Integer.rotateLeft(x6 ^ x11, 12);
            x1 += x6; x12 = Integer.rotateLeft(x12 ^ x1, 8);
            x11 += x12; x6 = Integer.rotateLeft(x6 ^ x11, 7);
            x2 += x7; x13 = Integer.rotateLeft(x13 ^ x2, 16);
            x8 += x13; x7 = Integer.rotateLeft(x7 ^ x8, 12);
            x2 += x7; x13 = Integer.rotateLeft(x13 ^ x2, 8);
            x8 += x13; x7 = Integer.rotateLeft(x7 ^ x8, 7);
            x3 += x4; x14 = Integer.rotateLeft(x14 ^ x3, 16);
            x9 += x14; x4 = Integer.rotateLeft(x4 ^ x9, 12);
            x3 += x4; x14 = Integer.rotateLeft(x14 ^ x3, 8);
            x9 += x14; x4 = Integer.rotateLeft(x4 ^ x9, 7);
        }
        return x0 + 0x61707865;
    }

    /// {@return the little-endian 32-bit word at an offset}
    private static int littleEndian(byte[] source, int offset) {
        return (source[offset] & 0xFF) | (source[offset + 1] & 0xFF) << 8 | (source[offset + 2] & 0xFF) << 16
                | (source[offset + 3] & 0xFF) << 24;
    }

    /// {@return the nonce parameters of a record}
    private AlgorithmParameterSpec parameters(long sequence) {
        var nonce = iv.clone();
        for (var index = 0; index < 8; index++) {
            nonce[4 + index] ^= (byte) (sequence >>> (56 - 8 * index));
        }
        return aead.isAes() ? new GCMParameterSpec(Aead.TAG_LENGTH * 8, nonce) : new IvParameterSpec(nonce);
    }

    /// A raw secret key whose bytes [#destroy()] zeroes, which a `SecretKeySpec` cannot do.
    private static final class RawKey implements SecretKey {
        /// The serialization version; the key is never serialized.
        @java.io.Serial
        private static final long serialVersionUID = 1L;

        /// The key bytes, zero once destroyed.
        private final byte[] bytes;

        /// The JDK key algorithm.
        private final String algorithm;

        /// Whether the key was destroyed.
        private boolean destroyed;

        /// Creates a key over a copy of its bytes.
        private RawKey(byte[] bytes, String algorithm) {
            this.bytes = bytes.clone();
            this.algorithm = algorithm;
        }

        @Override
        public String getAlgorithm() {
            return algorithm;
        }

        @Override
        public String getFormat() {
            return "RAW";
        }

        /// {@return a copy of the key bytes, or `null` once destroyed, which a JDK cipher refuses as an invalid key}
        @Override
        public byte[] getEncoded() {
            return destroyed ? null : bytes.clone();
        }

        @Override
        public void destroy() {
            Arrays.fill(bytes, (byte) 0);
            destroyed = true;
        }

        @Override
        public boolean isDestroyed() {
            return destroyed;
        }
    }
}
