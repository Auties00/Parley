package com.github.auties00.parley.harness.matrix;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;

/// SRTP and SRTCP written from the RFCs alone, with no code of Parley or of the `srtp` library it is built on: the
/// judge the matrix compares Parley's protected packets with.
///
/// It implements the AES counter mode transform and the AES-CM PRF key derivation of RFC 3711 (sections 4.1.1, 4.3,
/// with any key derivation rate), their AES-256 forms of RFC 6188, the NULL cipher with HMAC-SHA1, the AES-GCM
/// transforms of RFC 7714 (sections 8 and 9), master key identifiers (RFC 3711 section 3.1) and the SDES session
/// parameters `UNENCRYPTED_SRTP`, `UNENCRYPTED_SRTCP` and `UNAUTHENTICATED_SRTP` (RFC 4568 section 6.3). Its own
/// correctness is checked against the vectors of RFC 3711 appendix B, RFC 6188 section 7 and RFC 7714 sections 16
/// and 17 by [ReferenceSrtpVectorsTest]. Every suite parameter is the literal of the RFC that defines it, never a
/// constant of Parley.
///
/// One convention comes from no RFC: RFC 7714 section 11 runs the AES-CM PRF over a 96-bit master salt without
/// saying where its 112-bit input puts those bits. This class puts them in the high-order 96 bits, followed by two
/// zero octets, as libsrtp does and so every WebRTC browser.
///
/// A [Context] is not thread-safe; the tests use one per direction.
final class ReferenceSrtp {
    private ReferenceSrtp() {
    }

    /// The transform of a suite.
    enum Transform {
        /// AES in counter mode, with an HMAC-SHA1 tag (RFC 3711 section 4.1.1, RFC 6188 section 2).
        AES_CM,
        /// No encryption, with an HMAC-SHA1 tag (RFC 3711 section 4.1.3, RFC 5764 section 4.1.2).
        NULL,
        /// AES-GCM (RFC 7714).
        AES_GCM
    }

    /// A crypto suite, with the lengths of the RFC that defines it, in octets.
    ///
    /// @param transform     the transform
    /// @param keyLength     the master and session encryption key length
    /// @param saltLength    the master and session salt length
    /// @param rtpTagLength  the SRTP authentication tag length
    /// @param rtcpTagLength the SRTCP authentication tag length
    enum Suite {
        /// RFC 4568 section 6.2.1, RFC 5764 section 4.1.2: 128-bit key, 112-bit salt, 80-bit tag.
        AES_CM_128_HMAC_SHA1_80(Transform.AES_CM, 16, 14, 10, 10),
        /// RFC 4568 section 6.2.2, RFC 5764 section 4.1.2: a 32-bit SRTP tag and an 80-bit SRTCP tag.
        AES_CM_128_HMAC_SHA1_32(Transform.AES_CM, 16, 14, 4, 10),
        /// RFC 6188 section 4.1: a 256-bit key.
        AES_256_CM_HMAC_SHA1_80(Transform.AES_CM, 32, 14, 10, 10),
        /// RFC 6188 section 4.2: a 256-bit key, a 32-bit SRTP tag and an 80-bit SRTCP tag.
        AES_256_CM_HMAC_SHA1_32(Transform.AES_CM, 32, 14, 4, 10),
        /// RFC 5764 section 4.1.2. RFC 5764 gives the NULL profiles no master key length; this class keys them like
        /// AES-128-CM (128-bit key, 112-bit salt), as libsrtp does.
        NULL_HMAC_SHA1_80(Transform.NULL, 16, 14, 10, 10),
        /// RFC 5764 section 4.1.2, keyed like [#NULL_HMAC_SHA1_80].
        NULL_HMAC_SHA1_32(Transform.NULL, 16, 14, 4, 10),
        /// RFC 7714 sections 12 and 14.2: 128-bit key, 96-bit salt, 128-bit tag.
        AEAD_AES_128_GCM(Transform.AES_GCM, 16, 12, 16, 16),
        /// RFC 7714 sections 12 and 14.2: 256-bit key, 96-bit salt, 128-bit tag.
        AEAD_AES_256_GCM(Transform.AES_GCM, 32, 12, 16, 16);

        final Transform transform;
        final int keyLength;
        final int saltLength;
        final int rtpTagLength;
        final int rtcpTagLength;

        Suite(Transform transform, int keyLength, int saltLength, int rtpTagLength, int rtcpTagLength) {
            this.transform = transform;
            this.keyLength = keyLength;
            this.saltLength = saltLength;
            this.rtpTagLength = rtpTagLength;
            this.rtcpTagLength = rtcpTagLength;
        }

        /// {@return the session authentication key length: 160 bits for HMAC-SHA1 (RFC 3711 section 4.2.1), none
        /// for AES-GCM}
        int authKeyLength() {
            return transform == Transform.AES_GCM ? 0 : 20;
        }
    }

    /// The SDES session parameters and the MKI a context applies.
    ///
    /// @param encryptRtp      whether RTP payloads are encrypted (`UNENCRYPTED_SRTP` clears it)
    /// @param encryptRtcp     whether RTCP is encrypted (`UNENCRYPTED_SRTCP` clears it)
    /// @param authenticateRtp whether RTP carries a tag (`UNAUTHENTICATED_SRTP` clears it)
    /// @param mki             the master key identifier every packet carries, or an empty array for none
    record Options(boolean encryptRtp, boolean encryptRtcp, boolean authenticateRtp, byte[] mki) {
        /// No session parameter and no MKI.
        static final Options DEFAULT = new Options(true, true, true, new byte[0]);

        Options {
            mki = mki.clone();
        }
    }

    /// The SRTP KDF labels of RFC 3711 section 4.3.1 and 4.3.2.
    static final int LABEL_RTP_ENCRYPTION = 0x00;
    static final int LABEL_RTP_AUTHENTICATION = 0x01;
    static final int LABEL_RTP_SALT = 0x02;
    static final int LABEL_RTCP_ENCRYPTION = 0x03;
    static final int LABEL_RTCP_AUTHENTICATION = 0x04;
    static final int LABEL_RTCP_SALT = 0x05;

    /// {@return `length` octets of the AES-CM PRF of RFC 3711 section 4.3.3 (RFC 6188 section 3 for a 256-bit key)}
    ///
    /// @param masterKey  the master key, 16 or 32 octets
    /// @param masterSalt the master salt, 14 octets, or 12 for AES-GCM (put in the high-order octets, see the class)
    /// @param label      the label
    /// @param index      the packet index the derivation is for: the 48-bit SRTP index for labels 0 to 2, the 31-bit
    ///                   SRTCP index for labels 3 to 5
    /// @param kdr        the key derivation rate, 0 for none, else a power of two
    static byte[] derive(byte[] masterKey, byte[] masterSalt, int label, long index, long kdr, int length) {
        var x = Arrays.copyOf(masterSalt, 14);
        var r = kdr == 0 ? 0 : index / kdr;
        // key_id = label || r, 7 octets, XORed into the low-order octets of the 112-bit salt (RFC 3711 4.3.1)
        x[7] ^= (byte) label;
        for (var octet = 0; octet < 6; octet++) {
            x[13 - octet] ^= (byte) (r >>> (8 * octet));
        }
        return counterKeystream(masterKey, Arrays.copyOf(x, 16), length);
    }

    /// {@return the AES-CM keystream from `iv`: block `j` is the encryption of `iv + j`, `j` added to the low-order
    /// 16 bits (RFC 3711 section 4.1.1)}
    static byte[] counterKeystream(byte[] key, byte[] iv, int length) {
        var aes = cipher("AES/ECB/NoPadding", Cipher.ENCRYPT_MODE, key, null);
        var out = new byte[length];
        var block = iv.clone();
        var base = ((iv[14] & 0xFF) << 8) | (iv[15] & 0xFF);
        for (var j = 0; j * 16 < length; j++) {
            var counter = base + j;
            if (counter > 0xFFFF) {
                throw new IllegalArgumentException("the keystream segment ends at 2^16 blocks");
            }
            block[14] = (byte) (counter >>> 8);
            block[15] = (byte) counter;
            byte[] encrypted;
            try {
                encrypted = aes.doFinal(block);
            } catch (GeneralSecurityException exception) {
                throw new AssertionError(exception);
            }
            System.arraycopy(encrypted, 0, out, j * 16, Math.min(16, length - j * 16));
        }
        return out;
    }

    /// {@return the AES-CM keystream of one packet: IV = (k_s * 2^16) XOR (SSRC * 2^64) XOR (i * 2^16), RFC 3711
    /// section 4.1.1}
    ///
    /// @param sessionKey  the session encryption key
    /// @param sessionSalt the 112-bit session salt
    /// @param ssrc        the SSRC
    /// @param index       the 48-bit SRTP index or the 31-bit SRTCP index
    static byte[] packetKeystream(byte[] sessionKey, byte[] sessionSalt, long ssrc, long index, int length) {
        var iv = Arrays.copyOf(sessionSalt, 16);
        for (var octet = 0; octet < 4; octet++) {
            iv[7 - octet] ^= (byte) (ssrc >>> (8 * octet));
        }
        for (var octet = 0; octet < 6; octet++) {
            iv[13 - octet] ^= (byte) (index >>> (8 * octet));
        }
        return counterKeystream(sessionKey, iv, length);
    }

    /// {@return a JCA cipher initialized with `key`}
    private static Cipher cipher(String transformation, int mode, byte[] key, GCMParameterSpec gcm) {
        try {
            var cipher = Cipher.getInstance(transformation);
            if (gcm == null) {
                cipher.init(mode, new SecretKeySpec(key, "AES"));
            } else {
                cipher.init(mode, new SecretKeySpec(key, "AES"), gcm);
            }
            return cipher;
        } catch (GeneralSecurityException exception) {
            throw new AssertionError(exception);
        }
    }

    /// {@return HMAC-SHA1 of the parts under `key`, truncated to `length` octets (RFC 3711 section 4.2.1)}
    static byte[] hmac(byte[] key, int length, byte[]... parts) {
        try {
            var mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            for (var part : parts) {
                mac.update(part);
            }
            return Arrays.copyOf(mac.doFinal(), length);
        } catch (GeneralSecurityException exception) {
            throw new AssertionError(exception);
        }
    }

    /// {@return the AES-GCM encryption of `plain` with its 128-bit tag appended (RFC 5116)}
    static byte[] gcmSeal(byte[] key, byte[] iv, byte[] aad, byte[] plain) {
        var cipher = cipher("AES/GCM/NoPadding", Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
        try {
            cipher.updateAAD(aad);
            return cipher.doFinal(plain);
        } catch (GeneralSecurityException exception) {
            throw new AssertionError(exception);
        }
    }

    /// {@return the AES-GCM decryption of `sealed`, ciphertext and tag}
    ///
    /// @throws GeneralSecurityException if the tag does not verify
    static byte[] gcmOpen(byte[] key, byte[] iv, byte[] aad, byte[] sealed) throws GeneralSecurityException {
        var cipher = cipher("AES/GCM/NoPadding", Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        cipher.updateAAD(aad);
        return cipher.doFinal(sealed);
    }

    /// {@return the length of an RTP header: 12 octets, the CSRCs and the extension (RFC 3550 section 5.1, 5.3.1)}
    static int rtpHeaderLength(byte[] packet) {
        var csrcs = packet[0] & 0x0F;
        var length = 12 + 4 * csrcs;
        if ((packet[0] & 0x10) != 0) {
            var words = ((packet[length + 2] & 0xFF) << 8) | (packet[length + 3] & 0xFF);
            length += 4 + 4 * words;
        }
        if (length > packet.length) {
            throw new IllegalArgumentException("RTP header longer than the packet");
        }
        return length;
    }

    /// {@return the SSRC of an RTP packet}
    static long rtpSsrc(byte[] packet) {
        return readUnsigned(packet, 8, 4);
    }

    /// {@return the sequence number of an RTP packet}
    static int rtpSequence(byte[] packet) {
        return (int) readUnsigned(packet, 2, 2);
    }

    /// {@return the sender SSRC of an RTCP packet}
    static long rtcpSsrc(byte[] packet) {
        return readUnsigned(packet, 4, 4);
    }

    /// {@return `length` big-endian octets of `bytes` at `offset`}
    static long readUnsigned(byte[] bytes, int offset, int length) {
        var value = 0L;
        for (var octet = 0; octet < length; octet++) {
            value = (value << 8) | (bytes[offset + octet] & 0xFF);
        }
        return value;
    }

    /// {@return `value` as `length` big-endian octets}
    static byte[] bigEndian(long value, int length) {
        var bytes = new byte[length];
        for (var octet = 0; octet < length; octet++) {
            bytes[length - 1 - octet] = (byte) (value >>> (8 * octet));
        }
        return bytes;
    }

    /// {@return the parts, concatenated}
    static byte[] concat(byte[]... parts) {
        var length = 0;
        for (var part : parts) {
            length += part.length;
        }
        var out = new byte[length];
        var offset = 0;
        for (var part : parts) {
            System.arraycopy(part, 0, out, offset, part.length);
            offset += part.length;
        }
        return out;
    }

    /// The session keys of one derivation, for SRTP or for SRTCP.
    ///
    /// @param encryption     the session encryption key
    /// @param salt           the session salt
    /// @param authentication the session authentication key, empty for AES-GCM
    record SessionKeys(byte[] encryption, byte[] salt, byte[] authentication) {
    }

    /// Why an SRTP or SRTCP packet was refused.
    static final class RefusedException extends Exception {
        RefusedException(String message) {
            super(message);
        }
    }

    /// The protection of one direction of one master key: every SSRC under it shares the key, each with its own
    /// index.
    static final class Context {
        private final Suite suite;
        private final byte[] masterKey;
        private final byte[] masterSalt;
        private final long kdr;
        private final Options options;

        /// The session keys of RTP, held when the key derivation rate is zero, since they never change.
        private SessionKeys fixedRtp;

        /// The session keys of RTCP, held as [#fixedRtp].
        private SessionKeys fixedRtcp;

        /// Creates a context.
        ///
        /// @param kdr the key derivation rate, 0 for none (DTLS-SRTP, RFC 5764 section 4.1.2), else a power of two
        Context(Suite suite, byte[] masterKey, byte[] masterSalt, long kdr, Options options) {
            this.suite = Objects.requireNonNull(suite);
            if (masterKey.length != suite.keyLength || masterSalt.length != suite.saltLength) {
                throw new IllegalArgumentException("master key or salt of the wrong length for " + suite);
            }
            if (kdr < 0 || (kdr != 0 && Long.bitCount(kdr) != 1)) {
                throw new IllegalArgumentException("the key derivation rate is a power of two: " + kdr);
            }
            this.masterKey = masterKey.clone();
            this.masterSalt = masterSalt.clone();
            this.kdr = kdr;
            this.options = Objects.requireNonNull(options);
        }

        /// Creates a context from session keys a test vector names, which no derivation changes: the RTP and RTCP
        /// session keys are the same and the key derivation rate is zero.
        static Context ofSessionKeys(Suite suite, SessionKeys keys, Options options) {
            var context = new Context(suite, new byte[suite.keyLength], new byte[suite.saltLength], 0, options);
            context.fixedRtp = keys;
            context.fixedRtcp = keys;
            return context;
        }

        /// {@return the suite}
        Suite suite() {
            return suite;
        }

        /// {@return the session parameters and MKI}
        Options options() {
            return options;
        }

        /// {@return the session keys for a packet of the given index}
        SessionKeys sessionKeys(boolean rtcp, long index) {
            if (kdr == 0) {
                if (rtcp && fixedRtcp != null) {
                    return fixedRtcp;
                }
                if (!rtcp && fixedRtp != null) {
                    return fixedRtp;
                }
            }
            var base = rtcp ? LABEL_RTCP_ENCRYPTION : LABEL_RTP_ENCRYPTION;
            var keys = new SessionKeys(
                    derive(masterKey, masterSalt, base, index, kdr, suite.keyLength),
                    derive(masterKey, masterSalt, base + 2, index, kdr, suite.saltLength),
                    suite.authKeyLength() == 0 ? new byte[0]
                            : derive(masterKey, masterSalt, base + 1, index, kdr, suite.authKeyLength()));
            if (kdr == 0) {
                if (rtcp) {
                    fixedRtcp = keys;
                } else {
                    fixedRtp = keys;
                }
            }
            return keys;
        }

        /// {@return the SRTP packet of `plain`, protected under the rollover counter `roc`}
        byte[] protectRtp(byte[] plain, long roc) {
            var header = rtpHeaderLength(plain);
            var ssrc = rtpSsrc(plain);
            var sequence = rtpSequence(plain);
            var index = (roc << 16) | sequence;
            var keys = sessionKeys(false, index);
            var headerBytes = Arrays.copyOfRange(plain, 0, header);
            var payload = Arrays.copyOfRange(plain, header, plain.length);
            if (suite.transform == Transform.AES_GCM) {
                if (!options.encryptRtp || !options.authenticateRtp) {
                    throw new IllegalArgumentException("AES-GCM always encrypts and authenticates RTP");
                }
                var sealed = gcmSeal(keys.encryption, gcmRtpIv(keys.salt, ssrc, roc, sequence), headerBytes,
                        payload);
                return concat(headerBytes, sealed, options.mki);
            }
            if (suite.transform == Transform.AES_CM && options.encryptRtp) {
                xor(payload, packetKeystream(keys.encryption, keys.salt, ssrc, index, payload.length));
            }
            var authenticated = concat(headerBytes, payload);
            if (!options.authenticateRtp) {
                return concat(authenticated, options.mki);
            }
            var tag = hmac(keys.authentication, suite.rtpTagLength, authenticated, bigEndian(roc, 4));
            return concat(authenticated, options.mki, tag);
        }

        /// {@return the plain RTP packet of `protectedPacket`, unprotected under the rollover counter `roc`}
        ///
        /// @throws RefusedException if the tag or the MKI does not verify
        byte[] unprotectRtp(byte[] protectedPacket, long roc) throws RefusedException {
            var header = rtpHeaderLength(protectedPacket);
            var ssrc = rtpSsrc(protectedPacket);
            var sequence = rtpSequence(protectedPacket);
            var index = (roc << 16) | sequence;
            var keys = sessionKeys(false, index);
            var mki = options.mki.length;
            var tagLength = suite.transform == Transform.AES_GCM || !options.authenticateRtp ? 0 : suite.rtpTagLength;
            var end = protectedPacket.length - tagLength - mki;
            if (end < header) {
                throw new RefusedException("packet shorter than its header, MKI and tag");
            }
            checkMki(protectedPacket, end + mki);
            var headerBytes = Arrays.copyOfRange(protectedPacket, 0, header);
            if (suite.transform == Transform.AES_GCM) {
                try {
                    var plain = gcmOpen(keys.encryption, gcmRtpIv(keys.salt, ssrc, roc, sequence), headerBytes,
                            Arrays.copyOfRange(protectedPacket, header, end));
                    return concat(headerBytes, plain);
                } catch (GeneralSecurityException exception) {
                    throw new RefusedException("AES-GCM tag does not verify");
                }
            }
            var authenticated = Arrays.copyOfRange(protectedPacket, 0, end);
            if (options.authenticateRtp) {
                var tag = Arrays.copyOfRange(protectedPacket, end + mki, protectedPacket.length);
                var expected = hmac(keys.authentication, suite.rtpTagLength, authenticated, bigEndian(roc, 4));
                if (!MessageDigest.isEqual(tag, expected)) {
                    throw new RefusedException("HMAC-SHA1 tag does not verify");
                }
            }
            var payload = Arrays.copyOfRange(authenticated, header, authenticated.length);
            if (suite.transform == Transform.AES_CM && options.encryptRtp) {
                xor(payload, packetKeystream(keys.encryption, keys.salt, ssrc, index, payload.length));
            }
            return concat(headerBytes, payload);
        }

        /// {@return the SRTCP packet of the compound RTCP packet `plain`, protected under the SRTCP index `index`}
        byte[] protectRtcp(byte[] plain, long index) {
            if (index < 0 || index >= (1L << 31)) {
                throw new IllegalArgumentException("the SRTCP index has 31 bits");
            }
            var ssrc = rtcpSsrc(plain);
            var keys = sessionKeys(true, index);
            var encrypt = options.encryptRtcp && suite.transform != Transform.NULL;
            var trailer = bigEndian((encrypt ? 1L << 31 : 0) | index, 4);
            if (suite.transform == Transform.AES_GCM) {
                var iv = gcmRtcpIv(keys.salt, ssrc, index);
                if (encrypt) {
                    var first = Arrays.copyOfRange(plain, 0, 8);
                    var sealed = gcmSeal(keys.encryption, iv, concat(first, trailer),
                            Arrays.copyOfRange(plain, 8, plain.length));
                    return concat(first, sealed, trailer, options.mki);
                }
                var tag = gcmSeal(keys.encryption, iv, concat(plain, trailer), new byte[0]);
                return concat(plain, tag, trailer, options.mki);
            }
            var body = plain.clone();
            if (encrypt) {
                var rest = Arrays.copyOfRange(body, 8, body.length);
                xor(rest, packetKeystream(keys.encryption, keys.salt, ssrc, index, rest.length));
                System.arraycopy(rest, 0, body, 8, rest.length);
            }
            var tag = hmac(keys.authentication, suite.rtcpTagLength, body, trailer);
            return concat(body, trailer, options.mki, tag);
        }

        /// {@return the SRTCP index of an SRTCP packet, without its encryption flag}
        long rtcpIndexOf(byte[] protectedPacket) {
            var trailerAt = protectedPacket.length - options.mki.length - 4
                    - (suite.transform == Transform.AES_GCM ? 0 : suite.rtcpTagLength);
            return readUnsigned(protectedPacket, trailerAt, 4) & 0x7FFFFFFFL;
        }

        /// {@return whether an SRTCP packet has its encryption flag set}
        boolean rtcpEncrypted(byte[] protectedPacket) {
            var trailerAt = protectedPacket.length - options.mki.length - 4
                    - (suite.transform == Transform.AES_GCM ? 0 : suite.rtcpTagLength);
            return (protectedPacket[trailerAt] & 0x80) != 0;
        }

        /// {@return the compound RTCP packet of an SRTCP packet}
        ///
        /// @throws RefusedException if the tag or the MKI does not verify
        byte[] unprotectRtcp(byte[] protectedPacket) throws RefusedException {
            var mki = options.mki.length;
            if (suite.transform == Transform.AES_GCM) {
                var trailerAt = protectedPacket.length - mki - 4;
                checkMki(protectedPacket, trailerAt + 4 + mki);
                var trailer = Arrays.copyOfRange(protectedPacket, trailerAt, trailerAt + 4);
                var encrypted = (trailer[0] & 0x80) != 0;
                var index = readUnsigned(trailer, 0, 4) & 0x7FFFFFFFL;
                var ssrc = rtcpSsrc(protectedPacket);
                var keys = sessionKeys(true, index);
                var iv = gcmRtcpIv(keys.salt, ssrc, index);
                try {
                    if (encrypted) {
                        var first = Arrays.copyOfRange(protectedPacket, 0, 8);
                        var plain = gcmOpen(keys.encryption, iv, concat(first, trailer),
                                Arrays.copyOfRange(protectedPacket, 8, trailerAt));
                        return concat(first, plain);
                    }
                    var plain = Arrays.copyOfRange(protectedPacket, 0, trailerAt - 16);
                    gcmOpen(keys.encryption, iv, concat(plain, trailer),
                            Arrays.copyOfRange(protectedPacket, trailerAt - 16, trailerAt));
                    return plain;
                } catch (GeneralSecurityException exception) {
                    throw new RefusedException("AES-GCM tag does not verify");
                }
            }
            var tagAt = protectedPacket.length - suite.rtcpTagLength;
            var trailerAt = tagAt - mki - 4;
            if (trailerAt < 8) {
                throw new RefusedException("SRTCP packet too short");
            }
            checkMki(protectedPacket, trailerAt + 4 + mki);
            var trailer = Arrays.copyOfRange(protectedPacket, trailerAt, trailerAt + 4);
            var index = readUnsigned(trailer, 0, 4) & 0x7FFFFFFFL;
            var keys = sessionKeys(true, index);
            var body = Arrays.copyOfRange(protectedPacket, 0, trailerAt);
            var expected = hmac(keys.authentication, suite.rtcpTagLength, body, trailer);
            if (!MessageDigest.isEqual(expected, Arrays.copyOfRange(protectedPacket, tagAt, protectedPacket.length))) {
                throw new RefusedException("HMAC-SHA1 tag does not verify");
            }
            if ((trailer[0] & 0x80) != 0 && suite.transform == Transform.AES_CM) {
                var rest = Arrays.copyOfRange(body, 8, body.length);
                xor(rest, packetKeystream(keys.encryption, keys.salt, rtcpSsrc(body), index, rest.length));
                System.arraycopy(rest, 0, body, 8, rest.length);
            }
            return body;
        }

        /// Checks the MKI that ends at `end`.
        private void checkMki(byte[] packet, int end) throws RefusedException {
            var mki = options.mki;
            if (mki.length == 0) {
                return;
            }
            if (end - mki.length < 0 || end > packet.length
                    || !Arrays.equals(Arrays.copyOfRange(packet, end - mki.length, end), mki)) {
                throw new RefusedException("the packet carries another MKI");
            }
        }
    }

    /// {@return the IV of an SRTP packet under AES-GCM: `00 00 || SSRC || ROC || SEQ` XOR the salt (RFC 7714 section
    /// 8.1)}
    static byte[] gcmRtpIv(byte[] salt, long ssrc, long roc, int sequence) {
        var iv = concat(new byte[2], bigEndian(ssrc, 4), bigEndian(roc, 4), bigEndian(sequence, 2));
        xor(iv, salt);
        return iv;
    }

    /// {@return the IV of an SRTCP packet under AES-GCM: `00 00 || SSRC || 00 00 || 0 || SRTCP index` XOR the salt
    /// (RFC 7714 section 9.1)}
    static byte[] gcmRtcpIv(byte[] salt, long ssrc, long index) {
        var iv = concat(new byte[2], bigEndian(ssrc, 4), new byte[2], bigEndian(index, 4));
        xor(iv, salt);
        return iv;
    }

    /// XORs `mask` into the start of `bytes`.
    static void xor(byte[] bytes, byte[] mask) {
        for (var index = 0; index < bytes.length; index++) {
            bytes[index] ^= mask[index];
        }
    }

    /// The rollover counter a receiver estimates for a stream, by the rule of RFC 3711 section 3.3.1 and appendix A.
    static final class RolloverEstimator {
        /// The highest sequence number received, or -1 before the first packet.
        private int highest = -1;

        /// The rollover counter of [#highest].
        private long roc;

        /// Creates an estimator for a stream whose first packet is under `roc`.
        RolloverEstimator(long roc) {
            this.roc = roc;
        }

        /// {@return the rollover counter a packet with sequence number `sequence` is guessed to be under}
        long guess(int sequence) {
            if (highest < 0) {
                return roc;
            }
            if (highest < 32768) {
                return sequence - highest > 32768 ? roc - 1 : roc;
            }
            return highest - 32768 > sequence ? roc + 1 : roc;
        }

        /// Records that the packet with sequence number `sequence` authenticated under `guessed`.
        void accept(int sequence, long guessed) {
            if (highest < 0 || guessed > roc || (guessed == roc && sequence > highest)) {
                highest = sequence;
                roc = guessed;
            }
        }
    }
}
