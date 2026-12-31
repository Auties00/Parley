package com.github.auties00.parley.harness.trace.subjects;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;

/// The readings of the wire and the RFC rules [DtlsSrtpSubject] judges Parley by, written from the RFCs and never from
/// Parley's own code: the DTLS record headers of a datagram (RFC 6347 section 4.1, RFC 9147 section 4), the handshake
/// fragments of its plaintext records (RFC 6347 section 4.2.2, RFC 9147 section 5.2), the epoch and the record number
/// a DTLS 1.3 unified header names (RFC 9147 sections 4.2.2 and 4.2.3), the key derivations of the exporters (RFC 5246
/// section 5, RFC 5705 section 4, RFC 8446 sections 7.1, 7.2 and 7.5, RFC 9147 section 5.9) and of DTLS-SRTP (RFC 5764
/// section 4.2), the retransmission timer (RFC 6347 section 4.2.4.1, RFC 9147 section 5.8.2), and the SRTP packet index
/// a receiver estimates (RFC 3711 section 3.3.1 and Appendix A). The cryptography is the JDK's.
final class DtlsSrtpOracles {
    /// The bytes of a DTLS 1.2 and DTLS 1.3 plaintext record header: type, version, epoch, sequence number, length
    /// (RFC 6347 section 4.1).
    static final int PLAINTEXT_HEADER = 13;

    /// The bytes of a handshake message header: type, length, message sequence, fragment offset and fragment length
    /// (RFC 6347 section 4.2.2, RFC 9147 section 5.2).
    static final int HANDSHAKE_HEADER = 12;

    /// The highest packet index RFC 3711 allows, `2^48 - 1`.
    static final long MAX_INDEX = (1L << 48) - 1;

    /// The `random` of a `ServerHello` that is a `HelloRetryRequest`, RFC 8446 section 4.1.3.
    static final byte[] HELLO_RETRY_RANDOM =
            HexFormat.of().parseHex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c");

    /// The prefix of every DTLS 1.3 `HKDF-Expand-Label` label, RFC 9147 section 5.9.
    static final String DTLS13 = "dtls13";

    /// The ciphertext bytes a DTLS 1.3 record number mask is computed from, RFC 9147 section 4.2.3.
    static final int MASK_SAMPLE = 16;

    /// The handshake type of a `ClientHello` (RFC 5246 section 7.4, RFC 8446 appendix B.3).
    static final int CLIENT_HELLO = 1;

    /// The handshake type of a `ServerHello` (RFC 5246 section 7.4, RFC 8446 appendix B.3).
    static final int SERVER_HELLO = 2;

    private DtlsSrtpOracles() {
        throw new AssertionError("DtlsSrtpOracles cannot be instantiated");
    }

    /// One record header of a datagram.
    ///
    /// @param unified  whether it is a DTLS 1.3 unified header (first bits `001`, RFC 9147 section 4)
    /// @param type     the content type of a plaintext header, `-1` for a unified one, whose type is encrypted
    /// @param epoch    the epoch of a plaintext header; the two low bits of the epoch of a unified one
    /// @param sequence the 48-bit sequence number of a plaintext header, `-1` for a unified one, whose sequence number
    ///                 is encrypted (RFC 9147 section 4.2.3)
    record Header(boolean unified, int type, int epoch, long sequence) {
    }

    /// One record of a datagram and where it lies.
    ///
    /// @param header        its header
    /// @param start         the offset of its first byte
    /// @param body          the offset of the first byte after its header
    /// @param length        the bytes after its header
    /// @param sequenceBytes the bytes of the encrypted record number of a unified header, 1 or 2; 0 for a plaintext one
    record Span(Header header, int start, int body, int length, int sequenceBytes) {
    }

    /// One handshake message fragment of a plaintext record of epoch 0.
    ///
    /// @param type     the handshake type
    /// @param length   the length of the whole message
    /// @param sequence its `message_seq`
    /// @param offset   the fragment offset
    /// @param bytes    the fragment's bytes
    record Fragment(int type, int length, int sequence, int offset, byte[] bytes) {
    }

    /// The four SRTP master keys and salts of DTLS-SRTP, in the order RFC 5764 section 4.2 takes them from the
    /// exporter's output: `client_write_SRTP_master_key`, `server_write_SRTP_master_key`,
    /// `client_write_SRTP_master_salt`, `server_write_SRTP_master_salt`.
    ///
    /// @param clientKey  the client's write key
    /// @param serverKey  the server's write key
    /// @param clientSalt the client's write salt
    /// @param serverSalt the server's write salt
    record SrtpKeys(byte[] clientKey, byte[] serverKey, byte[] clientSalt, byte[] serverSalt) {
    }

    /// {@return the record headers of a datagram, in order, or `null` when the datagram does not parse as DTLS: a
    /// first byte that opens no record, a length past its end, or a unified header with a connection id, whose length
    /// this reading does not know}
    ///
    /// A plaintext header is 13 bytes (RFC 6347 section 4.1): type, a 16-bit version, a 16-bit epoch, a 48-bit
    /// sequence number and a 16-bit length. A unified header (RFC 9147 section 4) is one byte `001CSLEE`, a
    /// connection id when `C` is set, an 8- or 16-bit sequence number (`S`), a 16-bit length when `L` is set, and
    /// without it the record runs to the end of the datagram.
    ///
    /// @param datagram the datagram
    static List<Header> headers(byte[] datagram) {
        var spans = spans(datagram);
        if (spans == null) {
            return null;
        }
        var headers = new ArrayList<Header>(spans.size());
        for (var span : spans) {
            headers.add(span.header());
        }
        return headers;
    }

    /// {@return the records of a datagram where they lie, read as [#headers(byte\[\])] reads them, or `null` when the
    /// datagram does not parse as DTLS}
    ///
    /// @param datagram the datagram
    static List<Span> spans(byte[] datagram) {
        var spans = new ArrayList<Span>();
        var offset = 0;
        while (offset < datagram.length) {
            var first = datagram[offset] & 0xFF;
            if ((first & 0xE0) == 0x20) {
                if ((first & 0x10) != 0) {
                    return null;
                }
                var sequenceBytes = (first & 0x08) != 0 ? 2 : 1;
                var hasLength = (first & 0x04) != 0;
                var header = 1 + sequenceBytes + (hasLength ? 2 : 0);
                if (offset + header > datagram.length) {
                    return null;
                }
                int length;
                if (hasLength) {
                    var at = offset + 1 + sequenceBytes;
                    length = (datagram[at] & 0xFF) << 8 | datagram[at + 1] & 0xFF;
                } else {
                    length = datagram.length - offset - header;
                }
                if (offset + header + length > datagram.length) {
                    return null;
                }
                spans.add(new Span(new Header(true, -1, first & 0x03, -1), offset, offset + header, length,
                        sequenceBytes));
                offset += header + length;
            } else if (first >= 20 && first <= 26) {
                if (offset + PLAINTEXT_HEADER > datagram.length) {
                    return null;
                }
                var epoch = (datagram[offset + 3] & 0xFF) << 8 | datagram[offset + 4] & 0xFF;
                var sequence = 0L;
                for (var i = 5; i < 11; i++) {
                    sequence = sequence << 8 | datagram[offset + i] & 0xFF;
                }
                var length = (datagram[offset + 11] & 0xFF) << 8 | datagram[offset + 12] & 0xFF;
                if (offset + PLAINTEXT_HEADER + length > datagram.length) {
                    return null;
                }
                spans.add(new Span(new Header(false, first, epoch, sequence), offset, offset + PLAINTEXT_HEADER,
                        length, 0));
                offset += PLAINTEXT_HEADER + length;
            } else {
                return null;
            }
        }
        return spans;
    }

    /// {@return the handshake fragments the plaintext handshake records of epoch 0 of a datagram carry, in order;
    /// empty when there are none or the datagram does not parse}
    ///
    /// A handshake record holds one or more messages or fragments, each after a 12-byte header: type, a 24-bit length,
    /// a 16-bit `message_seq`, a 24-bit fragment offset and a 24-bit fragment length (RFC 6347 section 4.2.2, RFC 9147
    /// section 5.2). A fragment that runs past its record ends the reading of that record.
    ///
    /// @param datagram the datagram
    static List<Fragment> fragments(byte[] datagram) {
        var spans = spans(datagram);
        if (spans == null) {
            return List.of();
        }
        var fragments = new ArrayList<Fragment>();
        for (var span : spans) {
            var header = span.header();
            if (header.unified() || header.type() != 22 || header.epoch() != 0) {
                continue;
            }
            var at = span.body();
            var end = span.body() + span.length();
            while (end - at >= HANDSHAKE_HEADER) {
                var type = datagram[at] & 0xFF;
                var length = u24(datagram, at + 1);
                var sequence = (datagram[at + 4] & 0xFF) << 8 | datagram[at + 5] & 0xFF;
                var offset = u24(datagram, at + 6);
                var fragmentLength = u24(datagram, at + 9);
                if (at + HANDSHAKE_HEADER + fragmentLength > end) {
                    break;
                }
                fragments.add(new Fragment(type, length, sequence, offset, Arrays.copyOfRange(datagram,
                        at + HANDSHAKE_HEADER, at + HANDSHAKE_HEADER + fragmentLength)));
                at += HANDSHAKE_HEADER + fragmentLength;
            }
        }
        return fragments;
    }

    private static int u24(byte[] bytes, int at) {
        return (bytes[at] & 0xFF) << 16 | (bytes[at + 1] & 0xFF) << 8 | bytes[at + 2] & 0xFF;
    }

    /// {@return the 32-byte `random` of a `ClientHello` or `ServerHello` fragment that starts its message, or `null`}:
    /// both bodies open with a 16-bit version and the random (RFC 6347 section 4.2.1, RFC 8446 section 4.1.2)
    ///
    /// @param fragment the fragment
    static byte[] helloRandom(Fragment fragment) {
        if (fragment.offset() != 0 || fragment.bytes().length < 34) {
            return null;
        }
        return Arrays.copyOfRange(fragment.bytes(), 2, 34);
    }

    /// {@return the cipher suite a `ServerHello` fragment that starts its message selects, or `-1` when the fragment
    /// does not reach it}: version, random, a session id of one length byte and at most 32 bytes, then the suite
    /// (RFC 5246 section 7.4.1.3, RFC 8446 section 4.1.3)
    ///
    /// @param fragment the fragment
    static int serverHelloSuite(Fragment fragment) {
        var bytes = fragment.bytes();
        if (fragment.offset() != 0 || bytes.length < 35) {
            return -1;
        }
        var at = 35 + (bytes[34] & 0xFF);
        if (at + 2 > bytes.length) {
            return -1;
        }
        return (bytes[at] & 0xFF) << 8 | bytes[at + 1] & 0xFF;
    }

    /// {@return the JCA name of the HMAC of a cipher suite's PRF (DTLS 1.2) or HKDF (DTLS 1.3), or `null` for a suite
    /// this reading does not know}: SHA-384 for the AES-256-GCM suites, SHA-256 for the AES-128-GCM and ChaCha20-Poly1305
    /// ones (RFC 5289 section 3.2, RFC 7905 section 2, RFC 8446 appendix B.4)
    ///
    /// @param suite the suite's IANA number
    static String suiteMac(int suite) {
        return switch (suite) {
            case 0x1301, 0x1303, 0xC02B, 0xC02F, 0xCCA8, 0xCCA9 -> "HmacSHA256";
            case 0x1302, 0xC02C, 0xC030 -> "HmacSHA384";
            default -> null;
        };
    }

    /// {@return the AEAD key length of a DTLS 1.3 cipher suite in bytes, the length of its record number key (RFC
    /// 9147 section 4.2.3), or `-1` for another suite}: 16 for `TLS_AES_128_GCM_SHA256`, 32 for `TLS_AES_256_GCM_SHA384`
    /// and `TLS_CHACHA20_POLY1305_SHA256` (RFC 8446 appendix B.4, RFC 5116, RFC 8439)
    ///
    /// @param suite the suite's IANA number
    static int keyLength13(int suite) {
        return switch (suite) {
            case 0x1301 -> 16;
            case 0x1302, 0x1303 -> 32;
            default -> -1;
        };
    }

    /// {@return the master key and master salt lengths in bytes of a DTLS-SRTP protection profile, by its RFC name, or
    /// `null` for one this reading does not know}: 128-bit keys and 112-bit salts for the `AES128_CM_HMAC_SHA1`
    /// profiles (RFC 5764 section 4.1.2), 96-bit salts for the AEAD ones (RFC 7714 section 14.2)
    ///
    /// @param name the profile's name, such as `SRTP_AES128_CM_HMAC_SHA1_80`
    static int[] srtpMasterLengths(String name) {
        return switch (name) {
            case "SRTP_AES128_CM_HMAC_SHA1_80", "SRTP_AES128_CM_HMAC_SHA1_32" -> new int[]{16, 14};
            case "SRTP_AEAD_AES_128_GCM" -> new int[]{16, 12};
            case "SRTP_AEAD_AES_256_GCM" -> new int[]{32, 12};
            default -> null;
        };
    }

    /// {@return the SRTP keys and salts in the exporter output `material`, split as RFC 5764 section 4.2 orders them}
    ///
    /// @param material   `2 * (keyLength + saltLength)` bytes of the `EXTRACTOR-dtls_srtp` exporter
    /// @param keyLength  the master key length
    /// @param saltLength the master salt length
    static SrtpKeys srtpKeys(byte[] material, int keyLength, int saltLength) {
        if (material.length != 2 * (keyLength + saltLength)) {
            throw new IllegalArgumentException(material.length + " bytes of material for keys of " + keyLength
                    + " and salts of " + saltLength);
        }
        return new SrtpKeys(Arrays.copyOfRange(material, 0, keyLength),
                Arrays.copyOfRange(material, keyLength, 2 * keyLength),
                Arrays.copyOfRange(material, 2 * keyLength, 2 * keyLength + saltLength),
                Arrays.copyOfRange(material, 2 * keyLength + saltLength, material.length));
    }

    /// {@return `length` bytes of the TLS 1.2 PRF, `P_hash(secret, label || seed)` (RFC 5246 section 5)}
    ///
    /// @param mac    the JCA name of the HMAC
    /// @param secret the secret
    /// @param label  the ASCII label
    /// @param seed   the seed
    /// @param length the output length
    static byte[] prf(String mac, byte[] secret, String label, byte[] seed, int length) {
        var labelled = concat(label.getBytes(StandardCharsets.US_ASCII), seed);
        var hmac = hmac(mac, secret);
        var out = new ByteArrayOutputStream();
        var a = labelled;
        while (out.size() < length) {
            a = hmac.doFinal(a);
            hmac.update(a);
            out.writeBytes(hmac.doFinal(labelled));
        }
        return Arrays.copyOf(out.toByteArray(), length);
    }

    /// {@return `length` bytes of the DTLS 1.2 exporter with no context: `PRF(master_secret, label, client_random ||
    /// server_random)` (RFC 5705 section 4)}
    ///
    /// @param mac          the JCA name of the HMAC of the suite's PRF
    /// @param masterSecret the master secret
    /// @param clientRandom the client random
    /// @param serverRandom the server random
    /// @param label        the label
    /// @param length       the output length
    static byte[] export12(String mac, byte[] masterSecret, byte[] clientRandom, byte[] serverRandom, String label,
                           int length) {
        return prf(mac, masterSecret, label, concat(clientRandom, serverRandom), length);
    }

    /// {@return `HKDF-Expand-Label(secret, label, context, length)`: HKDF-Expand (RFC 5869 section 2.3) over the
    /// `HkdfLabel` of RFC 8446 section 7.1, whose label is `prefix` then `label`: `tls13 ` in TLS 1.3, `dtls13` in DTLS
    /// 1.3 (RFC 9147 section 5.9)}
    ///
    /// @param mac     the JCA name of the HMAC
    /// @param prefix  the label prefix
    /// @param secret  the secret, the HKDF pseudorandom key
    /// @param label   the label
    /// @param context the context
    /// @param length  the output length, at most 255 times the hash length
    static byte[] expandLabel(String mac, String prefix, byte[] secret, String label, byte[] context, int length) {
        var fullLabel = (prefix + label).getBytes(StandardCharsets.US_ASCII);
        var info = new ByteArrayOutputStream();
        info.write(length >>> 8);
        info.write(length);
        info.write(fullLabel.length);
        info.writeBytes(fullLabel);
        info.write(context.length);
        info.writeBytes(context);
        var infoBytes = info.toByteArray();
        var hmac = hmac(mac, secret);
        var out = new ByteArrayOutputStream();
        var previous = new byte[0];
        for (var counter = 1; out.size() < length; counter++) {
            hmac.update(previous);
            hmac.update(infoBytes);
            hmac.update((byte) counter);
            previous = hmac.doFinal();
            out.writeBytes(previous);
        }
        return Arrays.copyOf(out.toByteArray(), length);
    }

    /// {@return `length` bytes of the DTLS 1.3 exporter with no context, from a label's derived secret
    /// `Derive-Secret(exporter_master_secret, label, "")`: `HKDF-Expand-Label(secret, "exporter", Hash(""), length)`
    /// (RFC 8446 section 7.5, with the prefix of RFC 9147 section 5.9)}
    ///
    /// @param mac         the JCA name of the HMAC of the suite's hash
    /// @param labelSecret the label's derived secret
    /// @param length      the output length
    static byte[] export13(String mac, byte[] labelSecret, int length) {
        return expandLabel(mac, DTLS13, labelSecret, "exporter", hash(mac, new byte[0]), length);
    }

    /// {@return the application traffic secret of the next epoch: `HKDF-Expand-Label(secret, "traffic upd", "",
    /// Hash.length)` (RFC 8446 section 7.2, with the prefix of RFC 9147 section 5.9)}
    ///
    /// @param mac    the JCA name of the HMAC of the suite's hash
    /// @param secret the current application traffic secret
    static byte[] nextTrafficSecret(String mac, byte[] secret) {
        return expandLabel(mac, DTLS13, secret, "traffic upd", new byte[0], hashLength(mac));
    }

    /// {@return the record number key of a DTLS 1.3 traffic secret: `HKDF-Expand-Label(secret, "sn", "", key_length)`
    /// (RFC 9147 section 4.2.3)}
    ///
    /// @param mac       the JCA name of the HMAC of the suite's hash
    /// @param secret    the traffic secret
    /// @param keyLength the suite's AEAD key length ([#keyLength13(int)])
    static byte[] snKey(String mac, byte[] secret, int keyLength) {
        return expandLabel(mac, DTLS13, secret, "sn", new byte[0], keyLength);
    }

    /// {@return the 16-byte mask that encrypts a DTLS 1.3 record number (RFC 9147 section 4.2.3)}: `AES-ECB(sn_key,
    /// sample)` for the AES suites, and for ChaCha20-Poly1305 the ChaCha20 keystream under `sn_key` with the first four
    /// bytes of the sample as the little-endian block counter and the other twelve as the nonce
    ///
    /// @param suite  the suite's IANA number
    /// @param snKey  the record number key
    /// @param sample the first [#MASK_SAMPLE] bytes of the record's ciphertext
    static byte[] snMask(int suite, byte[] snKey, byte[] sample) {
        try {
            if (suite == 0x1303) {
                var counter = sample[0] & 0xFF | (sample[1] & 0xFF) << 8 | (sample[2] & 0xFF) << 16
                        | (sample[3] & 0xFF) << 24;
                var cipher = Cipher.getInstance("ChaCha20");
                cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(snKey, "ChaCha20"),
                        new ChaCha20ParameterSpec(Arrays.copyOfRange(sample, 4, MASK_SAMPLE), counter));
                return cipher.doFinal(new byte[MASK_SAMPLE]);
            }
            var cipher = Cipher.getInstance("AES/ECB/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(snKey, "AES"));
            return cipher.doFinal(sample, 0, MASK_SAMPLE);
        } catch (GeneralSecurityException exception) {
            throw new AssertionError("the JDK refused the record number mask of suite " + suite, exception);
        }
    }

    /// {@return the full record number whose low `bits` bits are `low`: of the numbers with those bits, the closest to
    /// `expected`, the number after the highest the sender used so far (RFC 9147 section 4.2.2), never negative}
    ///
    /// @param low      the record number's low bits, as the header carries them once unmasked
    /// @param bits     8 or 16
    /// @param expected the expected number, zero or more
    static long recordNumber(int low, int bits, long expected) {
        var span = 1L << bits;
        var candidate = (expected & -span) | (low & (span - 1));
        var best = candidate;
        for (var other : new long[]{candidate - span, candidate + span}) {
            if (other >= 0 && Math.abs(other - expected) < Math.abs(best - expected)) {
                best = other;
            }
        }
        return best;
    }

    /// {@return the least time a sender waits before the `expiries`-th retransmission in a row on its timer, with no
    /// datagram from its peer in between}: the timer starts at `initialNanos` and doubles at each expiry, up to no less
    /// than `capNanos` (RFC 6347 section 4.2.4.1, RFC 9147 section 5.8.2)
    ///
    /// @param expiries     the expiries in a row, 1 for the first retransmission after a transmission
    /// @param initialNanos the initial timer
    /// @param capNanos     the timer's upper limit, 60 s
    static long retransmitFloor(int expiries, long initialNanos, long capNanos) {
        var floor = initialNanos;
        for (var i = 1; i < expiries && floor < capNanos; i++) {
            floor *= 2;
        }
        return Math.min(floor, capNanos);
    }

    private static Mac hmac(String mac, byte[] key) {
        try {
            var hmac = Mac.getInstance(mac);
            hmac.init(new SecretKeySpec(key, mac));
            return hmac;
        } catch (GeneralSecurityException exception) {
            throw new AssertionError("the JDK refused " + mac, exception);
        }
    }

    private static byte[] hash(String mac, byte[] data) {
        try {
            return MessageDigest.getInstance(mac.equals("HmacSHA384") ? "SHA-384" : "SHA-256").digest(data);
        } catch (GeneralSecurityException exception) {
            throw new AssertionError("the JDK has no digest of " + mac, exception);
        }
    }

    private static int hashLength(String mac) {
        return mac.equals("HmacSHA384") ? 48 : 32;
    }

    private static byte[] concat(byte[] first, byte[] second) {
        var bytes = Arrays.copyOf(first, first.length + second.length);
        System.arraycopy(second, 0, bytes, first.length, second.length);
        return bytes;
    }

    /// {@return the epoch that the two low bits of a unified header name, given the newest epoch of the sender so
    /// far}: the value with those low bits that is closest to `current` and at most one past it, since a sender moves
    /// one epoch at a time and never sends under a newer one before its `KeyUpdate` is acknowledged (RFC 9147
    /// sections 4.2.2 and 8)
    ///
    /// @param lowBits the two low bits
    /// @param current the newest epoch the sender used so far
    static long epoch(int lowBits, long current) {
        var base = current - Math.floorMod(current, 4);
        long best = -1;
        for (var candidate = base - 4 + lowBits; candidate <= current + 1; candidate += 4) {
            if (candidate >= 0 && (best < 0 || Math.abs(candidate - current) <= Math.abs(best - current))) {
                best = candidate;
            }
        }
        return best;
    }

    /// {@return the packet index an SRTP receiver estimates for a sequence number, or `-1` when the estimate is no
    /// index}: RFC 3711 Appendix A, from the highest index authenticated so far, `s_l` its low 16 bits and `ROC` the
    /// rest, `v` being `ROC - 1`, `ROC` or `ROC + 1`
    ///
    /// @param highest  the highest index the receiver authenticated, `-1` for none: the rollover counter is then 0
    ///                 (RFC 3711 section 3.3.1)
    /// @param sequence the packet's 16-bit sequence number
    static long estimate(long highest, int sequence) {
        if (highest < 0) {
            return sequence;
        }
        var roc = highest >>> 16;
        var sl = (int) (highest & 0xFFFF);
        long v;
        if (sl < 32_768) {
            v = sequence - sl > 32_768 ? roc - 1 : roc;
        } else {
            v = sl - 32_768 > sequence ? roc + 1 : roc;
        }
        if (v < 0 || v > 0xFFFF_FFFFL) {
            return -1;
        }
        return v << 16 | sequence;
    }

    /// {@return the most a DTLS handshake may take, in nanoseconds, under the retransmission rule of RFC 9147 section
    /// 5.8.2 and RFC 6347 section 4.2.4.1, with a factor of 2}
    ///
    /// The handshake needs `trips` one-way trips of at most `oneWayNanos` each. Each expiry of a retransmission timer
    /// waits at most the timer, which starts at `initialNanos` and doubles at each expiry up to `capNanos`; the
    /// timers expire at most once for each lost datagram, plus, on each trip, the expiries a round trip at least as
    /// long as the timer causes before the timer has grown past it (none when the initial timer is longer than two
    /// trips), so the waits are at most the first `losses + trips * that` timer values, which a single timer bounds
    /// since they double. On a path that loses nothing and is quicker than the timer the bound is twice the trips.
    ///
    /// @param trips        the one-way trips of the handshake
    /// @param oneWayNanos  the longest one-way travel of a datagram
    /// @param losses       the datagrams the links lost
    /// @param initialNanos the initial retransmission timer
    /// @param capNanos     the largest retransmission timer
    static long handshakeBound(int trips, long oneWayNanos, long losses, long initialNanos, long capNanos) {
        var spurious = 0;
        while (initialNanos * (1L << spurious) <= 2 * oneWayNanos && spurious < 30) {
            spurious++;
        }
        var expiries = losses + (long) trips * spurious;
        long waits = 0;
        var timer = initialNanos;
        for (long i = 0; i < expiries; i++) {
            waits += timer;
            timer = Math.min(capNanos, timer * 2);
            if (waits > Long.MAX_VALUE / 4) {
                break;
            }
        }
        return 2 * (trips * oneWayNanos + waits);
    }
}
