package com.github.auties00.parley.harness.trace.subjects;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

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

    /// The handshake type of a `HelloVerifyRequest` (RFC 6347 section 4.2.1).
    static final int HELLO_VERIFY_REQUEST = 3;

    /// The handshake type of a `ServerKeyExchange` (RFC 5246 section 7.4).
    static final int SERVER_KEY_EXCHANGE = 12;

    /// The handshake type of a `ClientKeyExchange` (RFC 5246 section 7.4).
    static final int CLIENT_KEY_EXCHANGE = 16;

    /// The handshake type of a `Finished` (RFC 5246 section 7.4, RFC 8446 appendix B.3).
    static final int FINISHED = 20;

    /// The handshake type of the synthetic `message_hash` that replaces the first `ClientHello` in the transcript
    /// after a `HelloRetryRequest` (RFC 8446 section 4.4.1).
    static final int MESSAGE_HASH = 254;

    /// The `extended_master_secret` extension (RFC 7627 section 5.1).
    static final int EXTENDED_MASTER_SECRET = 23;

    /// The `key_share` extension (RFC 8446 section 4.2.8).
    static final int KEY_SHARE = 51;

    /// The content type of handshake records (RFC 5246 section 6.2.1).
    static final int HANDSHAKE = 22;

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
            fragments.addAll(fragments(datagram, span.body(), span.body() + span.length()));
        }
        return fragments;
    }

    /// {@return the handshake fragments in the bytes `from` to `to` of `data`, the content of one handshake record}:
    /// each after a 12-byte header (RFC 6347 section 4.2.2, RFC 9147 section 5.2); a fragment that runs past `to`
    /// ends the reading
    ///
    /// @param data the bytes
    /// @param from the first byte of the content
    /// @param to   the byte after the content
    static List<Fragment> fragments(byte[] data, int from, int to) {
        var fragments = new ArrayList<Fragment>();
        var at = from;
        while (to - at >= HANDSHAKE_HEADER) {
            var type = data[at] & 0xFF;
            var length = u24(data, at + 1);
            var sequence = (data[at + 4] & 0xFF) << 8 | data[at + 5] & 0xFF;
            var offset = u24(data, at + 6);
            var fragmentLength = u24(data, at + 9);
            if (at + HANDSHAKE_HEADER + fragmentLength > to) {
                break;
            }
            fragments.add(new Fragment(type, length, sequence, offset, Arrays.copyOfRange(data,
                    at + HANDSHAKE_HEADER, at + HANDSHAKE_HEADER + fragmentLength)));
            at += HANDSHAKE_HEADER + fragmentLength;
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

    /// One handshake message, reassembled from the fragments its sender sent.
    ///
    /// @param type     the handshake type
    /// @param sequence its `message_seq`
    /// @param body     the message body, without the handshake header
    record Message(int type, int sequence, byte[] body) {
    }

    /// The handshake messages one sender sent in one association, reassembled from every copy of their fragments: the
    /// bytes of a message are those its fragments carry at their offsets (RFC 6347 section 4.2.3, RFC 9147 section
    /// 5.5); a fragment whose type or length differs from the first of its `message_seq`, or that runs past the length,
    /// marks the message as inconsistent, and it is then never complete.
    static final class Messages {
        private final Map<Integer, Partial> partials = new TreeMap<>();

        private static final class Partial {
            final int type;
            final byte[] body;
            final boolean[] covered;
            int missing;
            boolean inconsistent;

            Partial(int type, int length) {
                this.type = type;
                this.body = new byte[length];
                this.covered = new boolean[length];
                this.missing = length;
            }
        }

        /// Adds the bytes of one fragment.
        ///
        /// @param fragment the fragment
        void add(Fragment fragment) {
            var partial = partials.computeIfAbsent(fragment.sequence(), _ -> new Partial(fragment.type(),
                    fragment.length()));
            var bytes = fragment.bytes();
            if (partial.type != fragment.type() || partial.body.length != fragment.length()
                    || fragment.offset() + bytes.length > partial.body.length) {
                partial.inconsistent = true;
                return;
            }
            for (var i = 0; i < bytes.length; i++) {
                var at = fragment.offset() + i;
                if (!partial.covered[at]) {
                    partial.covered[at] = true;
                    partial.body[at] = bytes[i];
                    partial.missing--;
                } else if (partial.body[at] != bytes[i]) {
                    partial.inconsistent = true;
                }
            }
        }

        /// {@return the messages every byte of which arrived consistently, in `message_seq` order}
        List<Message> complete() {
            var messages = new ArrayList<Message>();
            partials.forEach((sequence, partial) -> {
                if (partial.missing == 0 && !partial.inconsistent) {
                    messages.add(new Message(partial.type, sequence, partial.body.clone()));
                }
            });
            return messages;
        }
    }

    /// {@return a message as the DTLS 1.2 handshake hash takes it: as if sent in one fragment, with its `message_seq`,
    /// a fragment offset of 0 and a fragment length equal to its length (RFC 6347 section 4.2.6)}
    ///
    /// @param message the message
    static byte[] dtlsMessage(Message message) {
        var body = message.body();
        var out = new ByteArrayOutputStream();
        out.write(message.type());
        writeU24(out, body.length);
        out.write(message.sequence() >>> 8);
        out.write(message.sequence());
        writeU24(out, 0);
        writeU24(out, body.length);
        out.writeBytes(body);
        return out.toByteArray();
    }

    /// {@return a message as the DTLS 1.3 transcript takes it: the TLS 1.3 handshake header of type and 24-bit length,
    /// without `message_seq`, fragment offset and fragment length (RFC 9147 section 5.2, RFC 8446 section 4)}
    ///
    /// @param type the handshake type
    /// @param body the body
    static byte[] tlsMessage(int type, byte[] body) {
        var out = new ByteArrayOutputStream();
        out.write(type);
        writeU24(out, body.length);
        out.writeBytes(body);
        return out.toByteArray();
    }

    private static void writeU24(ByteArrayOutputStream out, int value) {
        out.write(value >>> 16);
        out.write(value >>> 8);
        out.write(value);
    }

    /// {@return the extensions of a DTLS `ClientHello` or `ServerHello` body by type, in order, or `null` when the body
    /// does not parse}: a `ClientHello` is a version, the random, a session id, a cookie (DTLS 1.2) or `legacy_cookie`
    /// (DTLS 1.3), the cipher suites, the compression methods and the extensions (RFC 6347 section 4.2.1, RFC 9147
    /// section 5.3); a `ServerHello` a version, the random, a session id, the suite, the compression method and the
    /// extensions (RFC 5246 section 7.4.1.3, RFC 8446 section 4.1.3)
    ///
    /// @param type the handshake type, [#CLIENT_HELLO] or [#SERVER_HELLO]
    /// @param body the body
    static Map<Integer, byte[]> helloExtensions(int type, byte[] body) {
        var at = 34;
        if (at >= body.length) {
            return null;
        }
        at += 1 + (body[at] & 0xFF);
        if (type == CLIENT_HELLO) {
            if (at >= body.length) {
                return null;
            }
            at += 1 + (body[at] & 0xFF);
            if (at + 2 > body.length) {
                return null;
            }
            at += 2 + u16(body, at);
            if (at >= body.length) {
                return null;
            }
            at += 1 + (body[at] & 0xFF);
        } else {
            at += 3;
        }
        var extensions = new LinkedHashMap<Integer, byte[]>();
        if (at == body.length) {
            return extensions;
        }
        if (at + 2 > body.length || at + 2 + u16(body, at) != body.length) {
            return null;
        }
        at += 2;
        while (at < body.length) {
            if (at + 4 > body.length) {
                return null;
            }
            var extension = u16(body, at);
            var length = u16(body, at + 2);
            if (at + 4 + length > body.length) {
                return null;
            }
            extensions.put(extension, Arrays.copyOfRange(body, at + 4, at + 4 + length));
            at += 4 + length;
        }
        return extensions;
    }

    /// One key share: a group and its public key.
    ///
    /// @param group the group's IANA number
    /// @param key   the public key as the wire carries it
    record KeyShare(int group, byte[] key) {
    }

    /// {@return the key shares of a `ClientHello`'s `key_share` extension, or `null` when it does not parse}: a vector
    /// of a 16-bit length of entries, each a group and a key of a 16-bit length (RFC 8446 section 4.2.8)
    ///
    /// @param extension the extension's data
    static List<KeyShare> clientKeyShares(byte[] extension) {
        if (extension.length < 2 || 2 + u16(extension, 0) != extension.length) {
            return null;
        }
        var shares = new ArrayList<KeyShare>();
        var at = 2;
        while (at < extension.length) {
            if (at + 4 > extension.length) {
                return null;
            }
            var length = u16(extension, at + 2);
            if (at + 4 + length > extension.length) {
                return null;
            }
            shares.add(new KeyShare(u16(extension, at), Arrays.copyOfRange(extension, at + 4, at + 4 + length)));
            at += 4 + length;
        }
        return shares;
    }

    /// {@return the key share of a `ServerHello`'s `key_share` extension, one entry of a group and a key, or `null`
    /// when it does not parse (RFC 8446 section 4.2.8)}
    ///
    /// @param extension the extension's data
    static KeyShare serverKeyShare(byte[] extension) {
        if (extension.length < 4 || 4 + u16(extension, 2) != extension.length) {
            return null;
        }
        return new KeyShare(u16(extension, 0), Arrays.copyOfRange(extension, 4, extension.length));
    }

    /// {@return the ephemeral public key of an ECDHE `ServerKeyExchange`, or `null` when it is no named curve's}: the
    /// curve type 3 (`named_curve`), the curve and the point of an 8-bit length, then the signature (RFC 8422 section
    /// 5.4)
    ///
    /// @param body the body
    static byte[] serverKeyExchangePoint(byte[] body) {
        if (body.length < 4 || (body[0] & 0xFF) != 3 || 4 + (body[3] & 0xFF) > body.length) {
            return null;
        }
        return Arrays.copyOfRange(body, 4, 4 + (body[3] & 0xFF));
    }

    /// {@return the ephemeral public key of an ECDHE `ClientKeyExchange`, a point of an 8-bit length, or `null` when
    /// the body is not one (RFC 8422 section 5.7)}
    ///
    /// @param body the body
    static byte[] clientKeyExchangePoint(byte[] body) {
        if (body.length < 1 || 1 + (body[0] & 0xFF) != body.length) {
            return null;
        }
        return Arrays.copyOfRange(body, 1, body.length);
    }

    /// {@return the DTLS 1.2 master secret: `PRF(pre_master_secret, "extended master secret", session_hash)` when the
    /// extended master secret was negotiated (RFC 7627 section 4), else `PRF(pre_master_secret, "master secret",
    /// client_random || server_random)` (RFC 5246 section 8.1), 48 bytes}
    ///
    /// @param mac          the JCA name of the HMAC of the suite's PRF
    /// @param preMaster    the premaster secret, the ECDHE shared secret (RFC 8422 section 5.10)
    /// @param extended     whether both hellos carried `extended_master_secret`
    /// @param sessionHash  the hash of the handshake messages up to the `ClientKeyExchange`
    /// @param clientRandom the client random
    /// @param serverRandom the server random
    static byte[] masterSecret12(String mac, byte[] preMaster, boolean extended, byte[] sessionHash,
                                 byte[] clientRandom, byte[] serverRandom) {
        return extended ? prf(mac, preMaster, "extended master secret", sessionHash, 48)
                : prf(mac, preMaster, "master secret", concat(clientRandom, serverRandom), 48);
    }

    /// {@return `HKDF-Extract(salt, ikm)`, a salt of no bytes standing for a hash length of zeros (RFC 5869 section
    /// 2.2)}
    ///
    /// @param mac  the JCA name of the HMAC
    /// @param salt the salt
    /// @param ikm  the input keying material
    static byte[] hkdfExtract(String mac, byte[] salt, byte[] ikm) {
        return hmac(mac, salt.length == 0 ? new byte[hashLength(mac)] : salt).doFinal(ikm);
    }

    /// {@return `Derive-Secret(secret, label, messages)`: `HKDF-Expand-Label(secret, label, Hash(messages),
    /// Hash.length)`, given the transcript hash (RFC 8446 section 7.1)}
    ///
    /// @param mac            the JCA name of the HMAC of the suite's hash
    /// @param prefix         the label prefix ([#DTLS13], or `tls13 ` for TLS 1.3)
    /// @param secret         the secret
    /// @param label          the label
    /// @param transcriptHash the hash of the messages
    static byte[] deriveSecret(String mac, String prefix, byte[] secret, String label, byte[] transcriptHash) {
        return expandLabel(mac, prefix, secret, label, transcriptHash, hashLength(mac));
    }

    /// {@return the TLS 1.3 handshake secret of a full handshake with no PSK: `HKDF-Extract(Derive-Secret(
    /// HKDF-Extract(0, 0), "derived", ""), (EC)DHE)` (RFC 8446 section 7.1)}
    ///
    /// @param mac    the JCA name of the HMAC of the suite's hash
    /// @param prefix the label prefix
    /// @param shared the (EC)DHE shared secret
    static byte[] handshakeSecret13(String mac, String prefix, byte[] shared) {
        var early = hkdfExtract(mac, new byte[0], new byte[hashLength(mac)]);
        var derived = deriveSecret(mac, prefix, early, "derived", digest(mac, new byte[0]));
        return hkdfExtract(mac, derived, shared);
    }

    /// {@return the TLS 1.3 master secret: `HKDF-Extract(Derive-Secret(handshake_secret, "derived", ""), 0)` (RFC 8446
    /// section 7.1)}
    ///
    /// @param mac             the JCA name of the HMAC of the suite's hash
    /// @param prefix          the label prefix
    /// @param handshakeSecret the handshake secret
    static byte[] masterSecret13(String mac, String prefix, byte[] handshakeSecret) {
        var derived = deriveSecret(mac, prefix, handshakeSecret, "derived", digest(mac, new byte[0]));
        return hkdfExtract(mac, derived, new byte[hashLength(mac)]);
    }

    /// {@return a label's exporter secret, `Derive-Secret(exporter_master_secret, label, "")` (RFC 8446 section 7.5)}
    ///
    /// @param mac            the JCA name of the HMAC of the suite's hash
    /// @param exporterMaster the exporter master secret
    /// @param label          the exporter label
    static byte[] exporterSecret13(String mac, byte[] exporterMaster, String label) {
        return deriveSecret(mac, DTLS13, exporterMaster, label, digest(mac, new byte[0]));
    }

    /// {@return the write key of a traffic secret, `HKDF-Expand-Label(secret, "key", "", key_length)` (RFC 8446
    /// section 7.3)}
    ///
    /// @param mac       the JCA name of the HMAC of the suite's hash
    /// @param prefix    the label prefix
    /// @param secret    the traffic secret
    /// @param keyLength the AEAD key length
    static byte[] trafficKey(String mac, String prefix, byte[] secret, int keyLength) {
        return expandLabel(mac, prefix, secret, "key", new byte[0], keyLength);
    }

    /// {@return the write IV of a traffic secret, `HKDF-Expand-Label(secret, "iv", "", 12)` (RFC 8446 section 7.3)}
    ///
    /// @param mac    the JCA name of the HMAC of the suite's hash
    /// @param prefix the label prefix
    /// @param secret the traffic secret
    static byte[] trafficIv(String mac, String prefix, byte[] secret) {
        return expandLabel(mac, prefix, secret, "iv", new byte[0], 12);
    }

    /// {@return the per-record nonce: the 64-bit record sequence number, left-padded to the IV's length, XORed with the
    /// IV (RFC 8446 section 5.3); in DTLS 1.3 the epoch is not part of it (RFC 9147 section 4)}
    ///
    /// @param iv       the write IV
    /// @param sequence the record's sequence number
    static byte[] nonce13(byte[] iv, long sequence) {
        var nonce = iv.clone();
        for (var i = 0; i < 8; i++) {
            nonce[nonce.length - 1 - i] ^= (byte) (sequence >>> (8 * i));
        }
        return nonce;
    }

    /// The content of an opened DTLS 1.3 record.
    ///
    /// @param type    the true content type, the last non-zero byte of the `DTLSInnerPlaintext`
    /// @param content the content before it
    record Inner(int type, byte[] content) {
    }

    /// {@return the `DTLSInnerPlaintext` of a DTLS 1.3 record opened with a suite's AEAD, or `null` when it does not
    /// authenticate or holds no content type}: the additional data is the unified header with the record number in the
    /// clear (RFC 9147 section 4), the nonce [#nonce13(byte\[\], long)]; AES-GCM for `TLS_AES_128_GCM_SHA256` and
    /// `TLS_AES_256_GCM_SHA384`, ChaCha20-Poly1305 for `TLS_CHACHA20_POLY1305_SHA256` (RFC 8446 section 5.2 and
    /// appendix B.4)
    ///
    /// @param suite      the suite's IANA number
    /// @param key        the write key
    /// @param iv         the write IV
    /// @param header     the unified header, with the record number unmasked
    /// @param sequence   the full record sequence number
    /// @param ciphertext the record's ciphertext, tag included
    static Inner open13(int suite, byte[] key, byte[] iv, byte[] header, long sequence, byte[] ciphertext) {
        byte[] plain;
        try {
            var nonce = nonce13(iv, sequence);
            Cipher cipher;
            if (suite == 0x1303) {
                cipher = Cipher.getInstance("ChaCha20-Poly1305");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            } else {
                cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
            }
            cipher.updateAAD(header);
            plain = cipher.doFinal(ciphertext);
        } catch (AEADBadTagException failed) {
            return null;
        } catch (GeneralSecurityException exception) {
            throw new AssertionError("the JDK refused the AEAD of suite " + suite, exception);
        }
        var end = plain.length;
        while (end > 0 && plain[end - 1] == 0) {
            end--;
        }
        if (end == 0) {
            return null;
        }
        return new Inner(plain[end - 1] & 0xFF, Arrays.copyOf(plain, end - 1));
    }

    /// {@return the hash of the suite's HMAC over `data`: SHA-384 for `HmacSHA384`, SHA-256 otherwise}
    ///
    /// @param mac  the JCA name of the HMAC
    /// @param data the data
    static byte[] digest(String mac, byte[] data) {
        return hash(mac, data);
    }

    private static int u16(byte[] bytes, int at) {
        return (bytes[at] & 0xFF) << 8 | bytes[at + 1] & 0xFF;
    }
}
