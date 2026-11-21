package com.github.auties00.parley.stun;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.text.Normalizer;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;

/// The key that signs and verifies STUN message integrity.
///
/// A short-term credential (ICE connectivity checks) keys the HMAC with the password itself; a long-term credential
/// (TURN) keys it with a hash of the username, realm and password. Passwords and realms go through the OpaqueString
/// profile of RFC 8265 (Unicode normalization form C, non-ASCII spaces mapped to U+0020) before use.
///
/// A key holds a copy of the key bytes and hands out copies; [#toString()] never shows it. It also keeps the HMAC
/// state its bytes key, built at its first use, so signing and verifying with one key repeatedly costs neither a
/// provider lookup nor a key schedule per message: an owner that signs many messages keeps one key object rather than
/// deriving a new one per message. The state lives and dies with the key; nothing outside it retains the key bytes.
///
/// # Threading
///
/// Safe for concurrent use. One thread at a time computes with the key's own HMAC state; a thread that finds it busy
/// works on a copy of the keyed state, which is correct and only costs the copy.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc8265.html RFC 8265: Preparation, Enforcement, and Comparison of Internationalized Strings Representing Usernames and Passwords
/// @spec https://www.rfc-editor.org/rfc/rfc2104.html RFC 2104: HMAC: Keyed-Hashing for Message Authentication
public final class StunKey {
    /// The HMAC key bytes, owned by this key.
    private final byte[] key;

    /// The keyed HMAC-SHA1 state, built at first use; `null` before it or after [#forget()].
    private volatile MacState sha1;

    /// The keyed HMAC-SHA256 state, built at first use; `null` before it or after [#forget()].
    private volatile MacState sha256;

    /// Creates a key from raw bytes.
    ///
    /// @param key the HMAC key bytes, copied
    /// @throws IllegalArgumentException if `key` is empty
    public StunKey(byte[] key) {
        this.key = Objects.requireNonNull(key, "key cannot be null").clone();
        if (this.key.length == 0) {
            throw new IllegalArgumentException("a STUN key cannot be empty");
        }
    }

    /// {@return the short-term credential key of `password`: the UTF-8 bytes of its OpaqueString form}
    ///
    /// @param password the password, such as an ICE password
    public static StunKey shortTerm(String password) {
        return new StunKey(opaqueString(password).getBytes(StandardCharsets.UTF_8));
    }

    /// {@return the long-term credential key `H(username ":" OpaqueString(realm) ":" OpaqueString(password))`}
    ///
    /// The username is used as given: RFC 8489 applies OpaqueString to it before it goes into `USERNAME`, so the
    /// caller passes the form it sends.
    ///
    /// @param username  the username, as sent in `USERNAME`
    /// @param realm     the realm from the server's challenge
    /// @param password  the password
    /// @param algorithm the hash, [StunPasswordAlgorithm#MD5] unless the server negotiated another
    /// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
    public static StunKey longTerm(String username, String realm, String password, StunPasswordAlgorithm algorithm) {
        Objects.requireNonNull(username, "username cannot be null");
        Objects.requireNonNull(algorithm, "algorithm cannot be null");
        var input = username + ":" + opaqueString(realm) + ":" + opaqueString(password);
        return new StunKey(digest(algorithm.digestName(), input));
    }

    /// {@return the 32-byte `USERHASH` of a username and realm, `SHA-256(OpaqueString(username) ":"
    /// OpaqueString(realm))`}
    ///
    /// @param username the username
    /// @param realm    the realm
    /// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
    public static byte[] userHash(String username, String realm) {
        return digest("SHA-256", opaqueString(username) + ":" + opaqueString(realm));
    }

    /// {@return `value` prepared with the OpaqueString profile: non-ASCII spaces mapped to U+0020, then Unicode
    /// normalization form C}
    ///
    /// @param value the string
    /// @spec https://www.rfc-editor.org/rfc/rfc8265.html RFC 8265: Preparation, Enforcement, and Comparison of Internationalized Strings Representing Usernames and Passwords
    public static String opaqueString(String value) {
        Objects.requireNonNull(value, "value cannot be null");
        var mapped = new StringBuilder(value.length());
        value.codePoints().forEach(codePoint -> {
            if (codePoint != ' ' && Character.getType(codePoint) == Character.SPACE_SEPARATOR) {
                mapped.append(' ');
            } else {
                mapped.appendCodePoint(codePoint);
            }
        });
        return Normalizer.normalize(mapped, Normalizer.Form.NFC);
    }

    /// {@return a copy of the key bytes}
    public byte[] key() {
        return key.clone();
    }

    /// {@return the key bytes without a copy, for the codec}
    byte[] bytes() {
        return key;
    }

    /// Drops the keyed HMAC states this key built, which hold values derived from the key bytes.
    ///
    /// An owner calls it once nothing will sign or verify with the key again, as an ICE agent and a TURN client do
    /// when they replace or close a credential, so the derived states do not wait for the key to become unreachable.
    /// The key itself is left intact and stays usable: a later use builds its states again.
    public void forget() {
        sha1 = null;
        sha256 = null;
    }

    /// {@return whether this key holds a keyed HMAC state}; for tests
    boolean holdsMacState() {
        return sha1 != null || sha256 != null;
    }

    /// {@return the HMAC of the first `coveredLength` bytes of `message`, from its index `0`, with the 16-bit length
    /// field of the STUN header (its bytes 2 and 3) read as `lengthInHeader`}
    ///
    /// @param algorithm the JCA name, `HmacSHA1` or `HmacSHA256`
    byte[] hmac(String algorithm, ByteBuffer message, int coveredLength, int lengthInHeader) {
        var wantsSha256 = algorithm.equals("HmacSHA256");
        var state = wantsSha256 ? sha256 : sha1;
        if (state == null) {
            state = new MacState(algorithm, key);
            if (wantsSha256) {
                sha256 = state;
            } else {
                sha1 = state;
            }
        }
        return state.compute(message, coveredLength, lengthInHeader);
    }

    /// {@return whether `other` is a key with the same bytes}
    @Override
    public boolean equals(Object other) {
        return other instanceof StunKey that && MessageDigest.isEqual(key, that.key);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(key);
    }

    /// {@return the key length, never the key}
    @Override
    public String toString() {
        return "StunKey[" + key.length + " bytes]";
    }

    /// {@return the digest of the UTF-8 bytes of `input`}
    private static byte[] digest(String algorithm, String input) {
        try {
            return MessageDigest.getInstance(algorithm).digest(input.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException(algorithm + " unavailable", exception);
        }
    }

    /// The HMAC state one key built for one algorithm: a keyed instance the computations reuse, and a keyed
    /// prototype, never updated, that a computation copies when another thread holds the instance.
    private static final class MacState {
        /// The STUN header length; the HMAC reads the header with its length field replaced.
        private static final int HEADER_LENGTH = 20;

        /// Guards [#mac] and [#header].
        private final ReentrantLock lock = new ReentrantLock();

        /// The keyed instance the computations reuse; guarded by [#lock].
        private final Mac mac;

        /// The keyed prototype, copied by a computation that finds [#mac] busy.
        private final Mac prototype;

        /// The header copy with the length field replaced; guarded by [#lock].
        private final byte[] header = new byte[HEADER_LENGTH];

        /// Builds the keyed instances of `algorithm`.
        private MacState(String algorithm, byte[] key) {
            try {
                mac = Mac.getInstance(algorithm);
                mac.init(new SecretKeySpec(key, algorithm));
                prototype = Mac.getInstance(algorithm);
                prototype.init(new SecretKeySpec(key, algorithm));
            } catch (GeneralSecurityException exception) {
                throw new IllegalStateException(algorithm + " unavailable", exception);
            }
        }

        /// {@return the HMAC of a message}, as [StunKey#hmac(String,ByteBuffer,int,int)] describes
        private byte[] compute(ByteBuffer message, int coveredLength, int lengthInHeader) {
            if (lock.tryLock()) {
                try {
                    return compute(mac, header, message, coveredLength, lengthInHeader);
                } finally {
                    lock.unlock();
                }
            }
            Mac copy;
            try {
                copy = (Mac) prototype.clone();
            } catch (CloneNotSupportedException exception) {
                lock.lock();
                try {
                    return compute(mac, header, message, coveredLength, lengthInHeader);
                } finally {
                    lock.unlock();
                }
            }
            return compute(copy, new byte[HEADER_LENGTH], message, coveredLength, lengthInHeader);
        }

        /// {@return the HMAC `mac` computes}; `mac` is left reset and `header` overwritten
        private static byte[] compute(Mac mac, byte[] header, ByteBuffer message, int coveredLength, int lengthInHeader) {
            message.get(0, header);
            header[2] = (byte) (lengthInHeader >>> 8);
            header[3] = (byte) lengthInHeader;
            mac.update(header);
            var bodyLength = coveredLength - HEADER_LENGTH;
            if (message.hasArray()) {
                mac.update(message.array(), message.arrayOffset() + HEADER_LENGTH, bodyLength);
            } else {
                mac.update(message.slice(HEADER_LENGTH, bodyLength));
            }
            return mac.doFinal();
        }
    }
}
