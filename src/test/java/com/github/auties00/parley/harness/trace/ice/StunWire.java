package com.github.auties00.parley.harness.trace.ice;

import java.io.ByteArrayOutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.zip.CRC32;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/// A STUN and TURN codec written from RFC 8489, RFC 8445, RFC 8656 and RFC 7983 alone, with no Parley code: the reader
/// the ICE wire monitor judges every datagram with, and the writer of the trace's TURN server.
///
/// The reader is strict where the RFCs put a rule on the sender (a length that is no multiple of four, an attribute
/// that runs past the message, a FINGERPRINT that is not last, an attribute after MESSAGE-INTEGRITY other than
/// MESSAGE-INTEGRITY-SHA256 and FINGERPRINT) and reports what broke rather than repairing it.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN)
/// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for DTLS-SRTP
public final class StunWire {
    /// The magic cookie, RFC 8489 section 5.
    static final int MAGIC_COOKIE = 0x2112A442;

    /// The value FINGERPRINT is XORed with, RFC 8489 section 14.7.
    static final long FINGERPRINT_XOR = 0x5354554EL;

    /// Classes, RFC 8489 section 5.
    static final int REQUEST = 0;
    static final int INDICATION = 1;
    static final int SUCCESS = 2;
    static final int ERROR = 3;

    /// Methods, RFC 8489 section 18.2 and RFC 8656 section 17.
    static final int BINDING = 0x001;
    static final int ALLOCATE = 0x003;
    static final int REFRESH = 0x004;
    static final int SEND = 0x006;
    static final int DATA = 0x007;
    static final int CREATE_PERMISSION = 0x008;
    static final int CHANNEL_BIND = 0x009;

    /// Attributes, RFC 8489 section 18.3, RFC 8445 section 16.1, RFC 8656 section 18.
    static final int MAPPED_ADDRESS = 0x0001;
    static final int USERNAME = 0x0006;
    static final int MESSAGE_INTEGRITY = 0x0008;
    static final int ERROR_CODE = 0x0009;
    static final int UNKNOWN_ATTRIBUTES = 0x000A;
    static final int CHANNEL_NUMBER = 0x000C;
    static final int LIFETIME = 0x000D;
    static final int XOR_PEER_ADDRESS = 0x0012;
    static final int DATA_ATTRIBUTE = 0x0013;
    static final int REALM = 0x0014;
    static final int NONCE = 0x0015;
    static final int XOR_RELAYED_ADDRESS = 0x0016;
    static final int REQUESTED_ADDRESS_FAMILY = 0x0017;
    static final int EVEN_PORT = 0x0018;
    static final int REQUESTED_TRANSPORT = 0x0019;
    static final int DONT_FRAGMENT = 0x001A;
    static final int MESSAGE_INTEGRITY_SHA256 = 0x001C;
    static final int PASSWORD_ALGORITHM = 0x001D;
    static final int USERHASH = 0x001E;
    static final int XOR_MAPPED_ADDRESS = 0x0020;
    static final int RESERVATION_TOKEN = 0x0022;
    static final int PRIORITY = 0x0024;
    static final int USE_CANDIDATE = 0x0025;
    static final int ADDITIONAL_ADDRESS_FAMILY = 0x8000;
    static final int PASSWORD_ALGORITHMS = 0x8002;
    static final int SOFTWARE = 0x8022;
    static final int FINGERPRINT = 0x8028;
    static final int ICE_CONTROLLED = 0x8029;
    static final int ICE_CONTROLLING = 0x802A;

    private StunWire() {
        throw new AssertionError("StunWire cannot be instantiated");
    }

    /// A datagram the reader refused, with the rule it breaks.
    static final class Malformed extends Exception {
        Malformed(String message) {
            super(message);
        }
    }

    /// One attribute.
    ///
    /// @param type   the type
    /// @param value  the value, without padding
    /// @param offset the offset of the attribute's header in the message
    record Attribute(int type, byte[] value, int offset) {
    }

    /// One decoded message.
    ///
    /// @param messageClass  the class, [#REQUEST] to [#ERROR]
    /// @param method        the method
    /// @param transactionId the 12-byte transaction id
    /// @param attributes    the attributes, in order
    /// @param raw           the whole message
    record Message(int messageClass, int method, byte[] transactionId, List<Attribute> attributes, byte[] raw) {
        /// {@return the first attribute of a type}
        Optional<Attribute> first(int type) {
            for (var attribute : attributes) {
                if (attribute.type() == type) {
                    return Optional.of(attribute);
                }
            }
            return Optional.empty();
        }

        /// {@return every attribute of a type}
        List<Attribute> all(int type) {
            var found = new ArrayList<Attribute>();
            for (var attribute : attributes) {
                if (attribute.type() == type) {
                    found.add(attribute);
                }
            }
            return found;
        }

        boolean has(int type) {
            return first(type).isPresent();
        }

        /// {@return an attribute's value as UTF-8 text}
        Optional<String> text(int type) {
            return first(type).map(attribute -> new String(attribute.value(), StandardCharsets.UTF_8));
        }

        /// {@return the transaction id as hex, a key for maps}
        String transaction() {
            return HexFormat.of().formatHex(transactionId);
        }

        /// {@return an XOR address attribute, decoded}
        Optional<InetSocketAddress> xorAddress(int type) {
            return first(type).flatMap(attribute -> decodeXorAddress(attribute.value(), transactionId));
        }

        /// {@return the error code, `class * 100 + number`, of an error response}
        int errorCode() {
            return first(ERROR_CODE).filter(attribute -> attribute.value().length >= 4)
                    .map(attribute -> (attribute.value()[2] & 0x07) * 100 + (attribute.value()[3] & 0xFF))
                    .orElse(-1);
        }

        /// {@return the four-byte unsigned value of an attribute, such as LIFETIME or PRIORITY}
        Optional<Long> u32(int type) {
            return first(type).filter(attribute -> attribute.value().length == 4).map(attribute -> {
                var value = attribute.value();
                return (long) (value[0] & 0xFF) << 24 | (value[1] & 0xFF) << 16 | (value[2] & 0xFF) << 8
                        | value[3] & 0xFF;
            });
        }

        /// {@return the eight-byte tie-breaker of ICE-CONTROLLING or ICE-CONTROLLED, unsigned as hex}
        Optional<String> tieBreaker(int type) {
            return first(type).filter(attribute -> attribute.value().length == 8)
                    .map(attribute -> HexFormat.of().formatHex(attribute.value()));
        }

        /// {@return the channel number of CHANNEL-NUMBER}
        Optional<Integer> channelNumber() {
            return first(CHANNEL_NUMBER).filter(attribute -> attribute.value().length == 4)
                    .map(attribute -> (attribute.value()[0] & 0xFF) << 8 | attribute.value()[1] & 0xFF);
        }

        @Override
        public String toString() {
            return String.format("%s %s tx=%s", methodName(method), className(messageClass), transaction());
        }
    }

    /// {@return whether a datagram's first byte puts it in the STUN range of RFC 7983, `0..3`}
    static boolean isStunRange(byte[] datagram) {
        return datagram.length > 0 && (datagram[0] & 0xFF) <= 3;
    }

    /// {@return whether a datagram's first byte puts it in the TURN channel range of RFC 7983, `64..79`}
    static boolean isChannelRange(byte[] datagram) {
        return datagram.length > 0 && (datagram[0] & 0xFF) >= 64 && (datagram[0] & 0xFF) <= 79;
    }

    /// Decodes a STUN message.
    ///
    /// @param datagram the datagram
    /// @return the message
    /// @throws Malformed if the datagram breaks a rule of RFC 8489 sections 5 and 14 on how a message is laid out
    static Message decode(byte[] datagram) throws Malformed {
        if (datagram.length < 20) {
            throw new Malformed("shorter than the 20-byte header (RFC 8489 5): " + datagram.length + " bytes");
        }
        var type = u16(datagram, 0);
        if ((type & 0xC000) != 0) {
            throw new Malformed("the two most significant bits of the type are not zero (RFC 8489 5)");
        }
        var length = u16(datagram, 2);
        if (length % 4 != 0) {
            throw new Malformed("the message length " + length + " is no multiple of 4 (RFC 8489 5)");
        }
        if (length + 20 != datagram.length) {
            throw new Malformed("the message length " + length + " does not match the " + datagram.length
                    + "-byte datagram (RFC 8489 5)");
        }
        if (u32(datagram, 4) != MAGIC_COOKIE) {
            throw new Malformed("no magic cookie (RFC 8489 5)");
        }
        var messageClass = (type >> 4 & 1) | (type >> 7 & 2);
        var method = (type & 0x000F) | (type & 0x00E0) >> 1 | (type & 0x3E00) >> 2;
        var transactionId = Arrays.copyOfRange(datagram, 8, 20);
        var attributes = new ArrayList<Attribute>();
        var offset = 20;
        var afterIntegrity = false;
        var afterFingerprint = false;
        while (offset < datagram.length) {
            if (offset + 4 > datagram.length) {
                throw new Malformed("an attribute header runs past the message at " + offset + " (RFC 8489 14)");
            }
            var attributeType = u16(datagram, offset);
            var attributeLength = u16(datagram, offset + 2);
            var end = offset + 4 + attributeLength;
            if (end > datagram.length) {
                throw new Malformed("attribute 0x" + Integer.toHexString(attributeType) + " of " + attributeLength
                        + " bytes runs past the message (RFC 8489 14)");
            }
            var padded = offset + 4 + (attributeLength + 3) / 4 * 4;
            if (padded > datagram.length) {
                throw new Malformed("the padding of attribute 0x" + Integer.toHexString(attributeType)
                        + " runs past the message (RFC 8489 14)");
            }
            if (afterFingerprint) {
                throw new Malformed("attribute 0x" + Integer.toHexString(attributeType)
                        + " follows FINGERPRINT, which must be last (RFC 8489 14.7)");
            }
            if (afterIntegrity && attributeType != FINGERPRINT && attributeType != MESSAGE_INTEGRITY_SHA256) {
                throw new Malformed("attribute 0x" + Integer.toHexString(attributeType)
                        + " follows MESSAGE-INTEGRITY, which only MESSAGE-INTEGRITY-SHA256 and FINGERPRINT may "
                        + "(RFC 8489 14.5)");
            }
            attributes.add(new Attribute(attributeType, Arrays.copyOfRange(datagram, offset + 4, end), offset));
            if (attributeType == MESSAGE_INTEGRITY) {
                if (attributeLength != 20) {
                    throw new Malformed("MESSAGE-INTEGRITY of " + attributeLength + " bytes, not 20 (RFC 8489 14.5)");
                }
                afterIntegrity = true;
            }
            if (attributeType == FINGERPRINT) {
                if (attributeLength != 4) {
                    throw new Malformed("FINGERPRINT of " + attributeLength + " bytes, not 4 (RFC 8489 14.7)");
                }
                afterFingerprint = true;
            }
            offset = padded;
        }
        return new Message(messageClass, method, transactionId, List.copyOf(attributes), datagram.clone());
    }

    /// {@return whether a message's FINGERPRINT is the CRC-32 of the message before it XOR `0x5354554E`; empty when it
    /// has none}
    static Optional<Boolean> fingerprintValid(Message message) {
        var attribute = message.first(FINGERPRINT);
        if (attribute.isEmpty()) {
            return Optional.empty();
        }
        var raw = message.raw();
        var crc = new CRC32();
        crc.update(raw, 0, attribute.get().offset());
        var expected = (crc.getValue() ^ FINGERPRINT_XOR) & 0xFFFFFFFFL;
        return Optional.of(expected == (u32(attribute.get().value(), 0) & 0xFFFFFFFFL));
    }

    /// {@return whether a message's MESSAGE-INTEGRITY is the HMAC-SHA1 under `key` of the message up to it, with the
    /// length field covering it (RFC 8489 14.5); empty when it has none}
    static Optional<Boolean> integrityValid(Message message, byte[] key) {
        var attribute = message.first(MESSAGE_INTEGRITY);
        if (attribute.isEmpty()) {
            return Optional.empty();
        }
        var expected = integrity(message.raw(), attribute.get().offset(), key);
        return Optional.of(MessageDigest.isEqual(expected, attribute.get().value()));
    }

    /// {@return the MESSAGE-INTEGRITY value of the first `offset` bytes of `raw`, with the length field set to end
    /// right after the attribute}
    private static byte[] integrity(byte[] raw, int offset, byte[] key) {
        var covered = Arrays.copyOf(raw, offset);
        var length = offset + 24 - 20;
        covered[2] = (byte) (length >> 8);
        covered[3] = (byte) length;
        try {
            var mac = Mac.getInstance("HmacSHA1");
            // SecretKeySpec refuses an empty key; HMAC pads a key with zeros, so one zero byte is the same key
            mac.init(new SecretKeySpec(key.length == 0 ? new byte[1] : key, "HmacSHA1"));
            return mac.doFinal(covered);
        } catch (GeneralSecurityException exception) {
            throw new AssertionError("HmacSHA1 is a JDK algorithm", exception);
        }
    }

    /// {@return the short-term key of a password: its UTF-8 bytes, RFC 8489 9.1.1 (OpaqueString of an ASCII password
    /// is the password)}
    static byte[] shortTermKey(String password) {
        return password.getBytes(StandardCharsets.UTF_8);
    }

    /// {@return the long-term key, `MD5(username ":" realm ":" password)`, RFC 8489 9.2.2}
    static byte[] longTermKey(String username, String realm, String password) {
        try {
            return MessageDigest.getInstance("MD5").digest((username + ":" + realm + ":" + password)
                    .getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException exception) {
            throw new AssertionError("MD5 is a JDK algorithm", exception);
        }
    }

    /// {@return an XOR address value decoded, RFC 8489 14.2; empty when the family or length is wrong}
    static Optional<InetSocketAddress> decodeXorAddress(byte[] value, byte[] transactionId) {
        if (value.length < 4) {
            return Optional.empty();
        }
        var family = value[1] & 0xFF;
        var port = u16(value, 2) ^ (MAGIC_COOKIE >>> 16);
        byte[] address;
        if (family == 1 && value.length == 8) {
            address = Arrays.copyOfRange(value, 4, 8);
            for (var i = 0; i < 4; i++) {
                address[i] ^= (byte) (MAGIC_COOKIE >>> (24 - 8 * i));
            }
        } else if (family == 2 && value.length == 20) {
            address = Arrays.copyOfRange(value, 4, 20);
            var mask = new byte[16];
            for (var i = 0; i < 4; i++) {
                mask[i] = (byte) (MAGIC_COOKIE >>> (24 - 8 * i));
            }
            System.arraycopy(transactionId, 0, mask, 4, 12);
            for (var i = 0; i < 16; i++) {
                address[i] ^= mask[i];
            }
        } else {
            return Optional.empty();
        }
        try {
            return Optional.of(new InetSocketAddress(InetAddress.getByAddress(address), port));
        } catch (UnknownHostException exception) {
            return Optional.empty();
        }
    }

    /// {@return the XOR address value of an address, RFC 8489 14.2}
    static byte[] encodeXorAddress(InetSocketAddress address, byte[] transactionId) {
        var ip = address.getAddress().getAddress();
        var value = new byte[4 + ip.length];
        value[1] = (byte) (ip.length == 4 ? 1 : 2);
        var port = address.getPort() ^ (MAGIC_COOKIE >>> 16);
        value[2] = (byte) (port >> 8);
        value[3] = (byte) port;
        var mask = new byte[16];
        for (var i = 0; i < 4; i++) {
            mask[i] = (byte) (MAGIC_COOKIE >>> (24 - 8 * i));
        }
        System.arraycopy(transactionId, 0, mask, 4, 12);
        for (var i = 0; i < ip.length; i++) {
            value[4 + i] = (byte) (ip[i] ^ mask[i]);
        }
        return value;
    }

    /// A message being written.
    static final class Writer {
        private final int messageClass;
        private final int method;
        private final byte[] transactionId;
        private final ByteArrayOutputStream attributes = new ByteArrayOutputStream();

        Writer(int messageClass, int method, byte[] transactionId) {
            this.messageClass = messageClass;
            this.method = method;
            this.transactionId = transactionId.clone();
        }

        /// Adds an attribute, padded to four bytes.
        Writer add(int type, byte[] value) {
            attributes.write(type >> 8);
            attributes.write(type);
            attributes.write(value.length >> 8);
            attributes.write(value.length);
            attributes.writeBytes(value);
            for (var i = value.length; i % 4 != 0; i++) {
                attributes.write(0);
            }
            return this;
        }

        Writer text(int type, String value) {
            return add(type, value.getBytes(StandardCharsets.UTF_8));
        }

        Writer u32(int type, long value) {
            return add(type, new byte[]{(byte) (value >> 24), (byte) (value >> 16), (byte) (value >> 8), (byte) value});
        }

        Writer error(int code, String reason) {
            var phrase = reason.getBytes(StandardCharsets.UTF_8);
            var value = new byte[4 + phrase.length];
            value[2] = (byte) (code / 100);
            value[3] = (byte) (code % 100);
            System.arraycopy(phrase, 0, value, 4, phrase.length);
            return add(ERROR_CODE, value);
        }

        Writer xor(int type, InetSocketAddress address) {
            return add(type, encodeXorAddress(address, transactionId));
        }

        /// {@return the message, with MESSAGE-INTEGRITY under `key` when it is not `null`, then FINGERPRINT}
        byte[] encode(byte[] key) {
            return encode(key, true);
        }

        /// {@return the message, with MESSAGE-INTEGRITY under `key` when it is not `null`, then FINGERPRINT when
        /// `fingerprint` is set}
        byte[] encode(byte[] key, boolean fingerprint) {
            var body = attributes.toByteArray();
            var type = (method & 0x000F) | (method & 0x0070) << 1 | (method & 0x0F80) << 2
                    | (messageClass & 1) << 4 | (messageClass & 2) << 7;
            var out = new ByteArrayOutputStream();
            out.write(type >> 8);
            out.write(type);
            out.write(0);
            out.write(0);
            out.write(MAGIC_COOKIE >>> 24);
            out.write(MAGIC_COOKIE >>> 16);
            out.write(MAGIC_COOKIE >>> 8);
            out.write(MAGIC_COOKIE);
            out.writeBytes(transactionId);
            out.writeBytes(body);
            var message = out.toByteArray();
            if (key != null) {
                var mac = integrity(message, message.length, key);
                message = Arrays.copyOf(message, message.length + 24);
                message[message.length - 24] = 0x00;
                message[message.length - 23] = 0x08;
                message[message.length - 22] = 0x00;
                message[message.length - 21] = 20;
                System.arraycopy(mac, 0, message, message.length - 20, 20);
            }
            if (!fingerprint) {
                var length = message.length - 20;
                message[2] = (byte) (length >> 8);
                message[3] = (byte) length;
                return message;
            }
            var length = message.length + 8 - 20;
            message[2] = (byte) (length >> 8);
            message[3] = (byte) length;
            var crc = new CRC32();
            crc.update(message);
            var value = (crc.getValue() ^ FINGERPRINT_XOR) & 0xFFFFFFFFL;
            message = Arrays.copyOf(message, message.length + 8);
            var at = message.length - 8;
            message[at] = (byte) 0x80;
            message[at + 1] = 0x28;
            message[at + 2] = 0;
            message[at + 3] = 4;
            message[at + 4] = (byte) (value >> 24);
            message[at + 5] = (byte) (value >> 16);
            message[at + 6] = (byte) (value >> 8);
            message[at + 7] = (byte) value;
            return message;
        }
    }

    /// {@return the channel number of a ChannelData message, RFC 8656 12.4}
    static int channel(byte[] datagram) {
        return u16(datagram, 0);
    }

    /// Reads the payload of a ChannelData message received over UDP.
    ///
    /// @return the payload
    /// @throws Malformed if the length field runs past the datagram or leaves more than the padding behind
    ///                   (RFC 8656 12.4 and 12.5: over UDP the padding is optional, so a datagram is `4 + length`
    ///                   bytes, rounded up to four at most)
    static byte[] channelPayload(byte[] datagram) throws Malformed {
        if (datagram.length < 4) {
            throw new Malformed("ChannelData shorter than its 4-byte header (RFC 8656 12.4)");
        }
        var length = u16(datagram, 2);
        if (4 + length > datagram.length) {
            throw new Malformed("ChannelData length " + length + " runs past the " + datagram.length
                    + "-byte datagram (RFC 8656 12.4)");
        }
        if (datagram.length > (4 + length + 3) / 4 * 4) {
            throw new Malformed("ChannelData of length " + length + " in a " + datagram.length
                    + "-byte datagram, more than its padding (RFC 8656 12.5)");
        }
        return Arrays.copyOfRange(datagram, 4, 4 + length);
    }

    /// {@return a ChannelData message of a payload, unpadded as UDP allows}
    static byte[] channelData(int channel, byte[] payload) {
        var out = new byte[4 + payload.length];
        out[0] = (byte) (channel >> 8);
        out[1] = (byte) channel;
        out[2] = (byte) (payload.length >> 8);
        out[3] = (byte) payload.length;
        System.arraycopy(payload, 0, out, 4, payload.length);
        return out;
    }

    static String methodName(int method) {
        return switch (method) {
            case BINDING -> "Binding";
            case ALLOCATE -> "Allocate";
            case REFRESH -> "Refresh";
            case SEND -> "Send";
            case DATA -> "Data";
            case CREATE_PERMISSION -> "CreatePermission";
            case CHANNEL_BIND -> "ChannelBind";
            default -> "method-0x" + Integer.toHexString(method);
        };
    }

    static String className(int messageClass) {
        return switch (messageClass) {
            case REQUEST -> "request";
            case INDICATION -> "indication";
            case SUCCESS -> "success";
            default -> "error";
        };
    }

    static int u16(byte[] bytes, int offset) {
        return (bytes[offset] & 0xFF) << 8 | bytes[offset + 1] & 0xFF;
    }

    static int u32(byte[] bytes, int offset) {
        return (bytes[offset] & 0xFF) << 24 | (bytes[offset + 1] & 0xFF) << 16 | (bytes[offset + 2] & 0xFF) << 8
                | bytes[offset + 3] & 0xFF;
    }
}
