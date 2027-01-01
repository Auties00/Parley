package com.github.auties00.parley.stacks;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;

/// A reading of the STUN and TURN messages on the wire written from RFC 8489 and RFC 8656 alone, without Parley's STUN
/// codec, so the stacks tests can check what Parley's TURN client sent and what coturn answered.
///
/// A datagram is a STUN message (first two bits zero, the magic cookie at byte 4, section 5 of RFC 8489), a
/// ChannelData message (first two bits `01`, a channel number `0x4000` to `0x7FFF`, RFC 8656 section 12.4), or
/// neither.
final class StunReading {
    /// The magic cookie of RFC 8489 section 5.
    static final int MAGIC_COOKIE = 0x2112A442;

    /// The methods of RFC 8489 section 18.2 and RFC 8656 section 17, as their registry numbers.
    static final int BINDING = 0x001;
    static final int ALLOCATE = 0x003;
    static final int REFRESH = 0x004;
    static final int SEND = 0x006;
    static final int DATA = 0x007;
    static final int CREATE_PERMISSION = 0x008;
    static final int CHANNEL_BIND = 0x009;

    /// The classes of RFC 8489 section 5: the C1 and C0 bits.
    static final int REQUEST = 0;
    static final int INDICATION = 1;
    static final int SUCCESS = 2;
    static final int ERROR = 3;

    /// The attributes of RFC 8489 section 18.3 and RFC 8656 section 18 the tests read.
    static final int MAPPED_ADDRESS = 0x0001;
    static final int USERNAME = 0x0006;
    static final int MESSAGE_INTEGRITY = 0x0008;
    static final int ERROR_CODE = 0x0009;
    static final int CHANNEL_NUMBER = 0x000C;
    static final int LIFETIME = 0x000D;
    static final int XOR_PEER_ADDRESS = 0x0012;
    static final int DATA_ATTRIBUTE = 0x0013;
    static final int REALM = 0x0014;
    static final int NONCE = 0x0015;
    static final int XOR_RELAYED_ADDRESS = 0x0016;
    static final int XOR_MAPPED_ADDRESS = 0x0020;
    static final int SOFTWARE = 0x8022;
    static final int FINGERPRINT = 0x8028;

    /// The ICE attributes of RFC 8445 section 16.1 the tests read: the role an agent claims on each Binding request.
    static final int ICE_CONTROLLED = 0x8029;
    static final int ICE_CONTROLLING = 0x802A;

    /// The ERROR-CODE of a Binding error response that reports a role conflict (RFC 8445 section 7.3.1.1).
    static final int ROLE_CONFLICT = 487;

    private StunReading() {
    }

    /// One attribute.
    ///
    /// @param type  the attribute type
    /// @param value the value, without padding
    record Attribute(int type, byte[] value) {
    }

    /// One STUN message.
    ///
    /// @param method        the method, the twelve M bits of the type
    /// @param messageClass  the class, [#REQUEST], [#INDICATION], [#SUCCESS] or [#ERROR]
    /// @param transactionId the 96-bit transaction ID, in hexadecimal
    /// @param attributes    the attributes, in order
    record Message(int method, int messageClass, String transactionId, List<Attribute> attributes) {
        /// {@return the value of the first attribute of `type`, or empty}
        Optional<byte[]> attribute(int type) {
            return attributes.stream().filter(attribute -> attribute.type() == type).findFirst()
                    .map(Attribute::value);
        }

        /// {@return the ERROR-CODE of an error response, class times 100 plus number (RFC 8489 section 14.8)}
        OptionalInt errorCode() {
            return attribute(ERROR_CODE)
                    .filter(value -> value.length >= 4)
                    .map(value -> OptionalInt.of((value[2] & 0x07) * 100 + (value[3] & 0xFF)))
                    .orElse(OptionalInt.empty());
        }

        /// {@return the LIFETIME, in seconds (RFC 8656 section 18.4)}
        OptionalLong lifetime() {
            return attribute(LIFETIME)
                    .filter(value -> value.length == 4)
                    .map(value -> OptionalLong.of(Integer.toUnsignedLong(ByteBuffer.wrap(value).getInt())))
                    .orElse(OptionalLong.empty());
        }

        /// {@return the CHANNEL-NUMBER (RFC 8656 section 18.1)}
        OptionalInt channelNumber() {
            return attribute(CHANNEL_NUMBER)
                    .filter(value -> value.length == 4)
                    .map(value -> OptionalInt.of(((value[0] & 0xFF) << 8) | (value[1] & 0xFF)))
                    .orElse(OptionalInt.empty());
        }

        /// {@return a text attribute, UTF-8 (USERNAME, REALM, NONCE, SOFTWARE)}
        Optional<String> text(int type) {
            return attribute(type).map(value -> new String(value, java.nio.charset.StandardCharsets.UTF_8));
        }

        /// {@return an XOR address attribute, decoded by RFC 8489 section 14.2: the port XORed with the cookie's
        /// high 16 bits, an IPv4 address with the cookie, an IPv6 one with the cookie and the transaction ID}
        Optional<InetSocketAddress> xorAddress(int type) {
            return attribute(type).flatMap(value -> decodeXorAddress(value, transactionId));
        }

        /// {@return whether this message is of `method` and `messageClass`}
        boolean is(int method, int messageClass) {
            return this.method == method && this.messageClass == messageClass;
        }
    }

    /// {@return the STUN message `datagram` holds, or empty when it is not one}
    static Optional<Message> parse(byte[] datagram) {
        if (datagram.length < 20 || (datagram[0] & 0xC0) != 0) {
            return Optional.empty();
        }
        var buffer = ByteBuffer.wrap(datagram);
        var type = buffer.getShort() & 0xFFFF;
        var length = buffer.getShort() & 0xFFFF;
        if (buffer.getInt() != MAGIC_COOKIE || length % 4 != 0 || 20 + length > datagram.length) {
            return Optional.empty();
        }
        var transaction = new byte[12];
        buffer.get(transaction);
        var method = (type & 0x000F) | ((type & 0x00E0) >> 1) | ((type & 0x3E00) >> 2);
        var messageClass = ((type & 0x0100) >> 7) | ((type & 0x0010) >> 4);
        var attributes = new ArrayList<Attribute>();
        var end = 20 + length;
        while (buffer.position() + 4 <= end) {
            var attributeType = buffer.getShort() & 0xFFFF;
            var attributeLength = buffer.getShort() & 0xFFFF;
            if (buffer.position() + attributeLength > end) {
                return Optional.empty();
            }
            var value = new byte[attributeLength];
            buffer.get(value);
            attributes.add(new Attribute(attributeType, value));
            buffer.position(Math.min(end, buffer.position() + ((4 - attributeLength % 4) % 4)));
        }
        return Optional.of(new Message(method, messageClass, HexFormat.of().formatHex(transaction),
                List.copyOf(attributes)));
    }

    /// {@return the channel number of a ChannelData message (RFC 8656 section 12.4), or empty when `datagram` is not
    /// one: a header of four bytes, the number `0x4000` to `0x7FFF`, and a length that fits the datagram}
    static OptionalInt channelData(byte[] datagram) {
        if (datagram.length < 4 || (datagram[0] & 0xC0) != 0x40) {
            return OptionalInt.empty();
        }
        var number = ((datagram[0] & 0xFF) << 8) | (datagram[1] & 0xFF);
        var length = ((datagram[2] & 0xFF) << 8) | (datagram[3] & 0xFF);
        return 4 + length <= datagram.length ? OptionalInt.of(number) : OptionalInt.empty();
    }

    /// {@return a Binding request with no attribute (RFC 8489 section 5), which a STUN server answers}
    static byte[] bindingRequest(byte[] transactionId) {
        var buffer = ByteBuffer.allocate(20);
        buffer.putShort((short) 0x0001).putShort((short) 0).putInt(MAGIC_COOKIE).put(transactionId);
        return buffer.array();
    }

    private static Optional<InetSocketAddress> decodeXorAddress(byte[] value, String transactionId) {
        if (value.length < 8) {
            return Optional.empty();
        }
        var family = value[1] & 0xFF;
        var port = (((value[2] & 0xFF) << 8) | (value[3] & 0xFF)) ^ (MAGIC_COOKIE >>> 16);
        var mask = ByteBuffer.allocate(16).putInt(MAGIC_COOKIE).put(HexFormat.of().parseHex(transactionId)).array();
        byte[] address;
        if (family == 0x01 && value.length == 8) {
            address = new byte[4];
        } else if (family == 0x02 && value.length == 20) {
            address = new byte[16];
        } else {
            return Optional.empty();
        }
        for (var index = 0; index < address.length; index++) {
            address[index] = (byte) (value[4 + index] ^ mask[index]);
        }
        try {
            return Optional.of(new InetSocketAddress(InetAddress.getByAddress(address), port));
        } catch (UnknownHostException impossible) {
            throw new AssertionError(impossible);
        }
    }
}
