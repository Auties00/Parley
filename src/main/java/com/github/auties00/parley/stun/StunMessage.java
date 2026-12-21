package com.github.auties00.parley.stun;

import com.github.auties00.parley.stun.StunAttribute.Custom;
import com.github.auties00.parley.stun.StunAttribute.ErrorCode;
import com.github.auties00.parley.stun.StunAttribute.Fingerprint;
import com.github.auties00.parley.stun.StunAttribute.MessageIntegrity;
import com.github.auties00.parley.stun.StunAttribute.MessageIntegritySha256;
import com.github.auties00.parley.stun.StunAttribute.Unknown;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.zip.CRC32;

/// A STUN message: a class, a method, a transaction id and a list of [StunAttribute]s.
///
/// A message is a 20-byte header followed by type-length-value attributes, each padded to four bytes:
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |0 0|     STUN Message Type     |         Message Length        |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                   Magic Cookie (0x2112A442)                   |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                     Transaction ID (96 bits)                  |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
/// # Building and encoding
///
/// A message is immutable. [#request(StunMethod,List)], [#indication(StunMethod,List)] and the response factories
/// build one; the `encode` methods write it, appending `MESSAGE-INTEGRITY` or `MESSAGE-INTEGRITY-SHA256` under a
/// [StunKey] and `FINGERPRINT` as the last attributes, in that order. Integrity and fingerprint attributes in the
/// attribute list are not written: they are always computed. A [StunAttribute.Custom] attribute is written by the
/// codec of the message's [#dialect()]: [StunDialect#RFC8489] for a message built from scratch, the request's for a
/// response built from it, and the one [#withDialect(StunDialect)] sets, together with that dialect's cookie, so a
/// message encoded in a dialect decodes in the same dialect.
///
/// {@snippet lang = java :
/// var request = StunMessage.request(StunMethod.BINDING, List.of(
///         new StunAttribute.Username(remoteUfrag + ":" + localUfrag),
///         new StunAttribute.Priority(priority),
///         new StunAttribute.IceControlling(tieBreaker)));
/// ByteBuffer datagram = request.encode(StunKey.shortTerm(remotePassword), StunIntegrity.HMAC_SHA1, true);
///
/// // a message of a dialect with its own attributes and cookie
/// ByteBuffer tunnelled = StunMessage.request(StunMethod.of(0x0C1), List.of(new StunAttribute.Unknown(0xC011, token)))
///         .withDialect(tunnel)
///         .encode(true);
/// }
///
/// # Decoding
///
/// [#decode(ByteBuffer)] parses without copying the packet: [StunAttribute.Data] and [StunAttribute.Unknown] values
/// are views of the buffer, and [#verifyIntegrity(StunKey)] reads the buffer. Such a message is valid only as long as
/// the buffer is, typically the duration of a [com.github.auties00.parley.net.PacketReceiver] call; [#copy()] makes
/// one that owns its bytes. Decoding checks `FINGERPRINT` when present, keeps the attributes after
/// `MESSAGE-INTEGRITY` only when they are `MESSAGE-INTEGRITY-SHA256` or `FINGERPRINT` (RFC 8489 section 14.5), and
/// ignores everything after `FINGERPRINT`.
///
/// Every method number decodes: which methods it handles is the consuming component's decision (an ICE agent
/// answers only Binding, a TURN client matches only the responses of its own methods).
/// [#decode(ByteBuffer,StunDialect)] reads a message in a [StunDialect], whose codecs decode its own attributes and
/// whose cookie the message must carry; [#decode(ByteBuffer)] reads it in [StunDialect#RFC8489].
///
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
public final class StunMessage {
    /// The magic cookie every message since RFC 5389 carries at offset 4.
    public static final int MAGIC_COOKIE = 0x2112A442;

    /// The length of the message header.
    public static final int HEADER_LENGTH = 20;

    /// The class.
    private final StunClass messageClass;

    /// The cookie at offset 4.
    private final int cookie;

    /// The dialect the message was decoded with, or the one a message built locally encodes its custom attributes
    /// with by default.
    private final StunDialect dialect;

    /// The method.
    private final StunMethod method;

    /// The transaction id.
    private final StunTransactionId transactionId;

    /// The unmodifiable attributes, in order.
    private final List<StunAttribute> attributes;

    /// The bytes the message was decoded from, its header and the length the header declares, or `null` for a
    /// message built locally; [#verifyIntegrity(StunKey)] finds the integrity attributes in them again rather than
    /// keep their offsets, which keeps every decoded message as small as before dialects existed.
    private final ByteBuffer raw;

    /// Creates a message from its parts.
    private StunMessage(StunClass messageClass, int cookie, StunDialect dialect, StunMethod method,
                        StunTransactionId transactionId, List<StunAttribute> attributes, ByteBuffer raw) {
        this.messageClass = messageClass;
        this.cookie = cookie;
        this.dialect = dialect;
        this.method = method;
        this.transactionId = transactionId;
        this.attributes = attributes;
        this.raw = raw;
    }

    /// {@return a message with the given parts, the magic cookie and the [StunDialect#RFC8489] dialect}
    ///
    /// @param messageClass  the class
    /// @param method        the method
    /// @param transactionId the transaction id
    /// @param attributes    the attributes, copied
    public static StunMessage of(StunClass messageClass, StunMethod method, StunTransactionId transactionId,
                                 List<StunAttribute> attributes) {
        return of(messageClass, MAGIC_COOKIE, StunDialect.RFC8489, method, transactionId, attributes);
    }

    /// {@return a message built locally with the given parts}
    private static StunMessage of(StunClass messageClass, int cookie, StunDialect dialect, StunMethod method,
                                  StunTransactionId transactionId, List<StunAttribute> attributes) {
        Objects.requireNonNull(messageClass, "messageClass cannot be null");
        Objects.requireNonNull(method, "method cannot be null");
        Objects.requireNonNull(transactionId, "transactionId cannot be null");
        return new StunMessage(messageClass, cookie, dialect, method, transactionId, List.copyOf(attributes), null);
    }

    /// {@return a request with a fresh random transaction id}
    ///
    /// @param method     the method
    /// @param attributes the attributes, copied
    public static StunMessage request(StunMethod method, List<StunAttribute> attributes) {
        return of(StunClass.REQUEST, method, StunTransactionId.random(), attributes);
    }

    /// {@return a request with a transaction id the caller chose}
    ///
    /// A client that resends one request under one id until it is answered, or that numbers its requests, chooses
    /// the id itself. RFC 8489 asks for random ids, as [#request(StunMethod,List)] draws, so that an off-path
    /// attacker cannot forge a response; an id the caller chooses gives that up unless the response is authenticated.
    ///
    /// @param method        the method
    /// @param transactionId the transaction id
    /// @param attributes    the attributes, copied
    public static StunMessage request(StunMethod method, StunTransactionId transactionId,
                                      List<StunAttribute> attributes) {
        return of(StunClass.REQUEST, method, transactionId, attributes);
    }

    /// {@return an indication with a fresh random transaction id}
    ///
    /// @param method     the method
    /// @param attributes the attributes, copied
    public static StunMessage indication(StunMethod method, List<StunAttribute> attributes) {
        return of(StunClass.INDICATION, method, StunTransactionId.random(), attributes);
    }

    /// {@return a success response to this request, with its method, transaction id, cookie and dialect}
    ///
    /// @param attributes the attributes, copied
    public StunMessage successResponse(List<StunAttribute> attributes) {
        return of(StunClass.SUCCESS_RESPONSE, cookie, dialect, method, transactionId, attributes);
    }

    /// {@return an error response to this request, with an `ERROR-CODE` first and then `attributes`, and the
    /// request's method, transaction id, cookie and dialect}
    ///
    /// @param code       the error code, `300..699`
    /// @param reason     the reason phrase
    /// @param attributes the other attributes, copied
    /// @throws IllegalArgumentException if `code` is outside `300..699`
    public StunMessage errorResponse(int code, String reason, List<StunAttribute> attributes) {
        var all = new ArrayList<StunAttribute>(attributes.size() + 1);
        all.add(new ErrorCode(code, reason));
        all.addAll(attributes);
        return of(StunClass.ERROR_RESPONSE, cookie, dialect, method, transactionId, all);
    }

    /// {@return a message built locally like this one but in `dialect`: its custom attributes are written by the
    /// dialect's codecs and it carries the dialect's [cookie][StunDialect#cookie()]; this message itself when it is
    /// already a message built locally with that dialect and cookie}
    ///
    /// A message encoded after this call decodes with the same dialect. The copy is not a decoded message, so
    /// [#verifyIntegrity(StunKey)] returns `false` for it.
    ///
    /// @param dialect the dialect
    public StunMessage withDialect(StunDialect dialect) {
        Objects.requireNonNull(dialect, "dialect cannot be null");
        if (raw == null && this.dialect == dialect && cookie == dialect.cookie()) {
            return this;
        }
        return new StunMessage(messageClass, dialect.cookie(), dialect, method, transactionId, attributes, null);
    }

    /// {@return a message built locally like this one but carrying `cookie` at offset 4}
    ///
    /// For a message whose cookie is not its dialect's, such as one sent to a legacy RFC 3489 agent with the first
    /// bits of a 128-bit transaction id there; [#withDialect(StunDialect)] sets a dialect together with its cookie.
    /// The copy is not a decoded message, so [#verifyIntegrity(StunKey)] returns `false` for it.
    ///
    /// @param cookie the 32 bits at offset 4
    /// @spec https://www.rfc-editor.org/rfc/rfc3489.html RFC 3489: STUN - Simple Traversal of User Datagram Protocol (UDP) Through Network Address Translators (NATs)
    public StunMessage withCookie(int cookie) {
        return new StunMessage(messageClass, cookie, dialect, method, transactionId, attributes, null);
    }

    /// {@return whether a packet looks like a STUN message}
    ///
    /// The packet is the buffer's remaining bytes, which are not moved. It qualifies when it holds at least the
    /// header, its first byte is in `0..3` (the range RFC 7983 assigns to STUN on a shared port), the magic cookie
    /// is at offset 4, and the declared length is a multiple of four that fits in the packet.
    ///
    /// @param packet the packet
    /// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
    public static boolean isStun(ByteBuffer packet) {
        return isStun(packet, 3, MAGIC_COOKIE, true);
    }

    /// {@return whether a packet has the format of a STUN message of a dialect}
    ///
    /// The packet is the buffer's remaining bytes, which are not moved. It qualifies when it holds at least the
    /// header, the two most significant bits of its first byte are zero (RFC 8489 section 5), the dialect's cookie
    /// is at offset 4, or any value is when the dialect does not require it, and the declared length is a multiple of
    /// four that fits in the packet.
    ///
    /// Unlike [#isStun(ByteBuffer)] it takes every method, although only the methods up to `0x0FF` have a first byte
    /// in `0..3`, the range RFC 7983 gives STUN on a port shared with DTLS and RTP. Methods `0x100..0x3FF` have
    /// first bytes `4..15`, which RFC 7983 leaves unassigned, so a component that reads them beside those protocols
    /// routes those bytes to STUN through its classifier (see [com.github.auties00.parley.net.PacketClassifier]).
    /// Methods `0x400..0x4FF` have first bytes `16..19`, which RFC 7983 gives ZRTP, and methods `0x500..0xFFF` first
    /// bytes `20..63`, which it gives DTLS: such methods cannot share a port with those protocols, since a DTLS record
    /// would be read as STUN, all the more with a dialect whose cookie is optional.
    ///
    /// @param packet  the packet
    /// @param dialect the dialect
    /// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
    public static boolean isStun(ByteBuffer packet, StunDialect dialect) {
        return isStun(packet, 0x3F, dialect.cookie(), dialect.cookieRequired());
    }

    /// {@return whether a packet looks like a STUN message whose first byte is at most `maxFirstByte` and that
    /// carries `cookie`, or any cookie unless `required`}
    private static boolean isStun(ByteBuffer packet, int maxFirstByte, int cookie, boolean required) {
        var start = packet.position();
        if (packet.remaining() < HEADER_LENGTH || (packet.get(start) & 0xFF) > maxFirstByte) {
            return false;
        }
        var length = networkShort(packet, start + 2);
        return (!required || networkInt(packet, start + 4) == cookie)
                && (length & 3) == 0
                && HEADER_LENGTH + length <= packet.remaining();
    }

    /// {@return the total length of the message whose header starts at the buffer's position, or `-1` when fewer
    /// than four bytes remain}
    ///
    /// This is how a reader of a stream (TURN over TCP) finds the end of a message before all of it has arrived.
    ///
    /// @param packet the buffer, not moved
    public static int frameLength(ByteBuffer packet) {
        if (packet.remaining() < 4) {
            return -1;
        }
        return HEADER_LENGTH + networkShort(packet, packet.position() + 2);
    }

    /// Decodes a STUN message in [StunDialect#RFC8489] without copying it.
    ///
    /// The message is the buffer's remaining bytes; the buffer's position is not moved. Bytes after the length the
    /// header declares are ignored. The returned message holds views of the buffer (see the class documentation).
    ///
    /// @param packet the packet
    /// @return the message
    /// @throws StunFormatException if the bytes fail [#isStun(ByteBuffer,StunDialect)] in
    ///                             [StunDialect#RFC8489], an attribute overflows the message, a value of a
    ///                             comprehension-required type Parley models is malformed, or `FINGERPRINT` does not
    ///                             match
    public static StunMessage decode(ByteBuffer packet) throws StunFormatException {
        return decode(packet, StunDialect.RFC8489);
    }

    /// Decodes a STUN message in a dialect without copying it.
    ///
    /// As [#decode(ByteBuffer)], with the dialect's cookie and codecs: an attribute whose type has a codec in the
    /// dialect decodes through it, and the message keeps the dialect for its [#unknownComprehensionRequired()], its
    /// [#copy()] and the `encode` methods that take no dialect. Resolving a method or an attribute type costs the
    /// same as in [StunDialect#RFC8489] and allocates nothing; what a codec allocates is its own.
    ///
    /// @param packet  the packet
    /// @param dialect the dialect
    /// @return the message
    /// @throws StunFormatException   if the bytes fail [#isStun(ByteBuffer,StunDialect)], an attribute overflows the
    ///                               message, a value of a comprehension-required type Parley models or the dialect
    ///                               has a codec for is malformed, or `FINGERPRINT` does not match
    /// @throws IllegalStateException if a codec of the dialect decodes an attribute of another type
    public static StunMessage decode(ByteBuffer packet, StunDialect dialect) throws StunFormatException {
        Objects.requireNonNull(packet, "packet cannot be null");
        Objects.requireNonNull(dialect, "dialect cannot be null");
        if (!isStun(packet, dialect)) {
            throw new StunFormatException("not a STUN message");
        }
        var start = packet.position();
        var type = networkShort(packet, start);
        var length = networkShort(packet, start + 2);
        var cookie = networkInt(packet, start + 4);
        var raw = packet.slice(start, HEADER_LENGTH + length);
        var classBits = ((type >>> 7) & 0b10) | ((type >>> 4) & 0b01);
        var methodCode = (type & 0x000F) | ((type >>> 1) & 0x0070) | ((type >>> 2) & 0x0F80);
        var messageClass = StunClass.ofBits(classBits);
        var method = dialect.method(methodCode);
        var transactionId = StunTransactionId.read(raw, 8);
        var attributes = new ArrayList<StunAttribute>();
        var integrityOffset = -1;
        var integritySha256Offset = -1;
        var offset = HEADER_LENGTH;
        var end = HEADER_LENGTH + length;
        while (offset + 4 <= end) {
            var attributeType = raw.getShort(offset) & 0xFFFF;
            var attributeLength = raw.getShort(offset + 2) & 0xFFFF;
            var valueStart = offset + 4;
            if (valueStart + attributeLength > end) {
                throw new StunFormatException("attribute 0x" + Integer.toHexString(attributeType) + " overflows the message");
            }
            var next = valueStart + ((attributeLength + 3) & ~3);
            var value = raw.slice(valueStart, attributeLength);
            if (attributeType == Fingerprint.TYPE) {
                var fingerprint = (Fingerprint) StandardStunAttributes.decode(attributeType, value, transactionId);
                if (fingerprint.crc() != fingerprint(raw, offset)) {
                    throw new StunFormatException("FINGERPRINT does not match");
                }
                attributes.add(fingerprint);
                break;
            }
            var afterIntegrity = integrityOffset >= 0 || integritySha256Offset >= 0;
            if (afterIntegrity && (attributeType != MessageIntegritySha256.TYPE || integritySha256Offset >= 0)) {
                offset = next;
                continue;
            }
            if (attributeType == MessageIntegrity.TYPE) {
                integrityOffset = offset;
            } else if (attributeType == MessageIntegritySha256.TYPE) {
                integritySha256Offset = offset;
            }
            StunAttribute attribute;
            try {
                var codec = dialect.codec(attributeType);
                attribute = codec == null
                        ? StandardStunAttributes.decode(attributeType, value, transactionId)
                        : decodeCustom(codec, attributeType, value, transactionId);
            } catch (StunFormatException exception) {
                if (StunAttribute.isComprehensionRequired(attributeType)) {
                    throw exception;
                }
                attribute = new Unknown(attributeType, value);
            }
            attributes.add(attribute);
            offset = next;
        }
        return new StunMessage(messageClass, cookie, dialect, method, transactionId, List.copyOf(attributes), raw);
    }

    /// {@return the attribute a dialect's codec decodes from `value`}
    ///
    /// @throws IllegalStateException if the codec decodes an attribute of another type
    private static StunAttribute decodeCustom(StunAttributeCodec<?> codec, int type, ByteBuffer value,
                                              StunTransactionId transactionId) throws StunFormatException {
        var attribute = codec.decode(type, value, transactionId);
        if (attribute.type() != type) {
            throw new IllegalStateException("the codec of STUN attribute 0x" + Integer.toHexString(type)
                    + " decoded an attribute of type 0x" + Integer.toHexString(attribute.type()));
        }
        return attribute;
    }

    /// {@return the class}
    public StunClass messageClass() {
        return messageClass;
    }

    /// {@return the method}
    public StunMethod method() {
        return method;
    }

    /// {@return the 32 bits at offset 4: [#MAGIC_COOKIE] for a message of RFC 5389 or later, a dialect's
    /// proprietary cookie, or the first 32 bits of the 128-bit transaction id of a legacy RFC 3489 message}
    ///
    /// The responses built from a request carry its cookie, as an RFC 3489 server echoes the whole transaction id.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3489.html RFC 3489: STUN - Simple Traversal of User Datagram Protocol (UDP) Through Network Address Translators (NATs)
    public int cookie() {
        return cookie;
    }

    /// {@return the dialect the message was decoded with or, for a message built locally, the one its custom
    /// attributes encode with: [StunDialect#RFC8489], the request's for a response built from it, or the one given to
    /// [#withDialect(StunDialect)]}
    public StunDialect dialect() {
        return dialect;
    }

    /// {@return the transaction id}
    public StunTransactionId transactionId() {
        return transactionId;
    }

    /// {@return the unmodifiable attributes, in order}
    public List<StunAttribute> attributes() {
        return attributes;
    }

    /// {@return the first attribute of a record type, or an empty optional when the message has none}
    ///
    /// @param type the attribute record, such as `StunAttribute.XorMappedAddress.class`
    /// @param <T>  the attribute record
    public <T extends StunAttribute> Optional<T> attribute(Class<T> type) {
        Objects.requireNonNull(type, "type cannot be null");
        for (var attribute : attributes) {
            if (type.isInstance(attribute)) {
                return Optional.of(type.cast(attribute));
            }
        }
        return Optional.empty();
    }

    /// {@return every attribute of a record type, in order}
    ///
    /// @param type the attribute record
    /// @param <T>  the attribute record
    public <T extends StunAttribute> List<T> attributes(Class<T> type) {
        Objects.requireNonNull(type, "type cannot be null");
        return attributes.stream().filter(type::isInstance).map(type::cast).toList();
    }

    /// {@return whether the message carries an attribute of a record type}
    ///
    /// @param type the attribute record
    public boolean has(Class<? extends StunAttribute> type) {
        return attribute(type).isPresent();
    }

    /// {@return the error code of an error response, or an empty optional when the message has no `ERROR-CODE`}
    public Optional<ErrorCode> errorCode() {
        return attribute(ErrorCode.class);
    }

    /// {@return the comprehension-required attribute types the message carries that neither Parley nor its
    /// [#dialect()] understands}
    ///
    /// A server answers a request with such types with a 420 error listing them; a client discards a response with
    /// them. A type the dialect declares known, or has a codec for, is not listed.
    public List<Integer> unknownComprehensionRequired() {
        List<Integer> unknown = null;
        for (var attribute : attributes) {
            if (attribute instanceof Unknown && StunAttribute.isComprehensionRequired(attribute.type())
                    && dialect.attributeEntry(attribute.type()) == null) {
                if (unknown == null) {
                    unknown = new ArrayList<>(2);
                }
                unknown.add(attribute.type());
            }
        }
        return unknown == null ? List.of() : List.copyOf(unknown);
    }

    /// {@return whether the message was decoded and carries a message integrity attribute that verifies under
    /// `key`}
    ///
    /// When the message carries `MESSAGE-INTEGRITY-SHA256`, that attribute is checked; otherwise
    /// `MESSAGE-INTEGRITY`. The HMAC covers the message up to the attribute, with the header length rewritten to end
    /// right after it, as RFC 8489 sections 14.5 and 14.6 define. The comparison runs in constant time. A message
    /// built locally returns `false`.
    ///
    /// @param key the key the sender signed with
    public boolean verifyIntegrity(StunKey key) {
        Objects.requireNonNull(key, "key cannot be null");
        if (raw == null) {
            return false;
        }
        var integritySha256Offset = integrityOffset(MessageIntegritySha256.TYPE);
        if (integritySha256Offset >= 0) {
            var length = raw.getShort(integritySha256Offset + 2) & 0xFFFF;
            var expected = hmac("HmacSHA256", key, raw, integritySha256Offset, integritySha256Offset - HEADER_LENGTH + 4 + length);
            return equalsPrefix(expected, raw, integritySha256Offset + 4, length);
        }
        var integrityOffset = integrityOffset(MessageIntegrity.TYPE);
        if (integrityOffset >= 0) {
            var expected = hmac("HmacSHA1", key, raw, integrityOffset, integrityOffset - HEADER_LENGTH + 24);
            return equalsPrefix(expected, raw, integrityOffset + 4, MessageIntegrity.LENGTH);
        }
        return false;
    }

    /// {@return the offset in [#raw] of the integrity attribute of type `type` that decoding kept, or `-1` when it
    /// kept none}
    ///
    /// Decoding keeps the first integrity attribute, and after it only a `MESSAGE-INTEGRITY-SHA256` that follows a
    /// `MESSAGE-INTEGRITY`, up to `FINGERPRINT`; the walk applies the same rules to bytes decoding already bounded.
    private int integrityOffset(int type) {
        var end = raw.limit();
        var offset = HEADER_LENGTH;
        var integrity = false;
        var integritySha256 = false;
        while (offset + 4 <= end) {
            var attributeType = raw.getShort(offset) & 0xFFFF;
            if (attributeType == Fingerprint.TYPE) {
                return -1;
            }
            var next = offset + 4 + (((raw.getShort(offset + 2) & 0xFFFF) + 3) & ~3);
            if (attributeType == MessageIntegrity.TYPE && !integrity && !integritySha256) {
                if (type == MessageIntegrity.TYPE) {
                    return offset;
                }
                integrity = true;
            } else if (attributeType == MessageIntegritySha256.TYPE && !integritySha256) {
                if (type == MessageIntegritySha256.TYPE) {
                    return offset;
                }
                integritySha256 = true;
            }
            offset = next;
        }
        return -1;
    }

    /// {@return the integrity attribute the message carries, or an empty optional when it carries none}
    public Optional<StunIntegrity> integrity() {
        if (has(MessageIntegritySha256.class)) {
            return Optional.of(StunIntegrity.HMAC_SHA256);
        }
        return has(MessageIntegrity.class) ? Optional.of(StunIntegrity.HMAC_SHA1) : Optional.empty();
    }

    /// {@return a message equal to this one that owns every byte it references, valid after the decoded buffer is
    /// reused}
    public StunMessage copy() {
        if (raw == null) {
            return this;
        }
        var owned = ByteBuffer.allocate(raw.remaining()).put(raw.duplicate()).flip();
        try {
            return decode(owned, dialect);
        } catch (StunFormatException exception) {
            throw new IllegalStateException("a decoded message no longer decodes", exception);
        }
    }

    /// {@return the encoded length of the message without integrity or `FINGERPRINT`}
    ///
    /// @throws IllegalArgumentException if a custom attribute has no codec in the message's [#dialect()]
    public int encodedLength() {
        return length(null, false);
    }

    /// {@return the encoded length of the message without integrity}
    ///
    /// @param fingerprint whether `FINGERPRINT` is appended
    /// @throws IllegalArgumentException if a custom attribute has no codec in the message's [#dialect()]
    public int encodedLength(boolean fingerprint) {
        return length(null, fingerprint);
    }

    /// {@return the encoded length of the message signed with an integrity attribute}
    ///
    /// @param integrity   the integrity attribute appended
    /// @param fingerprint whether `FINGERPRINT` is appended after it
    /// @throws IllegalArgumentException if a custom attribute has no codec in the message's [#dialect()]
    public int encodedLength(StunIntegrity integrity, boolean fingerprint) {
        Objects.requireNonNull(integrity, "integrity cannot be null");
        return length(integrity, fingerprint);
    }

    /// {@return the encoded length of the message, with `integrity` unless it is `null`}
    private int length(StunIntegrity integrity, boolean fingerprint) {
        var length = HEADER_LENGTH;
        for (var attribute : attributes) {
            if (isComputed(attribute)) {
                continue;
            }
            length += 4 + ((valueLength(attribute) + 3) & ~3);
        }
        if (integrity != null) {
            length += integrity == StunIntegrity.HMAC_SHA256 ? 36 : 24;
        }
        return fingerprint ? length + 8 : length;
    }

    /// {@return the length of an attribute's value, through the dialect's codec for a custom one}
    private int valueLength(StunAttribute attribute) {
        if (attribute instanceof Custom custom) {
            var length = codecOf(custom).encodedLength(custom);
            if (length < 0 || length > 0xFFFF) {
                throw new IllegalArgumentException("custom STUN attribute 0x" + Integer.toHexString(custom.type())
                        + " of " + length + " bytes");
            }
            return length;
        }
        return StandardStunAttributes.valueLength(attribute);
    }

    /// {@return the codec the message's dialect holds for a custom attribute's type, typed for it}
    ///
    /// @throws IllegalArgumentException if the dialect has none
    @SuppressWarnings("unchecked")
    private StunAttributeCodec<Custom> codecOf(Custom custom) {
        var codec = dialect.codec(custom.type());
        if (codec == null) {
            throw new IllegalArgumentException("no codec for the custom STUN attribute 0x"
                    + Integer.toHexString(custom.type()) + " in " + dialect);
        }
        return (StunAttributeCodec<Custom>) codec;
    }

    /// {@return the message encoded into a new buffer, without integrity}
    ///
    /// @param fingerprint whether to append `FINGERPRINT`
    /// @throws IllegalArgumentException if the attributes do not fit in 65535 bytes, or a custom attribute has no
    ///                                  codec in the message's [#dialect()]
    /// @throws ClassCastException       if the codec the dialect holds for a custom attribute's type encodes another
    ///                                  class
    /// @throws IllegalStateException    if a codec writes another number of bytes than it reported
    public ByteBuffer encode(boolean fingerprint) {
        var buffer = ByteBuffer.allocate(length(null, fingerprint));
        write(buffer, null, StunIntegrity.HMAC_SHA1, fingerprint);
        return buffer.flip();
    }

    /// {@return the message encoded into a new buffer, signed with `key`}
    ///
    /// @param key         the key
    /// @param integrity   the integrity attribute to append
    /// @param fingerprint whether to append `FINGERPRINT` after it
    /// @throws IllegalArgumentException if the attributes do not fit in 65535 bytes, or a custom attribute has no
    ///                                  codec in the message's [#dialect()]
    /// @throws ClassCastException       if the codec the dialect holds for a custom attribute's type encodes another
    ///                                  class
    /// @throws IllegalStateException    if a codec writes another number of bytes than it reported
    public ByteBuffer encode(StunKey key, StunIntegrity integrity, boolean fingerprint) {
        Objects.requireNonNull(key, "key cannot be null");
        Objects.requireNonNull(integrity, "integrity cannot be null");
        var buffer = ByteBuffer.allocate(length(integrity, fingerprint));
        write(buffer, key, integrity, fingerprint);
        return buffer.flip();
    }

    /// Encodes the message at the buffer's position, which advances past it, without integrity or `FINGERPRINT`.
    ///
    /// @param destination the buffer, with at least [#encodedLength()] bytes remaining
    /// @return the number of bytes written
    /// @throws java.nio.BufferOverflowException if the message does not fit
    /// @throws IllegalArgumentException         if the attributes do not fit in 65535 bytes, or a custom attribute
    ///                                          has no codec in the message's [#dialect()]
    /// @throws ClassCastException               if the codec the dialect holds for a custom attribute's type encodes
    ///                                          another class
    /// @throws IllegalStateException            if a codec writes another number of bytes than it reported
    public int encodeTo(ByteBuffer destination) {
        return write(destination, null, StunIntegrity.HMAC_SHA1, false);
    }

    /// Encodes the message at the buffer's position, which advances past it, without integrity.
    ///
    /// @param destination the buffer, with at least [#encodedLength(boolean)] bytes remaining
    /// @param fingerprint whether to append `FINGERPRINT`
    /// @return the number of bytes written
    /// @throws java.nio.BufferOverflowException if the message does not fit
    /// @throws IllegalArgumentException         if the attributes do not fit in 65535 bytes, or a custom attribute
    ///                                          has no codec in the message's [#dialect()]
    /// @throws ClassCastException               if the codec the dialect holds for a custom attribute's type encodes
    ///                                          another class
    /// @throws IllegalStateException            if a codec writes another number of bytes than it reported
    public int encodeTo(ByteBuffer destination, boolean fingerprint) {
        return write(destination, null, StunIntegrity.HMAC_SHA1, fingerprint);
    }

    /// Encodes the message at the buffer's position, which advances past it, signed with `key`.
    ///
    /// Padding bytes are zero. The integrity attribute is computed over everything written before it, then
    /// `FINGERPRINT` over everything before it.
    ///
    /// @param destination the buffer, with at least [#encodedLength(StunIntegrity,boolean)] bytes remaining
    /// @param key         the integrity key
    /// @param integrity   the integrity attribute to append
    /// @param fingerprint whether to append `FINGERPRINT`
    /// @return the number of bytes written
    /// @throws java.nio.BufferOverflowException if the message does not fit
    /// @throws IllegalArgumentException         if the attributes do not fit in 65535 bytes, or a custom attribute
    ///                                          has no codec in the message's [#dialect()]
    /// @throws ClassCastException               if the codec the dialect holds for a custom attribute's type encodes
    ///                                          another class
    /// @throws IllegalStateException            if a codec writes another number of bytes than it reported
    public int encodeTo(ByteBuffer destination, StunKey key, StunIntegrity integrity, boolean fingerprint) {
        Objects.requireNonNull(key, "key cannot be null");
        return write(destination, key, integrity, fingerprint);
    }

    /// Writes the message, signed with `key` unless it is `null`, its custom attributes through its dialect.
    ///
    /// @throws IllegalStateException if a codec writes another number of bytes than it reported
    private int write(ByteBuffer destination, StunKey key, StunIntegrity integrity, boolean fingerprint) {
        Objects.requireNonNull(destination, "destination cannot be null");
        Objects.requireNonNull(integrity, "integrity cannot be null");
        var total = length(key == null ? null : integrity, fingerprint);
        if (total - HEADER_LENGTH > 0xFFFF) {
            throw new IllegalArgumentException("STUN message longer than 65535 bytes");
        }
        if (destination.remaining() < total) {
            throw new java.nio.BufferOverflowException();
        }
        var start = destination.position();
        var view = destination.slice(start, total);
        var type = method.code();
        var classBits = messageClass.bits();
        var messageType = (type & 0x000F) | ((type & 0x0070) << 1) | ((type & 0x0F80) << 2)
                | ((classBits & 0b01) << 4) | ((classBits & 0b10) << 7);
        view.putShort((short) messageType);
        view.putShort((short) 0);
        view.putInt(cookie);
        transactionId.write(view);
        for (var attribute : attributes) {
            if (isComputed(attribute)) {
                continue;
            }
            var length = valueLength(attribute);
            view.putShort((short) attribute.type());
            view.putShort((short) length);
            if (attribute instanceof Custom custom) {
                writeCustom(custom, view, length);
            } else {
                StandardStunAttributes.encode(attribute, view, transactionId);
            }
            for (var pad = (4 - (length & 3)) & 3; pad > 0; pad--) {
                view.put((byte) 0);
            }
        }
        if (key != null) {
            var offset = view.position();
            if (integrity == StunIntegrity.HMAC_SHA256) {
                var hmac = hmac("HmacSHA256", key, view, offset, offset - HEADER_LENGTH + 36);
                view.putShort((short) MessageIntegritySha256.TYPE).putShort((short) 32).put(hmac);
            } else {
                var hmac = hmac("HmacSHA1", key, view, offset, offset - HEADER_LENGTH + 24);
                view.putShort((short) MessageIntegrity.TYPE).putShort((short) 20).put(hmac);
            }
        }
        if (fingerprint) {
            var offset = view.position();
            view.putShort(2, (short) (offset - HEADER_LENGTH + 8));
            var crc = fingerprint(view, offset);
            view.putShort((short) Fingerprint.TYPE).putShort((short) 4).putInt((int) crc);
        }
        view.putShort(2, (short) (view.position() - HEADER_LENGTH));
        destination.position(start + total);
        return total;
    }

    /// Writes a custom attribute's value through its codec, the view's limit held at the value's end so the codec
    /// cannot write past it.
    ///
    /// @throws IllegalStateException if the codec writes another number of bytes than `length`
    private void writeCustom(Custom custom, ByteBuffer view, int length) {
        var valueStart = view.position();
        var limit = view.limit();
        view.limit(valueStart + length);
        try {
            codecOf(custom).encode(custom, view, transactionId);
        } catch (java.nio.BufferOverflowException exception) {
            throw new IllegalStateException("the codec of STUN attribute 0x" + Integer.toHexString(custom.type())
                    + " wrote more than the " + length + " bytes it reported", exception);
        } finally {
            view.limit(limit);
        }
        if (view.position() != valueStart + length) {
            throw new IllegalStateException("the codec of STUN attribute 0x" + Integer.toHexString(custom.type())
                    + " wrote " + (view.position() - valueStart) + " bytes, not the " + length + " it reported");
        }
    }

    /// {@return whether an attribute is one the encoder computes instead of copying}
    private static boolean isComputed(StunAttribute attribute) {
        return attribute instanceof MessageIntegrity || attribute instanceof MessageIntegritySha256
                || attribute instanceof Fingerprint;
    }

    /// {@return the HMAC of the first `coveredLength` bytes of `message` (its offset `0`), with the header length
    /// field replaced by `lengthInHeader`}
    private static byte[] hmac(String algorithm, StunKey key, ByteBuffer message, int coveredLength, int lengthInHeader) {
        return key.hmac(algorithm, message, coveredLength, lengthInHeader);
    }

    /// {@return the `FINGERPRINT` value of the first `coveredLength` bytes of `message`, with the header length
    /// field counting the fingerprint attribute}
    private static long fingerprint(ByteBuffer message, int coveredLength) {
        var lengthInHeader = coveredLength - HEADER_LENGTH + 8;
        var crc = new CRC32();
        var header = new byte[HEADER_LENGTH];
        message.get(0, header);
        header[2] = (byte) (lengthInHeader >>> 8);
        header[3] = (byte) lengthInHeader;
        crc.update(header);
        crc.update(message.slice(HEADER_LENGTH, coveredLength - HEADER_LENGTH));
        return crc.getValue() ^ Fingerprint.XOR;
    }

    /// {@return the unsigned 16-bit field at `offset` in `packet`, read in network byte order whatever the buffer's
    /// order}
    private static int networkShort(ByteBuffer packet, int offset) {
        var value = packet.getShort(offset);
        return Short.toUnsignedInt(packet.order() == ByteOrder.BIG_ENDIAN ? value : Short.reverseBytes(value));
    }

    /// {@return the 32-bit field at `offset` in `packet`, read in network byte order whatever the buffer's order}
    private static int networkInt(ByteBuffer packet, int offset) {
        var value = packet.getInt(offset);
        return packet.order() == ByteOrder.BIG_ENDIAN ? value : Integer.reverseBytes(value);
    }

    /// {@return whether the first `length` bytes of `expected` equal the bytes at `offset` in `message`, compared in
    /// constant time}
    private static boolean equalsPrefix(byte[] expected, ByteBuffer message, int offset, int length) {
        if (length > expected.length) {
            return false;
        }
        // Constant time: every byte is compared whatever the earlier ones were
        var difference = 0;
        for (var i = 0; i < length; i++) {
            difference |= expected[i] ^ message.get(offset + i);
        }
        return difference == 0;
    }

    /// {@return whether `other` is a message with the same class, method, cookie, transaction id and attributes;
    /// the dialects the two were decoded with are not compared}
    @Override
    public boolean equals(Object other) {
        return other instanceof StunMessage that
                && messageClass == that.messageClass
                && cookie == that.cookie
                && method.equals(that.method)
                && transactionId.equals(that.transactionId)
                && attributes.equals(that.attributes);
    }

    @Override
    public int hashCode() {
        return Objects.hash(messageClass, cookie, method, transactionId, attributes);
    }

    /// {@return the class, the method as the message's dialect names it, the transaction id and the attribute types}
    @Override
    public String toString() {
        return "StunMessage[" + dialect.methodName(method) + " " + messageClass + ", id=" + transactionId + ", attributes="
                + attributes.stream().map(attribute -> attribute.getClass().getSimpleName()).toList() + "]";
    }
}
