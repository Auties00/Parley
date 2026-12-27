package com.github.auties00.parley.stun;

import com.github.auties00.parley.harness.literals.LiteralChecks;
import com.github.auties00.parley.harness.literals.Probes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;
import java.util.zip.CRC32;

/// The literals of RFC 8489, RFC 8656 and RFC 8445 a STUN message must carry: the header, the message types, the
/// attribute types and error codes, the address masks, the FINGERPRINT and MESSAGE-INTEGRITY computations, the long-term
/// key and the retransmission schedule.
///
/// Every value is read from the bytes [StunMessage] encodes, at the offsets RFC 8489 sections 5 and 14 give, and the
/// integrity and fingerprint values are recomputed here with the JDK's HMAC, MD5, SHA-256 and CRC-32, never through
/// Parley's decoder.
@DisplayName("STUN literals")
class StunLiteralsTest {
    private static final InetSocketAddress V4 = new InetSocketAddress(InetAddress.ofLiteral("192.0.2.1"), 32853);

    @TestFactory
    Stream<DynamicNode> literals() {
        var probes = Probes.of()
                .value("stun.magic-cookie", () -> bytes(binding()).getInt(4))
                .value("stun.header.length", () -> {
                    var encoded = bytes(StunMessage.request(StunMethod.BINDING, List.of(new StunAttribute.Software("x"))));
                    return encoded.remaining() - (encoded.getShort(2) & 0xFFFF);
                })
                .value("stun.transaction-id.length", () -> StunTransactionId.random().toByteArray().length)
                .value("stun.type.binding-request", () -> type(StunClass.REQUEST, StunMethod.BINDING))
                .value("stun.type.binding-success", () -> type(StunClass.SUCCESS_RESPONSE, StunMethod.BINDING))
                .value("stun.type.binding-error", () -> type(StunClass.ERROR_RESPONSE, StunMethod.BINDING))
                .value("stun.type.binding-indication", () -> type(StunClass.INDICATION, StunMethod.BINDING))
                .value("turn.method.allocate", () -> method(StunClass.REQUEST, StunMethod.ALLOCATE))
                .value("turn.method.refresh", () -> method(StunClass.REQUEST, StunMethod.REFRESH))
                .value("turn.method.send", () -> method(StunClass.INDICATION, StunMethod.SEND))
                .value("turn.method.data", () -> method(StunClass.INDICATION, StunMethod.DATA))
                .value("turn.method.create-permission", () -> method(StunClass.REQUEST, StunMethod.CREATE_PERMISSION))
                .value("turn.method.channel-bind", () -> method(StunClass.REQUEST, StunMethod.CHANNEL_BIND))
                .value("turn.class.send-indication", () -> messageClass(StunClass.INDICATION, StunMethod.SEND))
                .value("turn.class.data-indication", () -> messageClass(StunClass.INDICATION, StunMethod.DATA))
                .value("stun.method.max", StunLiteralsTest::largestMethod)
                .value("stun.attr.mapped-address", () -> attributeType(new StunAttribute.MappedAddress(V4)))
                .value("stun.attr.username", () -> attributeType(new StunAttribute.Username("user")))
                .value("stun.attr.error-code", () -> attributeType(new StunAttribute.ErrorCode(400, "Bad Request")))
                .value("stun.attr.unknown-attributes", () -> attributeType(new StunAttribute.UnknownAttributes(List.of(0x7FFF))))
                .value("stun.attr.realm", () -> attributeType(new StunAttribute.Realm("example.org")))
                .value("stun.attr.nonce", () -> attributeType(new StunAttribute.Nonce("abcdef")))
                .value("stun.attr.xor-mapped-address", () -> attributeType(new StunAttribute.XorMappedAddress(V4)))
                .value("stun.attr.software", () -> attributeType(new StunAttribute.Software("x")))
                .value("stun.attr.alternate-server", () -> attributeType(new StunAttribute.AlternateServer(V4)))
                .value("stun.attr.password-algorithm", () -> attributeType(new StunAttribute.PasswordAlgorithm(1, ByteBuffer.allocate(0))))
                .value("stun.attr.userhash", () -> attributeType(new StunAttribute.UserHash(new byte[32])))
                .value("stun.attr.password-algorithms", () -> attributeType(new StunAttribute.PasswordAlgorithms(List.of(1), List.of(ByteBuffer.allocate(0)))))
                .value("stun.attr.alternate-domain", () -> attributeType(new StunAttribute.AlternateDomain("example.org")))
                .value("stun.attr.message-integrity", () -> trailer(StunIntegrity.HMAC_SHA1).get(0))
                .value("stun.attr.message-integrity-sha256", () -> trailer(StunIntegrity.HMAC_SHA256).get(0))
                .value("stun.attr.fingerprint", () -> trailer(StunIntegrity.HMAC_SHA1).get(1))
                .value("turn.attr.channel-number", () -> attributeType(new StunAttribute.ChannelNumber(0x4000)))
                .value("turn.attr.lifetime", () -> attributeType(new StunAttribute.Lifetime(Duration.ofSeconds(600))))
                .value("turn.attr.xor-peer-address", () -> attributeType(new StunAttribute.XorPeerAddress(V4)))
                .value("turn.attr.data", () -> attributeType(new StunAttribute.Data(ByteBuffer.wrap(new byte[]{1}))))
                .value("turn.attr.xor-relayed-address", () -> attributeType(new StunAttribute.XorRelayedAddress(V4)))
                .value("turn.attr.requested-address-family", () -> attributeType(new StunAttribute.RequestedAddressFamily(StunAddressFamily.IPV4)))
                .value("turn.attr.even-port", () -> attributeType(new StunAttribute.EvenPort(false)))
                .value("turn.attr.requested-transport", () -> attributeType(new StunAttribute.RequestedTransport(StunAttribute.RequestedTransport.UDP)))
                .value("turn.attr.dont-fragment", () -> attributeType(new StunAttribute.DontFragment()))
                .value("turn.attr.reservation-token", () -> attributeType(new StunAttribute.ReservationToken(1)))
                .value("turn.attr.additional-address-family", () -> attributeType(new StunAttribute.AdditionalAddressFamily(StunAddressFamily.IPV6)))
                .value("turn.attr.address-error-code", () -> attributeType(new StunAttribute.AddressErrorCode(StunAddressFamily.IPV4, 440, "x")))
                .value("turn.attr.icmp", () -> attributeType(new StunAttribute.Icmp(3, 1, 0)))
                .value("turn.requested-transport.udp", () -> {
                    var encoded = bytes(StunMessage.request(StunMethod.ALLOCATE,
                            List.of(new StunAttribute.RequestedTransport(StunAttribute.RequestedTransport.UDP))));
                    return encoded.get(24) & 0xFF;
                })
                .value("ice.attr.priority", () -> attributeType(new StunAttribute.Priority(1)))
                .value("ice.attr.use-candidate", () -> attributeType(new StunAttribute.UseCandidate()))
                .value("ice.attr.ice-controlled", () -> attributeType(new StunAttribute.IceControlled(1)))
                .value("ice.attr.ice-controlling", () -> attributeType(new StunAttribute.IceControlling(1)))
                .value("stun.xor.port-mask", () -> {
                    var encoded = bytes(StunMessage.request(StunMethod.BINDING, List.of(new StunAttribute.XorMappedAddress(V4))));
                    return (encoded.getShort(26) & 0xFFFF) ^ V4.getPort();
                })
                .value("stun.xor.address-mask", () -> {
                    var encoded = bytes(StunMessage.request(StunMethod.BINDING, List.of(new StunAttribute.XorMappedAddress(V4))));
                    return (encoded.getInt(28) ^ ByteBuffer.wrap(V4.getAddress().getAddress()).getInt()) & 0xFFFF_FFFFL;
                })
                .value("stun.xor.family-ipv4", () -> bytes(StunMessage.request(StunMethod.BINDING,
                        List.of(new StunAttribute.XorMappedAddress(V4)))).get(25) & 0xFF)
                .value("stun.fingerprint.xor", StunLiteralsTest::fingerprintXor)
                .value("stun.message-integrity.length", () -> integrity(StunIntegrity.HMAC_SHA1).length)
                .value("stun.message-integrity.hmac-sha1", () -> integrityMatches(StunIntegrity.HMAC_SHA1, "HmacSHA1"))
                .value("stun.message-integrity-sha256.length", () -> integrity(StunIntegrity.HMAC_SHA256).length)
                .value("stun.message-integrity-sha256.hmac", () -> integrityMatches(StunIntegrity.HMAC_SHA256, "HmacSHA256"))
                .value("stun.key.long-term-md5", () -> longTermMatches(StunPasswordAlgorithm.MD5, "MD5"))
                .value("stun.key.long-term-sha256", () -> longTermMatches(StunPasswordAlgorithm.SHA_256, "SHA-256"))
                .value("stun.port.default", () -> StunServer.DEFAULT_PORT)
                .value("stun.port.secure", () -> StunServer.DEFAULT_SECURE_PORT)
                .value("stun.rto.waits", () -> waits(StunRetransmission.UDP))
                .value("stun.rto.timeout", () -> StunRetransmission.UDP.totalTimeout())
                .value("stun.rto.reliable-timeout", () -> StunRetransmission.RELIABLE.totalTimeout());
        for (var entry : List.of(
                new int[]{300, StunAttribute.ErrorCode.TRY_ALTERNATE}, new int[]{400, StunAttribute.ErrorCode.BAD_REQUEST},
                new int[]{401, StunAttribute.ErrorCode.UNAUTHENTICATED}, new int[]{403, StunAttribute.ErrorCode.FORBIDDEN},
                new int[]{420, StunAttribute.ErrorCode.UNKNOWN_ATTRIBUTE}, new int[]{437, StunAttribute.ErrorCode.ALLOCATION_MISMATCH},
                new int[]{438, StunAttribute.ErrorCode.STALE_NONCE}, new int[]{440, StunAttribute.ErrorCode.ADDRESS_FAMILY_NOT_SUPPORTED},
                new int[]{441, StunAttribute.ErrorCode.WRONG_CREDENTIALS}, new int[]{442, StunAttribute.ErrorCode.UNSUPPORTED_TRANSPORT_PROTOCOL},
                new int[]{443, StunAttribute.ErrorCode.PEER_ADDRESS_FAMILY_MISMATCH}, new int[]{486, StunAttribute.ErrorCode.ALLOCATION_QUOTA_REACHED},
                new int[]{487, StunAttribute.ErrorCode.ROLE_CONFLICT}, new int[]{500, StunAttribute.ErrorCode.SERVER_ERROR},
                new int[]{508, StunAttribute.ErrorCode.INSUFFICIENT_CAPACITY})) {
            var code = entry[1];
            probes.value("stun.error." + entry[0], () -> errorCodeOnWire(code));
        }
        return LiteralChecks.of(StunLiteralsTest.class, probes);
    }

    private static StunMessage binding() {
        return StunMessage.request(StunMethod.BINDING, List.of());
    }

    private static ByteBuffer bytes(StunMessage message) {
        return message.encode(false);
    }

    /// {@return the first 16 bits of an encoded message of `messageClass` and `method`}
    private static int type(StunClass messageClass, StunMethod method) {
        return bytes(StunMessage.of(messageClass, method, StunTransactionId.random(), List.of())).getShort(0) & 0xFFFF;
    }

    /// {@return the method of an encoded message, from the twelve method bits RFC 8489 section 5 spreads over the type
    /// field around the two class bits: M0-M3 in bits 0-3, M4-M6 in bits 5-7, M7-M11 in bits 9-13}
    private static int method(StunClass messageClass, StunMethod method) {
        var type = type(messageClass, method);
        return (type & 0x000F) | ((type & 0x00E0) >> 1) | ((type & 0x3E00) >> 2);
    }

    /// {@return the class of an encoded message, from C0 in bit 4 and C1 in bit 8 of the type field}
    private static int messageClass(StunClass messageClass, StunMethod method) {
        var type = type(messageClass, method);
        return ((type >> 7) & 0b10) | ((type >> 4) & 0b01);
    }

    /// {@return the attribute type field written for a message whose only attribute is `attribute`}
    private static int attributeType(StunAttribute attribute) {
        return bytes(StunMessage.request(StunMethod.BINDING, List.of(attribute))).getShort(20) & 0xFFFF;
    }

    /// {@return the largest method code a message accepts}
    private static int largestMethod() {
        var largest = -1;
        for (var code = 0xFF0; code <= 0x1010; code++) {
            try {
                StunMethod.of(code);
                largest = code;
            } catch (IllegalArgumentException _) {
                // beyond the 12 bits of the method
            }
        }
        return largest;
    }

    /// {@return the error code an ERROR-CODE attribute holding `code` carries on the wire: the class in the low three
    /// bits of the third byte, the number below 100 in the fourth (RFC 8489 section 14.8)}
    private static int errorCodeOnWire(int code) {
        var encoded = bytes(StunMessage.of(StunClass.ERROR_RESPONSE, StunMethod.BINDING, StunTransactionId.random(),
                List.of(new StunAttribute.ErrorCode(code, "reason"))));
        return (encoded.get(26) & 0x07) * 100 + (encoded.get(27) & 0xFF);
    }

    /// {@return a request signed with a short-term key and fingerprinted}
    private static ByteBuffer signed(StunIntegrity integrity) {
        return StunMessage.request(StunMethod.BINDING, List.of(new StunAttribute.Username("a:b")))
                .encode(StunKey.shortTerm("password"), integrity, true);
    }

    /// {@return the types of the last two attributes of a signed and fingerprinted request}
    private static List<Integer> trailer(StunIntegrity integrity) {
        var encoded = signed(integrity);
        var offsets = attributeOffsets(encoded);
        var types = new ArrayList<Integer>();
        for (var offset : offsets.subList(offsets.size() - 2, offsets.size())) {
            types.add(encoded.getShort(offset) & 0xFFFF);
        }
        return types;
    }

    /// {@return the offsets of every attribute of an encoded message, each a type, a length and a value padded to
    /// four bytes}
    private static List<Integer> attributeOffsets(ByteBuffer encoded) {
        var offsets = new ArrayList<Integer>();
        var end = 20 + (encoded.getShort(2) & 0xFFFF);
        for (var offset = 20; offset + 4 <= end; ) {
            offsets.add(offset);
            offset += 4 + (((encoded.getShort(offset + 2) & 0xFFFF) + 3) & ~3);
        }
        return offsets;
    }

    /// {@return the value of FINGERPRINT XOR the CRC-32 of the message before it, which RFC 8489 section 14.7 makes
    /// the constant the CRC is XORed with}
    private static long fingerprintXor() {
        var encoded = StunMessage.request(StunMethod.BINDING, List.of(new StunAttribute.Software("x"))).encode(true);
        var offsets = attributeOffsets(encoded);
        var fingerprint = offsets.getLast();
        var crc = new CRC32();
        var prefix = new byte[fingerprint];
        encoded.get(0, prefix);
        crc.update(prefix);
        return (encoded.getInt(fingerprint + 4) & 0xFFFF_FFFFL) ^ crc.getValue();
    }

    /// {@return the integrity attribute's value of a signed request}
    private static byte[] integrity(StunIntegrity integrity) {
        var encoded = signed(integrity);
        var offsets = attributeOffsets(encoded);
        var offset = offsets.get(offsets.size() - 2);
        var value = new byte[encoded.getShort(offset + 2) & 0xFFFF];
        encoded.get(offset + 4, value);
        return value;
    }

    /// {@return `1` when the integrity attribute equals the HMAC RFC 8489 section 14.5 defines: over the message up to
    /// the attribute, with the header's length pointing at the attribute's end, keyed by the password itself; the
    /// mismatch otherwise}
    private static Object integrityMatches(StunIntegrity integrity, String algorithm) throws Exception {
        var encoded = signed(integrity);
        var offsets = attributeOffsets(encoded);
        var offset = offsets.get(offsets.size() - 2);
        var length = encoded.getShort(offset + 2) & 0xFFFF;
        var prefix = new byte[offset];
        encoded.get(0, prefix);
        var adjusted = offset + 4 + length - 20;
        prefix[2] = (byte) (adjusted >>> 8);
        prefix[3] = (byte) adjusted;
        var mac = Mac.getInstance(algorithm);
        mac.init(new SecretKeySpec("password".getBytes(StandardCharsets.UTF_8), algorithm));
        var expected = mac.doFinal(prefix);
        var actual = new byte[length];
        encoded.get(offset + 4, actual);
        return MessageDigest.isEqual(expected, actual) ? 1 : HexFormat.of().formatHex(actual) + " is not "
                + HexFormat.of().formatHex(expected);
    }

    /// {@return `1` when the long-term key is the hash of `username ":" realm ":" password` RFC 8489 section 9.2.2
    /// defines; the mismatch otherwise}
    private static Object longTermMatches(StunPasswordAlgorithm algorithm, String digest) throws Exception {
        var key = StunKey.longTerm("user", "example.org", "secret", algorithm).key();
        var expected = MessageDigest.getInstance(digest).digest("user:example.org:secret".getBytes(StandardCharsets.UTF_8));
        return MessageDigest.isEqual(expected, key) ? 1 : HexFormat.of().formatHex(key) + " is not "
                + HexFormat.of().formatHex(expected);
    }

    /// {@return the waits after each transmission, in milliseconds, until the schedule gives up}
    private static List<Long> waits(StunRetransmissionSchedule schedule) {
        var waits = new ArrayList<Long>();
        for (var transmission = 1; transmission <= 64; transmission++) {
            var nanos = schedule.waitAfterNanos(transmission);
            if (nanos < 0) {
                break;
            }
            waits.add(nanos / 1_000_000);
        }
        return waits;
    }
}
