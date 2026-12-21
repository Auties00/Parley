package com.github.auties00.parley.stun;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers dialects: method names, known attributes, custom codecs, cookies, and the independence of two dialects
/// that give one number two meanings.
@DisplayName("STUN dialects")
class StunDialectTest {
    /// A comprehension-required attribute a tunnelled protocol defines, with a codec.
    static final int TAG = 0x7F21;

    /// A comprehension-required attribute a tunnelled protocol declares known, without a codec.
    static final int TOKEN = 0x7F10;

    /// A dialect that reuses `0x003` for its own request.
    static final StunDialect TUNNEL = StunDialect.builder(StunDialect.RFC8489)
            .method(0x003, "OPEN")
            .method(0x1C5, "PING")
            .knownAttribute(TOKEN)
            .codec(TAG, new SessionTagCodec())
            .build();

    @Nested
    @DisplayName("given one number two meanings")
    class SameCode {
        @Test
        @DisplayName("reads 0x003 as the tunnel's request in the tunnel and as ALLOCATE in RFC 8489")
        void reusedMethod() throws StunFormatException {
            var bytes = subscription().withDialect(TUNNEL).encode(true);

            var tunnel = StunMessage.decode(bytes.duplicate(), TUNNEL);
            assertEquals(0x003, tunnel.method().code());
            assertEquals("OPEN", TUNNEL.methodName(tunnel.method()));
            assertTrue(tunnel.toString().contains("OPEN"), tunnel.toString());
            assertEquals(new SessionTag(0x0102030405060708L), tunnel.attribute(SessionTag.class).orElseThrow());
            assertEquals(List.of(), tunnel.unknownComprehensionRequired());
            assertTrue(tunnel.dialect() == TUNNEL);

            var turn = StunMessage.decode(bytes.duplicate());
            assertEquals(StunMethod.ALLOCATE, turn.method());
            assertEquals("ALLOCATE", StunDialect.RFC8489.methodName(turn.method()));
            assertTrue(turn.toString().contains("ALLOCATE"), turn.toString());
            assertFalse(turn.has(SessionTag.class));
            assertEquals(List.of(TOKEN, TAG), turn.unknownComprehensionRequired());
        }

        @Test
        @DisplayName("leaves RFC 8489 and the dialect it was built from unchanged")
        void baseUnchanged() {
            assertEquals("ALLOCATE", StunDialect.RFC8489.methodName(StunMethod.ALLOCATE));
            assertFalse(StunDialect.RFC8489.isKnownAttribute(TAG));
            assertFalse(StunDialect.RFC8489.hasCodec(TAG));
            assertFalse(StunDialect.RFC8489.isKnownMethod(StunMethod.of(0x1C5)));
            assertTrue(TUNNEL.isKnownMethod(StunMethod.of(0x1C5)));
            assertTrue(TUNNEL.isKnownAttribute(TOKEN));
            assertTrue(TUNNEL.hasCodec(TAG));
            assertFalse(TUNNEL.hasCodec(TOKEN));
            assertTrue(TUNNEL.isKnownAttribute(StunAttribute.XorMappedAddress.TYPE));
        }
    }

    @Nested
    @DisplayName("round trips")
    class RoundTrips {
        @Test
        @DisplayName("re-encodes a decoded message to the same bytes, its codec attributes and its raw ones alike")
        void sameBytes() throws StunFormatException {
            var original = subscription().withDialect(TUNNEL).encode(false);
            var tunnel = StunMessage.decode(original.duplicate(), TUNNEL);
            assertEquals(original, tunnel.encode(false));
            var raw = StunMessage.decode(original.duplicate());
            assertInstanceOf(StunAttribute.Unknown.class, raw.attributes().get(1));
            assertEquals(original, raw.encode(false));
            assertEquals(original, raw.withDialect(TUNNEL).encode(false));
        }

        @Test
        @DisplayName("signs a message with custom attributes and appends MESSAGE-INTEGRITY and FINGERPRINT last")
        void integrity() throws StunFormatException {
            var key = StunKey.shortTerm("password");
            var decoded = StunMessage.decode(subscription().withDialect(TUNNEL).encode(key, StunIntegrity.HMAC_SHA1, true), TUNNEL);
            assertTrue(decoded.verifyIntegrity(key));
            var attributes = decoded.attributes();
            assertInstanceOf(StunAttribute.MessageIntegrity.class, attributes.get(attributes.size() - 2));
            assertInstanceOf(StunAttribute.Fingerprint.class, attributes.getLast());
            assertEquals(decoded.encodedLength(StunIntegrity.HMAC_SHA1, true),
                    subscription().withDialect(TUNNEL).encodedLength(StunIntegrity.HMAC_SHA1, true));
        }

        @Test
        @DisplayName("keeps the dialect through a copy, and through the responses built from a request")
        void copyAndResponse() throws StunFormatException {
            var decoded = StunMessage.decode(subscription().withDialect(TUNNEL).encode(true), TUNNEL);
            var copy = decoded.copy();
            assertTrue(copy.dialect() == TUNNEL);
            assertTrue(copy.has(SessionTag.class));
            var response = decoded.successResponse(List.of(new SessionTag(9)));
            var answered = StunMessage.decode(response.encode(true), TUNNEL);
            assertEquals(new SessionTag(9), answered.attribute(SessionTag.class).orElseThrow());
        }

        @Test
        @DisplayName("encodes into a buffer at its position in its dialect")
        void encodeTo() throws StunFormatException {
            var message = subscription().withDialect(TUNNEL);
            var buffer = ByteBuffer.allocate(256).position(7);
            var written = message.encodeTo(buffer, true);
            assertEquals(message.encodedLength(true), written);
            assertEquals(7 + written, buffer.position());
            var key = StunKey.shortTerm("k");
            var signed = ByteBuffer.allocate(256);
            message.encodeTo(signed, key, StunIntegrity.HMAC_SHA256, true);
            assertTrue(StunMessage.decode(signed.flip(), TUNNEL).verifyIntegrity(key));
        }

        @Test
        @DisplayName("sets a dialect with its cookie, and returns the message itself when nothing changes")
        void withDialect() throws StunFormatException {
            var message = subscription();
            assertSame(message, message.withDialect(StunDialect.RFC8489));
            var tunnelled = message.withDialect(TUNNEL);
            assertSame(TUNNEL, tunnelled.dialect());
            assertSame(tunnelled, tunnelled.withDialect(TUNNEL));
            assertEquals(message.transactionId(), tunnelled.transactionId());
            var key = StunKey.shortTerm("k");
            var decoded = StunMessage.decode(tunnelled.encode(key, StunIntegrity.HMAC_SHA1, true), TUNNEL);
            assertTrue(decoded.verifyIntegrity(key));
            var local = decoded.withDialect(TUNNEL);
            assertFalse(local.verifyIntegrity(key), "a message withDialect makes is not a decoded one");
            assertEquals(decoded.attributes(), local.attributes());
        }
    }

    @Nested
    @DisplayName("codecs")
    class Codecs {
        @Test
        @DisplayName("replace what Parley decodes for a type it models")
        void overrideStandard() throws StunFormatException {
            var dialect = StunDialect.builder(StunDialect.RFC8489)
                    .codec(StunAttribute.Software.TYPE, new SoftwareLengthCodec())
                    .build();
            var bytes = StunMessage.request(StunMethod.BINDING, List.of(new StunAttribute.Software("abcde"))).encode(true);
            assertEquals(new SoftwareLength(5), StunMessage.decode(bytes.duplicate(), dialect)
                    .attribute(SoftwareLength.class).orElseThrow());
            assertTrue(StunMessage.decode(bytes.duplicate()).has(StunAttribute.Software.class));
        }

        @Test
        @DisplayName("fail the message for a malformed comprehension-required value and keep an optional one raw")
        void malformed() throws StunFormatException {
            var shortTag = StunMessage.request(StunMethod.of(0x003), List.of(
                    new StunAttribute.Unknown(TAG, ByteBuffer.allocate(3)))).encode(true);
            assertThrows(StunFormatException.class, () -> StunMessage.decode(shortTag, TUNNEL));
            var optional = StunDialect.builder(StunDialect.RFC8489).codec(0xC024, new SessionTagCodec(0xC024)).build();
            var shortOptional = StunMessage.request(StunMethod.BINDING, List.of(
                    new StunAttribute.Unknown(0xC024, ByteBuffer.allocate(3)))).encode(true);
            var decoded = StunMessage.decode(shortOptional, optional);
            assertEquals(0xC024, decoded.attribute(StunAttribute.Unknown.class).orElseThrow().type());
        }

        @Test
        @DisplayName("must decode an attribute of the type they are given")
        void wrongType() {
            var dialect = StunDialect.builder(StunDialect.RFC8489).codec(0x7F22, new SessionTagCodec()).build();
            var bytes = StunMessage.request(StunMethod.BINDING, List.of(
                    new StunAttribute.Unknown(0x7F22, ByteBuffer.allocate(8)))).encode(true);
            assertThrows(IllegalStateException.class, () -> StunMessage.decode(bytes, dialect));
        }

        @Test
        @DisplayName("are needed to encode a custom attribute, and must write the length they report")
        void encoding() {
            var message = subscription();
            assertThrows(IllegalArgumentException.class, () -> message.encode(true));
            assertThrows(IllegalArgumentException.class, () -> message.encodedLength(true));
            var lying = StunDialect.builder(StunDialect.RFC8489).codec(TAG, new LyingCodec(4)).build();
            assertThrows(IllegalStateException.class, () -> message.withDialect(lying).encode(true));
            var overflowing = StunDialect.builder(StunDialect.RFC8489).codec(TAG, new LyingCodec(12)).build();
            assertThrows(IllegalStateException.class, () -> message.withDialect(overflowing).encode(true));
        }

        @Test
        @DisplayName("are dropped when the type is declared known afterwards")
        void knownReplacesCodec() throws StunFormatException {
            var dialect = StunDialect.builder(TUNNEL).knownAttribute(TAG).build();
            var decoded = StunMessage.decode(subscription().withDialect(TUNNEL).encode(true), dialect);
            assertEquals(TAG, decoded.attributes().get(1).type());
            assertInstanceOf(StunAttribute.Unknown.class, decoded.attributes().get(1));
            assertEquals(List.of(), decoded.unknownComprehensionRequired());
            assertTrue(TUNNEL.hasCodec(TAG));
        }
    }

    @Nested
    @DisplayName("cookies")
    class Cookies {
        @Test
        @DisplayName("refuse a message without the dialect's required cookie, and the dialect's in RFC 8489")
        void proprietary() throws StunFormatException {
            var dialect = StunDialect.builder(StunDialect.RFC8489).cookie(0xCAFEBABE, true).build();
            var own = StunMessage.request(StunMethod.BINDING, List.of()).withDialect(dialect).encode(true);
            assertEquals(0xCAFEBABE, own.getInt(4));
            assertEquals(0xCAFEBABE, StunMessage.decode(own.duplicate(), dialect).cookie());
            assertThrows(StunFormatException.class, () -> StunMessage.decode(own.duplicate()));
            var standard = StunMessage.request(StunMethod.BINDING, List.of()).encode(true);
            assertThrows(StunFormatException.class, () -> StunMessage.decode(standard, dialect));
            assertFalse(StunMessage.isStun(own.duplicate()));
            assertTrue(StunMessage.isStun(own.duplicate(), dialect));
        }

        @Test
        @DisplayName("round trip through a dialect with a required cookie and codecs, the responses included")
        void roundTrip() throws StunFormatException {
            var dialect = StunDialect.builder(TUNNEL).cookie(0x0BADC0DE, true).build();
            var key = StunKey.shortTerm("k");
            var request = StunMessage.decode(subscription().withDialect(dialect)
                    .encode(key, StunIntegrity.HMAC_SHA256, true), dialect);
            assertEquals(0x0BADC0DE, request.cookie());
            assertTrue(request.verifyIntegrity(key));
            assertEquals(new SessionTag(0x0102030405060708L), request.attribute(SessionTag.class).orElseThrow());
            var response = StunMessage.decode(request.successResponse(List.of(new SessionTag(1)))
                    .encode(key, StunIntegrity.HMAC_SHA1, true), dialect);
            assertEquals(0x0BADC0DE, response.cookie());
            assertTrue(response.verifyIntegrity(key));
            assertEquals(new SessionTag(1), response.attribute(SessionTag.class).orElseThrow());
        }

        @Test
        @DisplayName("accept any value when not required, echo it in the responses, and keep the XOR mask standard")
        void legacy() throws StunFormatException {
            var legacy = StunDialect.builder(StunDialect.RFC8489).cookie(0, false).build();
            var address = new InetSocketAddress(InetAddress.ofLiteral("192.0.2.7"), 3478);
            var request = StunMessage.request(StunMethod.BINDING, List.of()).withCookie(0x01020304);
            var decoded = StunMessage.decode(request.encode(true), legacy);
            assertEquals(0x01020304, decoded.cookie());
            var response = decoded.successResponse(List.of(new StunAttribute.XorMappedAddress(address)));
            assertEquals(0x01020304, response.cookie());
            var answered = StunMessage.decode(response.encode(true), legacy);
            assertEquals(0x01020304, answered.cookie());
            assertEquals(address, answered.attribute(StunAttribute.XorMappedAddress.class).orElseThrow().address());
        }
    }

    @Nested
    @DisplayName("builders")
    class Builders {
        @ParameterizedTest
        @ValueSource(ints = {StunAttribute.MessageIntegrity.TYPE, StunAttribute.MessageIntegritySha256.TYPE,
                StunAttribute.Fingerprint.TYPE})
        @DisplayName("give no codec to the integrity and fingerprint attributes")
        void computedTypes(int type) {
            assertThrows(IllegalArgumentException.class,
                    () -> StunDialect.builder(StunDialect.RFC8489).codec(type, new SessionTagCodec(type)));
        }

        @Test
        @DisplayName("refuse numbers out of range and blank names")
        void ranges() {
            var builder = StunDialect.builder(StunDialect.RFC8489);
            assertThrows(IllegalArgumentException.class, () -> builder.method(0x1000, "X"));
            assertThrows(IllegalArgumentException.class, () -> builder.method(0x200, " "));
            assertThrows(IllegalArgumentException.class, () -> builder.knownAttribute(0x10000));
            assertThrows(IllegalArgumentException.class, () -> builder.knownAttribute(-1));
        }

        @Test
        @DisplayName("leave a dialect they built unchanged when used again")
        void immutable() {
            var builder = StunDialect.builder(StunDialect.RFC8489).method(0x200, "PING").knownAttribute(0x4001);
            var first = builder.build();
            builder.method(0x200, "PONG").knownAttribute(0x4002).cookie(1, true);
            var second = builder.build();
            assertEquals("PING", first.methodName(StunMethod.of(0x200)));
            assertFalse(first.isKnownAttribute(0x4002));
            assertEquals(StunMessage.MAGIC_COOKIE, first.cookie());
            assertEquals("PONG", second.methodName(StunMethod.of(0x200)));
            assertTrue(second.isKnownAttribute(0x4001));
            assertTrue(second.isKnownAttribute(0x4002));
        }
    }

    /// {@return a request of the tunnel's method `0x003` with a raw token and a session tag, in RFC 8489}
    static StunMessage subscription() {
        return StunMessage.request(StunMethod.of(0x003), List.of(
                new StunAttribute.Unknown(TOKEN, ByteBuffer.wrap(new byte[]{9, 8, 7, 6, 5})),
                new SessionTag(0x0102030405060708L)));
    }

    /// A 64-bit tag, the custom attribute of the tests.
    record SessionTag(long tag) implements StunAttribute.Custom {
        @Override
        public int type() {
            return TAG;
        }
    }

    /// Decodes and encodes [SessionTag]: eight bytes, big-endian.
    record SessionTagCodec(int expectedType) implements StunAttributeCodec<SessionTag> {
        SessionTagCodec() {
            this(TAG);
        }

        @Override
        public SessionTag decode(int type, ByteBuffer value, StunTransactionId transactionId) throws StunFormatException {
            if (value.remaining() != 8) {
                throw new StunFormatException("session tag of " + value.remaining() + " bytes");
            }
            return new SessionTag(value.getLong(value.position()));
        }

        @Override
        public int encodedLength(SessionTag attribute) {
            return 8;
        }

        @Override
        public void encode(SessionTag attribute, ByteBuffer destination, StunTransactionId transactionId) {
            destination.putLong(attribute.tag());
        }
    }

    /// A codec that reports eight bytes and writes `written`.
    record LyingCodec(int written) implements StunAttributeCodec<SessionTag> {
        @Override
        public SessionTag decode(int type, ByteBuffer value, StunTransactionId transactionId) {
            return new SessionTag(0);
        }

        @Override
        public int encodedLength(SessionTag attribute) {
            return 8;
        }

        @Override
        public void encode(SessionTag attribute, ByteBuffer destination, StunTransactionId transactionId) {
            destination.put(new byte[written]);
        }
    }

    /// The length of a `SOFTWARE` value, which a dialect reads in place of the string.
    record SoftwareLength(int length) implements StunAttribute.Custom {
        @Override
        public int type() {
            return StunAttribute.Software.TYPE;
        }
    }

    /// Reads a `SOFTWARE` value as its length, and writes that many spaces.
    static final class SoftwareLengthCodec implements StunAttributeCodec<SoftwareLength> {
        @Override
        public SoftwareLength decode(int type, ByteBuffer value, StunTransactionId transactionId) {
            return new SoftwareLength(value.remaining());
        }

        @Override
        public int encodedLength(SoftwareLength attribute) {
            return attribute.length();
        }

        @Override
        public void encode(SoftwareLength attribute, ByteBuffer destination, StunTransactionId transactionId) {
            for (var index = 0; index < attribute.length(); index++) {
                destination.put((byte) ' ');
            }
        }
    }
}
