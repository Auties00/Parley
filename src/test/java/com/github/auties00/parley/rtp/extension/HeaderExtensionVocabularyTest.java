package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.nio.ByteBuffer;
import java.util.HexFormat;
import java.util.Map;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers what [HeaderExtensionMap] carries besides ids: the layout, a constant extension, the URI roles, and the
/// codecs of a [HeaderExtensionRegistry], which decode [CustomHeaderExtension]s on access.
@DisplayName("RTP header extension vocabulary")
class HeaderExtensionVocabularyTest {
    private static final HexFormat HEX = HexFormat.of();

    @Nested
    @DisplayName("registry")
    class Registry {
        @Test
        @DisplayName("decodes a custom element through its codec, and a built-in one through its record, on access only")
        void decode() throws RtpFormatException {
            var codec = new FrameCounter.Codec();
            var map = HeaderExtensionMap.of(Map.of(7, FrameCounter.URI, 1, HeaderExtensionUris.AUDIO_LEVEL))
                    .withRegistry(HeaderExtensionRegistry.of(codec));
            var packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64))
                    .extension(7, new FrameCounter(0x1234).encode())
                    .extension(1, new AudioLevel(true, 30).encode()).finish());
            assertEquals(0, codec.parses);
            assertEquals(Optional.of(new FrameCounter(0x1234)), map.decode(packet, FrameCounter.URI));
            assertEquals(Optional.of(new FrameCounter(0x1234)), map.decode(packet, 7));
            assertEquals(2, codec.parses);
            assertEquals(Optional.of(new AudioLevel(true, 30)), map.decode(packet, HeaderExtensionUris.AUDIO_LEVEL));
            assertTrue(map.decode(packet, HeaderExtensionUris.MID).isEmpty());
            assertTrue(map.decode(packet, 9).isEmpty());
            // without the registry the custom element is not understood
            assertTrue(map.withRegistry(HeaderExtensionRegistry.empty()).decode(packet, FrameCounter.URI).isEmpty());
        }

        @Test
        @DisplayName("reports a malformed custom value")
        void malformed() throws RtpFormatException {
            var map = HeaderExtensionMap.of(Map.of(7, FrameCounter.URI))
                    .withRegistry(HeaderExtensionRegistry.of(new FrameCounter.Codec()));
            var packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64))
                    .extension(7, ByteBuffer.wrap(new byte[]{1, 2, 3})).finish());
            assertThrows(RtpFormatException.class, () -> map.decode(packet, FrameCounter.URI));
        }

        @Test
        @DisplayName("reports a codec that fails on a hostile value as malformed, and one that declines as no value")
        void unsafeCodecs() throws RtpFormatException {
            var unchecked = new HeaderExtensionCodec<FrameCounter>() {
                @Override
                public URI uri() {
                    return FrameCounter.URI;
                }

                @Override
                public FrameCounter parse(ByteBuffer buffer, int offset, int length) {
                    // Reads four bytes whatever the length, as a codec that trusts the peer would
                    return new FrameCounter(buffer.getInt(offset + length - 1) & 0xFFFF);
                }
            };
            var declining = new HeaderExtensionCodec<FrameCounter>() {
                @Override
                public URI uri() {
                    return FrameCounter.URI;
                }

                @Override
                public FrameCounter parse(ByteBuffer buffer, int offset, int length) {
                    return null;
                }
            };
            var packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).extension(7,
                    ByteBuffer.wrap(new byte[]{1})).finish());
            var ids = HeaderExtensionMap.of(Map.of(7, FrameCounter.URI));
            var failure = assertThrows(RtpFormatException.class,
                    () -> ids.withRegistry(HeaderExtensionRegistry.of(unchecked)).decode(packet, 7));
            assertTrue(failure.getCause() instanceof IndexOutOfBoundsException);
            assertTrue(ids.withRegistry(HeaderExtensionRegistry.of(declining)).decode(packet, FrameCounter.URI)
                    .isEmpty());
        }

        @Test
        @DisplayName("decodes by any id of the two-byte range, and finds no URI for an id out of range")
        void twoByteIds() throws RtpFormatException {
            var map = HeaderExtensionMap.of(Map.of(200, FrameCounter.URI))
                    .withRegistry(HeaderExtensionRegistry.of(new FrameCounter.Codec())).withAllowMixed(true);
            var packet = RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64))
                    .extension(200, new FrameCounter(7).encode()).finish());
            assertEquals(Optional.of(new FrameCounter(7)), map.decode(packet, 200));
            assertEquals(Optional.of(FrameCounter.URI), map.uriOf(200));
            assertTrue(map.uriOf(256).isEmpty());
            assertTrue(map.uriOf(-1).isEmpty());
            assertTrue(map.decode(packet, 300).isEmpty());
        }

        @Test
        @DisplayName("refuses two codecs of one URI and a codec of a URI Parley defines")
        void validation() {
            var codec = new FrameCounter.Codec();
            assertThrows(IllegalArgumentException.class, () -> HeaderExtensionRegistry.of(codec, codec));
            var builtIn = new HeaderExtensionCodec<FrameCounter>() {
                @Override
                public URI uri() {
                    return HeaderExtensionUris.AUDIO_LEVEL;
                }

                @Override
                public FrameCounter parse(ByteBuffer buffer, int offset, int length) {
                    return new FrameCounter(0);
                }
            };
            assertThrows(IllegalArgumentException.class, () -> HeaderExtensionRegistry.of(builtIn));
            var registry = HeaderExtensionRegistry.empty().with(codec);
            assertSame(codec, registry.codecOf(FrameCounter.URI).orElseThrow());
            assertThrows(IllegalArgumentException.class, () -> registry.with(codec));
            assertEquals(java.util.Set.of(FrameCounter.URI), registry.uris());
        }
    }

    @Nested
    @DisplayName("constant extension")
    class Constant {
        @Test
        @DisplayName("copies a whole block and refuses one whose length field does not count its words")
        void validation() {
            var block = ByteBuffer.wrap(HEX.parseHex("debe000130010000"));
            var map = HeaderExtensionMap.empty().withConstantExtension(block);
            assertEquals(0, block.position());
            assertEquals("debe000130010000", HEX.formatHex(bytes(map.constantExtension().orElseThrow())));
            assertTrue(map.constantExtension().orElseThrow().isReadOnly());
            assertEquals(map, HeaderExtensionMap.empty().withConstantExtension(block.duplicate()));
            assertTrue(map.withoutConstantExtension().constantExtension().isEmpty());
            assertThrows(IllegalArgumentException.class,
                    () -> HeaderExtensionMap.empty().withConstantExtension(ByteBuffer.wrap(HEX.parseHex("debe"))));
            assertThrows(IllegalArgumentException.class, () -> HeaderExtensionMap.empty()
                    .withConstantExtension(ByteBuffer.wrap(HEX.parseHex("debe00023001"))));
            assertThrows(IllegalArgumentException.class, () -> HeaderExtensionMap.empty()
                    .withConstantExtension(ByteBuffer.wrap(HEX.parseHex("debe000230010000"))));
        }
    }

    @Test
    @DisplayName("carries the layout and the three roles through every copy, and compares them")
    void copies() {
        var custom = URI.create("urn:example:params:rtp-hdrext:sequence");
        var time = URI.create("urn:example:params:rtp-hdrext:send-time");
        var layout = ExtensionLayout.RFC8285.withOneByteProfile(0xDEBE);
        var map = HeaderExtensionMap.of(Map.of(5, custom, 6, time)).withLayout(layout)
                .withTransportSequenceUri(custom).withSendTimeUri(time).withAllowMixed(true);
        assertEquals(layout, map.layout());
        assertEquals(custom, map.transportSequenceUri());
        assertEquals(time, map.sendTimeUri());
        assertEquals(HeaderExtensionUris.TRANSPORT_WIDE_CC, HeaderExtensionMap.empty().transportSequenceUri());
        assertEquals(HeaderExtensionUris.ABS_SEND_TIME, HeaderExtensionMap.empty().sendTimeUri());
        assertNotEquals(map, map.withLayout(ExtensionLayout.RFC8285));
        assertEquals(map.hashCode(), HeaderExtensionMap.of(Map.of(5, custom, 6, time)).withLayout(layout)
                .withTransportSequenceUri(custom).withSendTimeUri(time).withAllowMixed(true).hashCode());
        assertThrows(IllegalArgumentException.class, () -> map.withTransportSequenceUri(time));
        assertThrows(IllegalArgumentException.class, () -> map.withSendTimeUri(custom));
        var stamped = URI.create("urn:example:params:rtp-hdrext:stamped");
        assertTrue(map.stampedUri().isEmpty());
        assertEquals(Optional.of(stamped), map.withStampedUri(stamped).withLayout(ExtensionLayout.RFC8285)
                .withConstantExtension(ByteBuffer.wrap(HEX.parseHex("bede0000"))).stampedUri());
        assertNotEquals(map, map.withStampedUri(stamped));
        assertThrows(IllegalArgumentException.class, () -> map.withStampedUri(custom));
    }

    private static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }
}
