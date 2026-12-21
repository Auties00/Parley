package com.github.auties00.parley.rtp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [ExtensionLayout]: its validation, the profiles [RtpPacket#parse(ByteBuffer, ExtensionLayout)] reads as
/// elements, and what [RtpPacketWriter] writes under a layout.
@DisplayName("RTP header extension layout")
class ExtensionLayoutTest {
    private static final HexFormat HEX = HexFormat.of();

    /// A packet whose extension block has `profile` and one element `id 3 = 0x01` in the one-byte form.
    private static ByteBuffer oneBytePacket(int profile) {
        return ByteBuffer.wrap(HEX.parseHex("90600001000000640000abcd" + String.format("%04x", profile)
                + "000130010000" + "cafe"));
    }

    /// A packet whose extension block has `profile` and one element `id 20 = 0x0102` in the two-byte form.
    private static ByteBuffer twoBytePacket(int profile) {
        return ByteBuffer.wrap(HEX.parseHex("90600001000000640000abcd" + String.format("%04x", profile)
                + "000114020102" + "cafe"));
    }

    @Nested
    @DisplayName("parsing")
    class Parsing {
        @Test
        @DisplayName("reads a one-byte alias as elements, and keeps it opaque under RFC 8285")
        void oneByteAlias() throws RtpFormatException {
            var layout = ExtensionLayout.RFC8285.withOneByteProfile(0xDEBE);
            var aliased = RtpPacket.parse(oneBytePacket(0xDEBE), layout);
            assertTrue(aliased.hasExtensionElements());
            assertFalse(aliased.hasTwoByteExtensions());
            assertEquals(1, aliased.extensionCount());
            assertEquals(1, aliased.extensionByte(3, 0));
            assertEquals(0xDEBE, aliased.extensionProfile());
            assertEquals(2, aliased.payloadLength());
            var standard = RtpPacket.parse(oneBytePacket(0xDEBE));
            assertFalse(standard.hasExtensionElements());
            assertEquals(0, standard.extensionCount());
            assertEquals(4, standard.extensionData().orElseThrow().remaining());
            // the standard profile is always read, whatever the layout
            assertEquals(1, RtpPacket.parse(oneBytePacket(0xBEDE), layout).extensionByte(3, 0));
        }

        @Test
        @DisplayName("reads a two-byte alias as elements whatever its appbits")
        void twoByteAlias() throws RtpFormatException {
            var layout = ExtensionLayout.RFC8285.withTwoByteProfile(0x2340);
            for (var profile : new int[]{0x2340, 0x2347, 0x1000, 0x100F}) {
                var packet = RtpPacket.parse(twoBytePacket(profile), layout);
                assertTrue(packet.hasTwoByteExtensions(), Integer.toHexString(profile));
                assertEquals(2, packet.extensionByte(20, 1));
            }
            assertFalse(RtpPacket.parse(twoBytePacket(0x2340)).hasExtensionElements());
            assertFalse(RtpPacket.parse(twoBytePacket(0x2350), layout).hasExtensionElements());
        }

        @Test
        @DisplayName("keeps the form of a packet across copy and parseOwned")
        void owned() throws RtpFormatException {
            var layout = ExtensionLayout.RFC8285.withOneByteProfile(0xDEBE);
            var bytes = new byte[oneBytePacket(0xDEBE).remaining()];
            oneBytePacket(0xDEBE).get(bytes);
            var owned = RtpPacket.parseOwned(bytes, layout);
            assertEquals(1, owned.extensionByte(3, 0));
            var copy = RtpPacket.parse(oneBytePacket(0xDEBE), layout).copy();
            assertTrue(copy.hasExtensionElements());
            assertEquals(1, copy.extensionByte(3, 0));
            assertSame(owned.backingBuffer(), owned.backingBuffer());
            assertTrue(owned.backingBuffer().isReadOnly());
        }
    }

    @Nested
    @DisplayName("writing")
    class Writing {
        @Test
        @DisplayName("writes each form under the layout's profile")
        void profiles() throws RtpFormatException {
            var layout = ExtensionLayout.RFC8285.withOneByteProfile(0xDEBE).withTwoByteProfile(0x2340);
            var one = RtpPacketWriter.into(ByteBuffer.allocate(64)).layout(layout)
                    .extension(3, ByteBuffer.wrap(new byte[]{1})).finish();
            assertEquals(0xDEBE, one.getShort(12) & 0xFFFF);
            assertEquals(1, RtpPacket.parse(one, layout).extensionByte(3, 0));
            var two = RtpPacketWriter.into(ByteBuffer.allocate(64)).layout(layout)
                    .extension(20, ByteBuffer.wrap(new byte[]{1, 2})).finish();
            assertEquals(0x2340, two.getShort(12) & 0xFFFF);
            assertEquals(2, RtpPacket.parse(two, layout).extensionByte(20, 1));
        }

        @Test
        @DisplayName("writes an empty block on a packet without elements when always-write is on")
        void alwaysWrite() throws RtpFormatException {
            var layout = ExtensionLayout.RFC8285.withOneByteProfile(0xDEBE).withAlwaysWriteExtension(true);
            var writer = RtpPacketWriter.into(ByteBuffer.allocate(64)).layout(layout).payload(ByteBuffer.wrap(
                    new byte[]{9}));
            assertEquals(12 + 4 + 1, writer.encodedLength());
            var packet = writer.finish();
            assertEquals("900000000000000000000000debe000009", HEX.formatHex(bytes(packet)));
            var parsed = RtpPacket.parse(packet, layout);
            assertTrue(parsed.hasExtension());
            assertEquals(0, parsed.extensionCount());
            assertEquals(1, parsed.payloadLength());
            var plain = RtpPacketWriter.into(ByteBuffer.allocate(64)).payload(ByteBuffer.wrap(new byte[]{9})).finish();
            assertFalse(RtpPacket.parse(plain).hasExtension());
        }
    }

    @Test
    @DisplayName("refuses profiles out of range, aliases read as the other form, and write profiles the layout does "
            + "not read in their own form")
    void validation() {
        assertThrows(IllegalArgumentException.class, () -> new ExtensionLayout(0x10000, 0x1000, -1, -1, false));
        assertThrows(IllegalArgumentException.class, () -> new ExtensionLayout(0xBEDE, 0x1000, -2, -1, false));
        assertThrows(IllegalArgumentException.class, () -> new ExtensionLayout(0xBEDE, 0x1000, 0x1005, -1, false));
        assertThrows(IllegalArgumentException.class, () -> new ExtensionLayout(0xBEDE, 0x1000, -1, 0xBEDE, false));
        assertThrows(IllegalArgumentException.class, () -> new ExtensionLayout(0xBEDE, 0x1000, 0x2341, 0x2340, false));
        assertThrows(IllegalArgumentException.class, () -> new ExtensionLayout(0x1001, 0x1000, -1, -1, false));
        assertThrows(IllegalArgumentException.class, () -> ExtensionLayout.RFC8285.withOneByteProfile(0x1003));
        // Write profiles the layout itself would read as the other form, or not as elements at all
        assertThrows(IllegalArgumentException.class, () -> new ExtensionLayout(0x4321, 0xBEDE, -1, -1, false));
        assertThrows(IllegalArgumentException.class, () -> new ExtensionLayout(0x1005, 0x2000, -1, -1, false));
        assertThrows(IllegalArgumentException.class, () -> new ExtensionLayout(0x4321, 0x1000, -1, -1, false));
        assertThrows(IllegalArgumentException.class, () -> new ExtensionLayout(0xBEDE, 0x2000, -1, -1, false));
        assertThrows(IllegalArgumentException.class, () -> ExtensionLayout.RFC8285.withTwoByteProfile(0xBED1));
        assertEquals(new ExtensionLayout(0xBEDE, 0x2001, -1, 0x2001, false),
                ExtensionLayout.RFC8285.withTwoByteProfile(0x2001));
        // Writing the standard word while reading an alias too stays allowed
        assertEquals(0xBEDE, new ExtensionLayout(0xBEDE, 0x1000, 0x4321, -1, false).oneByteProfile());
        var layout = ExtensionLayout.RFC8285.withOneByteProfile(0xDEBE);
        assertEquals(new ExtensionLayout(0xDEBE, 0x1000, 0xDEBE, -1, false), layout);
        assertNotEquals(ExtensionLayout.RFC8285, layout);
        assertSame(ExtensionLayout.RFC8285, ExtensionLayout.RFC8285.withAlwaysWriteExtension(false));
        assertEquals(ExtensionLayout.RFC8285, ExtensionLayout.RFC8285.withOneByteProfile(0xBEDE));
    }

    private static byte[] bytes(ByteBuffer buffer) {
        var out = new byte[buffer.remaining()];
        buffer.duplicate().get(out);
        return out;
    }
}
