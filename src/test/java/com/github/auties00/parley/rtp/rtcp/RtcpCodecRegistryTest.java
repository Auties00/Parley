package com.github.auties00.parley.rtp.rtcp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers [RtcpCodecRegistry] and [RtcpPacketDecoder] through [RtcpPacket#parseCompound(ByteBuffer,
/// RtcpCodecRegistry)]: which packets reach a decoder, what it sees, and that every other packet parses as before.
@DisplayName("RTCP codec registry")
class RtcpCodecRegistryTest {
    private static final int HINT = RtcpCodecRegistry.identifier("HINT");
    private static final int OTHER = RtcpCodecRegistry.identifier("OTHR");

    /// Application-layer feedback with an identifier and one word of value.
    record Hint(long senderSsrc, long mediaSsrc, int identifier, int value) implements CustomRtcp {
        static final RtcpPacketDecoder<Hint> DECODER = (packet, offset, length) -> {
            if (length != 20) {
                throw new RtcpFormatException("hint of " + length + " bytes");
            }
            return new Hint(packet.getInt(offset + 4) & 0xFFFFFFFFL, packet.getInt(offset + 8) & 0xFFFFFFFFL,
                    packet.getInt(offset + 12), packet.getInt(offset + 16));
        };

        @Override
        public int encodedLength() {
            return 20;
        }

        @Override
        public int writeTo(ByteBuffer destination) {
            destination.putInt(0x80 + Remb.FORMAT << 24 | PAYLOAD_FEEDBACK << 16 | 4).putInt((int) senderSsrc)
                    .putInt((int) mediaSsrc).putInt(identifier).putInt(value);
            return 20;
        }
    }

    /// An `APP` packet of the application's own, decoded from its name.
    record Ping(long ssrc, int subtype) implements CustomRtcp {
        @Override
        public int encodedLength() {
            return 12;
        }

        @Override
        public int writeTo(ByteBuffer destination) {
            destination.putInt(0x80 + subtype << 24 | APP << 16 | 2).putInt((int) ssrc)
                    .putInt(RtcpCodecRegistry.identifier("PING"));
            return 12;
        }
    }

    private static ByteBuffer compound(RtcpPacket... packets) {
        return RtcpPacket.encodeCompound(List.of(packets), 0);
    }

    private static RtcpCodecRegistry hints() {
        return RtcpCodecRegistry.builder().decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, HINT, Hint.DECODER)
                .build();
    }

    @Nested
    @DisplayName("decoding")
    class Decoding {
        @Test
        @DisplayName("decodes a registered packet in a compound packet, and the packet writes back the same bytes")
        void roundTrip() throws RtcpFormatException {
            var report = new ReceiverReport(1, List.of());
            var hint = new Hint(1, 2, HINT, 77);
            var bytes = compound(report, SourceDescription.ofCname(1, "a"), hint);
            var packets = RtcpPacket.parseCompound(bytes, hints());
            assertEquals(List.of(report, SourceDescription.ofCname(1, "a"), hint), packets);
            assertEquals(bytes, RtcpPacket.encodeCompound(packets, 0));
        }

        @Test
        @DisplayName("prefers the decoder of the identifier and falls back to the one of the type and format")
        void identifierFirst() throws RtcpFormatException {
            var fallback = new ArrayList<Integer>();
            var registry = RtcpCodecRegistry.builder()
                    .decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, HINT, Hint.DECODER)
                    .decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, (packet, offset, length) -> {
                        fallback.add(packet.getInt(offset + 12));
                        return null;
                    })
                    .build();
            var packets = RtcpPacket.parseCompound(compound(new Hint(1, 2, HINT, 5), new Hint(1, 2, OTHER, 6)),
                    registry);
            assertInstanceOf(Hint.class, packets.get(0));
            assertInstanceOf(UnknownRtcp.class, packets.get(1));
            assertEquals(List.of(OTHER), fallback);
            assertEquals(2, registry.size());
        }

        @Test
        @DisplayName("keeps parsing REMB, built-in feedback and unregistered packets as Parley models them")
        void builtInsUntouched() throws RtcpFormatException {
            var registry = RtcpCodecRegistry.builder()
                    .decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, (packet, offset, length) -> {
                        throw new AssertionError("a REMB reached the registry");
                    })
                    .build();
            var remb = new Remb(1, 300_000, List.of(2L));
            var pli = new PictureLossIndication(1, 2);
            var unknown = new UnknownRtcp(RtcpPacket.TRANSPORT_FEEDBACK, 9, ByteBuffer.allocate(8));
            var bytes = compound(remb, pli, unknown);
            assertEquals(List.of(remb, pli, unknown), RtcpPacket.parseCompound(bytes, registry));
            assertEquals(RtcpPacket.parseCompound(bytes), RtcpPacket.parseCompound(bytes, RtcpCodecRegistry.empty()));
        }

        @Test
        @DisplayName("decodes APP packets by name and keeps other names as App")
        void application() throws RtcpFormatException {
            var registry = RtcpCodecRegistry.builder()
                    .decoder(RtcpPacket.APP, 3, RtcpCodecRegistry.identifier("PING"),
                            (packet, offset, length) -> new Ping(packet.getInt(offset + 4) & 0xFFFFFFFFL,
                                    packet.get(offset) & 0x1F))
                    .build();
            var other = new App(3, 9, "PONG", ByteBuffer.allocate(0));
            var packets = RtcpPacket.parseCompound(compound(new Ping(9, 3), other), registry);
            assertEquals(List.of(new Ping(9, 3), other), packets);
        }

        @Test
        @DisplayName("hands the decoder the packet in place: its absolute offset, and its length without padding")
        void inPlace() throws RtcpFormatException {
            var seen = new ArrayList<int[]>();
            var registry = RtcpCodecRegistry.builder()
                    .decoder(RtcpPacket.TRANSPORT_FEEDBACK, 9, (packet, offset, length) -> {
                        seen.add(new int[]{offset, length, packet.get(offset + 1) & 0xFF});
                        return null;
                    })
                    .build();
            // A receiver report, then feedback 205/9 of 12 bytes of which the last 4 are padding
            var bytes = ByteBuffer.allocate(8 + 12);
            new ReceiverReport(1, List.of()).writeTo(bytes);
            bytes.putInt(0xA9 << 24 | RtcpPacket.TRANSPORT_FEEDBACK << 16 | 2).putInt(1).putInt(4).flip();
            var shifted = ByteBuffer.allocate(5 + bytes.remaining()).position(5);
            shifted.put(bytes).position(5);
            var packets = RtcpPacket.parseCompound(shifted, registry);
            assertEquals(1, seen.size());
            assertEquals(5 + 8, seen.getFirst()[0]);
            assertEquals(8, seen.getFirst()[1]);
            assertEquals(RtcpPacket.TRANSPORT_FEEDBACK, seen.getFirst()[2]);
            assertInstanceOf(UnknownRtcp.class, packets.get(1));
            assertEquals(5, shifted.position());
        }

        @Test
        @DisplayName("fails the compound packet when a decoder rejects its packet or throws on it")
        void failures() {
            var bytes = compound(new Hint(1, 2, HINT, 5));
            var rejecting = RtcpCodecRegistry.builder()
                    .decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, HINT, (packet, offset, length) -> {
                        throw new RtcpFormatException("rejected");
                    })
                    .build();
            assertEquals("rejected", assertThrows(RtcpFormatException.class,
                    () -> RtcpPacket.parseCompound(bytes, rejecting)).getMessage());
            var throwing = RtcpCodecRegistry.builder()
                    .decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, HINT,
                            (packet, offset, length) -> {
                                // Reads past the packet, as a decoder trusting a length field would
                                packet.getLong(offset + length);
                                return null;
                            })
                    .build();
            var exception = assertThrows(RtcpFormatException.class, () -> RtcpPacket.parseCompound(bytes, throwing));
            assertInstanceOf(IndexOutOfBoundsException.class, exception.getCause());
        }
    }

    @Nested
    @DisplayName("building")
    class Building {
        @ParameterizedTest(name = "type {0} format {1}")
        @CsvSource({"200, 0", "201, 3", "202, 1", "203, 1", "207, 0", "205, 1", "205, 11", "205, 15", "206, 1",
                "206, 4"})
        @DisplayName("refuses a key Parley decodes itself")
        void builtInKeys(int type, int format) {
            assertThrows(IllegalArgumentException.class,
                    () -> RtcpCodecRegistry.builder().decoder(type, format, Hint.DECODER));
            assertThrows(IllegalArgumentException.class,
                    () -> RtcpCodecRegistry.builder().decoder(type, format, HINT, Hint.DECODER));
        }

        @Test
        @DisplayName("refuses the REMB identifier, duplicates and values out of range")
        void refusals() {
            assertThrows(IllegalArgumentException.class, () -> RtcpCodecRegistry.builder()
                    .decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, RtcpCodecRegistry.identifier("REMB"),
                            Hint.DECODER));
            var builder = RtcpCodecRegistry.builder().decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, HINT,
                    Hint.DECODER).decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, Hint.DECODER);
            assertThrows(IllegalArgumentException.class,
                    () -> builder.decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, HINT, Hint.DECODER));
            assertThrows(IllegalArgumentException.class,
                    () -> builder.decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, Hint.DECODER));
            assertThrows(IllegalArgumentException.class, () -> builder.decoder(256, 0, Hint.DECODER));
            assertThrows(IllegalArgumentException.class, () -> builder.decoder(-1, 0, Hint.DECODER));
            assertThrows(IllegalArgumentException.class, () -> builder.decoder(210, 32, Hint.DECODER));
            assertThrows(NullPointerException.class, () -> builder.decoder(210, 0, null));
        }

        @Test
        @DisplayName("builds a registry later calls on the builder leave unchanged")
        void independent() throws RtcpFormatException {
            var builder = RtcpCodecRegistry.builder().decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, HINT,
                    Hint.DECODER);
            var first = builder.build();
            builder.decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, OTHER, Hint.DECODER);
            var second = builder.build();
            var bytes = compound(new Hint(1, 2, OTHER, 5));
            assertInstanceOf(UnknownRtcp.class, RtcpPacket.parseCompound(bytes, first).getFirst());
            assertInstanceOf(Hint.class, RtcpPacket.parseCompound(bytes, second).getFirst());
            assertEquals(1, first.size());
            assertEquals(2, second.size());
        }

        @Test
        @DisplayName("is equal to a registry of the same decoders under the same keys, in any order")
        void equality() {
            RtcpPacketDecoder<Hint> other = (packet, offset, length) -> null;
            var first = RtcpCodecRegistry.builder().decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, HINT,
                    Hint.DECODER).decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, OTHER, other).build();
            var second = RtcpCodecRegistry.builder().decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, OTHER, other)
                    .decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, HINT, Hint.DECODER).build();
            assertEquals(first, second);
            assertEquals(first.hashCode(), second.hashCode());
            var swapped = RtcpCodecRegistry.builder().decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, HINT, other)
                    .decoder(RtcpPacket.PAYLOAD_FEEDBACK, Remb.FORMAT, OTHER, Hint.DECODER).build();
            assertNotEquals(first, swapped);
            assertNotEquals(first, hints());
            assertNotEquals(RtcpCodecRegistry.empty(), hints());
        }

        @Test
        @DisplayName("builds the empty registry without decoders")
        void empty() {
            assertSame(RtcpCodecRegistry.empty(), RtcpCodecRegistry.builder().build());
            assertEquals(0, RtcpCodecRegistry.empty().size());
        }

        @Test
        @DisplayName("spells an identifier from four ASCII characters")
        void identifier() {
            assertEquals(0x52454D42, RtcpCodecRegistry.identifier("REMB"));
            assertEquals(Remb.IDENTIFIER, RtcpCodecRegistry.identifier("REMB"));
            assertThrows(IllegalArgumentException.class, () -> RtcpCodecRegistry.identifier("REM"));
            assertThrows(IllegalArgumentException.class, () -> RtcpCodecRegistry.identifier("REMBS"));
            assertThrows(IllegalArgumentException.class, () -> RtcpCodecRegistry.identifier("RE\u00c9B"));
        }
    }
}
