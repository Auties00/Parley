package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.RtpFormatException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.RepetitionInfo;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;
import java.util.TreeSet;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the flexible FlexFEC mask against RFC 8627 Figure 12 (k=1 when another block follows, a third block of 64
/// mask bits without a k bit) and against the draft 03 layout browsers send (k=1 on the last block, a third block of
/// a k bit and 63 mask bits). The vectors list the mask bytes for one, two and three blocks.
@DisplayName("FlexFEC flexible mask")
class FlexfecMaskTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final int BASE = 1000;

    static Stream<Arguments> vectors() {
        return Stream.of(
                // RFC 8627: one 15-bit block, k=0
                Arguments.of(FecFormat.FLEXFEC, new int[]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, "7fe0"),
                // RFC 8627: k=1 then a 31-bit block with k=0; offset 45 is the last bit of the second block
                Arguments.of(FecFormat.FLEXFEC, new int[]{0, 45}, "c00000000001"),
                // RFC 8627: k=1, k=1, then 64 mask bits; offset 46 is its first bit and 109 its last
                Arguments.of(FecFormat.FLEXFEC, new int[]{0, 46, 109}, "c000800000008000000000000001"),
                // Draft 03: k=1 on the only block
                Arguments.of(FecFormat.FLEXFEC_03, new int[]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9}, "ffe0"),
                // Draft 03: k=0, then k=1 on the second block
                Arguments.of(FecFormat.FLEXFEC_03, new int[]{0, 45}, "400080000001"),
                // Draft 03: k=0, k=0, then k=1 and 63 mask bits; offset 46 follows the k bit and 108 is the last
                Arguments.of(FecFormat.FLEXFEC_03, new int[]{0, 46, 108}, "400000000000c000000000000001"));
    }

    @ParameterizedTest
    @MethodSource("vectors")
    @DisplayName("writes the mask of the vector")
    void encodes(FecFormat format, int[] offsets, String mask) {
        var payload = FecCodec.encode(format, 0x55667788L, packets(offsets));
        var maskStart = headerBytes(format);
        var written = new byte[mask.length() / 2];
        payload.get(maskStart, written);
        assertEquals(mask, HEX.formatHex(written));
    }

    @ParameterizedTest
    @MethodSource("vectors")
    @DisplayName("reads the protected sequences and the repair payload of the vector")
    void parses(FecFormat format, int[] offsets, String mask) throws RtpFormatException {
        // The repair payload starts with a byte whose high bit is set, which a reader taking it for a k bit misreads
        var repair = HEX.parseHex("ff80ff80ff80ff80ff80ff80ff80ff80");
        var payload = payload(format, HEX.parseHex(mask), repair);
        var parsed = FecCodec.parse(format, payload);
        assertArrayEquals(Arrays.stream(offsets).map(offset -> (BASE + offset) & 0xFFFF).toArray(),
                parsed.protectedSequences());
        assertArrayEquals(repair, parsed.parity().body());
    }

    @Nested
    @DisplayName("span")
    class Span {
        @Test
        @DisplayName("protects 110 sequences with an RFC 8627 mask")
        void rfc8627() {
            assertEquals(110, FecFormat.FLEXFEC.maxProtected());
            FecCodec.encode(FecFormat.FLEXFEC, 1, packets(new int[]{0, 109}));
            assertThrows(IllegalArgumentException.class,
                    () -> FecCodec.encode(FecFormat.FLEXFEC, 1, packets(new int[]{0, 110})));
        }

        @Test
        @DisplayName("protects 109 sequences with a draft 03 mask")
        void draft03() {
            assertEquals(109, FecFormat.FLEXFEC_03.maxProtected());
            FecCodec.encode(FecFormat.FLEXFEC_03, 1, packets(new int[]{0, 108}));
            assertThrows(IllegalArgumentException.class,
                    () -> FecCodec.encode(FecFormat.FLEXFEC_03, 1, packets(new int[]{0, 109})));
        }

        @Test
        @DisplayName("rejects an RFC 8627 mask cut inside a block that a k bit announced")
        void truncated() {
            assertThrows(RtpFormatException.class,
                    () -> FecCodec.parse(FecFormat.FLEXFEC, payload(FecFormat.FLEXFEC, HEX.parseHex("c00000"),
                            new byte[0])));
            assertThrows(RtpFormatException.class,
                    () -> FecCodec.parse(FecFormat.FLEXFEC, payload(FecFormat.FLEXFEC,
                            HEX.parseHex("c00080000000800000"), new byte[0])));
        }
    }

    @ParameterizedTest
    @EnumSource(value = FecFormat.class, names = {"FLEXFEC", "FLEXFEC_03"})
    @DisplayName("reads back every random set of protected sequences it writes")
    void roundTrip(FecFormat format) throws RtpFormatException {
        var random = FuzzInputs.random(format.ordinal() * 31L + 5);
        for (var round = 0; round < FuzzInputs.iterations(2_000); round++) {
            var span = random.nextInt(1, format.maxProtected() + 1);
            var chosen = new TreeSet<Integer>();
            chosen.add(0);
            for (var i = 0; i < random.nextInt(1, 12); i++) {
                chosen.add(random.nextInt(span));
            }
            var offsets = chosen.stream().mapToInt(Integer::intValue).toArray();
            var parsed = FecCodec.parse(format, FecCodec.encode(format, 7, packets(offsets)));
            assertArrayEquals(Arrays.stream(offsets).map(offset -> (BASE + offset) & 0xFFFF).toArray(),
                    parsed.protectedSequences());
        }
    }

    @RepeatedTest(5)
    @DisplayName("throws only RtpFormatException on valid headers followed by random masks")
    void fuzz(RepetitionInfo repetition) {
        var random = FuzzInputs.random(0xF1E0L + repetition.getCurrentRepetition());
        for (var format : new FecFormat[]{FecFormat.FLEXFEC, FecFormat.FLEXFEC_03}) {
            for (var i = FuzzInputs.iterations(20_000); i > 0; i--) {
                var tail = new byte[random.nextInt(0, 20)];
                random.nextBytes(tail);
                var payload = payload(format, new byte[0], tail);
                try {
                    var parsed = FecCodec.parse(format, payload);
                    for (var sequence : parsed.protectedSequences()) {
                        assertTrue(((sequence - BASE) & 0xFFFF) < format.maxProtected());
                    }
                } catch (RtpFormatException expected) {
                    // a mask the payload cannot hold is reported, never anything else
                }
            }
        }
    }

    private static int headerBytes(FecFormat format) {
        return format == FecFormat.FLEXFEC_03 ? 18 : 10;
    }

    /// {@return a flexible-mask payload with the given mask and repair bytes after the header, protecting `BASE`}
    private static ByteBuffer payload(FecFormat format, byte[] mask, byte[] repair) {
        var buffer = ByteBuffer.allocate(headerBytes(format) + mask.length + repair.length);
        buffer.put((byte) 0);
        buffer.put((byte) 96);
        buffer.putShort((short) repair.length);
        buffer.putInt(0x01020304);
        if (format == FecFormat.FLEXFEC_03) {
            buffer.putInt(1 << 24);
            buffer.putInt(0x55667788);
        }
        buffer.putShort((short) BASE);
        buffer.put(mask);
        buffer.put(repair);
        return buffer.flip();
    }

    /// {@return heap packets at the given sequence offsets from `BASE`}
    private static ArrayList<ByteBuffer> packets(int[] offsets) {
        // seed: fixture packets at the given offsets
        var random = new Random(11);
        var packets = new ArrayList<ByteBuffer>();
        for (var offset : offsets) {
            try {
                packets.add(FecCodec.heapCopy(FecTest.media(random, (BASE + offset) & 0xFFFF, false)));
            } catch (RtpFormatException exception) {
                throw new AssertionError(exception);
            }
        }
        return packets;
    }
}
