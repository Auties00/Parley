package com.github.auties00.parley.rtp.rtcp;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("Nack.split")
class NackSplitTest {
    private static int items(List<Nack> nacks) {
        return nacks.stream().mapToInt(nack -> (nack.encodedLength() - 12) / 4).sum();
    }

    @Test
    @DisplayName("cuts 1000 scattered numbers into pieces within the bound, in order")
    void scattered() {
        var values = new int[1000];
        for (var index = 0; index < values.length; index++) {
            values[index] = index * 17 & 0xFFFF;
        }
        var nacks = Nack.split(1, 2, values, 0, values.length, 900);
        assertTrue(nacks.size() > 1);
        var named = new ArrayList<Integer>();
        for (var nack : nacks) {
            assertTrue(nack.encodedLength() <= 900, "a NACK of " + nack.encodedLength() + " bytes");
            named.addAll(nack.sequences());
        }
        assertEquals(Arrays.stream(values).boxed().toList(), named);
        assertEquals(1000, items(nacks));
    }

    @Test
    @DisplayName("returns one NACK when the numbers fit, and none for an empty range")
    void small() {
        var values = new int[]{5, 6, 7, 100};
        assertEquals(List.of(Nack.of(1, 2, values, 0, 4)), Nack.split(1, 2, values, 0, 4, 1200));
        assertEquals(List.of(), Nack.split(1, 2, values, 2, 2, 1200));
    }

    @Test
    @DisplayName("rejects a bound too small for one pair and holds one pair at the smallest")
    void smallestBound() {
        assertThrows(IllegalArgumentException.class, () -> Nack.split(1, 2, new int[]{1}, 0, 1, 15));
        var nacks = Nack.split(1, 2, new int[]{1, 3, 30}, 0, 3, 16);
        assertEquals(List.of(List.of(1, 3), List.of(30)), nacks.stream().map(Nack::sequences).toList());
    }

    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {1, 2, 3, 4, 5, 6, 7, 8})
    @DisplayName("keeps every number and the pairs one NACK would pack, for random runs and bounds")
    void fuzz(long seed) throws Exception {
        var random = FuzzInputs.random(seed);
        for (var round = 0; round < FuzzInputs.iterations(200); round++) {
            var count = random.nextInt(1, 3000);
            var values = new int[count];
            var sequence = random.nextInt(0x10000);
            for (var index = 0; index < count; index++) {
                sequence = (sequence + random.nextInt(0, 40)) & 0xFFFF;
                values[index] = sequence;
            }
            var maxLength = random.nextInt(16, 1500);
            var nacks = Nack.split(3, 4, values, 0, count, maxLength);
            var named = new ArrayList<Integer>();
            for (var nack : nacks) {
                assertTrue(nack.encodedLength() <= maxLength);
                named.addAll(nack.sequences());
                var buffer = ByteBuffer.allocate(nack.encodedLength());
                nack.writeTo(buffer);
                buffer.flip();
                var parsed = RtcpPacket.parseCompound(buffer);
                assertEquals(1, parsed.size());
            }
            assertEquals(Arrays.stream(values).boxed().toList(), named);
            var whole = new Nack(3, 4, Arrays.stream(values).boxed().toList());
            assertEquals((whole.encodedLength() - 12) / 4, items(nacks));
        }
    }
}
