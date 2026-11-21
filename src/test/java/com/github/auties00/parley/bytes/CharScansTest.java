package com.github.auties00.parley.bytes;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers the index-loop character checks against the `String.chars()` predicates they replace.
@DisplayName("character scans")
class CharScansTest {
    @ParameterizedTest
    @ValueSource(strings = {"", "abc", "a b", "\t", "a\u00a0b", "a\u2003b", "x\ny", "\u0000", "\u007f", "\u0085", "0123",
            "12a", "ffAA09", "fg", "\u0660"})
    @DisplayName("agrees with the stream predicates on edge values")
    void edges(String value) {
        check(value);
    }

    @Test
    @DisplayName("agrees with the stream predicates on random values")
    void random() {
        var random = FuzzInputs.random(38);
        for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
            var chars = new char[random.nextInt(8)];
            for (var index = 0; index < chars.length; index++) {
                chars[index] = (char) (random.nextBoolean() ? random.nextInt(0x100) : random.nextInt(0x10000));
            }
            check(new String(chars));
        }
    }

    private static void check(String value) {
        assertEquals(value.chars().anyMatch(Character::isWhitespace), CharScans.hasWhitespace(value), value);
        assertEquals(value.chars().anyMatch(Character::isISOControl), CharScans.hasControl(value), value);
        assertEquals(value.chars().allMatch(c -> c >= '0' && c <= '9'), CharScans.isDecimalDigits(value), value);
        assertEquals(value.chars().allMatch(c -> c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'),
                CharScans.isHexDigits(value), value);
    }
}
