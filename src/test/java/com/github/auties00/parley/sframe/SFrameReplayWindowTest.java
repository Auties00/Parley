package com.github.auties00.parley.sframe;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.BitSet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// [SFrameReplayWindow] against a reference model that remembers every counter it accepted, over random walks, jumps
/// beyond the window and the unsigned wrap of the counter space.
@DisplayName("SFrame replay window")
class SFrameReplayWindowTest {
    @ParameterizedTest(name = "size {0}")
    @ValueSource(ints = {64, 128, 1024})
    @DisplayName("agrees with a model that remembers everything, within the window")
    void model(int size) {
        var random = FuzzInputs.random(size);
        var window = new SFrameReplayWindow(size);
        var seen = new BitSet();
        var highest = -1;
        for (var step = 0; step < FuzzInputs.iterations(50_000); step++) {
            var counter = Math.max(0, highest + random.nextInt(-size - 20, 40));
            var expected = !seen.get(counter) && (highest < 0 || counter > highest || highest - counter < size);
            assertEquals(expected, window.isFresh(counter), "counter " + counter + " after " + highest);
            if (expected && random.nextInt(10) != 0) {
                window.accept(counter);
                seen.set(counter);
                highest = Math.max(highest, counter);
            }
        }
    }

    @Test
    @DisplayName("forgets everything behind a jump wider than the window")
    void jump() {
        var window = new SFrameReplayWindow(64);
        window.accept(5);
        window.accept(1_000);
        assertFalse(window.isFresh(5));
        assertFalse(window.isFresh(1_000));
        assertTrue(window.isFresh(999));
        assertTrue(window.isFresh(937));
        assertFalse(window.isFresh(936));
    }

    @Test
    @DisplayName("treats counters as unsigned, up to the last one")
    void unsigned() {
        var window = new SFrameReplayWindow(64);
        window.accept(0x7FFF_FFFF_FFFF_FFFFL);
        assertTrue(window.isFresh(0x8000_0000_0000_0000L), "above the highest when unsigned");
        window.accept(-1L);
        assertFalse(window.isFresh(-1L));
        assertTrue(window.isFresh(-2L));
        assertFalse(window.isFresh(0), "far below");
        assertFalse(window.isFresh(0x7FFF_FFFF_FFFF_FFFFL));
    }

    @Test
    @DisplayName("takes the first counter whatever it is")
    void first() {
        var window = new SFrameReplayWindow(64);
        assertTrue(window.isFresh(123_456));
        window.accept(123_456);
        assertTrue(window.isFresh(123_455));
        assertFalse(window.isFresh(123_456));
    }
}
