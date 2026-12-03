package com.github.auties00.parley.fuzz;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("FuzzInputs")
class FuzzInputsTest {
    @Test
    @DisplayName("replays the fixed seed without a campaign seed")
    void fixedSeed() {
        assertEquals(41L, FuzzInputs.seed(41L, 0));
        if (FuzzInputs.campaignSeed() == 0) {
            assertEquals(new Random(41L).nextLong(), FuzzInputs.random(41L).nextLong());
        }
    }

    @Test
    @DisplayName("explores a different input set for each campaign seed, and the same one again for a replayed seed")
    void campaigns() {
        var seeds = new HashSet<Long>();
        for (var campaign = 1L; campaign <= 1_000; campaign++) {
            var seed = FuzzInputs.seed(41L, campaign);
            assertNotEquals(41L, seed);
            assertTrue(seeds.add(seed), "campaign " + campaign + " repeats an earlier seed");
            assertEquals(seed, FuzzInputs.seed(41L, campaign));
        }
        assertNotEquals(FuzzInputs.seed(41L, 7), FuzzInputs.seed(42L, 7), "tests of one campaign get distinct seeds");
    }

    @Test
    @DisplayName("multiplies iteration counts by the scale, at least once and without overflow")
    void iterations() {
        assertTrue(FuzzInputs.iterations(1_000) >= 1_000);
        assertTrue(FuzzInputs.iterations(Integer.MAX_VALUE) == Integer.MAX_VALUE);
    }
}
