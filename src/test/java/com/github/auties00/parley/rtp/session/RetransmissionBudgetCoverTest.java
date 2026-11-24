package com.github.auties00.parley.rtp.session;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks that the retransmission budget's window widens with a history stretched to the round trip, keeping the
/// media already counted.
@DisplayName("retransmission budget window")
class RetransmissionBudgetCoverTest {
    private static final long SECOND = 1_000_000_000L;

    @Test
    @DisplayName("pays for a packet the stretched history still keeps after the configured length")
    void widened() {
        var narrow = new RetransmissionBudget(SECOND);
        narrow.onMedia(1_000, 0);
        assertFalse(narrow.tryRetransmit(500, 3 * SECOND));

        var wide = new RetransmissionBudget(SECOND);
        wide.onMedia(1_000, 0);
        wide.cover(SECOND / 2);
        wide.cover(3 * 1_400_000_000L);
        assertTrue(wide.tryRetransmit(500, 3 * SECOND));
        assertTrue(wide.tryRetransmit(500, 3 * SECOND));
        assertFalse(wide.tryRetransmit(1, 3 * SECOND));
    }
}
