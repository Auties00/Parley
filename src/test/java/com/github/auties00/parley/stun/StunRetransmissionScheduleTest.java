package com.github.auties00.parley.stun;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("STUN retransmission schedules")
class StunRetransmissionScheduleTest {
    @Test
    @DisplayName("rfc8489 waits RTO, doubles it, waits Rm * RTO after the last transmission, then gives up")
    void rfc8489() {
        var schedule = StunRetransmissionSchedule.rfc8489(Duration.ofMillis(500), 7);
        assertEquals(StunRetransmission.UDP, schedule);
        assertEquals(List.of(500L, 1000L, 2000L, 4000L, 8000L, 16000L, 8000L, -1L), waitsMillis(schedule, 8));
        assertTrue(schedule.waitAfterNanos(0) < 0);
        assertFalse(schedule.reliable());
        assertTrue(StunRetransmission.RELIABLE.reliable());
        assertEquals(List.of(39_500L, -1L), waitsMillis(StunRetransmission.RELIABLE, 2));
    }

    @Test
    @DisplayName("fixed waits the interval after each of its transmissions, then gives up")
    void fixed() {
        var schedule = StunRetransmissionSchedule.fixed(Duration.ofSeconds(1), 3);
        assertEquals(List.of(1000L, 1000L, 1000L, -1L), waitsMillis(schedule, 4));
        assertFalse(schedule.reliable());
    }

    @Test
    @DisplayName("unbounded never gives up")
    void unbounded() {
        var schedule = StunRetransmissionSchedule.unbounded(Duration.ofMillis(250));
        assertEquals(250_000_000L, schedule.waitAfterNanos(1));
        assertEquals(250_000_000L, schedule.waitAfterNanos(1_000_000));
        assertEquals(250_000_000L, schedule.waitAfterNanos(Integer.MAX_VALUE));
    }

    @Test
    @DisplayName("refuses intervals that are not positive and counts below one")
    void invalid() {
        assertThrows(IllegalArgumentException.class, () -> StunRetransmissionSchedule.fixed(Duration.ZERO, 1));
        assertThrows(IllegalArgumentException.class, () -> StunRetransmissionSchedule.fixed(Duration.ofMillis(1), 0));
        assertThrows(IllegalArgumentException.class, () -> StunRetransmissionSchedule.unbounded(Duration.ofMillis(-1)));
        assertThrows(IllegalArgumentException.class, () -> StunRetransmissionSchedule.rfc8489(Duration.ZERO, 7));
        assertThrows(IllegalArgumentException.class, () -> StunRetransmissionSchedule.rfc8489(Duration.ofMillis(1), 0));
    }

    /// {@return the waits after transmissions `1` to `count`, in milliseconds, `-1` for a give-up}
    private static List<Long> waitsMillis(StunRetransmissionSchedule schedule, int count) {
        var waits = new ArrayList<Long>();
        for (var transmission = 1; transmission <= count; transmission++) {
            var nanos = schedule.waitAfterNanos(transmission);
            waits.add(nanos < 0 ? -1 : nanos / 1_000_000);
        }
        return waits;
    }
}
