package com.github.auties00.parley.peer;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers the conversion of the arrival time of an RTCP report into the timestamp of the remote statistics it carries.
@DisplayName("statistics arrival timestamps")
class StatsArrivalTest {
    private static final ClockAnchor ANCHOR = new ClockAnchor(Instant.parse("2026-01-01T00:00:00Z"), 1_000_000_000L);

    @Test
    @DisplayName("converts an arrival before the report through the connection's anchor")
    void beforeReport() {
        var now = ANCHOR.instantOf(5_000_000_000L);
        assertEquals(Instant.parse("2026-01-01T00:00:03Z"), StatsMapper.arrival(now, ANCHOR, 4_000_000_000L));
    }

    @Test
    @DisplayName("stamps a report that arrived while the statistics were read at the report's own time")
    void whileReportBuilt() {
        var now = ANCHOR.instantOf(5_000_000_000L);
        assertEquals(now, StatsMapper.arrival(now, ANCHOR, 5_000_250_000L));
    }
}
