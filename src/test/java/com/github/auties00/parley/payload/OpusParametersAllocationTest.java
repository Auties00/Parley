package com.github.auties00.parley.payload;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.management.ManagementFactory;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers that the Opus parameter checks build no exception message unless a check fails.
@DisplayName("Opus parameter checks")
class OpusParametersAllocationTest {
    private static final int STEPS = 100_000;

    @Test
    @DisplayName("a record costs no more than itself to build")
    void recordAllocation() {
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var rate = OptionalInt.of(48_000);
        var ptime = OptionalInt.of(20);
        var bitrate = OptionalInt.of(32_000);
        var sink = 0L;
        for (var i = 0; i < 1_000; i++) {
            sink += new OpusParameters(rate, rate, ptime, ptime, ptime, bitrate, false, false, false, true, false)
                    .ptime().getAsInt();
        }
        var before = threads.getCurrentThreadAllocatedBytes();
        for (var i = 0; i < STEPS; i++) {
            sink += new OpusParameters(rate, rate, ptime, ptime, ptime, bitrate, false, false, false, true, false)
                    .ptime().getAsInt();
        }
        var allocated = threads.getCurrentThreadAllocatedBytes() - before;
        assertEquals(20L * (STEPS + 1_000), sink);
        // The record itself is at most 48 bytes; with the six null messages built eagerly it cost about 460
        assertTrue(allocated < 64L * STEPS, allocated + " bytes over " + STEPS + " records");
    }

    @Test
    @DisplayName("a missing optional still names the parameter")
    void nullMessage() {
        var failure = assertThrows(NullPointerException.class, () -> new OpusParameters(OptionalInt.empty(), null,
                OptionalInt.empty(), OptionalInt.empty(), OptionalInt.empty(), OptionalInt.empty(), false, false,
                false, false, false));
        assertEquals("sprop-maxcapturerate cannot be null", failure.getMessage());
    }
}
