package com.github.auties00.parley.media;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.lang.management.ManagementFactory;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers that a passing range check of the frame-metadata records builds no exception message. The check is measured
/// on its own, since a whole record's allocation depends on whether C2 has compiled its constructor yet;
/// `FrameMetadataBenchmark` measures the records.
@DisplayName("frame metadata checks")
class MetadataAllocationTest {
    private static final int STEPS = 100_000;

    @Test
    @DisplayName("a passing optional range check allocates nothing")
    void checkRangeAllocatesNothing() {
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var value = OptionalInt.of(5);
        for (var i = 0; i < 1_000; i++) {
            MetadataChecks.checkRange(value, 7, "temporalId");
        }
        var before = threads.getCurrentThreadAllocatedBytes();
        for (var i = 0; i < STEPS; i++) {
            MetadataChecks.checkRange(value, 7, "temporalId");
        }
        var allocated = threads.getCurrentThreadAllocatedBytes() - before;
        // Building "temporalId cannot be null" eagerly cost about 72 bytes a call
        assertTrue(allocated < 10_000, allocated + " bytes over " + STEPS + " checks");
    }

    @Test
    @DisplayName("a missing optional still names the field")
    void nullMessage() {
        var failure = assertThrows(NullPointerException.class, () -> MetadataChecks.checkRange(null, 7, "temporalId"));
        assertEquals("temporalId cannot be null", failure.getMessage());
    }
}
