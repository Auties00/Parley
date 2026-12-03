package com.github.auties00.parley.it;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.opentest4j.AssertionFailedError;
import org.opentest4j.TestAbortedException;

import static org.junit.jupiter.api.Assertions.assertThrows;

/// The switch that turns a missing interop environment from a skip into a failure in the gating CI jobs.
@DisplayName("interop requirement")
class InteropRequirementTest {
    @Test
    @DisplayName("skips a scenario whose environment is missing in a developer run")
    void skips() {
        assertThrows(TestAbortedException.class, () -> InteropRequirement.require(false, false, "no chrome"));
        InteropRequirement.require(false, true, "chrome");
    }

    @Test
    @DisplayName("fails a scenario whose environment is missing when the run requires interop")
    void fails() {
        assertThrows(AssertionFailedError.class, () -> InteropRequirement.require(true, false, "no chrome"));
        InteropRequirement.require(true, true, "chrome");
    }

    @Test
    @DisplayName("reads the requirement from parley.interop.required")
    void property() {
        var previous = System.getProperty("parley.interop.required");
        try {
            System.setProperty("parley.interop.required", "true");
            assertThrows(AssertionFailedError.class, () -> InteropRequirement.require(false, "no chrome"));
            System.setProperty("parley.interop.required", "false");
            assertThrows(TestAbortedException.class, () -> InteropRequirement.require(false, "no chrome"));
        } finally {
            if (previous == null) {
                System.clearProperty("parley.interop.required");
            } else {
                System.setProperty("parley.interop.required", previous);
            }
        }
    }
}
