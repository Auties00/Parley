package com.github.auties00.parley.peer;

import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers the listener thread of a [LocalTrack] taken from a runtime.
@DisplayName("LocalTrack listeners with a runtime")
class LocalTrackRuntimeTest {
    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("runs a listener on a thread of the runtime's listener role")
    void listenerRole() {
        var counted = new CountingRuntime();
        var track = LocalTrack.audio("microphone");
        try (var _ = track.addListener(_ -> {
        }, counted.runtime())) {
            assertEquals(1, counted.count(ParleyThreadRole.LISTENER));
        } finally {
            track.close();
        }
    }
}
