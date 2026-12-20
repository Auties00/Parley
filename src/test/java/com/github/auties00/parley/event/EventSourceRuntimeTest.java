package com.github.auties00.parley.event;

import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Covers the role a listener thread takes when its factory came from a runtime.
@DisplayName("EventSource listener threads with a runtime")
class EventSourceRuntimeTest {
    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("a single factory of a runtime starts the listener from the runtime's listener role")
    void listenerRole() {
        var counted = new CountingRuntime();
        var source = new EventSource<String>();
        try (var _ = source.addListener(_ -> {
        }, counted.runtime().asSingleFactory(ParleyThreadRole.TIMER))) {
            assertEquals(1, counted.count(ParleyThreadRole.LISTENER));
            assertEquals(0, counted.count(ParleyThreadRole.TIMER));
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("a factory of one role of a runtime starts the listener itself")
    void explicitFactory() {
        var counted = new CountingRuntime();
        var source = new EventSource<String>();
        try (var _ = source.addListener(_ -> {
        }, counted.runtime().threads(ParleyThreadRole.READER))) {
            assertEquals(1, counted.count(ParleyThreadRole.READER));
            assertEquals(0, counted.count(ParleyThreadRole.LISTENER));
        }
    }
}
