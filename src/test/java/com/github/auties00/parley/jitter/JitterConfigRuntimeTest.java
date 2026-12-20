package com.github.auties00.parley.jitter;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertSame;

/// Covers the `withRuntime` methods of the jitter buffer configurations, which take only the runtime's clock.
@DisplayName("jitter buffer configurations with a runtime")
class JitterConfigRuntimeTest {
    private static final MonotonicClock RUNTIME_CLOCK = () -> 7;
    private static final MonotonicClock OWN_CLOCK = () -> 9;
    private static final ParleyRuntime RUNTIME = ParleyRuntime.builder().clock(RUNTIME_CLOCK).build();

    @Test
    @DisplayName("audio playout takes the runtime's clock in place of the system clock only")
    void audio() {
        assertSame(RUNTIME_CLOCK, AudioPlayoutConfig.defaults().withRuntime(RUNTIME).clock());
        assertSame(OWN_CLOCK, AudioPlayoutConfig.defaults().withClock(OWN_CLOCK).withRuntime(RUNTIME).clock());
    }

    @Test
    @DisplayName("video assembly takes the runtime's clock in place of the system clock only")
    void video() {
        assertSame(RUNTIME_CLOCK, VideoAssemblerConfig.defaults().withRuntime(RUNTIME).clock());
        assertSame(OWN_CLOCK, VideoAssemblerConfig.defaults().withClock(OWN_CLOCK).withRuntime(RUNTIME).clock());
    }
}
