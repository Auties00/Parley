package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.ThreadFactory;

import static org.junit.jupiter.api.Assertions.assertSame;

/// Covers how [DtlsConfig#withRuntime(ParleyRuntime)] fills only the settings still at their defaults.
@DisplayName("DtlsConfig with a runtime")
class DtlsConfigRuntimeTest {
    private static final DtlsCertificate CERTIFICATE = DtlsCertificate.generateEcdsa();

    @Test
    @DisplayName("takes the runtime's clock and timer threads in place of the defaults")
    void replacesDefaults() {
        MonotonicClock clock = () -> 7;
        var runtime = ParleyRuntime.builder().clock(clock).build();
        var config = DtlsConfig.of(CERTIFICATE).withRuntime(runtime);
        assertSame(clock, config.clock());
        assertSame(runtime.threads(ParleyThreadRole.TIMER), config.threadFactory());
    }

    @Test
    @DisplayName("keeps a clock and a factory set on purpose, before or after the runtime")
    void explicitWins() {
        MonotonicClock clock = () -> 7;
        MonotonicClock own = () -> 9;
        ThreadFactory factory = Thread.ofVirtual().factory();
        var runtime = ParleyRuntime.builder().clock(clock).build();
        var before = DtlsConfig.of(CERTIFICATE).withClock(own).withThreadFactory(factory).withRuntime(runtime);
        assertSame(own, before.clock());
        assertSame(factory, before.threadFactory());
        var after = DtlsConfig.of(CERTIFICATE).withRuntime(runtime).withClock(own).withThreadFactory(factory);
        assertSame(own, after.clock());
        assertSame(factory, after.threadFactory());
    }

    @Test
    @DisplayName("starts the retransmission timer of a runtime factory from the runtime's timer role")
    void timerRole() {
        var counted = new CountingRuntime();
        var factory = ParleyRuntime.roleThreads(
                DtlsConfig.of(CERTIFICATE).withRuntime(counted.runtime()).threadFactory(), ParleyThreadRole.TIMER);
        factory.newThread(() -> {
        });
        assertSame(1, counted.count(ParleyThreadRole.TIMER));
    }
}
