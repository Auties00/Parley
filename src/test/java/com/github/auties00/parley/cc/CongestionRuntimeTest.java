package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.CountingRuntime;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;

/// Covers the runtime of the congestion controller's configuration and of the feedback generators.
@DisplayName("congestion control with a runtime")
class CongestionRuntimeTest {
    @Test
    @DisplayName("a configuration takes the runtime's clock and pacer threads in place of the defaults only")
    void configuration() {
        MonotonicClock clock = () -> 7;
        MonotonicClock own = () -> 9;
        ThreadFactory factory = Thread.ofVirtual().factory();
        var runtime = ParleyRuntime.builder().clock(clock).build();
        var filled = CongestionConfig.defaults().withRuntime(runtime);
        assertSame(clock, filled.clock());
        assertSame(runtime.threads(ParleyThreadRole.PACER), filled.threadFactory());
        var kept = CongestionConfig.defaults().withClock(own).withThreadFactory(factory).withRuntime(runtime);
        assertSame(own, kept.clock());
        assertSame(factory, kept.threadFactory());
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("the pacer of a controller built with a runtime runs on the runtime's pacer role")
    void pacerRole() throws Exception {
        var counted = new CountingRuntime();
        try (var controller = CongestionController.gcc(CongestionConfig.defaults().withRuntime(counted.runtime()))) {
            assertEquals(1, counted.count(ParleyThreadRole.PACER));
            assertEquals(0, counted.count(ParleyThreadRole.TIMER));
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("each feedback generator started with a runtime runs on the runtime's timer role")
    void generators() throws Exception {
        var counted = new CountingRuntime();
        var runtime = counted.runtime();
        try (var transportWide = TransportFeedbackGenerator.create(1, runtime.clock(), _ -> {
        });
             var remb = RembGenerator.create(2, runtime.clock(), _ -> {
             });
             var ccfb = CongestionControlFeedbackGenerator.create(3, runtime.clock(), _ -> {
             })) {
            transportWide.start(runtime);
            remb.start(runtime);
            ccfb.start(runtime);
            assertEquals(3, counted.count(ParleyThreadRole.TIMER));
            assertEquals(0, counted.count(ParleyThreadRole.LISTENER));
        }
    }

    @Test
    @Timeout(value = 20, unit = TimeUnit.SECONDS)
    @DisplayName("a feedback generator started with one factory of a runtime runs on that factory, whatever its role")
    void explicitFactory() throws Exception {
        var counted = new CountingRuntime();
        var runtime = counted.runtime();
        try (var ccfb = CongestionControlFeedbackGenerator.create(3, runtime.clock(), _ -> {
        })) {
            ccfb.start(runtime.threads(ParleyThreadRole.LISTENER));
            assertEquals(0, counted.count(ParleyThreadRole.TIMER));
            assertEquals(1, counted.count(ParleyThreadRole.LISTENER));
        }
    }
}
