package com.github.auties00.parley.cc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.time.Duration;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.LockSupport;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Retunes a running Google congestion controller through [CongestionController#reconfigure(java.util.function.UnaryOperator)]
/// inside the closed-loop [CongestionSimulation]: bitrate bounds, pacing factor and queue limits, the settings that
/// stay fixed, and changes made from another thread while the simulation runs.
@DisplayName("congestion controller reconfiguration")
class CongestionReconfigureTest {
    private static CongestionSimulation simulation(long capacityBps) {
        return new CongestionSimulation(CongestionConfig.defaults().withBitrates(30_000, 300_000, 10_000_000),
                capacityBps);
    }

    @Test
    @DisplayName("clamps the target to a lower ceiling at once, and climbs again when the ceiling rises")
    void ceiling() {
        var simulation = simulation(5_000_000);
        simulation.run(10_000);
        assertTrue(simulation.target() > 1_500_000, "target " + simulation.target());
        var installed = simulation.controller.reconfigure(config -> config.withBitrates(30_000, 300_000, 1_000_000));
        assertEquals(1_000_000, installed.maxBitrateBps());
        assertSame(installed, simulation.controller.config());
        assertTrue(simulation.controller.currentTarget().bitsPerSecond() <= 1_000_000);
        assertTrue(simulation.targets.getLast()[1] <= 1_000_000, "the listener is told the clamped target");
        var told = simulation.targets.size();
        simulation.run(5_000);
        for (var index = told; index < simulation.targets.size(); index++) {
            assertTrue(simulation.targets.get(index)[1] <= 1_000_000, "target above the new ceiling");
        }
        simulation.controller.reconfigure(config -> config.withBitrates(30_000, 300_000, 10_000_000));
        simulation.run(10_000);
        assertTrue(simulation.target() > 1_500_000, "target after the ceiling rose " + simulation.target());
    }

    @Test
    @DisplayName("raises the target to a higher floor at once")
    void floor() {
        var simulation = simulation(5_000_000);
        simulation.run(1_000);
        simulation.controller.reconfigure(config -> config.withBitrates(2_000_000, 2_000_000, 10_000_000));
        assertTrue(simulation.controller.currentTarget().bitsPerSecond() >= 2_000_000);
    }

    @Test
    @DisplayName("paces at the new factor from the next target")
    void pacingFactor() {
        var simulation = simulation(5_000_000);
        simulation.run(8_000);
        var target = simulation.controller.currentTarget().bitsPerSecond();
        assertTrue(simulation.pacer.pacingRate() > 2 * target, "pacing " + simulation.pacer.pacingRate());
        simulation.controller.reconfigure(config -> config.withPacingFactor(1.0));
        target = simulation.controller.currentTarget().bitsPerSecond();
        assertTrue(simulation.pacer.pacingRate() < 1.5 * target, "pacing " + simulation.pacer.pacingRate());
    }

    @Test
    @DisplayName("keeps a ceiling set through setMaxBitrate while the bounds stay unchanged")
    void keepsCeiling() {
        var simulation = simulation(5_000_000);
        simulation.run(5_000);
        simulation.controller.setMaxBitrate(500_000);
        simulation.controller.reconfigure(config -> config.withPacingFactor(2.0).withCongestionWindow(false));
        simulation.run(3_000);
        assertTrue(simulation.target() <= 500_000, "target " + simulation.target());
        assertEquals(10_000_000, simulation.controller.config().maxBitrateBps());
    }

    @Test
    @DisplayName("hands the pacer its new queue limits")
    void queueLimits() throws ReflectiveOperationException {
        var simulation = simulation(5_000_000);
        simulation.controller.reconfigure(config -> config.withMaxQueueTime(Duration.ofMillis(100))
                .withPaceAudio(true));
        var queueTime = Pacer.class.getDeclaredField("maxQueueTimeNanos");
        queueTime.setAccessible(true);
        var paceAudio = Pacer.class.getDeclaredField("paceAudio");
        paceAudio.setAccessible(true);
        assertEquals(100_000_000L, queueTime.getLong(simulation.pacer));
        assertTrue(paceAudio.getBoolean(simulation.pacer));
    }

    @Test
    @DisplayName("rejects a change to the clock, the thread factory or a listener, and keeps the configuration")
    void fixed() {
        var simulation = simulation(5_000_000);
        var before = simulation.controller.config();
        assertThrows(IllegalArgumentException.class, () -> simulation.controller.reconfigure(config ->
                config.withClock(new FakeClock(0))));
        assertThrows(IllegalArgumentException.class, () -> simulation.controller.reconfigure(config ->
                config.withTargetListener(_ -> {
                })));
        assertThrows(IllegalArgumentException.class, () -> simulation.controller.reconfigure(config ->
                config.withFailureListener(_ -> {
                })));
        assertThrows(IllegalArgumentException.class, () -> simulation.controller.reconfigure(config ->
                config.withThreadFactory(Thread.ofVirtual().factory())));
        assertSame(before, simulation.controller.config());
    }

    @Test
    @Timeout(60)
    @DisplayName("takes changes from another thread while feedback and packets flow")
    void concurrent() throws Exception {
        // The pacing factor and the ceiling the observer pairs, as the "high" step sets them, from the start
        var simulation = new CongestionSimulation(CongestionConfig.defaults().withBitrates(30_000, 300_000, 8_000_000)
                .withPacingFactor(2.5), 5_000_000);
        var failures = new ConcurrentLinkedQueue<Throwable>();
        var done = new AtomicBoolean();
        var last = new AtomicReference<CongestionConfig>();
        var changes = new AtomicInteger();
        var reconfigurer = Thread.ofPlatform().start(() -> {
            try {
                for (var round = 0; !done.get(); round++) {
                    var high = round % 2 == 0;
                    last.set(simulation.controller.reconfigure(config -> config
                            .withBitrates(30_000, 300_000, high ? 8_000_000 : 2_000_000)
                            .withPacingFactor(high ? 2.5 : 1.5)
                            .withMaxQueueTime(Duration.ofMillis(high ? 2_000 : 500))
                            .withCongestionWindow(high)));
                    changes.incrementAndGet();
                    LockSupport.parkNanos(200_000);
                }
            } catch (Throwable throwable) {
                failures.add(throwable);
            }
        });
        try {
            for (var chunk = 0; chunk < 200 && failures.isEmpty(); chunk++) {
                var seen = changes.get();
                simulation.run(100);
                var config = simulation.controller.config();
                assertEquals(config.pacingFactor() == 2.5, config.maxBitrateBps() == 8_000_000,
                        "a configuration mixes two changes");
                // The simulation runs far faster than real time: each chunk waits for one more change
                while (changes.get() == seen && failures.isEmpty()) {
                    Thread.onSpinWait();
                }
            }
        } finally {
            done.set(true);
            reconfigurer.join();
        }
        if (!failures.isEmpty()) {
            throw new AssertionError("the reconfiguring thread failed", failures.peek());
        }
        assertTrue(changes.get() >= 200, "only " + changes.get() + " reconfigurations ran");
        assertSame(last.get(), simulation.controller.config());
        simulation.run(3_000);
        assertTrue(simulation.target() <= last.get().maxBitrateBps(), "target " + simulation.target());
    }
}
