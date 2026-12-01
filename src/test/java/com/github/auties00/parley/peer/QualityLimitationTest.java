package com.github.auties00.parley.peer;

import com.github.auties00.parley.stats.QualityLimitationReason;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The quality limitation history a send stream keeps between statistics reports, advanced by congestion control
/// updates and by statistics calls that each read the clock before they reach it.
@DisplayName("quality limitation durations")
class QualityLimitationTest {
    @Test
    @DisplayName("ignores an advance older than the latest, keeping the durations and the newer reason")
    void staleAdvance() {
        var limitation = new StatsMapper.QualityLimitation();
        limitation.advance(QualityLimitationReason.NONE, 0, 0).durations();
        limitation.advance(QualityLimitationReason.BANDWIDTH, 0, 1_000_000_000L).durations();
        var stale = limitation.advance(QualityLimitationReason.NONE, 0, 900_000_000L).durations();
        assertEquals(1.0, stale.get(QualityLimitationReason.NONE));
        assertEquals(0.0, stale.get(QualityLimitationReason.BANDWIDTH));
        var later = limitation.advance(QualityLimitationReason.NONE, 0, 3_000_000_000L).durations();
        assertEquals(1.0, later.get(QualityLimitationReason.NONE));
        assertEquals(2.0, later.get(QualityLimitationReason.BANDWIDTH), "the newer reason stayed current");
    }

    @Test
    @DisplayName("counts the frame size changes made while the reason was other than NONE")
    void resolutionChanges() {
        var limitation = new StatsMapper.QualityLimitation();
        assertEquals(0, limitation.advance(QualityLimitationReason.NONE, 2, 0).resolutionChanges(),
                "the changes before the first report are not attributed");
        assertEquals(0, limitation.advance(QualityLimitationReason.BANDWIDTH, 5, 1_000).resolutionChanges(),
                "three changes made while unlimited");
        assertEquals(4, limitation.advance(QualityLimitationReason.BANDWIDTH, 9, 2_000).resolutionChanges());
        assertEquals(5, limitation.advance(QualityLimitationReason.NONE, 10, 3_000).resolutionChanges(),
                "the change before the reason went back to NONE was made while limited");
        assertEquals(5, limitation.advance(QualityLimitationReason.NONE, 12, 4_000).resolutionChanges());
        assertEquals(5, limitation.advance(QualityLimitationReason.BANDWIDTH, 20, 3_500).resolutionChanges(),
                "a stale advance changes nothing");
    }

    @Test
    @DisplayName("reports NONE for a stream that sends far below a target under the ceiling")
    void applicationLimited() {
        var limitation = new StatsMapper.QualityLimitation();
        // the default ceiling, an estimate near it and a sender of 480 kbit/s, the case of the finding
        limitation.target(true, 9_000_000, 10_000_000, 4_500_000);
        var second = 1_000_000_000L;
        var payload = 0L;
        StatsMapper.QualityLimitation.Snapshot snapshot = null;
        for (var t = 0; t <= 24; t++) {
            snapshot = limitation.observe(payload, 0, t * second);
            payload += 60_000;
        }
        assertEquals(QualityLimitationReason.NONE, snapshot.reason());
        assertEquals(0.0, snapshot.durations().get(QualityLimitationReason.BANDWIDTH));
        assertEquals(24.0, snapshot.durations().get(QualityLimitationReason.NONE), 1e-9);
    }

    @Test
    @DisplayName("reports BANDWIDTH while a stream sends near a target under the ceiling, NONE once it reaches it")
    void demandLimited() {
        var limitation = new StatsMapper.QualityLimitation();
        var second = 1_000_000_000L;
        limitation.target(true, 1_000_000, 10_000_000, 900_000);
        limitation.observe(0, 0, 0);
        // 112,500 bytes a second is 900 kbit/s, the whole target
        assertEquals(QualityLimitationReason.BANDWIDTH, limitation.observe(112_500, 0, second).reason());
        assertEquals(QualityLimitationReason.BANDWIDTH, limitation.observe(225_000, 0, 2 * second).reason());
        limitation.target(true, 10_000_000, 10_000_000, 9_000_000);
        var unconstrained = limitation.observe(337_500, 0, 3 * second);
        assertEquals(QualityLimitationReason.NONE, unconstrained.reason(),
                "an allocation at the ceiling is the configuration's limit, not the estimate's");
        assertEquals(2.0, unconstrained.durations().get(QualityLimitationReason.BANDWIDTH), 1e-9);
    }

    @Test
    @DisplayName("decides BANDWIDTH only under the ceiling, with a measured rate of at least the demand share")
    void decision() {
        assertEquals(QualityLimitationReason.NONE, StatsMapper.limitation(true, 1_000_000, -1),
                "no rate measured yet");
        assertEquals(QualityLimitationReason.NONE, StatsMapper.limitation(true, -1, 1_000_000), "no target yet");
        assertEquals(QualityLimitationReason.NONE, StatsMapper.limitation(true, 1_000_000, 799_999));
        assertEquals(QualityLimitationReason.BANDWIDTH, StatsMapper.limitation(true, 1_000_000, 800_000));
        assertEquals(QualityLimitationReason.BANDWIDTH, StatsMapper.limitation(true, 1_000_000, 3_000_000));
        assertEquals(QualityLimitationReason.NONE, StatsMapper.limitation(false, 1_000_000, 3_000_000));
    }

    @Test
    @DisplayName("restarts the rate window when a continuing stream's payload count is below the window's")
    void continuedStream() {
        var limitation = new StatsMapper.QualityLimitation();
        var second = 1_000_000_000L;
        limitation.target(true, 1_000_000, 10_000_000, 900_000);
        limitation.observe(5_000_000, 0, 0);
        assertEquals(QualityLimitationReason.NONE, limitation.observe(0, 0, second).reason(),
                "a count that went back measures no rate");
        assertEquals(QualityLimitationReason.BANDWIDTH, limitation.observe(112_500, 0, 2 * second).reason());
    }

    @RepeatedTest(5)
    @DisplayName("never lets a duration decrease under concurrent advances with clocks read early")
    void concurrentAdvances() throws InterruptedException {
        var limitation = new StatsMapper.QualityLimitation();
        var clock = new AtomicLong();
        var perThread = new ArrayList<List<Map<QualityLimitationReason, Double>>>();
        var start = new CountDownLatch(1);
        var threads = new ArrayList<Thread>();
        for (var t = 0; t < 4; t++) {
            var reports = new ArrayList<Map<QualityLimitationReason, Double>>();
            perThread.add(reports);
            threads.add(Thread.ofPlatform().start(() -> {
                try {
                    start.await();
                } catch (InterruptedException exception) {
                    return;
                }
                var random = ThreadLocalRandom.current();
                for (var i = 0; i < 20_000; i++) {
                    var now = clock.addAndGet(random.nextInt(1, 1000));
                    if (random.nextBoolean()) {
                        Thread.onSpinWait();
                    }
                    var reason = random.nextBoolean() ? QualityLimitationReason.NONE
                            : QualityLimitationReason.BANDWIDTH;
                    reports.add(limitation.advance(reason, 0, now).durations());
                }
            }));
        }
        start.countDown();
        for (var thread : threads) {
            thread.join();
        }
        var last = limitation.advance(QualityLimitationReason.NONE, 0, clock.get() + 1).durations();
        for (var value : last.values()) {
            assertTrue(value >= 0, last.toString());
        }
        // each thread's own reports follow the order its advances took the lock in
        for (var reports : perThread) {
            for (var reason : QualityLimitationReason.values()) {
                var previous = 0.0;
                for (var report : reports) {
                    var value = report.getOrDefault(reason, 0.0);
                    assertTrue(value + 1e-12 >= previous, reason + " went from " + previous + " to " + value);
                    previous = value;
                }
            }
        }
    }
}
