package com.github.auties00.parley.cc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the parameter records of the GCC building blocks: their defaults keep the blocks' behaviour, their ranges
/// are checked, and a tuned value changes what the block it is given does, on synthetic timings.
@DisplayName("GCC building block parameters")
class BlockParametersTest {
    private static final long MS = 1_000_000L;

    @Nested
    @DisplayName("InterArrival")
    class Groups {
        @Test
        @DisplayName("groups packets within the tuned group span")
        void groupLength() {
            var standard = new InterArrival();
            var wide = new InterArrival(InterArrival.Parameters.DEFAULT.withGroupLength(Duration.ofMillis(25)));
            var standardGroups = 0;
            var wideGroups = 0;
            // One packet every 10 ms, sent and received with the same spacing
            for (var packet = 0; packet < 100; packet++) {
                var time = 1_000 * MS + packet * 10 * MS;
                standardGroups += standard.onPacket(time, time + 20 * MS, 1_000) ? 1 : 0;
                wideGroups += wide.onPacket(time, time + 20 * MS, 1_000) ? 1 : 0;
            }
            assertTrue(standardGroups > 90, "a group per packet: " + standardGroups);
            assertTrue(wideGroups < 40, "three packets per group: " + wideGroups);
        }

        @Test
        @DisplayName("refuses durations out of range")
        void ranges() {
            var defaults = InterArrival.Parameters.DEFAULT;
            assertEquals(Duration.ofMillis(5), defaults.groupLength());
            assertThrows(IllegalArgumentException.class, () -> defaults.withGroupLength(Duration.ZERO));
            assertThrows(IllegalArgumentException.class, () -> defaults.withBurstDelta(Duration.ofMillis(-1)));
            assertThrows(IllegalArgumentException.class, () -> defaults.withArrivalJump(Duration.ofDays(2)));
            assertThrows(NullPointerException.class, () -> defaults.withMaxBurstDuration(null));
        }
    }

    @Nested
    @DisplayName("TrendlineEstimator and OveruseDetector")
    class Trend {
        /// Feeds samples of a queue growing 2 ms per 20 ms group, and returns the first sample that over-used, or -1.
        private int firstOveruse(TrendlineEstimator estimator) {
            for (var sample = 0; sample < 200; sample++) {
                if (estimator.update(20 * MS, 22 * MS, 1_000 * MS + sample * 22 * MS) == BandwidthUsage.OVERUSING) {
                    return sample;
                }
            }
            return -1;
        }

        @Test
        @DisplayName("signals over-use sooner with a higher gain, and never with a threshold out of reach")
        void tuned() {
            var standard = firstOveruse(new TrendlineEstimator());
            var eager = firstOveruse(new TrendlineEstimator(TrendlineEstimator.Parameters.DEFAULT
                    .withThresholdGain(8)));
            assertTrue(standard > 0, "the default estimator over-uses: " + standard);
            assertTrue(eager >= 0 && eager < standard, eager + " < " + standard);
            var shortWindow = firstOveruse(new TrendlineEstimator(TrendlineEstimator.Parameters.DEFAULT
                    .withWindowSize(5)));
            assertTrue(shortWindow >= 0, "a five-sample window over-uses too: " + shortWindow);
            var defaults = OveruseDetector.Parameters.DEFAULT;
            var highThreshold = new OveruseDetector.Parameters(defaults.kUp(), defaults.kDown(), 50_000, 50_000,
                    100_000, defaults.maxAdaptOffsetMs(), defaults.overuseTime());
            assertEquals(-1, firstOveruse(new TrendlineEstimator(TrendlineEstimator.Parameters.DEFAULT
                    .withDetector(highThreshold))));
        }

        @Test
        @DisplayName("keeps the threshold within the tuned clamp")
        void clamp() {
            var defaults = OveruseDetector.Parameters.DEFAULT;
            var detector = new OveruseDetector(new OveruseDetector.Parameters(defaults.kUp(), defaults.kDown(), 20,
                    20, 30, defaults.maxAdaptOffsetMs(), defaults.overuseTime()));
            for (var sample = 0; sample < 1_000; sample++) {
                detector.detect(sample % 2 == 0 ? 0 : 40, 0, 20, 1_000 * MS + sample * 20 * MS);
                assertTrue(detector.thresholdMs() >= 20 && detector.thresholdMs() <= 30, "" + detector.thresholdMs());
            }
        }

        @Test
        @DisplayName("refuses settings out of range")
        void ranges() {
            var trend = TrendlineEstimator.Parameters.DEFAULT;
            assertEquals(20, trend.windowSize());
            assertThrows(IllegalArgumentException.class, () -> trend.withWindowSize(1));
            assertThrows(IllegalArgumentException.class, () -> trend.withSmoothing(1.0));
            assertThrows(IllegalArgumentException.class, () -> trend.withThresholdGain(0));
            assertThrows(NullPointerException.class, () -> trend.withDetector(null));
            var detector = OveruseDetector.Parameters.DEFAULT;
            assertEquals(12.5, detector.initialThresholdMs());
            assertThrows(IllegalArgumentException.class, () -> detector.withKUp(Double.NaN));
            assertThrows(IllegalArgumentException.class, () -> detector.withMinThresholdMs(0));
            assertThrows(IllegalArgumentException.class, () -> detector.withMaxThresholdMs(5));
            assertThrows(IllegalArgumentException.class, () -> detector.withInitialThresholdMs(601));
            assertThrows(IllegalArgumentException.class, () -> detector.withOveruseTime(Duration.ofMillis(-1)));
        }
    }

    @Nested
    @DisplayName("AimdRateController")
    class Aimd {
        @Test
        @DisplayName("decreases by the tuned factor and increases by the tuned rate")
        void tuned() {
            var standard = new AimdRateController(10_000, 1_000_000, 10_000_000);
            var gentle = new AimdRateController(10_000, 1_000_000, 10_000_000,
                    AimdRateController.Parameters.DEFAULT.withBeta(0.95));
            assertEquals(850_000, standard.update(BandwidthUsage.OVERUSING, 1_000_000, 100 * MS, 1_000 * MS));
            assertEquals(950_000, gentle.update(BandwidthUsage.OVERUSING, 1_000_000, 100 * MS, 1_000 * MS));
            var slow = new AimdRateController(10_000, 1_000_000, 10_000_000);
            var fast = new AimdRateController(10_000, 1_000_000, 10_000_000,
                    AimdRateController.Parameters.DEFAULT.withMultiplicativeIncrease(1.5));
            slow.update(BandwidthUsage.NORMAL, 100 * MS, 1_000 * MS);
            fast.update(BandwidthUsage.NORMAL, 100 * MS, 1_000 * MS);
            assertEquals(1_080_000, slow.update(BandwidthUsage.NORMAL, 100 * MS, 2_000 * MS), 1_000);
            assertEquals(1_500_000, fast.update(BandwidthUsage.NORMAL, 100 * MS, 2_000 * MS), 1_000);
        }

        @Test
        @DisplayName("refuses rates out of range")
        void ranges() {
            var defaults = AimdRateController.Parameters.DEFAULT;
            assertEquals(0.85, defaults.beta());
            assertThrows(IllegalArgumentException.class, () -> defaults.withBeta(1));
            assertThrows(IllegalArgumentException.class, () -> defaults.withBeta(0));
            assertThrows(IllegalArgumentException.class, () -> defaults.withMultiplicativeIncrease(1));
            assertThrows(IllegalArgumentException.class, () -> defaults.withMinAdditiveIncreaseBps(-1));
            assertThrows(NullPointerException.class, () -> new AimdRateController(1, 1, 1, null));
        }
    }

    @Nested
    @DisplayName("LossBasedController")
    class Loss {
        @Test
        @DisplayName("decreases on a loss the default holds on once the tuned threshold is below it")
        void tuned() {
            var standard = new LossBasedController(10_000, 1_000_000, 10_000_000);
            var strict = new LossBasedController(10_000, 1_000_000, 10_000_000,
                    LossBasedController.Parameters.DEFAULT.withLowLoss(0.01).withHighLoss(0.03));
            // 7% of 1,000 packets lost: in the default hold band, well over the tuned threshold
            assertTrue(standard.onLoss(1_000, 70, 100 * MS, 1_000 * MS));
            assertTrue(strict.onLoss(1_000, 70, 100 * MS, 1_000 * MS));
            assertEquals(1_000_000, standard.estimate());
            assertTrue(strict.estimate() < 1_000_000, "the tuned controller decreased: " + strict.estimate());
        }

        @Test
        @DisplayName("waits for the tuned sample size")
        void minPackets() {
            var standard = new LossBasedController(10_000, 1_000_000, 10_000_000);
            var large = new LossBasedController(10_000, 1_000_000, 10_000_000,
                    LossBasedController.Parameters.DEFAULT.withMinPackets(500));
            assertTrue(standard.onLoss(100, 0, 100 * MS, 1_000 * MS));
            assertFalse(large.onLoss(100, 0, 100 * MS, 1_000 * MS));
        }

        @Test
        @DisplayName("refuses settings out of range")
        void ranges() {
            var defaults = LossBasedController.Parameters.DEFAULT;
            assertEquals(0.10, defaults.highLoss());
            assertThrows(IllegalArgumentException.class, () -> defaults.withHighLoss(0.01));
            assertThrows(IllegalArgumentException.class, () -> defaults.withLowLoss(-0.1));
            assertThrows(IllegalArgumentException.class, () -> defaults.withIncreaseFactor(0.9));
            assertThrows(IllegalArgumentException.class, () -> defaults.withMinPackets(0));
            assertThrows(IllegalArgumentException.class, () -> defaults.withSignificance(Double.POSITIVE_INFINITY));
            assertThrows(IllegalArgumentException.class, () -> defaults.withDecreaseInterval(Duration.ofDays(2)));
        }
    }

    @Nested
    @DisplayName("AlrDetector")
    class Alr {
        @Test
        @DisplayName("enters a region at the tuned unspent fraction")
        void tuned() {
            // Sending nothing for 450 ms leaves 90% of the window's budget unspent: the default enters a region at
            // 80%, the tuned detector only past 99%
            var standard = new AlrDetector(1_000_000);
            var late = new AlrDetector(1_000_000, AlrDetector.Parameters.DEFAULT.withStartBudgetRatio(0.99)
                    .withStopBudgetRatio(0.9));
            standard.onBytesSent(0, 1_000 * MS);
            late.onBytesSent(0, 1_000 * MS);
            standard.onBytesSent(0, 1_450 * MS);
            late.onBytesSent(0, 1_450 * MS);
            assertTrue(standard.inAlr());
            assertFalse(late.inAlr());
            // A longer window takes longer to fill: 450 ms leave 45% of a one-second window's budget unspent
            var wide = new AlrDetector(1_000_000, AlrDetector.Parameters.DEFAULT.withWindow(Duration.ofSeconds(1)));
            wide.onBytesSent(0, 1_000 * MS);
            wide.onBytesSent(0, 1_450 * MS);
            assertFalse(wide.inAlr());
            assertNotEquals(AlrDetector.Parameters.DEFAULT, AlrDetector.Parameters.DEFAULT.withStopBudgetRatio(0.4));
        }

        @Test
        @DisplayName("refuses settings out of range")
        void ranges() {
            var defaults = AlrDetector.Parameters.DEFAULT;
            assertEquals(Duration.ofMillis(500), defaults.window());
            assertThrows(IllegalArgumentException.class, () -> defaults.withBandwidthUsageRatio(0));
            assertThrows(IllegalArgumentException.class, () -> defaults.withStartBudgetRatio(0.4));
            assertThrows(IllegalArgumentException.class, () -> defaults.withStopBudgetRatio(0.9));
            assertThrows(IllegalArgumentException.class, () -> defaults.withWindow(Duration.ZERO));
        }
    }
}
