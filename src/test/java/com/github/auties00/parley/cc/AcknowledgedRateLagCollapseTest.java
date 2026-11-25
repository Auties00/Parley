package com.github.auties00.parley.cc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// The initial probes raise the target several times over within the first second, so the first over-use on a long
/// round-trip path comes while the delivered rate is rising: an acknowledged bitrate that lags it cuts the delay-based
/// estimate to 0.85 times a fraction of what the receiver acknowledges, and the congestion window pushback then drives
/// the target to a few percent of a lossless link.
@DisplayName("acknowledged bitrate lag")
class AcknowledgedRateLagCollapseTest {
    private static final long MS = 1_000_000L;

    @Test
    @DisplayName("keeps the target above a third of a lossless 2 Mbps link with a 400 ms one-way delay")
    void longRoundTripCollapse() {
        var capacity = 2_000_000L;
        var sim = new CongestionSimulation(CongestionConfig.defaults(), capacity);
        sim.setPropagationMillis(400);
        // the initial probes and exponential probing reach the link capacity within the first two seconds
        sim.run(2_000);
        var lowest = Long.MAX_VALUE;
        var lowestAt = 0L;
        for (var step = 1; step <= 100; step++) {
            sim.run(100);
            if (sim.target() < lowest) {
                lowest = sim.target();
                lowestAt = 2_000 + step * 100L;
            }
        }
        assertTrue(lowest >= capacity / 3, "on a lossless " + capacity + " bps link with no competing traffic the "
                + "target fell to " + lowest + " bps at " + lowestAt + " ms, and is " + sim.target()
                + " bps ten seconds later");
    }

    @Test
    @DisplayName("follows a sustained tenfold rise of the acknowledged rate within a second")
    void estimatorFollowsSustainedChange() {
        var estimator = new AcknowledgedBitrateEstimator();
        var time = 0L;
        // 3 s at 300 kbit/s, 1200-byte packets every 32 ms
        for (; time < 3_000 * MS; time += 32 * MS) {
            estimator.onPacket(time, 1200);
        }
        // then 3 Mbit/s, a packet every 3.2 ms, for one second: more than six 150 ms windows
        var start = time;
        for (; time < start + 1_000 * MS; time += 3_200_000L) {
            estimator.onPacket(time, 1200);
        }
        var estimate = estimator.estimate().orElseThrow();
        assertTrue(estimate >= 1_500_000, "a second after the acknowledged rate rose from 300 kbit/s to 3 Mbit/s "
                + "the estimate is " + estimate + " bit/s");
    }
}
