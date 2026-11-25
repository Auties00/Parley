package com.github.auties00.parley.cc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// An application-limited sender (2 Mbit/s of video on a 20 Mbit/s path, the estimate at its 10 Mbit/s maximum)
/// runs into a path that delays one packet in seven and loses nothing, so a packet of the periodic
/// application-limited probe clusters often arrives after the packets sent after it.
@DisplayName("GCC on a path that reorders but loses nothing, while application-limited")
class ReorderedProbeLowersEstimateTest {
    @ParameterizedTest(name = "{0} ms late")
    @ValueSource(longs = {10, 20, 40})
    @DisplayName("a probe cluster with a late packet does not lower the target of an uncongested path")
    void reorderedProbes(long lateMillis) {
        var simulation = new CongestionSimulation(CongestionConfig.defaults()
                .withBitrates(30_000, 300_000, 10_000_000), 20_000_000);
        simulation.setEncoderCap(2_000_000);
        simulation.run(10_000);
        var before = simulation.target();
        simulation.setReorder(1.0 / 7, lateMillis);
        var lowest = Long.MAX_VALUE;
        var trace = new StringBuilder();
        for (var second = 0; second < 30; second++) {
            simulation.run(1_000);
            lowest = Math.min(lowest, simulation.target());
            trace.append(' ').append(simulation.target() / 1_000);
        }
        assertTrue(lowest >= before * 9 / 10, "target " + before + " bps in order, then each second (kbps):" + trace);
    }
}
