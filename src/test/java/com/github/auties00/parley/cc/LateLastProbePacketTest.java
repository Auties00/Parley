package com.github.auties00.parley.cc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// An application-limited sender (2 Mbit/s of video and an audio packet every 20 ms on a 20 Mbit/s path, the
/// estimate at its 10 Mbit/s maximum) runs into a path that loses nothing and delivers every packet at once except
/// the last packet of each probe cluster, which arrives after the packet sent after it: the reordering the probe
/// estimator's own rule calls reordered, which must not delimit the receive interval.
@DisplayName("GCC on a path that delivers the last packet of each probe cluster after the next packet")
class LateLastProbePacketTest {
    @ParameterizedTest(name = "{0}, {1} ms late")
    @CsvSource({"TRANSPORT_CC, 25", "TRANSPORT_CC, 40", "CCFB, 25", "CCFB, 40"})
    @DisplayName("keeps the target of an uncongested path")
    void lateLastPacket(BottleneckSimulation.Feedback feedback, long lateMillis) {
        var simulation = new BottleneckSimulation(CongestionConfig.defaults(), feedback,
                new BottleneckSimulation.Path(20_000_000, 20, 11), 5);
        simulation.encoderCapBps = 2_000_000;
        simulation.startAudio();
        simulation.run(10_000);
        var before = simulation.target();
        simulation.swapLastProbePacket = true;
        simulation.lastProbePacketLateNanos = lateMillis * BottleneckSimulation.MS;
        var lowest = Long.MAX_VALUE;
        var trace = new StringBuilder();
        for (var second = 0; second < 30; second++) {
            simulation.run(1_000);
            lowest = Math.min(lowest, simulation.target());
            trace.append(' ').append(simulation.target() / 1_000);
        }
        assertTrue(lowest >= before * 9 / 10, "target " + before + " bps in order, then each second (kbps):" + trace
                + "; the path lost " + simulation.path.lostPackets + " packets");
    }
}
