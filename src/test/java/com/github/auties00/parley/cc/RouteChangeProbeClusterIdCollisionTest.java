package com.github.auties00.parley.cc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A video sender on an 8 Mbit/s path moves to another 8 Mbit/s path (an ICE route change) during its first
/// exponential probes, at every 5 ms from 100 to 300 ms into the call. The controller starts over on the new path while
/// the pacer still holds the old route's probe clusters, whose packets go out on the new path; the new probe controller
/// must not hand out their ids again, or the probe estimator merges an old cluster with a new one.
@DisplayName("GCC after a route change during the old route's probing")
class RouteChangeProbeClusterIdCollisionTest {
    private static final long CAPACITY = 8_000_000;

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = BottleneckSimulation.Feedback.class, names = {"TRANSPORT_CC", "CCFB"})
    @DisplayName("probes the new path to 60% of its capacity within 2 s whenever the route changes")
    void probesNewPath(BottleneckSimulation.Feedback feedback) {
        var stuck = new ArrayList<String>();
        for (var changeAt = 100; changeAt <= 300; changeAt += 5) {
            var simulation = new BottleneckSimulation(CongestionConfig.defaults(), feedback,
                    new BottleneckSimulation.Path(CAPACITY, 25, 1), 1);
            simulation.run(changeAt);
            simulation.changeRoute(new BottleneckSimulation.Path(CAPACITY, 25, 2));
            var reached = false;
            var trace = new StringBuilder();
            for (var step = 0; step < 10; step++) {
                simulation.run(200);
                reached |= simulation.target() >= CAPACITY * 6 / 10;
                trace.append(' ').append(simulation.target() / 1_000);
            }
            if (!reached) {
                stuck.add("route changed at " + changeAt + " ms, target every 200 ms (kbps):" + trace);
            }
        }
        assertEquals(List.of(), stuck);
    }
}
