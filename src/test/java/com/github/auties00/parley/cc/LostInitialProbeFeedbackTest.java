package com.github.auties00.parley.cc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// Neither transport-wide nor RFC 8888 feedback repeats a message that was lost on the way back, so the packets of the
/// two start-up probe clusters are reported once. The run sends video over a lossless 4 Mbit/s path with a 25 ms
/// one-way delay and loses the one feedback message, built 100 ms after the first video frame, that reports the probe
/// packets; every other feedback message arrives.
@DisplayName("lost start-up probe feedback")
class LostInitialProbeFeedbackTest {
    private static final long CAPACITY_BPS = 4_000_000;

    @ParameterizedTest(name = "{0}")
    @EnumSource(value = BottleneckSimulation.Feedback.class, names = {"TRANSPORT_CC", "CCFB"})
    @DisplayName("reaches half the link within five seconds when the feedback reporting the start-up probes is lost")
    void lostProbeReport(BottleneckSimulation.Feedback feedback) {
        var path = new BottleneckSimulation.Path(CAPACITY_BPS, 25, 7);
        var sim = new BottleneckSimulation(CongestionConfig.defaults(), feedback, path, 11);
        // the first video frame and the two probe clusters leave at 0 ms and reach the receiver by about 50 ms
        sim.run(50);
        // the receiver's feedback at 100 ms, the one that reports the probe packets, is lost on the way back
        sim.feedbackLossRate = 1;
        sim.run(100);
        sim.feedbackLossRate = 0;
        sim.run(4_850);
        var target = sim.target();
        assertTrue(target >= CAPACITY_BPS / 2, "five seconds into a call on a lossless " + CAPACITY_BPS
                + " bps path the target is " + target + " bps: one lost feedback message took the start-up probe"
                + " results, and nothing probes again");
    }
}
