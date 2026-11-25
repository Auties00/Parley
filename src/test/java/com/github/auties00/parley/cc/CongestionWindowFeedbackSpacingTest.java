package com.github.auties00.parley.cc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// The congestion window is the target times the round trip plus 100 ms, but the bytes in flight stay counted until
/// the next feedback message names a newer packet: when feedback comes every 200 ms (RFC 8888 allows one report per
/// round trip) or some feedback messages are lost on the reverse path, the bytes in flight exceed the window on every
/// cycle. The pacer then holds video for seconds and the target collapses far below what the same link carries
/// without the window, on a link that loses no media.
class CongestionWindowFeedbackSpacingTest {
    private record Run(long averageTargetBps, long maxPacerQueueMillis, long dropped) {
    }

    private static Run run(boolean ccfb, boolean window, long feedbackMillis, double feedbackLoss, long capacityBps,
                           long propagationMillis, boolean keyFramesAndAudio) {
        var simulation = new FeedbackLossSimulation(CongestionConfig.defaults()
                .withBitrates(30_000, 300_000, 30_000_000).withCongestionWindow(window), capacityBps, ccfb);
        simulation.feedbackIntervalNanos = feedbackMillis * FeedbackLossSimulation.MS;
        simulation.feedbackLoss = feedbackLoss;
        simulation.propagationNanos = propagationMillis * FeedbackLossSimulation.MS;
        if (keyFramesAndAudio) {
            // a key frame eight times a delta frame every 2 s, and 100-byte audio every 20 ms
            simulation.keyIntervalNanos = 2_000 * FeedbackLossSimulation.MS;
            simulation.keyFactor = 8;
            simulation.audio = true;
        }
        simulation.run(20_000);
        long sum = 0;
        long maxQueue = 0;
        for (var step = 0; step < 200; step++) {
            simulation.run(100);
            sum += simulation.target();
            maxQueue = Math.max(maxQueue, simulation.pacer.queueDelay().toMillis());
        }
        return new Run(sum / 200, maxQueue, simulation.pacer.droppedPackets());
    }

    @DisplayName("keeps the target and an empty pacer queue when feedback is sparse or partly lost")
    @ParameterizedTest(name = "ccfb={0}, feedback every {1} ms, {2} of it lost, {3} bps link, {4} ms one way, key frames and audio {5}")
    @CsvSource({
            "false, 100, 0.10, 2000000, 25, false",
            "true,  100, 0.10, 2000000, 25, false",
            "false, 200, 0.00, 4500000, 107, true",
            "true,  232, 0.00, 4250000, 232, false"
    })
    void sparseFeedback(boolean ccfb, long feedbackMillis, double feedbackLoss, long capacityBps,
                                             long propagationMillis, boolean keyFramesAndAudio) {
        var with = run(ccfb, true, feedbackMillis, feedbackLoss, capacityBps, propagationMillis, keyFramesAndAudio);
        var without = run(ccfb, false, feedbackMillis, feedbackLoss, capacityBps, propagationMillis, keyFramesAndAudio);
        assertTrue(with.maxPacerQueueMillis() < 500 && with.averageTargetBps() >= 0.8 * without.averageTargetBps(),
                "with the congestion window the target averaged " + with.averageTargetBps() + " bps and the pacer"
                        + " queue reached " + with.maxPacerQueueMillis() + " ms (" + with.dropped()
                        + " packets aged out); without it the same link gave " + without.averageTargetBps()
                        + " bps and a " + without.maxPacerQueueMillis() + " ms pacer queue");
    }
}
