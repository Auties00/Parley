package com.github.auties00.parley.cc;

import com.github.auties00.parley.harness.literals.LiteralChecks;
import com.github.auties00.parley.harness.literals.Probes;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicNode;
import org.junit.jupiter.api.TestFactory;

import java.util.stream.Stream;

/// The values draft-ietf-rmcat-gcc-02 recommends, which the defaults of the estimator's blocks document as theirs,
/// and the README's default bitrate bounds of the congestion controller.
///
/// The README states that the built-in controller runs every block at its defaults, so each default is the value
/// the running controller uses.
@DisplayName("congestion control literals")
class CcLiteralsTest {
    @TestFactory
    Stream<DynamicNode> literals() {
        return LiteralChecks.of(CcLiteralsTest.class, Probes.of()
                .value("gcc.overuse.initial-threshold", () -> OveruseDetector.Parameters.DEFAULT.initialThresholdMs())
                .value("gcc.overuse.min-threshold", () -> OveruseDetector.Parameters.DEFAULT.minThresholdMs())
                .value("gcc.overuse.max-threshold", () -> OveruseDetector.Parameters.DEFAULT.maxThresholdMs())
                .value("gcc.overuse.max-adapt-offset", () -> OveruseDetector.Parameters.DEFAULT.maxAdaptOffsetMs())
                .value("gcc.overuse.time", () -> OveruseDetector.Parameters.DEFAULT.overuseTime())
                .value("gcc.overuse.k-up", () -> OveruseDetector.Parameters.DEFAULT.kUp())
                .value("gcc.overuse.k-down", () -> OveruseDetector.Parameters.DEFAULT.kDown())
                .value("gcc.aimd.beta", () -> AimdRateController.Parameters.DEFAULT.beta())
                .value("gcc.aimd.increase", () -> AimdRateController.Parameters.DEFAULT.multiplicativeIncrease())
                .value("gcc.loss.low", () -> LossBasedController.Parameters.DEFAULT.lowLoss())
                .value("gcc.loss.high", () -> LossBasedController.Parameters.DEFAULT.highLoss())
                .value("gcc.loss.increase", () -> LossBasedController.Parameters.DEFAULT.increaseFactor())
                .value("cc.default.min-bitrate", () -> CongestionConfig.DEFAULT_MIN_BITRATE_BPS)
                .value("cc.default.start-bitrate", () -> CongestionConfig.DEFAULT_START_BITRATE_BPS)
                .value("cc.default.max-bitrate", () -> CongestionConfig.DEFAULT_MAX_BITRATE_BPS)
                .cap("remb.cap.ssrcs", CcLiteralsTest::rembSsrcs));
    }

    /// The nanoseconds of a millisecond.
    private static final long MS = 1_000_000L;

    /// Feeds a fresh [RembGenerator] video from `units` SSRCs, every one sending a packet of each 30 ms round for
    /// 4 s, so none is idle for the 2 s after which a stream leaves the list, and reads the SSRC list of the last REMB
    /// it sends: every SSRC heard is accepted, those the list cannot hold are dropped, and the list is what it
    /// retains.
    private static com.github.auties00.parley.harness.literals.CapProbe.Outcome rembSsrcs(int units) {
        var clock = new FakeClock(1_000 * MS);
        var rembs = new java.util.ArrayList<com.github.auties00.parley.rtp.rtcp.Remb>();
        var generator = RembGenerator.create(9, clock, packet -> {
            if (packet instanceof com.github.auties00.parley.rtp.rtcp.Remb remb) {
                rembs.add(remb);
            }
        });
        try {
            var arrival = 1_000 * MS;
            for (var round = 0; round < 134; round++) {
                for (var ssrc = 0; ssrc < units; ssrc++) {
                    // the abs-send-time of RFC draft: 6.18 fixed-point seconds, 24 bits, on a path with no queue
                    var sendTime = (arrival * (1L << 18) / 1_000_000_000L) & 0xFF_FFFFL;
                    generator.onPacketReceived(0x1000 + ssrc, sendTime, 1_000, arrival);
                }
                arrival += 30 * MS;
                clock.set(arrival);
                generator.process();
            }
        } finally {
            generator.close();
        }
        if (rembs.isEmpty()) {
            throw new AssertionError("the generator sent no REMB for " + units + " SSRCs");
        }
        var listed = rembs.getLast().ssrcs().size();
        return new com.github.auties00.parley.harness.literals.CapProbe.Outcome(units, units - listed, listed);
    }
}
