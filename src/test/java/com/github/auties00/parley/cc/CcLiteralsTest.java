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
                .value("cc.default.max-bitrate", () -> CongestionConfig.DEFAULT_MAX_BITRATE_BPS));
    }
}
