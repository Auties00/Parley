package com.github.auties00.parley.cc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// draft-ietf-rmcat-gcc-02 section 6 holds the loss-based rate while the loss fraction is between 2% and 10%. At a
/// steady 8% random loss a sample of 20 to 30 packets exceeds 10% about a third of the time by chance alone; deciding
/// on such samples drove the target from 2.1 Mbit/s to 0.22 Mbit/s within a minute on an uncongested path.
@DisplayName("loss-based estimate inside the hold band")
class LossBasedHoldBandTest {
    @ParameterizedTest(name = "{0} random loss")
    @ValueSource(doubles = {0.08, 0.09})
    @DisplayName("holds the target on an uncongested path with steady loss between 2% and 10%")
    void holdBand(double loss) {
        var simulation = new CongestionSimulation(CongestionConfig.defaults().withBitrates(30_000, 300_000, 5_000_000),
                50_000_000);
        simulation.setLossRate(loss);
        simulation.run(10_000);
        var early = simulation.target();
        simulation.run(50_000);
        var target = simulation.target();
        assertTrue(target >= 1_000_000, "with " + loss + " random loss on a 50 Mbit/s path the target fell to "
                + target + " bps after 60 s (" + early + " bps after 10 s, maximum 5 Mbit/s)");
    }
}
