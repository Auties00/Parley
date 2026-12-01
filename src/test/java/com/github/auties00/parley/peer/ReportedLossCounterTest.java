package com.github.auties00.parley.peer;

import com.github.auties00.parley.cc.CongestionControlFeedbackGenerator;
import com.github.auties00.parley.cc.ReportedLoss;
import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks the sender's count of the losses RFC 8888 feedback reports against the receiver's: the feedback of a
/// generator fed lossy, reordered arrivals is replayed into the counter, which must count what the generator says it
/// reported.
@DisplayName("RFC 8888 reported losses")
class ReportedLossCounterTest {
    @ParameterizedTest
    @ValueSource(longs = {1, 2, 3, 4, 5})
    @DisplayName("counts the losses the generator reported, overlapping reports of late packets included")
    void matchesGenerator(long seed) {
        var random = FuzzInputs.random(seed);
        var now = new long[]{1_000_000_000L};
        var out = new ArrayList<RtcpPacket>();
        var generator = CongestionControlFeedbackGenerator.create(9, () -> now[0], out::add, Duration.ofMillis(100));
        var counter = new ReportedLossCounter();
        var held = new ArrayList<Integer>();
        var sequence = 65_000 + random.nextInt(500);
        for (var round = 0; round < FuzzInputs.iterations(200); round++) {
            for (var packet = 0; packet < 20; packet++) {
                var number = sequence++ & 0xFFFF;
                var fate = random.nextInt(10);
                if (fate == 0) {
                    continue;
                }
                if (fate == 1) {
                    held.add(number);
                    continue;
                }
                generator.onPacketReceived(77, number, now[0]);
            }
            if (!held.isEmpty() && random.nextBoolean()) {
                for (var number : held) {
                    generator.onPacketReceived(77, number, now[0]);
                }
                held.clear();
            }
            now[0] += 20_000_000L;
            generator.sendFeedback();
            for (var packet : out) {
                counter.onFeedback((CongestionControlFeedback) packet, ssrc -> ssrc == 77);
            }
            out.clear();
            assertEquals(generator.reportedLoss(77).orElseThrow(), counter.reportedLoss(77), "round " + round);
        }
        var loss = counter.reportedLoss(77);
        assertEquals(true, loss.packetsReportedAsLost() > 0 && loss.packetsReportedAsLostButRecovered() > 0,
                "the scenario lost and recovered packets: " + loss);
    }

    @Test
    @DisplayName("ignores the reports about an SSRC this side does not send")
    void unsentSsrc() {
        var counter = new ReportedLossCounter();
        var feedback = new CongestionControlFeedback(9, List.of(new CongestionControlFeedback.StreamReport(5, 100,
                List.of(CongestionControlFeedback.Metric.lost(), CongestionControlFeedback.Metric.lost()))), 0);
        counter.onFeedback(feedback, ssrc -> ssrc == 6);
        assertEquals(new ReportedLoss(0, 0), counter.reportedLoss(5));
        counter.onFeedback(feedback, ssrc -> ssrc == 5);
        counter.onFeedback(feedback, ssrc -> ssrc == 5);
        assertEquals(new ReportedLoss(2, 0), counter.reportedLoss(5), "a repeated report counts once");
    }
}
