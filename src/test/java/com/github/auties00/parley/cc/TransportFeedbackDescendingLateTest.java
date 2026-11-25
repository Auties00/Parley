package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Packets that a feedback reported lost arrive late within the back window, the higher sequence number first, as
/// random jitter reorders them; the generator must report every one of them received again.
@DisplayName("transport-wide feedback generator with two late packets in descending order")
class TransportFeedbackDescendingLateTest {
    private static final long MS = 1_000_000L;

    @Test
    @DisplayName("reports both late packets received in the next feedback")
    void descendingLatePackets() {
        var clock = new FakeClock(1_000 * MS);
        var sent = new ArrayList<RtcpPacket>();
        var generator = TransportFeedbackGenerator.create(1, clock, sent::add);
        for (var sequence = 1; sequence <= 20; sequence++) {
            if (sequence >= 5 && sequence <= 10) {
                continue;
            }
            generator.onPacketReceived(2, sequence, clock.nanos());
            clock.advanceMillis(1);
        }
        generator.sendFeedback();
        assertEquals(1, sent.size());
        // 10 and then 5 arrive after the first feedback reported them lost, well inside the 500 ms back window
        clock.advanceMillis(10);
        generator.onPacketReceived(2, 10, clock.nanos());
        clock.advanceMillis(10);
        generator.onPacketReceived(2, 5, clock.nanos());
        generator.sendFeedback();
        Set<Integer> received = new HashSet<>();
        for (var packet : sent.subList(1, sent.size())) {
            ((TransportFeedback) packet).forEachResult(new TransportFeedback.ResultVisitor() {
                @Override
                public void received(int transportSequence, long receiveDeltaMicros) {
                    received.add(transportSequence);
                }

                @Override
                public void lost(int firstTransportSequence, int count) {
                }
            });
        }
        received.retainAll(Set.of(5, 10));
        assertEquals(Set.of(5, 10), received, "late packets the second feedback reports received");
    }

    @Test
    @DisplayName("reports no loss to the controller on a path that reorders by jitter without losing a packet")
    void jitterWithoutLoss() {
        var clock = new FakeClock(1_000 * MS);
        var controller = new GoogleCongestionController(CongestionConfig.defaults().withClock(clock), false);
        var highestLossRatio = new double[1];
        var generator = TransportFeedbackGenerator.create(1, clock, packet -> {
            controller.onTransportFeedback((TransportFeedback) packet, clock.nanos());
            highestLossRatio[0] = Math.max(highestLossRatio[0], controller.lossRatio());
        });
        // seed: any jitter pattern reorders the path; a fixed one keeps the reported loss ratio reproducible
        var random = new Random(5);
        var count = 2_000;
        var arrivals = new long[count];
        var start = clock.nanos();
        for (var sequence = 0; sequence < count; sequence++) {
            var sendNanos = start + sequence * 2 * MS;
            controller.onPacketSent(new SentPacket(sequence, 1_000, sendNanos, Priority.VIDEO, false, 2, sequence));
            // up to 40 ms of jitter, well inside the 500 ms back window
            arrivals[sequence] = sendNanos + 20 * MS + (long) (random.nextDouble() * 40 * MS);
        }
        var order = new Integer[count];
        for (var sequence = 0; sequence < count; sequence++) {
            order[sequence] = sequence;
        }
        Arrays.sort(order, Comparator.comparingLong(sequence -> arrivals[sequence]));
        var nextFeedback = start + 100 * MS;
        for (var sequence : order) {
            while (nextFeedback <= arrivals[sequence]) {
                clock.set(nextFeedback);
                generator.sendFeedback();
                nextFeedback += 100 * MS;
            }
            clock.set(arrivals[sequence]);
            generator.onPacketReceived(2, sequence, clock.nanos());
        }
        for (var round = 0; round < 3; round++) {
            clock.advanceMillis(100);
            generator.sendFeedback();
        }
        assertEquals(0.0, highestLossRatio[0], "highest loss ratio the controller saw on a path that lost nothing");
    }
}
