package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the bytes in flight of [SendHistory]: only the packets the feedback in use can report count, so packets
/// without a transport-wide sequence number (retransmissions on the media SSRC, streams without the extension) never
/// hold the congestion window closed under transport-wide feedback.
@DisplayName("send history")
class SendHistoryTest {
    private static final long MS = 1_000_000L;

    @Test
    @DisplayName("leaves no bytes in flight under transport-wide feedback after retransmissions without a sequence number")
    void retransmissionsWithoutTransportSequence() {
        var history = new SendHistory();
        var transport = 0;
        var time = 0L;
        for (var sequence = 0; sequence < 1000; sequence++) {
            history.add(transport++, 1, sequence, 1200, time++, Priority.VIDEO, Optional.empty());
        }
        history.markReported(history.unwrap(transport - 1));
        assertEquals(0, history.bytesInFlight());
        for (var sequence = 900; sequence < 950; sequence++) {
            history.add(-1, 1, sequence, 1200, time++, Priority.RETRANSMISSION, Optional.empty());
        }
        for (var sequence = 1000; sequence < 3000; sequence++) {
            history.add(transport++, 1, sequence, 1200, time++, Priority.VIDEO, Optional.empty());
        }
        history.markReported(history.unwrap(transport - 1));
        assertEquals(0, history.bytesInFlight(), "transport-wide feedback cannot report the retransmissions");
    }

    @Test
    @DisplayName("counts packets without a transport-wide sequence number once RFC 8888 feedback reports by SSRC")
    void rfc8888CountsEveryPacket() {
        var history = new SendHistory();
        for (var sequence = 0; sequence < 10; sequence++) {
            history.add(-1, 7, sequence, 1000, sequence, Priority.VIDEO, Optional.empty());
        }
        history.reportBySsrc(7, 4, true);
        assertEquals(5_000, history.bytesInFlight(), "packets 5..9 are unreported");
        history.reportBySsrc(7, 9, true);
        assertEquals(0, history.bytesInFlight());
    }

    @Test
    @DisplayName("stops counting under RFC 8888 the unreported tail of an SSRC once a later packet of another SSRC is reported")
    void rfc8888SettlesAcrossSsrcs() {
        var history = new SendHistory();
        var time = 0L;
        // video 0..9, of which the receiver got only 0..4, then audio the receiver reports while video is held
        for (var sequence = 0; sequence < 10; sequence++) {
            history.add(-1, 1, sequence, 1000, time++, Priority.VIDEO, Optional.empty());
        }
        for (var sequence = 0; sequence < 5; sequence++) {
            history.add(-1, 2, sequence, 100, time++, Priority.AUDIO, Optional.empty());
        }
        history.reportBySsrc(1, 4, true);
        assertEquals(5_500, history.bytesInFlight());
        history.reportBySsrc(2, 2, true);
        assertEquals(200, history.bytesInFlight(), "video 5..9 was sent before audio 2, which was reported");
        assertEquals(SendHistory.ReceivedResult.FIRST, history.reportBySsrc(1, 7, true),
                "a packet settled by a later one still counts its first report");
        history.add(-1, 1, 10, 1000, time, Priority.VIDEO, Optional.empty());
        assertEquals(1_200, history.bytesInFlight(), "a packet sent after the reported one still counts");
    }

    @Test
    @DisplayName("stops counting the unreported packets of an idle SSRC whose ring a new SSRC takes over")
    void replacedRing() {
        var history = new SendHistory();
        history.reportBySsrc(0, 0, true);
        for (var ssrc = 0; ssrc < SendHistory.MAX_SSRCS; ssrc++) {
            history.add(-1, ssrc, 0, 1000, ssrc, Priority.VIDEO, Optional.empty());
        }
        assertEquals(SendHistory.MAX_SSRCS * 1000L, history.bytesInFlight());
        history.add(-1, 10_000, 0, 1000, SendHistory.IDLE_NANOS, Priority.VIDEO, Optional.empty());
        assertEquals(SendHistory.MAX_SSRCS * 1000L, history.bytesInFlight(),
                "the replaced ring's packet stops counting, the new one counts");
        assertEquals(SendHistory.ReceivedResult.ABSENT, history.reportBySsrc(0, 0, true),
                "SSRC 0 was idle longest and lost its ring");
        assertEquals(SendHistory.ReceivedResult.FIRST, history.reportBySsrc(10_000, 0, true));
        assertEquals(SendHistory.ReceivedResult.FIRST, history.reportBySsrc(1, 0, true));
    }

    @Test
    @DisplayName("never takes a ring from a busy SSRC: one past the bound is not kept by SSRC until a ring is idle")
    void busyRingsKept() {
        var history = new SendHistory();
        history.reportBySsrc(0, 0, true);
        var ssrcs = SendHistory.MAX_SSRCS + 1;
        var now = 0L;
        for (var round = 0; round < 4; round++) {
            for (var ssrc = 0; ssrc < ssrcs; ssrc++) {
                history.add(-1, ssrc, round, 1000, now += MS, Priority.VIDEO, Optional.empty());
            }
        }
        // The first MAX_SSRCS SSRCs keep their rings; the last one, which arrived with every ring busy, is not kept
        for (var ssrc = 0; ssrc < SendHistory.MAX_SSRCS; ssrc++) {
            for (var round = 0; round < 4; round++) {
                assertEquals(SendHistory.ReceivedResult.FIRST, history.reportBySsrc(ssrc, round, true),
                        "ssrc " + ssrc + " round " + round);
            }
        }
        assertEquals(SendHistory.ReceivedResult.ABSENT, history.reportBySsrc(SendHistory.MAX_SSRCS, 0, true));
        assertEquals(0, history.bytesInFlight(), "a packet not kept by SSRC never counts");
    }

    @Test
    @DisplayName("records packets of many SSRCs sent round robin without allocating a ring per packet")
    void roundRobinAllocation() {
        var threads = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        // Old bound plus one and the bound plus one: a ring evicted per packet allocated about 37 KB each time
        for (var ssrcs : new int[]{65, SendHistory.MAX_SSRCS + 1}) {
            var history = new SendHistory();
            var now = 0L;
            var sequence = 0;
            for (var round = 0; round < 4; round++) {
                for (var ssrc = 0; ssrc < ssrcs; ssrc++) {
                    history.add(sequence++ & 0xFFFF, 1_000_000L * ssrcs + ssrc, round, 1200, now += MS,
                            Priority.VIDEO, Optional.empty());
                }
            }
            var packets = 20_000;
            var before = threads.getCurrentThreadAllocatedBytes();
            for (var i = 0; i < packets; i++) {
                history.add(sequence++ & 0xFFFF, 1_000_000L * ssrcs + i % ssrcs, 4 + i / ssrcs, 1200, now += MS,
                        Priority.VIDEO, Optional.empty());
            }
            var perPacket = (threads.getCurrentThreadAllocatedBytes() - before) / packets;
            assertTrue(perPacket < 200, ssrcs + " SSRCs: " + perPacket + " B per packet");
        }
    }

    @Test
    @DisplayName("keeps the window open under transport-wide feedback after a burst of plain retransmissions")
    void windowStaysOpen() {
        var clock = new FakeClock(0);
        var controller = new GoogleCongestionController(CongestionConfig.defaults()
                .withBitrates(30_000, 500_000, 5_000_000).withClock(clock), false);
        var transport = 0;
        var time = 0L;
        for (var round = 0; round < 20; round++) {
            var base = transport;
            var results = new ArrayList<TransportFeedback.PacketResult>();
            for (var packet = 0; packet < 10; packet++) {
                controller.onPacketSent(new SentPacket(transport, 1200, time, Priority.VIDEO, false, 1,
                        transport & 0xFFFF));
                results.add(new TransportFeedback.PacketResult(transport, OptionalLong.of(packet == 0 ? 0 : 5_000)));
                transport++;
                time += 5 * MS;
            }
            if (round == 10) {
                // A loss burst repaired by NACK without RTX: resends on the media SSRC carry no transport sequence
                for (var resend = 0; resend < 50; resend++) {
                    controller.onPacketSent(new SentPacket(-1, 1200, time, Priority.RETRANSMISSION, true, 1,
                            resend));
                }
            }
            clock.set(time);
            controller.onTransportFeedback(new TransportFeedback(2, 1, base & 0xFFFF, round, round, results), time);
        }
        assertFalse(controller.pacer().isCongested(), "60 KB the feedback can never report closed the window");
        assertEquals(0, controller.bytesInFlight());
    }

    @Test
    @DisplayName("reports a retransmission without a transport sequence through RFC 8888 feedback")
    void rfc8888Retransmission() {
        var clock = new FakeClock(0);
        var controller = new GoogleCongestionController(CongestionConfig.defaults()
                .withBitrates(30_000, 500_000, 5_000_000).withClock(clock), false);
        controller.onPacketSent(new SentPacket(-1, 1200, 0, Priority.RETRANSMISSION, true, 1, 5));
        controller.onCongestionControlFeedback(new CongestionControlFeedback(2, List.of(
                new CongestionControlFeedback.StreamReport(1, 5, List.of(new CongestionControlFeedback.Metric(true, 0,
                        0)))), 0), 10 * MS);
        assertEquals(0, controller.bytesInFlight());
    }
    @Test
    @DisplayName("counts a lost run only for packets no feedback named, so a repeated long run counts nothing again")
    void repeatedLostRun() {
        var history = new SendHistory();
        for (var transport = 0; transport < 40_000; transport++) {
            history.add(transport & 0xFFFF, 1, transport & 0xFFFF, 1200, transport, Priority.VIDEO, Optional.empty());
        }
        var first = history.unwrap((40_000 - 32_766) & 0xFFFF);
        assertEquals(32_766, history.markRunLost(first, 32_766));
        assertEquals(0, history.bytesInFlight());
        for (var repeat = 0; repeat < 3; repeat++) {
            assertEquals(0, history.markRunLost(first, 32_766), "repeat " + repeat);
        }
        assertEquals(0, history.markRunLost(first - 100, 50), "a run before the named packets counts nothing");
        history.add(40_000 & 0xFFFF, 1, 40_000 & 0xFFFF, 1200, 40_000, Priority.VIDEO, Optional.empty());
        assertEquals(1, history.markRunLost(first, 32_767), "only the packet sent since counts");
    }

    @Test
    @DisplayName("counts a received result once, and a packet reported lost that arrives late as a late arrival")
    void repeatedReceived() {
        var history = new SendHistory();
        for (var transport = 0; transport < 10; transport++) {
            history.add(transport, 1, transport, 1000, transport, Priority.VIDEO, Optional.empty());
        }
        assertEquals(SendHistory.ReceivedResult.FIRST, history.markReceived(history.unwrap(2)));
        assertEquals(SendHistory.ReceivedResult.ABSENT, history.markReceived(history.unwrap(2)));
        assertEquals(1, history.markRunLost(history.unwrap(3), 1));
        assertEquals(SendHistory.ReceivedResult.LOST_BEFORE, history.markReceived(history.unwrap(3)));
        assertEquals(SendHistory.ReceivedResult.ABSENT, history.markReceived(history.unwrap(3)));
        assertEquals(SendHistory.ReceivedResult.ABSENT, history.markReceived(history.unwrap(50)));
        assertEquals(6_000, history.bytesInFlight(), "packets 4..9 are unreported");
    }

    @Test
    @DisplayName("lets a later RFC 8888 report turn not yet received into received, never the reverse")
    void ssrcLateReceived() {
        var history = new SendHistory();
        for (var sequence = 0; sequence < 10; sequence++) {
            history.add(-1, 7, sequence, 1000, sequence, Priority.VIDEO, Optional.empty());
        }
        assertEquals(SendHistory.ReceivedResult.FIRST, history.reportBySsrc(7, 5, false));
        assertEquals(SendHistory.ReceivedResult.ABSENT, history.reportBySsrc(7, 5, false));
        assertEquals(SendHistory.ReceivedResult.LOST_BEFORE, history.reportBySsrc(7, 5, true));
        assertEquals(SendHistory.ReceivedResult.ABSENT, history.reportBySsrc(7, 5, true));
        assertEquals(SendHistory.ReceivedResult.ABSENT, history.reportBySsrc(7, 5, false));
        // Settled in flight by the report of 5, but never named: its first report still counts
        assertEquals(SendHistory.ReceivedResult.FIRST, history.reportBySsrc(7, 3, true));
        assertEquals(4_000, history.bytesInFlight(), "packets 6..9 are unreported");
        assertEquals(SendHistory.ReceivedResult.ABSENT, history.reportBySsrc(7, 50, true));
        assertTrue(history.getBySsrc(7, 5).isPresent());
        assertTrue(history.getBySsrc(8, 5).isEmpty());
    }

    @Test
    @DisplayName("takes back the loss of a packet one RFC 8888 report said was not yet received and a later one received")
    void ccfbLateReceived() {
        var clock = new FakeClock(0);
        var controller = new GoogleCongestionController(CongestionConfig.defaults()
                .withBitrates(30_000, 1_000_000, 5_000_000).withClock(clock), false);
        try {
            for (var sequence = 0; sequence < 40; sequence++) {
                controller.onPacketSent(new SentPacket(-1, 1200, clock.nanos(), Priority.VIDEO, false, 7,
                        sequence));
                clock.advanceMillis(1);
            }
            // 0..9 with 5 not yet received, then an overlapping report of 0..39 with every packet received
            var first = new ArrayList<CongestionControlFeedback.Metric>();
            for (var sequence = 0; sequence < 10; sequence++) {
                first.add(sequence == 5 ? CongestionControlFeedback.Metric.lost()
                        : new CongestionControlFeedback.Metric(true, 0, 40 - sequence));
            }
            controller.onCongestionControlFeedback(new CongestionControlFeedback(2,
                    List.of(new CongestionControlFeedback.StreamReport(7, 0, first)), 65_536L), clock.nanos());
            var second = new ArrayList<CongestionControlFeedback.Metric>();
            for (var sequence = 0; sequence < 40; sequence++) {
                second.add(new CongestionControlFeedback.Metric(true, 0, 80 - sequence));
            }
            controller.onCongestionControlFeedback(new CongestionControlFeedback(2,
                    List.of(new CongestionControlFeedback.StreamReport(7, 0, second)), 2 * 65_536L), clock.nanos());
            assertEquals(0, controller.lossRatio(), 1e-9, "the late packet counted as lost");
            assertEquals(40, controller.matchedArrivals(), "every arrival feeds the estimators once");
            assertEquals(0, controller.bytesInFlight());
        } finally {
            controller.close();
        }
    }

    @Test
    @DisplayName("counts no loss for a packet reordered across a report boundary between two Parley peers")
    void ccfbReorderedEndToEnd() {
        var clock = new FakeClock(1_000 * MS);
        var controller = new GoogleCongestionController(CongestionConfig.defaults()
                .withBitrates(30_000, 1_000_000, 5_000_000).withClock(clock), false);
        var feedback = new ArrayList<com.github.auties00.parley.rtp.rtcp.RtcpPacket>();
        var generator = CongestionControlFeedbackGenerator.create(2, clock, feedback::add,
                CongestionControlFeedbackGenerator.DEFAULT_INTERVAL);
        try {
            for (var sequence = 0; sequence < 40; sequence++) {
                controller.onPacketSent(new SentPacket(-1, 1200, clock.nanos(), Priority.VIDEO, false, 7,
                        sequence));
                if (sequence != 5) {
                    generator.onPacketReceived(7, sequence, clock.nanos());
                }
                if (sequence == 9) {
                    generator.sendFeedback();
                    generator.onPacketReceived(7, 5, clock.nanos());
                }
                clock.advanceMillis(1);
            }
            generator.sendFeedback();
            assertEquals(2, feedback.size());
            for (var message : feedback) {
                controller.onCongestionControlFeedback((CongestionControlFeedback) message, clock.nanos());
            }
            var overlapping = ((CongestionControlFeedback) feedback.getLast()).reports().getFirst();
            assertEquals(5, overlapping.beginSequence(), "the second report starts at the late packet");
            assertEquals(35, overlapping.metrics().size());
            assertTrue(overlapping.metrics().stream().allMatch(CongestionControlFeedback.Metric::received));
            assertEquals(0, controller.lossRatio(), 1e-9);
            assertEquals(40, controller.matchedArrivals());
        } finally {
            controller.close();
            generator.close();
        }
    }

    @Test
    @DisplayName("feeds the loss estimate a repeated transport-wide feedback of losses only once")
    void repeatedLossFeedback() {
        var clock = new FakeClock(0);
        var controller = new GoogleCongestionController(CongestionConfig.defaults()
                .withBitrates(30_000, 1_000_000, 5_000_000).withClock(clock), false);
        try {
            for (var transport = 0; transport < 200; transport++) {
                controller.onPacketSent(new SentPacket(transport, 1200, clock.nanos(), Priority.VIDEO, false, 1,
                        transport));
                clock.advanceMillis(1);
            }
            var received = new ArrayList<TransportFeedback.PacketResult>();
            for (var transport = 0; transport < 200; transport++) {
                received.add(new TransportFeedback.PacketResult(transport,
                        transport < 190 ? OptionalLong.of(transport == 0 ? 0 : 1000) : OptionalLong.empty()));
            }
            controller.onTransportFeedback(new TransportFeedback(2, 1, 0, 1, 0, List.copyOf(received)), clock.nanos());
            var afterFirst = controller.currentTarget().bitsPerSecond();
            for (var repeat = 1; repeat < 20; repeat++) {
                var lostOnly = new ArrayList<TransportFeedback.PacketResult>();
                for (var transport = 190; transport < 200; transport++) {
                    lostOnly.add(new TransportFeedback.PacketResult(transport, OptionalLong.empty()));
                }
                controller.onTransportFeedback(new TransportFeedback(2, 1, 190, 1, repeat, List.copyOf(lostOnly)),
                        clock.nanos());
            }
            // Counted again, 19 repeats of 10 losses made a sample of 100% loss, which halves the rate
            assertTrue(controller.currentTarget().bitsPerSecond() >= afterFirst,
                    "the repeats name no new packet: " + controller.currentTarget().bitsPerSecond() + " < " + afterFirst);
        } finally {
            controller.close();
        }
    }
}
