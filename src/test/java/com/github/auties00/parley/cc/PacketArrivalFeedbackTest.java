package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.PacketArrival;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.OptionalInt;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the receive-side feedback generators as the arrival observer of an RTP session: each takes the arrival
/// record itself, so no caller orders its fields by hand, and ignores an arrival without the extension it reports on.
@DisplayName("feedback generators as arrival observers")
class PacketArrivalFeedbackTest {
    private static final long MS = 1_000_000L;
    /// An SSRC and an arrival time that are both valid as the other, so a swap of the two would go unnoticed by the
    /// range checks.
    private static final long SSRC = 0xAAAA;
    private static final long ARRIVAL = 5_000 * MS;

    private static PacketArrival arrival(int sequence, OptionalInt transportSequence, OptionalInt absSendTime,
                                         long arrivalNanos) {
        return new PacketArrival(SSRC, 96, sequence, 1200, transportSequence, absSendTime, 0, arrivalNanos);
    }

    @Test
    @DisplayName("the transport-wide generator reports the arrival's transport sequence number and SSRC, and ignores "
            + "an arrival without one")
    void transportWide() {
        var out = new ArrayList<RtcpPacket>();
        var generator = TransportFeedbackGenerator.create(0x1234, new FakeClock(ARRIVAL), out::add);
        Consumer<PacketArrival> observer = generator::onPacketReceived;
        observer.accept(arrival(900, OptionalInt.empty(), OptionalInt.empty(), ARRIVAL));
        generator.sendFeedback();
        assertTrue(out.isEmpty(), "an arrival without a transport-wide sequence number is not reported");
        observer.accept(arrival(901, OptionalInt.of(10), OptionalInt.empty(), ARRIVAL));
        observer.accept(arrival(902, OptionalInt.of(11), OptionalInt.empty(), ARRIVAL + MS));
        generator.sendFeedback();
        var message = (TransportFeedback) out.getFirst();
        assertEquals(SSRC, message.mediaSsrc());
        assertEquals(10, message.baseSequence());
        assertEquals(List.of(10, 11), message.results().stream().map(TransportFeedback.PacketResult::transportSequence)
                .toList());
        assertEquals(1_000, message.results().get(1).receiveDeltaMicros().orElseThrow());
    }

    @Test
    @DisplayName("the positional overloads of the transport-wide generator take the SSRC first, as the other "
            + "generators do")
    void positionalOrder() {
        var out = new ArrayList<RtcpPacket>();
        var generator = TransportFeedbackGenerator.create(0x1234, new FakeClock(ARRIVAL), out::add);
        generator.onPacketReceived(SSRC, 10, ARRIVAL);
        generator.onPacketReceived(SSRC, 11, 1200, ARRIVAL + MS);
        generator.sendFeedback();
        var message = (TransportFeedback) out.getFirst();
        assertEquals(SSRC, message.mediaSsrc());
        assertEquals(10, message.baseSequence());
        assertEquals(2, message.results().size());
    }

    @Test
    @DisplayName("the RFC 8888 generator reports the arrival's SSRC and RTP sequence number")
    void congestionControlFeedback() {
        var clock = new FakeClock(ARRIVAL);
        var out = new ArrayList<RtcpPacket>();
        var generator = CongestionControlFeedbackGenerator.create(9, clock, out::add);
        Consumer<PacketArrival> observer = generator::onPacketReceived;
        observer.accept(arrival(10, OptionalInt.of(500), OptionalInt.empty(), ARRIVAL));
        observer.accept(arrival(12, OptionalInt.empty(), OptionalInt.empty(), ARRIVAL));
        clock.advanceMillis(50);
        generator.sendFeedback();
        var report = ((CongestionControlFeedback) out.getFirst()).reports().getFirst();
        assertEquals(SSRC, report.ssrc());
        assertEquals(10, report.beginSequence());
        assertEquals(3, report.metrics().size());
    }

    @Test
    @DisplayName("the REMB generator estimates from the arrival's absolute send time, and ignores an arrival "
            + "without one")
    void remb() {
        var clock = new FakeClock(0);
        var out = new ArrayList<RtcpPacket>();
        var generator = RembGenerator.create(0x99, clock, out::add);
        Consumer<PacketArrival> observer = generator::onPacketReceived;
        var interval = 1200 * 8 * 1_000_000_000L / 1_000_000;
        for (var time = 0L; time < 5_000 * MS; time += interval) {
            clock.set(time + 20 * MS);
            observer.accept(arrival(0, OptionalInt.empty(), OptionalInt.empty(), time + 20 * MS));
            generator.process();
        }
        assertTrue(generator.currentEstimate().isEmpty(), "arrivals without an absolute send time are not counted");
        assertTrue(out.isEmpty());
        for (var time = 5_000 * MS; time < 15_000 * MS; time += interval) {
            clock.set(time + 20 * MS);
            observer.accept(arrival(0, OptionalInt.empty(),
                    OptionalInt.of((int) (((time << 18) / 1_000_000_000L) & 0xFFFFFF)), time + 20 * MS));
            generator.process();
        }
        var estimate = generator.currentEstimate().orElseThrow();
        assertTrue(estimate >= 900_000, "estimate " + estimate);
    }
}
