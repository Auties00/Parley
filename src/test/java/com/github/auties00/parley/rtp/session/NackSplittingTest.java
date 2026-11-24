package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.extension.Mid;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.TreeSet;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers NACK rounds naming more scattered losses than one RTCP packet within [RtpSession#MAX_COMPOUND_BYTES]
/// holds: every datagram stays within the bound and the NACKs together still name every missing number. A larger
/// datagram would be IP-fragmented, and so likely lost on the lossy path that produced the round.
@DisplayName("NACK rounds larger than one compound packet")
class NackSplittingTest {
    private static final long MEDIA_SSRC = 0x1234;
    private static final RtcpConfig FULL = new RtcpConfig(true, false, true, Duration.ofSeconds(1), Duration.ZERO,
            2_000_000);
    /// The gaps of a round: their packets span fewer than [NackTracker#MAX_PACKET_AGE] sequence numbers, so none is
    /// too old to ask for by the time the regular report collects the NACKs that could not leave early.
    private static final int GAPS = 580;

    private static RtpReceiveStream receiver(RtpSession session) {
        return session.createReceiveStream(videoReceiver().feedback(Set.of(FeedbackMechanism.NACK)).build());
    }

    /// Receives `17 * gaps` packets losing every 17th one, all at once so no retry comes due, then stays silent for
    /// two seconds, past the regular report interval, and ticks, so every gap comes due in the same round; returns
    /// the missing numbers.
    private static Set<Integer> receiveScattered(TestNetwork net, RtpSession session, int gaps) {
        var mid = new Mid("v").encode();
        var missing = new TreeSet<Integer>();
        for (var sequence = 0; sequence < 17 * gaps; sequence++) {
            if (sequence % 17 == 8) {
                missing.add(sequence);
                continue;
            }
            var packet = RtpPacketWriter.into(ByteBuffer.allocate(256)).ssrc(MEDIA_SSRC).payloadType(96)
                    .sequence(sequence).timestamp(3000L * sequence).extension(1, mid.duplicate())
                    .payload(ByteBuffer.wrap(new byte[100])).finish();
            net.left.rtpReceiver.receive(packet, net.clock.nanos());
        }
        net.clock.advanceMillis(2_000);
        session.tick();
        return missing;
    }

    private static void assertWithinBound(TestNetwork net) {
        assertFalse(net.left.sentRtcp.isEmpty());
        for (var compound : net.left.sentRtcp) {
            var bytes = compound.stream().mapToInt(RtcpPacket::encodedLength).sum();
            assertTrue(bytes <= RtpSession.MAX_COMPOUND_BYTES, "an RTCP datagram of " + bytes + " bytes");
        }
    }

    private static Set<Integer> named(TestNetwork net) {
        var named = new TreeSet<Integer>();
        net.left.sentRtcpOf(Nack.class).forEach(nack -> named.addAll(nack.sequences()));
        return named;
    }

    @ParameterizedTest(name = "reduced size: {0}")
    @ValueSource(booleans = {false, true})
    @DisplayName("keeps every datagram of a round of 580 scattered losses within the compound bound")
    void scatteredRound(boolean reducedSize) {
        var net = new TestNetwork();
        var builder = net.session(net.left, 0x2000).extensions(EXTENSIONS);
        var session = (reducedSize ? builder : builder.rtcp(FULL)).build();
        receiver(session);
        var missing = receiveScattered(net, session, GAPS);
        assertWithinBound(net);
        assertEquals(missing, named(net));
        assertTrue(net.left.sentRtcpOf(Nack.class).stream().anyMatch(nack -> nack.sequences().size() > 100),
                "the silent interval must bring many losses due in one round");
        session.close();
    }

    @Test
    @DisplayName("leaves room for the longest CNAME in every continuation piece")
    void longCname() {
        var net = new TestNetwork();
        // seed: the session's own SSRC and sequence choices are irrelevant to how the NACK splits
        var random = new SplittableRandom(1);
        var session = RtpSession.builder(net.left).clock(net.clock).wallClock(net.clock).manualTimers()
                .random(random).localSsrc(0x2000).cname("c".repeat(255))
                .extensions(EXTENSIONS).rtcp(FULL).build();
        receiver(session);
        var missing = receiveScattered(net, session, GAPS);
        assertWithinBound(net);
        assertEquals(missing, named(net));
        session.close();
    }

    @Test
    @DisplayName("splits a retransmission request naming 1000 scattered numbers")
    void requestRetransmission() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 0x2000).extensions(EXTENSIONS).rtcp(FULL).build();
        var stream = receiver(session);
        receiveScattered(net, session, 1);
        net.left.sentRtcp.clear();
        var sequences = new ArrayList<Integer>();
        for (var index = 0; index < 1000; index++) {
            sequences.add(index * 40 & 0xFFFF);
        }
        stream.requestRetransmission(sequences);
        net.clock.advanceMillis(2_000);
        session.tick();
        assertWithinBound(net);
        assertTrue(named(net).containsAll(sequences));
        session.close();
    }

    @Test
    @DisplayName("sends the reports of a full compound on their own when the feedback after them does not fit")
    void reportsThenLargeFeedback() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).rtcp(FULL).build();
        net.left.sentRtcp.clear();
        var reports = new ArrayList<ReceptionReport>();
        for (var index = 0; index < 31; index++) {
            reports.add(new ReceptionReport(9000 + index, 0, 0, index, 0, 0, 0));
        }
        // 220 scattered numbers, 892 bytes: within the room a continuation piece leaves, not after 31 reports
        var sequences = new ArrayList<Integer>();
        for (var index = 0; index < 220; index++) {
            sequences.add(index * 40);
        }
        var nack = new Nack(10, 7000, sequences);
        session.sendRtcp(new ReceiverReport(10, reports), SourceDescription.ofCname(10, "left"), nack);
        assertWithinBound(net);
        assertEquals(List.of(nack), net.left.sentRtcpOf(Nack.class));
        assertEquals(31, net.left.sentRtcpOf(ReceiverReport.class).stream()
                .mapToInt(report -> report.reports().size()).sum());
        session.close();
    }
}
