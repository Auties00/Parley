package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.Nack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.RTX_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The retransmission policy of a send stream, driven through an RTP session: NACKs injected as the peer's RTCP,
/// and the RTX packets the stream resends in answer read back from the wire.
@DisplayName("retransmission policy")
class RetransmissionPolicySessionTest {
    /// A sending session with one video stream on RTX, under `policy`, which sent `count` one-packet frames.
    private static final class Sender {
        final TestNetwork net = new TestNetwork();
        final RtpSession session = net.session(net.left, 10).extensions(RtpSessionTest.EXTENSIONS).build();
        final RtpSendStream stream;
        final List<Integer> sequences = new ArrayList<>();

        Sender(RetransmissionPolicy policy, int count) throws Exception {
            stream = session.createSendStream(video().rtx(RTX_SSRC, 97).feedback(Set.of(FeedbackMechanism.NACK))
                    .retransmission(policy).build());
            for (var index = 0; index < count; index++) {
                net.clock.advanceMillis(10);
                send(stream, List.of(ByteBuffer.allocate(500)), 900L * index, true, Map.of(), VIDEO);
                sequences.add(net.left.sentRtp.getLast().sequence());
            }
            net.left.sentRtp.clear();
        }

        /// Injects a NACK of `sequences` and returns how many packets the stream resent for it.
        long nack(List<Integer> sequences) {
            var before = resent();
            RtpSessionMembershipTest.injectRtcp(net, new Nack(20, VIDEO_SSRC, sequences));
            return resent() - before;
        }

        long resent() {
            return net.left.sentRtp.stream().filter(packet -> packet.ssrc() == RTX_SSRC).count();
        }
    }

    @Test
    @DisplayName("resends one packet at most as many times as the policy allows")
    void maxResends() throws Exception {
        var sender = new Sender(RetransmissionPolicy.DEFAULT.withMaxResends(2), 5);
        var lost = List.of(sender.sequences.get(2));
        for (var round = 0; round < 4; round++) {
            // More than the 5 ms a resend waits while no round trip is known
            sender.net.clock.advanceMillis(20);
            sender.nack(lost);
        }
        assertEquals(2, sender.resent());
        assertEquals(2, sender.stream.statistics().retransmittedPacketsSent());
    }

    @Test
    @DisplayName("resends without limit by default")
    void unlimitedByDefault() throws Exception {
        var sender = new Sender(RetransmissionPolicy.DEFAULT, 5);
        var lost = List.of(sender.sequences.get(2));
        for (var round = 0; round < 4; round++) {
            sender.net.clock.advanceMillis(20);
            sender.nack(lost);
        }
        assertEquals(4, sender.resent());
    }

    @Test
    @DisplayName("resends nothing under a zero budget, and counts the packets declined")
    void zeroBudget() throws Exception {
        var sender = new Sender(RetransmissionPolicy.DEFAULT.withBudgetPercent(0), 5);
        assertEquals(0, sender.nack(sender.sequences));
        assertEquals(5, sender.stream.retransmissionsDeclined());
    }

    @Test
    @DisplayName("resends up to the budget's share of the media bytes")
    void halfBudget() throws Exception {
        var sender = new Sender(RetransmissionPolicy.DEFAULT.withBudgetPercent(50), 10);
        // Every packet is the same size, so half the media bytes pay for half the packets
        assertEquals(5, sender.nack(sender.sequences));
        assertEquals(5, sender.stream.retransmissionsDeclined());
    }

    @Test
    @DisplayName("keeps no more packets than the history allows, the oldest leaving first")
    void historySize() throws Exception {
        var sender = new Sender(RetransmissionPolicy.DEFAULT.withMaxHistoryPackets(4), 10);
        assertEquals(0, sender.nack(sender.sequences.subList(0, 6)), "the oldest six left the history");
        sender.net.clock.advanceMillis(20);
        assertEquals(4, sender.nack(sender.sequences.subList(6, 10)));
    }

    @Test
    @DisplayName("keeps packets for the history length")
    void historyLength() throws Exception {
        var sender = new Sender(RetransmissionPolicy.DEFAULT.withHistoryLength(Duration.ofMillis(200)), 5);
        sender.net.clock.advanceMillis(300);
        assertEquals(0, sender.nack(sender.sequences), "every packet is older than 200 ms");
    }

    @Test
    @DisplayName("rejects out-of-range values")
    void ranges() {
        assertThrows(IllegalArgumentException.class, () -> RetransmissionPolicy.DEFAULT.withMaxResends(0));
        assertThrows(IllegalArgumentException.class, () -> RetransmissionPolicy.DEFAULT.withBudgetPercent(-1));
        assertThrows(IllegalArgumentException.class, () -> RetransmissionPolicy.DEFAULT.withBudgetPercent(10_001));
        assertThrows(IllegalArgumentException.class, () -> RetransmissionPolicy.DEFAULT.withMaxHistoryPackets(0));
        assertThrows(IllegalArgumentException.class,
                () -> RetransmissionPolicy.DEFAULT.withMaxHistoryPackets(RetransmissionPolicy.MAX_HISTORY_PACKETS + 1));
        assertThrows(IllegalArgumentException.class,
                () -> RetransmissionPolicy.DEFAULT.withHistoryLength(Duration.ZERO));
        assertTrue(RetransmissionPolicy.DEFAULT.maxResends() == RetransmissionPolicy.UNLIMITED_RESENDS);
    }

    @Test
    @DisplayName("takes a new resend limit, budget and history bound on a running stream")
    void reconfigured() throws Exception {
        var sender = new Sender(RetransmissionPolicy.DEFAULT, 10);
        var lost = List.of(sender.sequences.get(9));
        sender.net.clock.advanceMillis(20);
        assertEquals(1, sender.nack(lost));
        sender.stream.reconfigure(config -> video().rtx(RTX_SSRC, 97).feedback(Set.of(FeedbackMechanism.NACK))
                .retransmission(RetransmissionPolicy.DEFAULT.withMaxResends(1).withMaxHistoryPackets(4)).build());
        sender.net.clock.advanceMillis(20);
        assertEquals(0, sender.nack(lost), "resent once already, the new limit");
        assertEquals(0, sender.nack(sender.sequences.subList(0, 6)), "the lower bound dropped the oldest six at once");
        sender.net.clock.advanceMillis(20);
        assertEquals(3, sender.nack(sender.sequences.subList(6, 9)), "the four newest stayed");
        sender.stream.reconfigure(config -> video().rtx(RTX_SSRC, 97).feedback(Set.of(FeedbackMechanism.NACK))
                .retransmission(RetransmissionPolicy.DEFAULT.withBudgetPercent(0)).build());
        var declined = sender.stream.retransmissionsDeclined();
        sender.net.clock.advanceMillis(20);
        assertEquals(0, sender.nack(sender.sequences.subList(6, 9)), "a zero budget resends nothing");
        assertEquals(declined + 3, sender.stream.retransmissionsDeclined());
    }
}
