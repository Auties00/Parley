package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.FullIntraRequest;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.AUDIO;
import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.injectRtp;
import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.rtp;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers [RtcpCompoundPolicy] end to end through [RtpSession] over [TestNetwork]: regular reports grouped per
/// session or per local source, and generated feedback sent standalone with one entry per datagram.
@DisplayName("RTCP compound policy")
class RtcpCompoundPolicyTest {
    private static final long AUDIO_SSRC = 3333;
    private static final long REMOTE_SSRC = 500;

    private static RtcpConfig config(RtcpCompoundPolicy policy) {
        return RtcpConfig.webrtc().withIntervalPolicy(RtcpIntervalPolicy.fixed(Duration.ofSeconds(1)))
                .withCompoundPolicy(policy);
    }

    /// Builds a session with a video and an audio send stream and a receive stream, which all carry media when the
    /// first report is due, and ticks it once.
    private static TestNetwork reportOnce(RtcpCompoundPolicy policy) throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).rtcp(config(policy)).build();
        var video = session.createSendStream(video().build());
        var audio = session.createSendStream(SendStreamConfig.builder("a", AUDIO_SSRC, 111, 48_000).build());
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(REMOTE_SSRC).build());
        net.clock.advanceMillis(1_000);
        send(video, List.of(ByteBuffer.allocate(100)), 3000, true, Map.of(), VIDEO);
        send(audio, List.of(ByteBuffer.allocate(50)), 960, true, Map.of(), AUDIO);
        injectRtp(net, rtp(REMOTE_SSRC, 1));
        session.tick();
        session.close();
        return net;
    }

    private static List<Long> chunks(RtcpPacket packet) {
        return assertInstanceOf(SourceDescription.class, packet).chunks().stream()
                .map(SourceDescription.Chunk::ssrc).toList();
    }

    @Nested
    @DisplayName("grouping")
    class Grouping {
        @Test
        @DisplayName("per session: one compound packet with every sender report and one source description")
        void perSession() throws Exception {
            var compound = reportOnce(RtcpCompoundPolicy.perSession()).left.sentRtcp.getFirst();
            assertEquals(VIDEO_SSRC, assertInstanceOf(SenderReport.class, compound.get(0)).ssrc());
            assertEquals(AUDIO_SSRC, assertInstanceOf(SenderReport.class, compound.get(1)).ssrc());
            assertEquals(List.of(VIDEO_SSRC, AUDIO_SSRC), chunks(compound.get(2)));
        }

        @Test
        @DisplayName("per source: one compound packet per sender report with its own source description, the "
                + "reception reports in the first")
        void perSource() throws Exception {
            var sent = reportOnce(RtcpCompoundPolicy.perSource()).left.sentRtcp;
            var first = sent.get(0);
            var second = sent.get(1);
            var videoReport = assertInstanceOf(SenderReport.class, first.get(0));
            assertEquals(VIDEO_SSRC, videoReport.ssrc());
            assertEquals(List.of(REMOTE_SSRC), videoReport.reports().stream().map(block -> block.ssrc()).toList());
            assertEquals(List.of(VIDEO_SSRC), chunks(first.get(1)));
            assertEquals(2, second.size());
            var audioReport = assertInstanceOf(SenderReport.class, second.get(0));
            assertEquals(AUDIO_SSRC, audioReport.ssrc());
            assertEquals(List.of(), audioReport.reports());
            assertEquals(List.of(AUDIO_SSRC), chunks(second.get(1)));
        }

        @Test
        @DisplayName("per source with one sender: the same compound packet as per session")
        void perSourceSingle() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).rtcp(config(RtcpCompoundPolicy.perSource())).build();
            var video = session.createSendStream(video().build());
            net.clock.advanceMillis(1_000);
            send(video, List.of(ByteBuffer.allocate(100)), 3000, true, Map.of(), VIDEO);
            session.tick();
            assertEquals(1, net.left.sentRtcp.size());
            assertEquals(2, net.left.sentRtcp.getFirst().size());
            session.close();
        }
    }

    @Nested
    @DisplayName("standalone feedback")
    class Standalone {
        private final RtcpCompoundPolicy policy = RtcpCompoundPolicy.perSession().withStandaloneFeedback(true);

        private RtpReceiveStream receiver(TestNetwork net, RtcpConfig rtcp) {
            var session = net.session(net.left, 10).rtcp(rtcp).build();
            return session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(REMOTE_SSRC)
                    .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).build());
        }

        @Test
        @DisplayName("sends a NACK one PID/BLP pair per datagram, without a report, before any compound packet")
        void nackPerPair() throws Exception {
            var net = new TestNetwork();
            // Plain RFC 3550 timing: without the policy, feedback would wait for a compound packet
            var stream = receiver(net, RtcpConfig.rfc3550(1_000_000).withCompoundPolicy(policy));
            stream.requestRetransmission(List.of(1, 2, 40, 80));
            var sent = net.left.sentRtcp;
            assertEquals(3, sent.size());
            var named = List.of(List.of(1, 2), List.of(40), List.of(80));
            for (var index = 0; index < 3; index++) {
                assertEquals(1, sent.get(index).size());
                var nack = assertInstanceOf(Nack.class, sent.get(index).getFirst());
                assertEquals(16, nack.encodedLength());
                assertEquals(REMOTE_SSRC, nack.mediaSsrc());
                assertEquals(named.get(index), nack.sequences());
            }
        }

        @Test
        @DisplayName("sends a PLI alone in its datagram")
        void pli() throws Exception {
            var net = new TestNetwork();
            var stream = receiver(net, config(policy));
            stream.requestKeyFrameNow(KeyFrameMethod.PLI);
            assertEquals(1, net.left.sentRtcp.size());
            assertEquals(1, net.left.sentRtcp.getFirst().size());
            assertInstanceOf(PictureLossIndication.class, net.left.sentRtcp.getFirst().getFirst());
        }

        @Test
        @DisplayName("sends a FIR of several entries one entry per datagram")
        void firPerEntry() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).rtcp(config(policy)).build();
            var entries = List.of(new FullIntraRequest.Entry(REMOTE_SSRC, 1), new FullIntraRequest.Entry(501, 2),
                    new FullIntraRequest.Entry(502, 3));
            session.sendFeedbackNow(List.of(new FullIntraRequest(10, entries)));
            var sent = net.left.sentRtcp;
            assertEquals(3, sent.size());
            for (var index = 0; index < 3; index++) {
                assertEquals(1, sent.get(index).size());
                var fir = assertInstanceOf(FullIntraRequest.class, sent.get(index).getFirst());
                assertEquals(List.of(entries.get(index)), fir.entries());
                assertEquals(10, fir.senderSsrc());
            }
            session.close();
        }

        @Test
        @DisplayName("sends the application's packets as given, and the default policy prepends a report")
        void applicationPackets() throws Exception {
            var net = new TestNetwork();
            var nack = new Nack(10, REMOTE_SSRC, List.of(5));
            var standalone = net.session(net.left, 10).rtcp(RtcpConfig.rfc3550(1_000_000).withCompoundPolicy(policy))
                    .build();
            standalone.sendRtcp(nack);
            assertEquals(List.of(nack), net.left.sentRtcp.getLast());
            var compound = net.session(net.right, 20).rtcp(RtcpConfig.rfc3550(1_000_000)).build();
            compound.sendRtcp(nack);
            assertInstanceOf(ReceiverReport.class, net.right.sentRtcp.getLast().getFirst());
            standalone.close();
            compound.close();
        }
    }

    @Test
    @DisplayName("is a value: equal policies, the default per session, and no null grouping")
    void value() {
        assertEquals(RtcpCompoundPolicy.perSession(), RtcpConfig.webrtc().compoundPolicy());
        assertEquals(new RtcpCompoundPolicy(RtcpCompoundPolicy.Grouping.SOURCE, true),
                RtcpCompoundPolicy.perSource().withStandaloneFeedback(true));
        assertThrows(NullPointerException.class, () -> new RtcpCompoundPolicy(null, false));
    }
}
