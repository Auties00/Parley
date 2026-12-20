package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.FullIntraRequest;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.OptionalLong;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.injectRtcp;
import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.injectRtp;
import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.rtp;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the feedback sender SSRC of [RtpSession], which NACK, PLI and FIR messages come from apart from the
/// reports, and the [CollisionPolicy] that decides whether a collision renumbers a local stream, over [TestNetwork].
@DisplayName("RTP session feedback sender SSRC and collision policy")
class FeedbackSenderSsrcTest {
    /// The feedback SSRC every participant of the fixture shares.
    private static final long FEEDBACK_SSRC = 1;

    /// The remote media SSRC the fixture receives.
    private static final long REMOTE_SSRC = 500;

    @Nested
    @DisplayName("feedback sender SSRC")
    class FeedbackSender {
        @Test
        @DisplayName("sends NACK, PLI and FIR from it, and reports from the media SSRC")
        void feedbackFromIt() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).feedbackSenderSsrc(FEEDBACK_SSRC).build();
            session.createSendStream(video().build());
            var receive = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(REMOTE_SSRC)
                    .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI, FeedbackMechanism.FIR))
                    .build());
            receive.requestRetransmission(List.of(7, 8));
            receive.requestKeyFrameNow(KeyFrameMethod.PLI);
            receive.requestKeyFrameNow(KeyFrameMethod.FIR);
            var nack = net.left.sentRtcpOf(Nack.class).getFirst();
            assertEquals(FEEDBACK_SSRC, nack.senderSsrc());
            assertEquals(REMOTE_SSRC, nack.mediaSsrc());
            var pli = net.left.sentRtcpOf(PictureLossIndication.class).getFirst();
            assertEquals(FEEDBACK_SSRC, pli.senderSsrc());
            assertEquals(FEEDBACK_SSRC, net.left.sentRtcpOf(FullIntraRequest.class).getFirst().senderSsrc());
            for (var report : net.left.sentRtcpOf(ReceiverReport.class)) {
                assertEquals(VIDEO_SSRC, report.ssrc());
            }
            assertEquals(OptionalLong.of(FEEDBACK_SSRC), session.feedbackSenderSsrc());
            session.close();
        }

        @Test
        @DisplayName("sends feedback from the media SSRC when none is named")
        void defaultSender() throws Exception {
            var net = new TestNetwork();
            var session = net.session(net.left, 10).build();
            session.createSendStream(video().build());
            var receive = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(REMOTE_SSRC)
                    .build());
            receive.requestKeyFrameNow(KeyFrameMethod.PLI);
            assertEquals(VIDEO_SSRC, net.left.sentRtcpOf(PictureLossIndication.class).getFirst().senderSsrc());
            assertTrue(session.feedbackSenderSsrc().isEmpty());
            session.close();
        }

        @Test
        @DisplayName("takes RTCP from a peer that sends its feedback from the same SSRC as no collision")
        void sharedByPeers() {
            var net = new TestNetwork();
            var changes = new ArrayList<SsrcChange>();
            var session = net.session(net.left, 10).feedbackSenderSsrc(FEEDBACK_SSRC)
                    .ssrcChangedListener(changes::add).build();
            var stream = session.createSendStream(video().build());
            injectRtcp(net, new ReceiverReport(FEEDBACK_SSRC, List.of()), SourceDescription.ofCname(FEEDBACK_SSRC,
                    "peer"), new PictureLossIndication(FEEDBACK_SSRC, VIDEO_SSRC));
            injectRtcp(net, new ReceiverReport(FEEDBACK_SSRC, List.of()), SourceDescription.ofCname(FEEDBACK_SSRC,
                    "another-peer"), new Bye(List.of(FEEDBACK_SSRC), java.util.Optional.empty()));
            assertTrue(changes.isEmpty());
            assertEquals(0, session.collisionCount());
            assertEquals(0, session.loopedPacketCount());
            assertEquals(VIDEO_SSRC, stream.config().ssrc());
            assertEquals(1, stream.statistics().pliCount());
            session.close();
        }

        @Test
        @DisplayName("refuses it as the local SSRC or as the SSRC of a send stream")
        void neverSendsRtp() {
            var net = new TestNetwork();
            assertThrows(IllegalArgumentException.class,
                    () -> net.session(net.left, FEEDBACK_SSRC).feedbackSenderSsrc(FEEDBACK_SSRC).build());
            var session = net.session(net.left, 10).feedbackSenderSsrc(FEEDBACK_SSRC).build();
            assertThrows(IllegalArgumentException.class, () -> session.createSendStream(
                    SendStreamConfig.builder("1", FEEDBACK_SSRC, 96, 90_000).build()));
            var stream = session.createSendStream(video().build());
            assertThrows(IllegalArgumentException.class, () -> stream.changeSsrc(FEEDBACK_SSRC));
            session.close();
        }
    }

    @Nested
    @DisplayName("collision policy")
    class Policy {
        @Test
        @DisplayName("keeps every local SSRC under fixedSsrcs, dropping and counting the colliding packets")
        void fixed() {
            var net = new TestNetwork();
            var changes = new ArrayList<SsrcChange>();
            var session = net.session(net.left, 10).collisionPolicy(CollisionPolicy.fixedSsrcs())
                    .ssrcChangedListener(changes::add).build();
            var stream = session.createSendStream(video().build());
            injectRtp(net, rtp(VIDEO_SSRC, 1));
            injectRtcp(net, new SenderReport(VIDEO_SSRC, 0, 0, 0, 0, List.of()));
            injectRtcp(net, new ReceiverReport(10, List.of()));
            assertTrue(changes.isEmpty());
            assertEquals(VIDEO_SSRC, stream.config().ssrc());
            assertEquals(10, session.localSsrc());
            assertEquals(3, session.ignoredCollisionCount());
            assertEquals(0, session.collisionCount());
            assertTrue(net.left.sentRtcpOf(Bye.class).isEmpty());
            assertEquals(CollisionPolicy.fixedSsrcs(), session.collisionPolicy());
            session.close();
        }

        @Test
        @DisplayName("renumbers a colliding stream under the default rfc3550 policy")
        void rfc3550() {
            var net = new TestNetwork();
            var changes = new ArrayList<SsrcChange>();
            var session = net.session(net.left, 10).ssrcChangedListener(changes::add).build();
            session.createSendStream(video().build());
            injectRtp(net, rtp(VIDEO_SSRC, 1));
            assertEquals(1, changes.size());
            assertEquals(CollisionPolicy.rfc3550(), session.collisionPolicy());
            session.close();
        }
    }
}
