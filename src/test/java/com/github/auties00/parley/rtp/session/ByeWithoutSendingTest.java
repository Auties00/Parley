package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.Bye;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 3550 section 6.3.7: a participant that never sent an RTP or RTCP packet must not send a BYE when it leaves.
@DisplayName("BYE of a participant that never sent anything")
class ByeWithoutSendingTest {
    @Test
    @DisplayName("closing a session that sent no RTP and no RTCP sends nothing")
    void closeSendsNoBye() {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).build();
        session.close();
        assertEquals(List.of(), net.left.sentRtcp);
    }

    @Test
    @DisplayName("closing a session whose send stream never sent a packet sends no BYE")
    void closeWithIdleSendStreamSendsNoBye() {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).build();
        session.createSendStream(video().build());
        session.close();
        assertEquals(List.of(), net.left.sentRtcp);
    }

    @Test
    @DisplayName("removing a send stream of a session that never sent a packet sends no BYE")
    void removeIdleSendStreamSendsNoBye() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).build();
        session.removeSendStream(session.createSendStream(video().build()));
        assertEquals(List.of(), net.left.sentRtcp);
    }

    @Test
    @DisplayName("closing a session that sent RTP still sends the BYE")
    void closeAfterSendingSendsBye() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).build();
        var stream = session.createSendStream(video().build());
        send(stream, List.of(payload(1)), 0, true, Map.of(), VIDEO);
        session.close();
        assertTrue(net.left.sentRtcpOf(Bye.class).stream().anyMatch(bye -> bye.ssrcs().contains(VIDEO_SSRC)));
    }
}
