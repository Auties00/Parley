package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// A receive stream falls back to a key frame request when a loss is too large for retransmission to repair (a gap of
/// more than [NackTracker#MAX_MISSING] packets; a single packet retransmission gives up on asks for none). Such a loss
/// less than 300 ms after an earlier request defers the fallback until the interval runs out, unless a key frame
/// starting after the loss arrives first.
@DisplayName("a loss too large to repair shortly after a key frame request")
class GiveUpAfterRecentKeyFrameRequestTest {
    private static ByteBuffer rtp(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).ssrc(500).payload(ByteBuffer.wrap(new byte[]{1, 2, 3})).finish();
    }

    @Test
    @DisplayName("still requests a key frame for a loss after the requested key frame arrived")
    void requestsAgainAfterServedRequest() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var stream = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(500)
                .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).nackPolicy(NackPolicy.DEFAULT.withMaxRetries(1)).build());
        net.right.rtpReceiver.receive(rtp(1), net.clock.nanos());
        // the application asks for a key frame, which arrives 5 ms later and starts at sequence number 2
        stream.requestKeyFrame();
        net.clock.advanceMillis(5);
        net.right.rtpReceiver.receive(rtp(2), net.clock.nanos());
        stream.keyFrameReceived(2);
        net.clock.advanceMillis(10);
        // the packets after the key frame are lost in a run too long to NACK
        var resumed = 3 + NackTracker.MAX_MISSING + 1;
        net.right.rtpReceiver.receive(rtp(resumed), net.clock.nanos());
        for (var tick = 0; tick < 200; tick++) {
            net.clock.advanceMillis(10);
            net.right.rtpReceiver.receive(rtp(resumed + 1 + tick), net.clock.nanos());
            session.tick();
        }
        assertEquals(2, net.right.sentRtcpOf(PictureLossIndication.class).size(),
                "the application's request and the fallback for the loss");
    }

    @Test
    @DisplayName("drops the deferred fallback when a key frame after the loss arrives")
    void skipsFallbackServedByLaterKeyFrame() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var stream = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(500)
                .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).nackPolicy(NackPolicy.DEFAULT.withMaxRetries(1)).build());
        net.right.rtpReceiver.receive(rtp(1), net.clock.nanos());
        stream.requestKeyFrame();
        net.clock.advanceMillis(5);
        // a run too long to NACK is lost while the requested key frame is still on its way
        var sequence = 2 + NackTracker.MAX_MISSING + 1;
        net.right.rtpReceiver.receive(rtp(sequence++), net.clock.nanos());
        for (var tick = 0; tick < 20; tick++) {
            net.clock.advanceMillis(10);
            net.right.rtpReceiver.receive(rtp(sequence++), net.clock.nanos());
            session.tick();
        }
        // the requested key frame arrives, starting after the loss
        net.right.rtpReceiver.receive(rtp(sequence), net.clock.nanos());
        stream.keyFrameReceived(sequence++);
        for (var tick = 0; tick < 100; tick++) {
            net.clock.advanceMillis(10);
            net.right.rtpReceiver.receive(rtp(sequence++), net.clock.nanos());
            session.tick();
        }
        assertEquals(1, net.right.sentRtcpOf(PictureLossIndication.class).size(), "only the application's request");
    }
}
