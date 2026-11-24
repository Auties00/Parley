package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Without RTX, bandwidth-probe padding goes out on the media SSRC and takes media sequence numbers, so a receiver
/// NACKs a lost padding packet like any other. The sender never keeps padding in its retransmission history, so
/// every NACK goes unanswered; the receiver gives up after its retries and falls back to a key frame request, and a
/// probe that overshoots (the reason it is sent) makes the remote encoder send a key frame no media loss called for.
@DisplayName("a lost media-SSRC padding packet")
class LostMediaPaddingKeyFrameTest {
    @Test
    @DisplayName("is answered, so the receiver never requests a key frame for it")
    void noKeyFrameForLostPadding() throws Exception {
        var net = new TestNetwork();
        var padding = new OutgoingPacketScheduler.PaddingSource[1];
        var scheduler = new OutgoingPacketScheduler() {
            @Override
            public void schedule(ByteBuffer plainRtp, Priority priority, long ssrc, PacketSink sink) {
                try {
                    sink.send(plainRtp);
                } catch (java.io.IOException exception) {
                    throw new java.io.UncheckedIOException(exception);
                }
            }

            @Override
            public void setPaddingSource(PaddingSource source) {
                padding[0] = source;
            }
        };
        var left = net.session(net.left, 10).scheduler(scheduler).build();
        var right = net.session(net.right, 20).build();
        var feedback = Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI);
        var stream = left.createSendStream(SendStreamConfig.builder("v", 1111, 96, 90_000).feedback(feedback).build());
        var receiver = right.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(1111)
                .feedback(feedback).build());
        var frame = 0;
        for (; frame < 10; frame++) {
            stream.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[]{(byte) frame, 1, 2}), true)),
                    3000L * frame, OutgoingPacketScheduler.Priority.VIDEO);
            net.deliver();
            net.clock.advanceMillis(33);
        }
        // the probe overshoots and its padding is lost
        net.left.dropRtp = packet -> packet.payloadLength() == 0 && packet.paddingLength() > 0;
        padding[0].sendPadding(200, true);
        net.left.dropRtp = packet -> false;
        for (; frame < 100; frame++) {
            stream.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[]{(byte) frame, 1, 2}), true)),
                    3000L * frame, OutgoingPacketScheduler.Priority.VIDEO);
            net.deliver();
            net.clock.advanceMillis(33);
            left.tick();
            right.tick();
            net.deliver();
        }
        assertEquals(0, net.right.sentRtcpOf(PictureLossIndication.class).size(),
                "key frame requests; NACKs sent: " + receiver.statistics().nackCount()
                        + ", retransmissions received: " + receiver.statistics().retransmittedPacketsReceived());
    }
}
