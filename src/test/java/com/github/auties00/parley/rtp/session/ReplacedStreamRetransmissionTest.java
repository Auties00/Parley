package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [RtpSession#replaceSendStream(RtpSendStream, SendStreamConfig)] promises that the peer sees one stream across the
/// replacement, so a NACK for a packet the old stream sent just before a renegotiation, on the same SSRC, is answered
/// by the replacement when it keeps NACK.
@DisplayName("retransmission across a send stream replacement")
class ReplacedStreamRetransmissionTest {
    @Test
    @DisplayName("answers a NACK for a packet sent just before the replacement")
    void answersNackAfterReplacement() throws Exception {
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var stream = left.createSendStream(SendStreamConfig.builder("v", 1111, 96, 90_000)
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        for (var frame = 0; frame < 5; frame++) {
            stream.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[]{(byte) frame, 1, 2}), true)),
                    3000L * frame, OutgoingPacketScheduler.Priority.VIDEO);
        }
        var lost = net.left.sentRtp.get(3).sequence();
        net.left.sentRtp.clear();
        // a renegotiation that only adds PLI; NACK stays negotiated
        left.replaceSendStream(stream, SendStreamConfig.builder("v", 1111, 96, 90_000)
                .feedback(Set.of(FeedbackMechanism.NACK, FeedbackMechanism.PLI)).build());
        net.clock.advanceMillis(20);
        net.left.rtcpReceiver.receive(RtcpPacket.encodeCompound(List.of(
                new ReceiverReport(20, List.of()),
                SourceDescription.ofCname(20, "right"),
                new Nack(20, 1111, List.of(lost))), 0), net.clock.nanos());
        assertEquals(1, net.left.sentRtp.stream().filter(packet -> packet.sequence() == lost).count(),
                "retransmissions of sequence number " + lost);
    }
}
