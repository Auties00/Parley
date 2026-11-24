package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [RtpSession#replaceSendStream(RtpSendStream, SendStreamConfig)] promises that the new stream continues the old
/// one and that what the old stream is asked to send goes out on the new one, losing no frame. A stream that
/// forwards packets of another source (an SFU) loses its source mapping in the replacement: the new stream waits for
/// a switch point (a key frame) of the very source it was already forwarding, and drops every packet until then.
@DisplayName("replacing a forwarding send stream")
class ReplacedForwardingStreamTest {
    private static RtpPacket upstream(int sequence) throws Exception {
        var bytes = new byte[]{(byte) sequence, (byte) (sequence >> 8), 42};
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).ssrc(500).marker(true).payload(ByteBuffer.wrap(bytes)).finish());
    }

    @Test
    @DisplayName("keeps forwarding the same source after a renegotiation, without waiting for a key frame")
    void forwardsAcrossReplacement() throws Exception {
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var right = net.session(net.right, 20).build();
        var config = SendStreamConfig.builder("v", 1111, 96, 90_000).build();
        var stream = left.createSendStream(config);
        var delivered = new ArrayList<Integer>();
        right.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(1111).build(),
                packet -> delivered.add(packet.payload().get(0) & 0xFF), sequence -> {
                });
        stream.forward(upstream(10), 96, Map.of(), true, net.clock.nanos());
        stream.forward(upstream(11), 96, Map.of(), false, net.clock.nanos());
        net.deliver();
        // a renegotiation that only adds a feedback mechanism
        var replacement = left.replaceSendStream(stream, SendStreamConfig.builder("v", 1111, 96, 90_000)
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        net.clock.advanceMillis(33);
        stream.forward(upstream(12), 96, Map.of(), false, net.clock.nanos());
        replacement.forward(upstream(13), 96, Map.of(), false, net.clock.nanos());
        net.deliver();
        assertEquals(List.of(10, 11, 12, 13), delivered,
                "forwarded packets after the replacement; dropped by the new stream: " + replacement.droppedPackets());
    }
}
