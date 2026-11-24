package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Map;
import java.util.TreeMap;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.Pair;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// Regression for ULPFEC forwarded from upstream: [RtpSendStream#forward] rewrites the sequence numbers and
/// timestamps of what it forwards, so upstream ULPFEC, which names the upstream ones, can never repair a forwarded
/// packet; the forwarder leaves it out and protects the media with its own ULPFEC.
@DisplayName("ULPFEC forwarded from upstream")
class ForwardedUlpfecTest {
    private static final int SIZE = 200;

    @Test
    @DisplayName("repairs a loss downstream of the forwarder that forwards an upstream ULPFEC stream")
    void forwardedUlpfecRepairs() throws Exception {
        // The publisher protects its video with ULPFEC in RED, on a session of its own, whose sequence numbers and
        // timestamps start elsewhere than the forwarder's
        var upstream = new TestNetwork();
        var publishing = upstream.session(upstream.left, 77).extensions(RtpSessionTest.EXTENSIONS).build();
        var publisher = publishing.createSendStream(RtpSessionTest.video()
                .fec(new FecConfig.Ulpfec(100, 101, 50)).build());
        for (var frame = 0; frame < 3; frame++) {
            var payloads = new ArrayList<ByteBuffer>();
            for (var i = 0; i < 4; i++) {
                payloads.add(RtpSessionTest.patterned(frame * 4 + i, SIZE));
            }
            RtpSessionTest.send(publisher, payloads, 3000L * frame, true, Map.of(), VIDEO);
        }
        var published = new ArrayList<RtpPacket>(upstream.left.sentRtp);
        // The forwarder is handed every packet of the publisher, RED media and RED ULPFEC alike
        var downstream = new Pair();
        var forwarder = downstream.left.createSendStream(RtpSessionTest.video()
                .fec(new FecConfig.Ulpfec(100, 101, 50)).build());
        downstream.receive(RtpSessionTest.videoReceiver().fec(new FecConfig.Ulpfec(100, 101, 0)).build());
        // The media packet of value 2 is lost between the forwarder and the receiver
        var dropped = new int[1];
        downstream.net.left.dropRtp = packet -> {
            var lost = packet.payloadType() == 100 && packet.payload().get(0) == 96
                    && packet.payload().get(1) == 2 && packet.payload().get(2) == 0;
            dropped[0] += lost ? 1 : 0;
            return lost;
        };
        var first = true;
        for (var packet : published) {
            forwarder.forward(packet, packet.payloadType(), Map.of(), first, downstream.net.clock.nanos());
            first = false;
            downstream.net.deliver();
        }
        downstream.net.deliver();
        assertEquals(1, dropped[0], "packets lost on the way");
        var delivered = new TreeMap<Integer, ByteBuffer>();
        for (var packet : downstream.received) {
            delivered.put(RtpSessionTest.valueOf(packet), packet.payload());
        }
        for (var value = 0; value < 12; value++) {
            assertEquals(RtpSessionTest.patterned(value, SIZE), delivered.get(value), "the payload of value " + value
                    + "; delivered values " + delivered.keySet());
        }
        assertEquals(12, delivered.size(), "delivered values " + delivered.keySet());
    }
}
