package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A stream's forwarded packets continue the stream's own sequence space, and so do its own payloads: a forwarding
/// stream that sends a payload of its own (a telephone event through `sendWithPayloadType`, or a frame through
/// `send`) and then forwards again must not give a forwarded packet a number its own packet already took, or the
/// receiver drops one as a duplicate and an SRTP transport encrypts two plaintexts under one packet index.
@DisplayName("own payloads between forwarded packets")
class OwnMediaAfterForwardTest {
    private static RtpPacket upstream(int sequence) throws Exception {
        var bytes = new byte[]{(byte) sequence, 7, 7};
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(111).sequence(sequence)
                .timestamp(960L * sequence).ssrc(500).marker(true).payload(ByteBuffer.wrap(bytes)).finish());
    }

    private static List<PacketizedPayload> payloads(int count) {
        var payloads = new ArrayList<PacketizedPayload>(count);
        for (var index = 0; index < count; index++) {
            payloads.add(PacketizedPayload.of(ByteBuffer.wrap(new byte[]{1, 2, 3, (byte) index}), index == count - 1));
        }
        return payloads;
    }

    private static void assertUniqueSequences(TestNetwork net) {
        Map<Integer, List<Integer>> bySequence = new HashMap<>();
        for (var packet : net.left.sentRtp) {
            bySequence.computeIfAbsent(packet.sequence(), _ -> new ArrayList<>()).add(packet.payloadType());
        }
        bySequence.forEach((sequence, payloadTypes) -> assertTrue(payloadTypes.size() == 1,
                "sequence number " + sequence + " sent for payload types " + payloadTypes));
    }

    @Test
    @DisplayName("never reuses a sequence number for a forwarded packet after a telephone event")
    void telephoneEventThenForward() throws Exception {
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var stream = left.createSendStream(SendStreamConfig.builder("a", 1111, 111, 48_000).build());
        stream.forward(upstream(10), 111, Map.of(), true, net.clock.nanos());
        stream.sendWithPayloadType(126, payloads(1), 9600, OutgoingPacketScheduler.Priority.AUDIO);
        stream.forward(upstream(11), 111, Map.of(), false, net.clock.nanos());
        stream.forward(upstream(12), 111, Map.of(), false, net.clock.nanos());
        assertUniqueSequences(net);
    }

    @Test
    @DisplayName("never reuses a sequence number for a forwarded packet after a frame of its own")
    void frameThenForward() throws Exception {
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var stream = left.createSendStream(SendStreamConfig.builder("a", 1111, 111, 48_000).build());
        stream.forward(upstream(10), 111, Map.of(), true, net.clock.nanos());
        stream.send(payloads(3), 9600, OutgoingPacketScheduler.Priority.AUDIO);
        stream.forward(upstream(11), 111, Map.of(), false, net.clock.nanos());
        stream.forward(upstream(12), 111, Map.of(), false, net.clock.nanos());
        assertUniqueSequences(net);
    }

    @Test
    @DisplayName("starts forwarding after the packets of its own sent before the first forwarded one")
    void ownMediaBeforeFirstForward() throws Exception {
        var net = new TestNetwork();
        var left = net.session(net.left, 10).build();
        var stream = left.createSendStream(SendStreamConfig.builder("a", 1111, 111, 48_000).build());
        // Not a switch point: the rewriter is created and anchored, but nothing is forwarded yet
        stream.forward(upstream(9), 111, Map.of(), false, net.clock.nanos());
        stream.send(payloads(2), 9600, OutgoingPacketScheduler.Priority.AUDIO);
        stream.forward(upstream(10), 111, Map.of(), true, net.clock.nanos());
        stream.forward(upstream(11), 111, Map.of(), false, net.clock.nanos());
        assertUniqueSequences(net);
    }
}
