package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// A forwarder that drops a source packet (a layer it does not forward) while an earlier source packet is still
/// reordered in flight, and then pads the media SSRC, gives the padding the output sequence number the late packet
/// is later forwarded with: two different packets go out under one sequence number, and the receiver, which saw the
/// padding first, discards the media packet as a duplicate.
@DisplayName("media-SSRC padding of a forwarded stream after a dropped packet")
class ForwardedPaddingAfterDropTest {
    private static RtpPacket upstream(int sequence, int value) throws Exception {
        var bytes = new byte[]{(byte) value, (byte) (value >> 8), 42};
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).ssrc(500).payload(ByteBuffer.wrap(bytes)).finish());
    }

    @Test
    @DisplayName("never reuses the output sequence number of a reordered source packet for padding")
    void paddingKeepsOutOfTheGap() throws Exception {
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
        var stream = left.createSendStream(SendStreamConfig.builder("v", 1111, 96, 90_000).build());
        var delivered = new ArrayList<Integer>();
        right.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(1111).build(),
                packet -> delivered.add((packet.payload().get(0) & 0xFF) | (packet.payload().get(1) & 0xFF) << 8),
                sequence -> {
                });

        stream.forward(upstream(10, 10), 96, Map.of(), true, net.clock.nanos());
        net.deliver();
        // 11 is reordered on its way to the forwarder; 12 belongs to a layer the forwarder does not forward
        assertTrue(stream.drop(upstream(12, 12)));
        net.clock.advanceMillis(10);
        assertNotNull(padding[0]);
        padding[0].sendPadding(300, true);
        net.deliver();
        stream.forward(upstream(11, 11), 96, Map.of(), false, net.clock.nanos());
        stream.forward(upstream(13, 13), 96, Map.of(), false, net.clock.nanos());
        net.deliver();

        Map<Integer, List<String>> bySequence = new HashMap<>();
        for (var packet : net.left.sentRtp) {
            bySequence.computeIfAbsent(packet.sequence(), _ -> new ArrayList<>())
                    .add(packet.payloadLength() == 0 ? "padding" : "media " + packet.payload().get(0));
        }
        bySequence.forEach((sequence, packets) -> assertTrue(packets.size() == 1,
                "output sequence number " + sequence + " carries " + packets));
        assertTrue(delivered.contains(11), "the reordered packet 11 is delivered; delivered " + delivered);
    }
}
