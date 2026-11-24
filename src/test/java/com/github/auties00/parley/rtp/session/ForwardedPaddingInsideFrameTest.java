package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Media-SSRC padding never splits a forwarded video frame: a receiver's jitter buffer needs the packets of one
/// frame on consecutive sequence numbers and takes a padding packet for a frame boundary, so padding requested
/// while a forwarded frame is half sent waits for the frame's marker bit, as it does for the stream's own frames.
@DisplayName("media-SSRC padding during a forwarded frame")
class ForwardedPaddingInsideFrameTest {
    private static RtpPacket upstream(int sequence, boolean marker) throws Exception {
        return RtpPacket.parse(RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence)
                .timestamp(90_000).ssrc(500).marker(marker).payload(ByteBuffer.wrap(new byte[]{1, 2, 3}))
                .finish());
    }

    @Test
    @DisplayName("keeps the packets of a forwarded frame on consecutive sequence numbers")
    void paddingWaitsForTheFrame() throws Exception {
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
        var stream = left.createSendStream(SendStreamConfig.builder("v", 1111, 96, 90_000).build());
        // a three-packet frame arrives from the publisher one packet at a time; the pacer pads in between and after
        stream.forward(upstream(10, false), 96, Map.of(), true, net.clock.nanos());
        stream.forward(upstream(11, false), 96, Map.of(), false, net.clock.nanos());
        padding[0].sendPadding(300, true);
        stream.forward(upstream(12, true), 96, Map.of(), false, net.clock.nanos());
        padding[0].sendPadding(300, true);

        var media = net.left.sentRtp.stream().filter(packet -> packet.payloadLength() > 0).toList();
        assertEquals(3, media.size());
        assertTrue(net.left.sentRtp.stream().anyMatch(packet -> packet.payloadLength() == 0), "padding was sent");
        var paddingSequences = net.left.sentRtp.stream().filter(packet -> packet.payloadLength() == 0)
                .map(RtpPacket::sequence).toList();
        assertEquals((media.get(0).sequence() + 2) & 0xFFFF, media.get(2).sequence(),
                "the frame's packets " + media.stream().map(RtpPacket::sequence).toList()
                        + " around padding " + paddingSequences);
        assertEquals((media.get(2).sequence() + 1) & 0xFFFF, paddingSequences.getFirst(),
                "the padding follows the frame");
    }
}
