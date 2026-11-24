package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.fec.FecEncoder;
import com.github.auties00.parley.rtp.fec.FecFormat;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// `fecPacketsDiscarded` is a running counter: every FEC packet received whose payload no recovery used, never
/// decreasing. A source that restarts its sequence numbers on the same SSRC makes the receive stream replace its FEC
/// decoder, and the payloads the old decoder had discarded, or still waited with, leave the count with it, while
/// `fecPacketsReceived` keeps counting them.
@DisplayName("FEC discarded count across a sequence restart")
class FecDiscardedAfterSequenceRestartTest {
    private static final long SSRC = 7;
    private static final long FEC_SSRC = 3333;

    private static ByteBuffer media(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).ssrc(SSRC).payloadType(96).sequence(sequence)
                .timestamp(3000L * sequence).payload(RtpSessionTest.payload(sequence)).finish();
    }

    private static ByteBuffer fec(List<ByteBuffer> protectedPackets, int sequence) {
        var encoder = FecEncoder.create(FecFormat.FLEXFEC, SSRC, 30);
        protectedPackets.forEach(packet -> encoder.add(packet.duplicate()));
        var payloads = encoder.flush();
        assertEquals(1, payloads.size());
        return RtpPacketWriter.into(ByteBuffer.allocate(256)).ssrc(FEC_SSRC).payloadType(98).sequence(sequence)
                .timestamp(0).csrcs(List.of(SSRC)).payload(payloads.getFirst()).finish();
    }

    @Test
    @DisplayName("never lowers fecPacketsDiscarded when the source restarts its sequence numbers")
    void discardedSurvivesRestart() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).extensions(RtpSessionTest.EXTENSIONS).build();
        var rx = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(SSRC)
                .fec(new FecConfig.Flexfec(98, FEC_SSRC, false, 0)).build());
        rx.setPacketReceiver(packet -> {
        });
        var sent = new ArrayList<ByteBuffer>();
        for (var sequence = 0; sequence < 6; sequence++) {
            var packet = media(sequence);
            sent.add(packet);
            net.right.rtpReceiver.receive(packet.duplicate(), net.clock.nanos());
        }
        // Every packet they protect arrived: both payloads repair nothing
        net.right.rtpReceiver.receive(fec(sent.subList(0, 3), 0), net.clock.nanos());
        net.right.rtpReceiver.receive(fec(sent.subList(3, 6), 1), net.clock.nanos());
        var before = rx.statistics();
        assertEquals(2, before.fecPacketsReceived());
        assertEquals(2, before.fecPacketsDiscarded());
        // The source restarts its sequence numbers far ahead: RFC 3550 A.1 takes the second sequential packet after
        // the jump as a restart
        for (var sequence = 20_000; sequence < 20_004; sequence++) {
            net.right.rtpReceiver.receive(media(sequence), net.clock.nanos());
        }
        var after = rx.statistics();
        assertTrue(after.packetsReceived() > before.packetsReceived(), "the packets after the jump were not counted");
        assertEquals(2, after.fecPacketsReceived());
        assertEquals(2, after.fecPacketsDiscarded());
    }
}
