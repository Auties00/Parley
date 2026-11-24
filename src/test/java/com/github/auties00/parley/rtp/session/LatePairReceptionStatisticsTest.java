package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Two consecutive packets that arrive more than `MAX_MISORDER` (100) sequence numbers late, as after an ICE path
/// switch whose old path was slower, are kept in the stream's numbering (they are late packets, not a source that
/// restarted lower). The RFC 3550 reception statistics, which the receiver reports carry to the sender and the
/// inbound counters expose, must then not count every packet received after the late pair as lost: nothing was
/// lost.
@DisplayName("reception statistics after two late packets")
class LatePairReceptionStatisticsTest {
    private static final long MEDIA_SSRC = 500;

    private static ByteBuffer rtp(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence & 0xFFFF)
                .timestamp(3000L * sequence).ssrc(MEDIA_SSRC).payload(ByteBuffer.wrap(new byte[]{1, 2})).finish();
    }

    @Test
    @DisplayName("a late pair is not reported as the loss of every packet after it")
    void noPhantomLoss() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var stream = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(MEDIA_SSRC)
                .feedback(Set.of(FeedbackMechanism.NACK)).build());
        // 1000 to 1300, but 1100 and 1101 take a slower path and arrive after 1300
        for (var sequence = 1000; sequence <= 1300; sequence++) {
            if (sequence != 1100 && sequence != 1101) {
                net.right.rtpReceiver.receive(rtp(sequence), net.clock.nanos());
            }
            net.clock.advanceMillis(2);
            session.tick();
        }
        net.right.rtpReceiver.receive(rtp(1100), net.clock.nanos());
        net.right.rtpReceiver.receive(rtp(1101), net.clock.nanos());
        net.right.sentRtcp.clear();
        for (var sequence = 1301; sequence <= 1400; sequence++) {
            net.right.rtpReceiver.receive(rtp(sequence), net.clock.nanos());
            net.clock.advanceMillis(20);
            session.tick();
        }
        var blocks = new ArrayList<ReceptionReport>();
        for (var report : net.right.sentRtcpOf(ReceiverReport.class)) {
            for (var block : report.reports()) {
                if (block.ssrc() == MEDIA_SSRC) {
                    blocks.add(block);
                }
            }
        }
        assertFalse(blocks.isEmpty(), "no receiver report was sent");
        var worst = blocks.stream().mapToInt(ReceptionReport::cumulativeLost).max().getAsInt();
        var worstFraction = blocks.stream().mapToInt(ReceptionReport::fractionLost).max().getAsInt();
        assertTrue(worst == 0 && worstFraction == 0, "every packet was received, yet the receiver reports told the"
                + " sender of " + worst + " lost packets and a fraction lost of " + worstFraction + "/256: " + blocks);
        assertTrue(stream.statistics().packetsLost() == 0,
                "inbound packetsLost " + stream.statistics().packetsLost() + " while every packet arrived");
    }
}
