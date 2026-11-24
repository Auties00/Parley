package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.Nack;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Two consecutive packets that arrive more than RFC 3550's `MAX_MISORDER` (100) sequence numbers late, as after an
/// ICE path switch whose old path was slower, make the reception statistics take a restart of the sequence (two
/// sequential packets after a large backward jump, RFC 3550 appendix A.1). The receive stream then also throws away
/// its delivered window and NACK state as for a source that restarted lower: it NACKs every packet it already received
/// after the late pair, and delivers again the retransmissions those NACKs bring.
@DisplayName("two late packets taken for a sequence restart")
class LateReorderedPairRestartTest {
    private static final long MEDIA_SSRC = 500;
    private static final long RTX_SSRC = 501;

    private static ByteBuffer rtp(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(sequence & 0xFFFF)
                .timestamp(3000L * sequence).ssrc(MEDIA_SSRC).payload(ByteBuffer.wrap(new byte[]{1, 2})).finish();
    }

    private static ByteBuffer rtx(int rtxSequence, int original) {
        return RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(97).sequence(rtxSequence & 0xFFFF)
                .timestamp(3000L * original).ssrc(RTX_SSRC)
                .payload(ByteBuffer.wrap(new byte[]{(byte) (original >> 8), (byte) original, 1, 2})).finish();
    }

    private record Receiver(TestNetwork net, RtpSession session, TreeMap<Integer, Integer> delivered) {
    }

    /// Receives 1000 to 1300 in order except 1100 and 1101, which arrive after 1300, then 1301 to 1310.
    private static Receiver receiveWithLatePair() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).build();
        var delivered = new TreeMap<Integer, Integer>();
        session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(MEDIA_SSRC).rtxSsrc(RTX_SSRC)
                        .rtxPayloadType(97, 96).feedback(Set.of(FeedbackMechanism.NACK)).build(),
                packet -> delivered.merge(packet.sequence(), 1, Integer::sum), sequence -> {
                });
        for (var sequence = 1000; sequence <= 1300; sequence++) {
            if (sequence != 1100 && sequence != 1101) {
                net.right.rtpReceiver.receive(rtp(sequence), net.clock.nanos());
            }
            net.clock.advanceMillis(2);
            session.tick();
        }
        net.right.rtpReceiver.receive(rtp(1100), net.clock.nanos());
        net.right.rtpReceiver.receive(rtp(1101), net.clock.nanos());
        for (var sequence = 1301; sequence <= 1310; sequence++) {
            net.right.rtpReceiver.receive(rtp(sequence), net.clock.nanos());
            net.clock.advanceMillis(2);
            session.tick();
        }
        return new Receiver(net, session, delivered);
    }

    @Test
    @DisplayName("NACKs no packet it already received after two packets arrive 200 sequence numbers late")
    void noNackOfReceivedPackets() {
        var receiver = receiveWithLatePair();
        var nacked = new ArrayList<Integer>();
        for (var nack : receiver.net().right.sentRtcpOf(Nack.class)) {
            for (var sequence : nack.sequences()) {
                if (sequence != 1100 && sequence != 1101 && !nacked.contains(sequence)) {
                    nacked.add(sequence);
                }
            }
        }
        assertEquals(List.of(), nacked.size() > 12 ? nacked.subList(0, 12) : nacked,
                nacked.size() + " packets that were received and delivered were NACKed");
    }

    @Test
    @DisplayName("delivers a packet once when a retransmission of it arrives after two late packets")
    void noDuplicateDelivery() {
        var receiver = receiveWithLatePair();
        assertEquals(1, receiver.delivered().get(1200), "1200 delivered before the retransmission");
        receiver.net().right.rtpReceiver.receive(rtx(7, 1200), receiver.net().clock.nanos());
        assertEquals(1, receiver.delivered().get(1200), "times the receiver got sequence 1200");
    }
}
