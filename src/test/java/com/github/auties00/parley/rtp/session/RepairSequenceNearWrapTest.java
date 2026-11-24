package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.parley.transport.SrtpTransport;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SplittableRandom;
import java.util.random.RandomGenerator;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.RTX_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 3711 section 3.3.1: a receiver sets the rollover counter of a new SRTP stream to zero and its highest sequence
/// number to that of the first packet it observes, so a stream whose first packets are lost just before the wrap
/// fails authentication for good. The suite pins the media stream's first sequence number to values from which the
/// RTX (`7s + 1`) and FlexFEC (`13s + 3`) streams' first ones, derived modulo 2^16, would start just before the wrap,
/// and checks that their packets still authenticate after the first ones are lost.
@DisplayName("repair streams of a media stream from which derived repair sequence numbers would start just before the wrap")
class RepairSequenceNearWrapTest {
    /// A media sequence number from which a derived RTX stream would start at 65535: `7 * 9362 + 1 = 65535`.
    private static final int MEDIA_FIRST = 9362;

    /// A media sequence number from which a derived FlexFEC stream would start at 65534: `13 * 30247 + 3 = 65534`
    /// modulo 2^16.
    private static final int MEDIA_FIRST_FOR_FEC = 30247;

    /// The FlexFEC SSRC.
    private static final long FEC_SSRC = 3333;

    /// {@return a generator that answers the session's draw of a first sequence number below 2^15 with `first`}
    private static RandomGenerator firstSequence(int first, long seed) {
        // seed: the caller's, which only fills the draws other than the forced first sequence number
        var base = new SplittableRandom(seed);
        return new RandomGenerator() {
            @Override
            public long nextLong() {
                return base.nextLong();
            }

            @Override
            public int nextInt(int bound) {
                return bound == 1 << 15 ? first : base.nextInt(bound);
            }
        };
    }

    /// A datagram path that records what is sent and hands datagrams to its receiver on demand.
    private static final class Path implements DatagramTransport {
        final List<byte[]> sent = new ArrayList<>();
        PacketReceiver receiver = (packet, arrival) -> {
        };

        @Override
        public void send(ByteBuffer datagram) {
            var bytes = new byte[datagram.remaining()];
            datagram.duplicate().get(bytes);
            sent.add(bytes);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            this.receiver = receiver;
        }

        @Override
        public int maxDatagramSize() {
            return 1200;
        }

        @Override
        public void close() {
        }
    }

    @Test
    @DisplayName("the receiver authenticates the RTX packets after a lost first one")
    void rtxAfterLostFirst() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).random(firstSequence(MEDIA_FIRST, 10)).extensions(EXTENSIONS).build();
        var stream = session.createSendStream(video().rtx(RTX_SSRC, 97).feedback(Set.of(FeedbackMechanism.NACK))
                .build());
        for (var frame = 0; frame < 5; frame++) {
            send(stream, List.of(payload(frame)), 3000L * frame, true, Map.of(), VIDEO);
        }
        var media = new ArrayList<Integer>();
        for (var packet : net.left.sentRtp) {
            media.add(packet.sequence());
        }
        // the peer asks for every packet: five retransmissions go out on the RTX SSRC
        RtpSessionMembershipTest.injectRtcp(net, new Nack(20, VIDEO_SSRC, media));
        var rtx = new ArrayList<byte[]>();
        var rtxSequences = new ArrayList<Integer>();
        for (var packet : net.left.sentRtp) {
            if (packet.ssrc() == RTX_SSRC) {
                var bytes = new byte[packet.length()];
                packet.buffer().duplicate().get(bytes);
                rtx.add(bytes);
                rtxSequences.add(packet.sequence());
            }
        }
        assertEquals(5, rtx.size(), "retransmissions sent");
        assertTrue(rtxSequences.getFirst() < 1 << 15, "RTX first sequence number " + rtxSequences.getFirst());

        // the RTX packets cross an SRTP transport pair; the first one is lost on the way
        var received = cross(rtx, 1);
        assertEquals(rtxSequences.subList(1, rtxSequences.size()), received.sequences, "RTX packets (sequence numbers "
                + rtxSequences + ") delivered after the first was lost; " + received.statistics);
    }

    @Test
    @DisplayName("the receiver authenticates the FlexFEC packets after two lost first ones")
    void fecAfterLostFirstTwo() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).random(firstSequence(MEDIA_FIRST_FOR_FEC, 10)).extensions(EXTENSIONS)
                .build();
        var stream = session.createSendStream(video().fec(new FecConfig.Flexfec(98, FEC_SSRC, false, 100)).build());
        for (var frame = 0; frame < 6; frame++) {
            send(stream, List.of(payload(frame), payload(frame + 100)), 3000L * frame, true, Map.of(), VIDEO);
        }
        var fec = new ArrayList<byte[]>();
        var fecSequences = new ArrayList<Integer>();
        for (var packet : net.left.sentRtp) {
            if (packet.ssrc() == FEC_SSRC) {
                var bytes = new byte[packet.length()];
                packet.buffer().duplicate().get(bytes);
                fec.add(bytes);
                fecSequences.add(packet.sequence());
            }
        }
        assertTrue(fec.size() >= 4, "FlexFEC packets sent: " + fecSequences);
        assertTrue(fecSequences.getFirst() < 1 << 15, "FlexFEC first sequence number " + fecSequences.getFirst());
        var received = cross(fec, 2);
        assertEquals(fecSequences.subList(2, fecSequences.size()), received.sequences, "FlexFEC packets (sequence "
                + "numbers " + fecSequences + ") delivered after the first two were lost; " + received.statistics);
    }

    /// What a receiving SRTP transport delivered.
    private record Delivery(List<Integer> sequences, Object statistics) {
    }

    /// Protects `packets` with one SRTP transport and hands all but the first `lost` to the peer's, as the network
    /// would after losing them.
    private static Delivery cross(List<byte[]> packets, int lost) throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var senderKey = SdesCrypto.generate(1, suite);
        var receiverKey = SdesCrypto.generate(1, suite);
        var senderPath = new Path();
        var receiverPath = new Path();
        var sender = SrtpTransport.sdes(senderPath, senderKey, receiverKey);
        var receiver = SrtpTransport.sdes(receiverPath, receiverKey, senderKey);
        var received = new ArrayList<Integer>();
        receiver.setRtpReceiver((packet, arrival) -> received.add(packet.getShort(packet.position() + 2) & 0xFFFF));
        try (sender; receiver) {
            for (var packet : packets) {
                sender.sendRtp(ByteBuffer.allocate(packet.length + 64).put(packet).flip());
            }
            for (var index = lost; index < senderPath.sent.size(); index++) {
                receiverPath.receiver.receive(ByteBuffer.wrap(senderPath.sent.get(index)), 0);
            }
            return new Delivery(received, receiver.statistics());
        }
    }
}
