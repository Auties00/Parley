package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.rtcp.CustomRtcp;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpCodecRegistry;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.RtcpPacketDecoder;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.rtcp.UnknownRtcp;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.injectRtcp;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.send;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers custom RTCP end to end through [RtpSession]: the session decodes vendor packets with the
/// [RtcpCodecRegistry] its builder was given, acts on the ones that carry a NACK or a PLI as on the built-in packets,
/// and hands every packet it does not interpret to its RTCP listener and to the observer's
/// [TransportFeedbackObserver#onRtcp(RtcpPacket, long)], over [TestNetwork].
@DisplayName("RTP session with custom RTCP")
class CustomRtcpSessionTest {
    private static final int KEY_REQUEST = RtcpCodecRegistry.identifier("KEYQ");
    private static final int NOTE = RtcpCodecRegistry.identifier("NOTE");
    /// A transport-layer feedback format Parley does not model.
    private static final int VENDOR_NACK_FORMAT = 9;
    private static final long PEER_SSRC = 20;

    /// Application-layer feedback asking for a key frame, with a request number of its own.
    record KeyRequest(long senderSsrc, long mediaSsrc, int request) implements CustomRtcp {
        static final RtcpPacketDecoder<KeyRequest> DECODER = (packet, offset, length) -> new KeyRequest(
                packet.getInt(offset + 4) & 0xFFFFFFFFL, packet.getInt(offset + 8) & 0xFFFFFFFFL,
                packet.getInt(offset + 16));

        @Override
        public PictureLossIndication asPictureLossIndication() {
            return new PictureLossIndication(senderSsrc, mediaSsrc);
        }

        @Override
        public int encodedLength() {
            return 20;
        }

        @Override
        public int writeTo(ByteBuffer destination) {
            destination.putInt(0x8F << 24 | PAYLOAD_FEEDBACK << 16 | 4).putInt((int) senderSsrc)
                    .putInt((int) mediaSsrc).putInt(KEY_REQUEST).putInt(request);
            return 20;
        }
    }

    /// A vendor NACK naming one sequence number per word.
    record VendorNack(long senderSsrc, long mediaSsrc, int sequence) implements CustomRtcp {
        static final RtcpPacketDecoder<VendorNack> DECODER = (packet, offset, length) -> new VendorNack(
                packet.getInt(offset + 4) & 0xFFFFFFFFL, packet.getInt(offset + 8) & 0xFFFFFFFFL,
                packet.getShort(offset + 12) & 0xFFFF);

        @Override
        public Nack asNack() {
            return new Nack(senderSsrc, mediaSsrc, List.of(sequence));
        }

        @Override
        public int encodedLength() {
            return 16;
        }

        @Override
        public int writeTo(ByteBuffer destination) {
            destination.putInt((0x80 | VENDOR_NACK_FORMAT) << 24 | TRANSPORT_FEEDBACK << 16 | 3)
                    .putInt((int) senderSsrc).putInt((int) mediaSsrc).putShort((short) sequence).putShort((short) 0);
            return 16;
        }
    }

    /// Application-layer feedback the session does not act on.
    record Note(long senderSsrc, int value) implements CustomRtcp {
        static final RtcpPacketDecoder<Note> DECODER = (packet, offset, length) -> new Note(
                packet.getInt(offset + 4) & 0xFFFFFFFFL, packet.getInt(offset + 16));

        @Override
        public int encodedLength() {
            return 20;
        }

        @Override
        public int writeTo(ByteBuffer destination) {
            destination.putInt(0x8F << 24 | PAYLOAD_FEEDBACK << 16 | 4).putInt((int) senderSsrc).putInt(0)
                    .putInt(NOTE).putInt(value);
            return 20;
        }
    }

    /// Records the packets [TransportFeedbackObserver#onRtcp(RtcpPacket, long)] receives.
    static final class Observer implements TransportFeedbackObserver {
        final List<RtcpPacket> packets = new ArrayList<>();

        @Override
        public void onPacketSent(SentPacket packet) {
        }

        @Override
        public void onTransportFeedback(TransportFeedback feedback, long arrivalNanos) {
        }

        @Override
        public void onRemb(Remb remb, long arrivalNanos) {
        }

        @Override
        public void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos) {
        }

        @Override
        public void onRtcp(RtcpPacket packet, long arrivalNanos) {
            packets.add(packet);
        }
    }

    private static RtcpCodecRegistry registry() {
        return RtcpCodecRegistry.builder()
                .decoder(RtcpPacket.PAYLOAD_FEEDBACK, 15, KEY_REQUEST, KeyRequest.DECODER)
                .decoder(RtcpPacket.PAYLOAD_FEEDBACK, 15, NOTE, Note.DECODER)
                .decoder(RtcpPacket.TRANSPORT_FEEDBACK, VENDOR_NACK_FORMAT, VendorNack.DECODER)
                .build();
    }

    private static RtcpPacket[] fromPeer(RtcpPacket feedback) {
        return new RtcpPacket[]{new ReceiverReport(PEER_SSRC, List.of()),
                SourceDescription.ofCname(PEER_SSRC, "peer"), feedback};
    }

    @Test
    @DisplayName("asks the send stream for a key frame when a vendor packet carries a PLI")
    void keyFrameRequest() {
        var net = new TestNetwork();
        var listened = new ArrayList<RtcpPacket>();
        var observer = new Observer();
        var session = net.session(net.left, 10).rtcpCodecs(registry()).rtcpListener(listened::add)
                .feedbackObserver(observer).build();
        var requests = new ArrayList<KeyFrameRequest>();
        var stream = session.createSendStream(video().keyFrameRequestListener(requests::add).build());
        var request = new KeyRequest(PEER_SSRC, VIDEO_SSRC, 3);
        injectRtcp(net, fromPeer(request));
        assertEquals(1, requests.size());
        assertEquals(KeyFrameMethod.PLI, requests.getFirst().method());
        assertEquals(PEER_SSRC, requests.getFirst().requesterSsrc());
        assertEquals(1, stream.statistics().pliCount());
        assertTrue(listened.isEmpty(), "a packet the session acted on is consumed: " + listened);
        assertEquals(List.of(request), observer.packets);
        session.close();
    }

    @Test
    @DisplayName("retransmits the packet a vendor NACK names")
    void retransmission() throws Exception {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).extensions(EXTENSIONS).rtcpCodecs(registry()).build();
        var stream = session.createSendStream(video().feedback(Set.of(FeedbackMechanism.NACK)).build());
        for (var frame = 0; frame < 3; frame++) {
            send(stream, List.of(ByteBuffer.allocate(100)), 3000L * frame, true, Map.of(), VIDEO);
        }
        var lost = net.left.sentRtp.get(1).sequence();
        net.left.sentRtp.clear();
        injectRtcp(net, fromPeer(new VendorNack(PEER_SSRC, VIDEO_SSRC, lost)));
        assertEquals(List.of(lost), net.left.sentRtp.stream().map(RtpPacket::sequence).toList());
        assertEquals(1, stream.statistics().nackCount());
        session.close();
    }

    @Test
    @DisplayName("hands a vendor packet it does not act on to the RTCP listener and the observer")
    void forwarded() {
        var net = new TestNetwork();
        var listened = new ArrayList<RtcpPacket>();
        var observer = new Observer();
        var session = net.session(net.left, 10).rtcpCodecs(registry()).rtcpListener(listened::add)
                .feedbackObserver(observer).build();
        injectRtcp(net, fromPeer(new Note(PEER_SSRC, 42)));
        assertEquals(List.of(new Note(PEER_SSRC, 42)), listened);
        assertEquals(List.of(new Note(PEER_SSRC, 42)), observer.packets);
        session.close();
    }

    @Test
    @DisplayName("keeps a packet without a decoder as UnknownRtcp for the listener and the observer")
    void unknown() {
        var net = new TestNetwork();
        var listened = new ArrayList<RtcpPacket>();
        var observer = new Observer();
        var session = net.session(net.left, 10).rtcpListener(listened::add).feedbackObserver(observer).build();
        injectRtcp(net, fromPeer(new Note(PEER_SSRC, 42)));
        var packet = assertInstanceOf(UnknownRtcp.class, listened.getFirst());
        assertEquals(RtcpPacket.PAYLOAD_FEEDBACK, packet.packetType());
        assertEquals(15, packet.count());
        assertEquals(List.of(packet), observer.packets);
        session.close();
    }

    @Test
    @DisplayName("drops and counts a compound packet whose vendor packet the decoder fails on")
    void malformed() {
        var net = new TestNetwork();
        var listened = new ArrayList<RtcpPacket>();
        var registry = RtcpCodecRegistry.builder()
                .decoder(RtcpPacket.PAYLOAD_FEEDBACK, 15, NOTE, (packet, offset, length) -> {
                    throw new IllegalStateException("cannot read");
                })
                .build();
        var session = net.session(net.left, 10).rtcpCodecs(registry).rtcpListener(listened::add).build();
        injectRtcp(net, fromPeer(new Note(PEER_SSRC, 42)));
        assertTrue(listened.isEmpty());
        assertEquals(1, session.malformedRtcpCount());
        session.close();
    }

    @Test
    @DisplayName("sends a custom packet through sendRtcp, which the peer session decodes and acts on")
    void betweenSessions() throws Exception {
        var net = new TestNetwork();
        var requests = new ArrayList<KeyFrameRequest>();
        var sender = net.session(net.left, 10).extensions(EXTENSIONS).rtcpCodecs(registry()).build();
        sender.createSendStream(video().keyFrameRequestListener(requests::add).build());
        var receiver = net.session(net.right, PEER_SSRC).extensions(EXTENSIONS).build();
        receiver.sendRtcp(new KeyRequest(PEER_SSRC, VIDEO_SSRC, 1));
        net.deliver();
        assertEquals(1, requests.size());
        // On the wire, read without the registry, the packet is the bytes the record wrote
        var wire = assertInstanceOf(UnknownRtcp.class, net.right.sentRtcp.getLast().getLast());
        assertEquals(1, wire.body().getInt(12));
        sender.close();
        receiver.close();
    }
}
