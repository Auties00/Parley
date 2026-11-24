package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacketWriter;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 5506 section 4.2.3: all regular RTCP must be full compound RTCP (an SR or RR first and an SDES CNAME), even
/// when reduced-size RTCP is negotiated and the regular report is too large for one datagram.
@DisplayName("regular RTCP split over several datagrams under rtcp-rsize")
class RegularReportSplitCompoundTest {
    @Test
    @DisplayName("every datagram of a split regular report is a full compound packet with an SDES CNAME")
    void everyPieceIsCompound() {
        var net = new TestNetwork();
        var session = net.session(net.right, 20).rtcp(RtcpConfig.webrtc()).build();
        var streams = 60;
        for (var index = 0; index < streams; index++) {
            session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(1000 + index).build());
        }
        for (var round = 0; round < 3; round++) {
            for (var index = 0; index < streams; index++) {
                var packet = RtpPacketWriter.into(ByteBuffer.allocate(64)).payloadType(96).sequence(round)
                        .timestamp(round * 3000L).ssrc(1000 + index).payload(ByteBuffer.wrap(new byte[]{1})).finish();
                net.right.rtpReceiver.receive(packet, net.clock.nanos());
            }
            net.clock.advanceMillis(10);
        }
        for (var step = 0; step < 300 && net.right.sentRtcp.isEmpty(); step++) {
            net.clock.advanceMillis(10);
            session.tick();
        }
        assertTrue(net.right.sentRtcp.size() > 1, "the regular report is split: " + net.right.sentRtcp.size());
        for (var datagram : net.right.sentRtcp) {
            var first = datagram.getFirst();
            var cname = datagram.stream().anyMatch(packet -> packet instanceof SourceDescription description
                    && description.chunks().stream().anyMatch(chunk -> chunk.find(SourceDescription.Item.CNAME)
                    .isPresent()));
            assertTrue((first instanceof ReceiverReport || first instanceof SenderReport) && cname,
                    "a piece of the regular report is not a full compound packet: " + datagram.stream()
                            .map(packet -> packet.getClass().getSimpleName()).toList());
        }
    }
}
