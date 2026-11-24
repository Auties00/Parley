package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The retransmission bound [RtpSendStream]'s class documentation states: the packets resent over a window as long
/// as the history plus a ninth of it (about 1.11 s under the default one-second history) never add up to more bytes
/// than the media sent over it, so a key frame sent just over a second ago still pays for resends of a packet the
/// history keeps, and stops paying once it leaves that window. A resend is measured as the packet it copies: its
/// RTX packet minus the two-byte original sequence number.
@DisplayName("retransmitted bytes")
class RetransmissionOverLastSecondTest {
    private static final long MEDIA_SSRC = 1111;
    private static final long RTX_SSRC = 2222;
    private static final long WINDOW_NANOS = 1_000_000_000L * 10 / 9;
    private static final int OSN_LENGTH = 2;

    private record Sent(long nanos, RtpPacket packet) {
    }

    @Test
    @DisplayName("are paid for by a key frame sent just over a second ago, and never exceed the media of the window")
    void paidWithinWindow() throws IOException {
        var sent = new ArrayList<Sent>();
        var end = run(503, sent);
        var resent = bytes(sent, end, RTX_SSRC);
        assertTrue(resent > 0, "the key frame still in the window paid for no resend");
        var media = bytes(sent, end, MEDIA_SSRC);
        assertTrue(resent <= media, "over the window the stream resent " + resent + " bytes for " + media
                + " bytes of media");
    }

    @Test
    @DisplayName("are served only as far as the media still in the window pays, once the key frame left it")
    void declinedOutsideWindow() throws IOException {
        var sent = new ArrayList<Sent>();
        var end = run(750, sent);
        var resent = bytes(sent, end, RTX_SSRC);
        var media = bytes(sent, end, MEDIA_SSRC);
        assertTrue(resent <= media, "over the window the stream resent " + resent + " bytes for " + media
                + " bytes of media");
        assertEquals(1, sent.stream().filter(entry -> entry.packet().ssrc() == RTX_SSRC).count());
    }

    /// Sends a 20 KB key frame, a 100-byte frame half a second later, and after `delayMillis` more NACKs the small
    /// frame's packet ten times, 10 ms apart; collects every sent packet with its send time and returns the end time.
    private static long run(int delayMillis, List<Sent> sent) throws IOException {
        var net = new TestNetwork();
        var session = net.session(net.left, 10).build();
        var stream = session.createSendStream(SendStreamConfig.builder("v", MEDIA_SSRC, 96, 90_000)
                .rtx(RTX_SSRC, 97).feedback(Set.of(FeedbackMechanism.NACK)).build());
        // 112 ms puts the key frame at the start of one of the budget's buckets
        net.clock.advanceMillis(112);
        var key = new ArrayList<PacketizedPayload>();
        for (var index = 0; index < 20; index++) {
            key.add(PacketizedPayload.of(ByteBuffer.wrap(new byte[1000]), index == 19));
        }
        stream.send(key, 0, OutgoingPacketScheduler.Priority.VIDEO);
        net.left.sentRtp.forEach(packet -> sent.add(new Sent(net.clock.nanos(), packet)));
        net.clock.advanceMillis(500);
        var before = net.left.sentRtp.size();
        stream.send(List.of(PacketizedPayload.of(ByteBuffer.wrap(new byte[100]), true)), 45_000,
                OutgoingPacketScheduler.Priority.VIDEO);
        var small = net.left.sentRtp.get(before);
        for (var index = before; index < net.left.sentRtp.size(); index++) {
            sent.add(new Sent(net.clock.nanos(), net.left.sentRtp.get(index)));
        }
        net.clock.advanceMillis(delayMillis);
        for (var round = 0; round < 10; round++) {
            var count = net.left.sentRtp.size();
            net.left.rtcpReceiver.receive(RtcpPacket.encodeCompound(List.of(new ReceiverReport(20, List.of()),
                    new Nack(20, MEDIA_SSRC, List.of(small.sequence()))), 0), net.clock.nanos());
            for (var index = count; index < net.left.sentRtp.size(); index++) {
                sent.add(new Sent(net.clock.nanos(), net.left.sentRtp.get(index)));
            }
            net.clock.advanceMillis(10);
        }
        return net.clock.nanos();
    }

    /// {@return the bytes of the packets sent on `ssrc` within the window ending at `end`, each RTX packet counted as
    /// the packet it copies}
    private static long bytes(List<Sent> sent, long end, long ssrc) {
        var total = 0L;
        for (var entry : sent) {
            if (end - entry.nanos() <= WINDOW_NANOS && entry.packet().ssrc() == ssrc) {
                total += entry.packet().length() - (ssrc == RTX_SSRC ? OSN_LENGTH : 0);
            }
        }
        return total;
    }
}
