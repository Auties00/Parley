package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.payload.PacketizedPayload;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority.VIDEO;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.payload;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.video;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.videoReceiver;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the published counters of a receive stream across an outage long enough to restart its RFC 3550 sequence
/// state: they are totals for the SSRC, so they never go backwards.
@DisplayName("receive stream outage")
class ReceiveStreamOutageTest {
    /// Sends `count` single-packet frames from `stream`, starting at frame `first`, and delivers each.
    private static void send(RtpSessionTest.Pair pair, RtpSendStream stream, int first, int count)
            throws Exception {
        for (var frame = first; frame < first + count; frame++) {
            stream.send(List.of(PacketizedPayload.of(payload(frame), true)), frame * 3000L, VIDEO,
                    RtpSendStream.FrameInfo.ofKeyFrame(640, 360), 96);
            pair.net.deliver();
        }
    }

    @Test
    @DisplayName("packetsReceived and packetsLost keep their totals after a gap of 3000 or more sequence numbers")
    void countersAcrossSequenceRestart() throws Exception {
        var pair = new RtpSessionTest.Pair();
        var stream = pair.receive(videoReceiver().build());
        var sender = pair.left.createSendStream(video().build());
        var dropped = new int[1];
        pair.net.left.dropRtp = packet -> dropped[0]-- > 0;
        send(pair, sender, 0, 10);
        dropped[0] = 2;
        send(pair, sender, 10, 12);
        var before = stream.statistics();
        assertEquals(20, before.packetsReceived());
        assertEquals(2, before.packetsLost());
        // One more than RFC 3550 A.1 MAX_DROPOUT, so the next packet is a jump the stream takes for a restart.
        dropped[0] = ReceptionStatistics.MAX_DROPOUT + 1;
        send(pair, sender, 22, ReceptionStatistics.MAX_DROPOUT + 1);
        send(pair, sender, 22 + ReceptionStatistics.MAX_DROPOUT + 1, 10);
        var after = stream.statistics();
        // The first packet of the jump only arms the restart and is not counted, as in RFC 3550 A.1.
        assertEquals(29, after.packetsReceived(), "the packets received before the gap stay counted");
        assertEquals(2, after.packetsLost(), "the loss counted before the gap stays counted");
        assertTrue(after.bytesReceived() > before.bytesReceived());
    }
}
