package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Under RFC 8888 feedback, a report of a packet without a transport-wide sequence number (a stream whose m-section
/// did not negotiate the extension, or a retransmission on the media SSRC) settles the transport-sequenced packets of
/// every SSRC sent before it, so the lost tail of a stream that sends nothing more cannot keep the congestion window
/// closed.
class CcfbSettlesTransportSequencedTest {
    private static final long MS = 1_000_000L;

    @Test
    void reportOfALaterPacketSettlesEveryEarlierOne() {
        var clock = new FakeClock(1_000 * MS);
        var controller = new GoogleCongestionController(CongestionConfig.defaults().withClock(clock), false);
        // The video tail, with transport-wide sequence numbers, is lost and the video stream sends nothing more
        for (var index = 0; index < 10; index++) {
            controller.onPacketSent(new SentPacket(index, 1_000, clock.nanos(), Priority.VIDEO, false, 1, index));
        }
        clock.advanceMillis(5);
        // An audio packet without a transport-wide sequence number, sent after them, is reported received
        controller.onPacketSent(new SentPacket(-1, 100, clock.nanos(), Priority.AUDIO, false, 2, 500));
        clock.advanceMillis(50);
        var report = new CongestionControlFeedback.StreamReport(2, 500,
                List.of(new CongestionControlFeedback.Metric(true, 0, 10)));
        controller.onCongestionControlFeedback(new CongestionControlFeedback(9, List.of(report), 65_536L * 2),
                clock.nanos());
        assertEquals(0, controller.bytesInFlight(), "the video packets sent before the reported audio packet still"
                + " count in flight");
        controller.close();
    }
}
