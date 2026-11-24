package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4585 section 3.5.3 step 2b: when `trr-int` suppresses a regular report while feedback messages are stored and
/// awaiting transmission, an RTCP packet MUST still be scheduled at `tn` carrying the stored feedback. A feedback
/// message that could not leave early (the early slot of the interval was already spent) must therefore go out at the
/// next scheduled report time, not wait until `trr-int` lets a full regular report through.
@DisplayName("trr-int and stored feedback")
class TrrIntervalStoredFeedbackTest {
    private static final long MEDIA_SSRC = 1111;

    @Test
    @DisplayName("sends stored feedback at the next report time even when trr-int suppresses the regular report")
    void storedFeedbackLeavesAtNextReportTime() throws Exception {
        var net = new TestNetwork();
        // AVPF, compound feedback only (no reduced size), 1 s minimum interval, trr-int of 5 s
        var rtcp = new RtcpConfig(true, false, false, Duration.ofSeconds(1), Duration.ofSeconds(5), 2_000_000);
        var session = net.session(net.right, 20).rtcp(rtcp).build();
        var stream = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(MEDIA_SSRC)
                .feedback(Set.of(FeedbackMechanism.PLI)).build());

        // Run the timer until the first regular report leaves
        var firstReportAt = -1L;
        for (var step = 0; step < 100 && firstReportAt < 0; step++) {
            net.clock.advanceMillis(10);
            session.tick();
            if (!net.right.sentRtcpOf(ReceiverReport.class).isEmpty()) {
                firstReportAt = net.clock.nanos();
            }
        }
        assertTrue(firstReportAt > 0, "no first regular report");

        // The first request spends the early slot of this interval
        net.clock.advanceMillis(20);
        stream.requestKeyFrameNow(KeyFrameMethod.PLI);
        assertEquals(1, plis(net), "the first request leaves at once as an early packet");

        // The second one cannot leave early, so it is stored for the next report
        net.clock.advanceMillis(20);
        stream.requestKeyFrameNow(KeyFrameMethod.PLI);
        assertEquals(1, plis(net), "the second request waits for the next report");

        // tn comes at most 1.5 * T_rr / (e - 1.5) after the previous report: about 1.8 s for the 1 s minimum.
        // Run the timer past the point where trr-int would let a regular report through again (5 s after the first)
        var storedSentAfter = -1L;
        var reportTimes = new ArrayList<Long>();
        var compounds = net.right.sentRtcp.size();
        while (net.clock.nanos() - firstReportAt < 8_000_000_000L) {
            net.clock.advanceMillis(10);
            session.tick();
            for (var index = compounds; index < net.right.sentRtcp.size(); index++) {
                reportTimes.add((net.clock.nanos() - firstReportAt) / 1_000_000);
            }
            compounds = net.right.sentRtcp.size();
            if (storedSentAfter < 0 && plis(net) == 2) {
                storedSentAfter = (net.clock.nanos() - firstReportAt) / 1_000_000;
            }
        }
        assertTrue(storedSentAfter >= 0 && storedSentAfter < 4_000, "the stored PLI left " + storedSentAfter
                + " ms after the last regular report, held until trr-int let a regular report through, although the "
                + "report timer expired (and was suppressed) before; RTCP compounds sent at ms after the first report: "
                + reportTimes + "; RTCP sent: " + describe(net.right.sentRtcp));
    }

    private static long plis(TestNetwork net) {
        return net.right.sentRtcpOf(PictureLossIndication.class).size();
    }

    private static String describe(List<List<RtcpPacket>> sent) {
        var out = new StringBuilder();
        for (var compound : sent) {
            out.append(compound.stream().map(packet -> packet.getClass().getSimpleName()).toList());
        }
        return out.toString();
    }
}
