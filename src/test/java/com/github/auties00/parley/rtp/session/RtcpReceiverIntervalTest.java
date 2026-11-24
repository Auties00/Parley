package com.github.auties00.parley.rtp.session;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// RFC 3550 6.3.1 (and the `rtcp_interval` of appendix A.7): when the senders are at most a quarter of the
/// members, a receiver's share is three quarters of the RTCP bandwidth, split among the receivers. Zero senders is
/// at most a quarter of any membership, so a session where nobody sends must use `C = avg_rtcp_size / (0.75 *
/// rtcp_bw)`; the scheduler uses the whole RTCP bandwidth instead and reports a third more often than the RFC lets.
@DisplayName("RTCP interval of a receiver when nobody sends")
class RtcpReceiverIntervalTest {
    @Test
    @DisplayName("gives receivers three quarters of the RTCP bandwidth when no member sends")
    void receiversShareWithNoSender() {
        // 100 members, 400 bytes/s of RTCP bandwidth, an average packet of 128 bytes, a 5 s minimum
        var interval = RtcpScheduler.deterministicInterval(100, 0, 400, false, 128, 5);
        assertEquals(100 * 128 / (0.75 * 400), interval, 1e-9);
    }
}
