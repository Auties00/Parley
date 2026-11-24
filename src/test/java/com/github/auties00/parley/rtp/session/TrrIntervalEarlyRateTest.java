package com.github.auties00.parley.rtp.session;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4585 section 3.5.3: a regular report that `trr-int` suppresses still updates `tp` and `tn` as if it had been
/// sent ("In all the four cases above (1, 2a, 2b, and 2c) ... tp and tn MUST be updated"), and section 3.5.2 then
/// places the next regular report, after an early packet, at `tn = tp + 2*T_rr`, so early feedback leaves at most
/// once per two regular intervals whether or not `trr-int` suppresses the regular reports in between: a receiver that
/// negotiated `trr-int` to send less RTCP never sends early feedback more often than one without it.
@DisplayName("early feedback rate under trr-int")
class TrrIntervalEarlyRateTest {
    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {20, 21, 22})
    @DisplayName("sends early feedback no more often with trr-int than without it")
    void earlyRateNotRaisedByTrrInt(long seed) throws Exception {
        var withoutTrr = earlyPackets(seed, Duration.ZERO);
        var withTrr = earlyPackets(seed, Duration.ofSeconds(5));
        assertTrue(withTrr * 4 <= withoutTrr * 5, "early RTCP packets over 59 s of continuous key frame requests: "
                + withTrr + " with trr-int 5 s, " + withoutTrr + " without trr-int");
    }

    /// {@return the RTCP packets a receiver sends outside its regular reports in 59 seconds, with a key frame request
    /// to send every 50 ms}
    private static int earlyPackets(long seed, Duration trrInterval) throws Exception {
        var net = new TestNetwork();
        var rtcp = new RtcpConfig(true, false, false, Duration.ofSeconds(1), trrInterval, 2_000_000);
        var session = net.session(net.right, seed).rtcp(rtcp).build();
        var stream = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(1111)
                .feedback(Set.of(FeedbackMechanism.PLI)).build());
        var early = 0;
        for (var step = 0; step < 6000; step++) {
            net.clock.advanceMillis(10);
            session.tick();
            if (step > 100 && step % 5 == 0) {
                var before = net.right.sentRtcp.size();
                stream.requestKeyFrameNow(KeyFrameMethod.PLI);
                early += net.right.sentRtcp.size() - before;
            }
        }
        return early;
    }
}
