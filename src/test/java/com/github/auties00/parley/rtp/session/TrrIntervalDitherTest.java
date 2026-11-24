package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 4585 section 3.5.3, `T_rr_interval != 0`, step 2: at each regular transmission time `tn` a dithered
/// `T_rr_current_interval = RND*T_rr_interval` is drawn, `RND` evenly distributed between 0.5 and 1.5, and "if
/// t_rr_last + T_rr_current_interval <= tn, then a Regular RTCP packet MUST be scheduled" (2a), while it "MUST be
/// suppressed" only when that dithered sum is later than `tn` (2c). Regular reports under `trr-int` are therefore
/// spaced between half and one and a half `trr-int` apart, not always at least one whole `trr-int`.
@DisplayName("trr-int dithering of regular reports")
class TrrIntervalDitherTest {
    @ParameterizedTest(name = "seed {0}")
    @ValueSource(longs = {30, 31, 32})
    @DisplayName("spaces regular reports by a dithered trr-int, some closer than trr-int itself")
    void dithered(long seed) {
        var trr = Duration.ofSeconds(3);
        var net = new TestNetwork();
        var rtcp = new RtcpConfig(true, false, false, Duration.ofSeconds(1), trr, 2_000_000);
        var session = net.session(net.right, seed).rtcp(rtcp).build();
        var times = new ArrayList<Long>();
        for (var step = 0; step < 60_000; step++) {
            net.clock.advanceMillis(10);
            var before = net.right.sentRtcp.size();
            session.tick();
            for (var index = before; index < net.right.sentRtcp.size(); index++) {
                var first = net.right.sentRtcp.get(index).getFirst();
                if (first instanceof ReceiverReport || first instanceof SenderReport) {
                    times.add(net.clock.nanos());
                }
            }
        }
        var intervals = new ArrayList<Long>();
        for (var index = 2; index < times.size(); index++) {
            intervals.add(times.get(index) - times.get(index - 1));
        }
        var shorter = intervals.stream().filter(interval -> interval < trr.toNanos()).count();
        var shortest = intervals.stream().mapToLong(Long::longValue).min().orElse(-1);
        assertTrue(shorter * 10 >= intervals.size(), "of " + intervals.size() + " regular report intervals under"
                + " trr-int 3 s, " + shorter + " are shorter than 3 s (the dithered interval goes down to 1.5 s);"
                + " shortest " + Duration.ofNanos(shortest));
    }
}
