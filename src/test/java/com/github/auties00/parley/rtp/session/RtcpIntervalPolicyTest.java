package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.ReceiverReport;
import com.github.auties00.parley.rtp.rtcp.PictureLossIndication;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.SourceDescription;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.SplittableRandom;

import static com.github.auties00.parley.rtp.session.RtpSessionMembershipTest.injectRtcp;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers [RtcpIntervalPolicy] end to end through [RtpSession] over [TestNetwork]: a fixed period that neither
/// membership changes nor early feedback move, a policy of the application's own and what it is told, and the RFC
/// 3550 default.
@DisplayName("RTCP interval policy")
class RtcpIntervalPolicyTest {
    /// Ticks the session every 10 ms for `millis` and returns when each regular report left, in milliseconds since
    /// the first tick started.
    private static List<Long> reportTimes(TestNetwork net, RtpSession session, long millis, Runnable atEachTick) {
        var start = net.clock.nanos();
        var times = new ArrayList<Long>();
        for (var elapsed = 0; elapsed < millis; elapsed += 10) {
            net.clock.advanceMillis(10);
            atEachTick.run();
            var before = net.left.sentRtcp.size();
            session.tick();
            for (var index = before; index < net.left.sentRtcp.size(); index++) {
                // An early compound packet carries the feedback it was sent for
                var compound = net.left.sentRtcp.get(index);
                if ((compound.getFirst() instanceof SenderReport || compound.getFirst() instanceof ReceiverReport)
                        && compound.stream().noneMatch(PictureLossIndication.class::isInstance)) {
                    times.add((net.clock.nanos() - start) / 1_000_000);
                }
            }
        }
        return times;
    }

    @Test
    @DisplayName("fixed: reports exactly every period, whatever early feedback and members leaving do")
    void fixed() {
        var net = new TestNetwork();
        var session = net.session(net.left, 10)
                .rtcp(RtcpConfig.webrtc().withIntervalPolicy(RtcpIntervalPolicy.fixed(Duration.ofMillis(700))))
                .build();
        var receive = session.createReceiveStream(ReceiveStreamConfig.builder(96, 90_000).ssrc(500)
                .feedback(Set.of(FeedbackMechanism.PLI)).build());
        var step = new int[1];
        var times = reportTimes(net, session, 5_000, () -> {
            step[0]++;
            if (step[0] == 30) {
                // Early feedback, which the RFC 3550 policy follows by pushing the next report back
                try {
                    receive.requestKeyFrameNow(KeyFrameMethod.PLI);
                } catch (java.io.IOException exception) {
                    throw new AssertionError(exception);
                }
            }
            if (step[0] == 100) {
                // Members join, then leave: the RFC 3550 policy pulls the next report in
                for (var member = 0; member < 20; member++) {
                    injectRtcp(net, new ReceiverReport(1000 + member, List.of()),
                            SourceDescription.ofCname(1000 + member, "m" + member));
                }
            }
            if (step[0] == 200) {
                for (var member = 0; member < 20; member++) {
                    injectRtcp(net, new ReceiverReport(1000 + member, List.of()),
                            new Bye(List.of(1000L + member), Optional.empty()));
                }
            }
        });
        assertEquals(List.of(700L, 1400L, 2100L, 2800L, 3500L, 4200L, 4900L), times);
        session.close();
    }

    @Test
    @DisplayName("a custom policy sets the period and is told the membership and the configuration")
    void custom() {
        var net = new TestNetwork();
        var contexts = new ArrayList<String>();
        var policy = new RtcpIntervalPolicy() {
            @Override
            public long intervalNanos(RtcpIntervalContext context) {
                contexts.add(context.members() + " " + context.senders() + " " + context.weSent() + " "
                        + context.initial() + " " + context.minimumIntervalNanos() + " "
                        + context.sessionBandwidthBps() + " " + (context.averagePacketSize() > 0));
                return 300_000_000L + context.random().nextInt(1);
            }
        };
        var session = net.session(net.left, 10)
                .rtcp(RtcpConfig.rfc3550(64_000).withIntervalPolicy(policy)).build();
        var times = reportTimes(net, session, 1_000, () -> {
        });
        assertEquals(List.of(300L, 600L, 900L), times);
        assertTrue(policy.reconsiders());
        // The first interval is drawn when the session starts, for the two members RFC 3550 assumes then
        assertEquals("2 0 false true 5000000000 64000 true", contexts.getFirst());
        assertEquals("1 0 false false 5000000000 64000 true", contexts.getLast());
        session.close();
    }

    @Test
    @DisplayName("rfc3550 is the default, and the scheduler's RFC interval is unchanged by the policy indirection")
    void rfc3550() {
        assertEquals(RtcpIntervalPolicy.rfc3550(), RtcpConfig.webrtc().intervalPolicy());
        assertTrue(RtcpIntervalPolicy.rfc3550().reconsiders());
        var config = RtcpConfig.webrtc();
        // seed: the expected interval replays the scheduler's draw, so both take the same fixed sequence
        var scheduler = new RtcpScheduler(config, new SplittableRandom(3), 0, 100);
        var random = new SplittableRandom(3); // seed: the scheduler's sequence, replayed
        // The first interval of RFC 3550 A.7 for the initial two members, none sending, with the halved minimum
        var minimum = config.minimumInterval().toNanos() / 1e9 / 2;
        var bandwidth = config.sessionBandwidthBps() * RtcpScheduler.RTCP_FRACTION / 8;
        var td = RtcpScheduler.deterministicInterval(2, 0, bandwidth, false, 100 + RtcpScheduler.LOWER_LAYER_OVERHEAD,
                minimum);
        var expected = (long) (td * (random.nextDouble() + 0.5) / RtcpScheduler.COMPENSATION * 1e9);
        assertEquals(expected, scheduler.nextRegularNanos());
    }

    @Test
    @DisplayName("bounds a custom interval to between one nanosecond and one day")
    void bounded() {
        RtcpIntervalPolicy forever = context -> Long.MAX_VALUE;
        // seed: a custom policy draws nothing, so the sequence does not matter
        var scheduler = new RtcpScheduler(RtcpConfig.webrtc().withIntervalPolicy(forever), new SplittableRandom(1),
                5, 100);
        assertEquals(5 + Duration.ofDays(1).toNanos(), scheduler.nextRegularNanos());
        RtcpIntervalPolicy never = context -> -7;
        // seed: a custom policy draws nothing, so the sequence does not matter
        scheduler = new RtcpScheduler(RtcpConfig.webrtc().withIntervalPolicy(never), new SplittableRandom(1), 5, 100);
        assertEquals(6, scheduler.nextRegularNanos());
    }

    @Test
    @DisplayName("fixed refuses a period that is not positive or longer than a day, and is a value")
    void fixedValidation() {
        assertThrows(IllegalArgumentException.class, () -> RtcpIntervalPolicy.fixed(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> RtcpIntervalPolicy.fixed(Duration.ofMillis(-1)));
        assertThrows(IllegalArgumentException.class, () -> RtcpIntervalPolicy.fixed(Duration.ofDays(2)));
        assertEquals(RtcpIntervalPolicy.fixed(Duration.ofSeconds(1)), RtcpIntervalPolicy.fixed(Duration.ofSeconds(1)));
        assertFalse(RtcpIntervalPolicy.fixed(Duration.ofSeconds(1)).reconsiders());
        assertThrows(NullPointerException.class, () -> RtcpConfig.webrtc().withIntervalPolicy(null));
    }
}
