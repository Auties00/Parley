package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// A feedback sink that restores its interrupt status leaves it set on the generator's thread; the generator must
/// clear it and keep sending until `close()`, or the next wait throws and the sender's congestion control loses its
/// input for the rest of the session.
@DisplayName("Feedback generators and a sink that leaves its interrupt status set")
@Timeout(60)
class FeedbackSinkInterruptStatusStopsGeneratorTest {
    @ParameterizedTest
    @ValueSource(strings = {"transport-cc", "ccfb", "remb"})
    @DisplayName("keep sending feedback after the sink restored its interrupt status")
    void sinkInterruptStatus(String kind) throws Exception {
        var sent = new AtomicInteger();
        Consumer<RtcpPacket> sink = _ -> {
            sent.incrementAndGet();
            // a report may also be delivered on the thread that recorded the arrival, which is not under test
            if (Thread.currentThread().getName().startsWith("feedback-")) {
                Thread.currentThread().interrupt();
            }
        };
        var clock = MonotonicClock.system();
        var factory = Thread.ofVirtual().name("feedback-", 0).factory();
        var sequence = new AtomicInteger();
        AutoCloseable generator;
        Runnable arrival;
        int packets;
        int expected;
        switch (kind) {
            case "transport-cc" -> {
                var twcc = TransportFeedbackGenerator.create(1, clock, sink);
                twcc.start(factory);
                generator = twcc;
                arrival = () -> twcc.onPacketReceived(0x1234, sequence.getAndIncrement() & 0xFFFF, 1000, clock.nanos());
                packets = 150;
                expected = 5;
            }
            case "ccfb" -> {
                var ccfb = CongestionControlFeedbackGenerator.create(1, clock, sink);
                ccfb.start(factory);
                generator = ccfb;
                arrival = () -> ccfb.onPacketReceived(0x1234, sequence.getAndIncrement() & 0xFFFF, clock.nanos());
                packets = 150;
                expected = 5;
            }
            default -> {
                var remb = RembGenerator.create(1, clock, sink);
                remb.start(factory);
                generator = remb;
                arrival = () -> {
                    var now = clock.nanos();
                    var absSendTime = (int) (((now << 18) / 1_000_000_000L) & 0xFFFFFF);
                    remb.onPacketReceived(0x1234, absSendTime, 1200, now);
                };
                // one REMB a second: 3.5 s of traffic gives three or four
                packets = 350;
                expected = 2;
            }
        }
        try (generator) {
            for (var index = 0; index < packets; index++) {
                arrival.run();
                Thread.sleep(10);
            }
            assertTrue(sent.get() >= expected, "feedback messages sent: " + sent.get());
        }
    }
}
