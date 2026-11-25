package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import java.util.PriorityQueue;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// RFC 8888 feedback carries arrival times as offsets before a report timestamp read from the receiver's NTP wall
/// clock, so a step of that clock (an NTP correction on the receiving host) shifts every later arrival time the sender
/// rebuilds; the harness sends 1 Mbit/s of video over a constant 25 ms, loss-free path to a real
/// [CongestionControlFeedbackGenerator] whose wall clock steps forward once, ten seconds in.
@DisplayName("RFC 8888 receiver wall-clock step")
class CcfbReceiverClockStepTest {
    private static final long MS = 1_000_000L;

    private record Event(long atNanos, long order, Runnable action) {
    }

    @ParameterizedTest(name = "a {0} ms forward step")
    @ValueSource(longs = {100, 200, 300})
    @DisplayName("keeps the target of a constant-delay, loss-free path when the receiver's wall clock steps forward")
    void forwardStep(long stepMillis) {
        var clock = new FakeClock(1_000 * MS);
        var wallOffset = new long[1];
        var controller = new GoogleCongestionController(CongestionConfig.defaults()
                .withBitrates(30_000, 1_200_000, 10_000_000)
                .withCongestionWindow(false)
                .withClock(clock), false);
        var events = new PriorityQueue<Event>((a, b) -> a.atNanos() != b.atNanos()
                ? Long.compare(a.atNanos(), b.atNanos()) : Long.compare(a.order(), b.order()));
        var order = new long[1];
        var messages = new ArrayList<RtcpPacket>();
        var generator = CongestionControlFeedbackGenerator.create(9, clock, new InstantSource() {
            @Override
            public Instant instant() {
                return Instant.ofEpochSecond(1_700_000_000L).plusNanos(clock.nanos() + wallOffset[0]);
            }
        }, messages::add, Duration.ofMillis(100));
        var start = clock.nanos();
        var end = start + 20_000 * MS;
        var stepAt = start + 10_000 * MS;
        var sequence = 0;
        for (var at = start; at < end; at += 9_600_000L) {
            var rtpSequence = sequence & 0xFFFF;
            var transportSequence = sequence & 0xFFFF;
            sequence++;
            events.add(new Event(at, order[0]++, () -> {
                controller.onPacketSent(new SentPacket(transportSequence, 1200, clock.nanos(), Priority.VIDEO, false,
                        1, rtpSequence));
                events.add(new Event(clock.nanos() + 25 * MS, order[0]++,
                        () -> generator.onPacketReceived(1, rtpSequence, clock.nanos())));
            }));
        }
        for (var at = start + 100 * MS; at < end; at += 100 * MS) {
            events.add(new Event(at, order[0]++, () -> {
                messages.clear();
                generator.sendFeedback();
                for (var message : List.copyOf(messages)) {
                    events.add(new Event(clock.nanos() + 25 * MS, order[0]++, () -> controller
                            .onCongestionControlFeedback((CongestionControlFeedback) message, clock.nanos())));
                }
            }));
        }
        events.add(new Event(stepAt, order[0]++, () -> wallOffset[0] = stepMillis * MS));
        var beforeStep = -1L;
        var lowestAfter = Long.MAX_VALUE;
        while (!events.isEmpty()) {
            var event = events.poll();
            clock.set(Math.max(clock.nanos(), event.atNanos()));
            if (beforeStep < 0 && clock.nanos() >= stepAt) {
                beforeStep = controller.currentTarget().bitsPerSecond();
            }
            event.action().run();
            if (beforeStep >= 0) {
                lowestAfter = Math.min(lowestAfter, controller.currentTarget().bitsPerSecond());
            }
        }
        controller.close();
        assertTrue(lowestAfter >= beforeStep * 9 / 10, "the target was " + beforeStep + " bps before the receiver's"
                + " wall clock stepped " + stepMillis + " ms forward and fell to " + lowestAfter + " bps after it,"
                + " although the path kept a constant 25 ms delay and lost nothing");
    }
}
