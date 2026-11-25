package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [CongestionControlFeedbackGenerator#reportedLoss(long)] feeds the inbound stream's `packetsReportedAsLost` and
/// `packetsReportedAsLostButRecovered`, the latter documented on [ReportedLoss] as "the sequence numbers among them
/// [those a report said were not received] a later report said were received". A gap longer than
/// [CongestionControlFeedbackGenerator#MAX_LOST_RUN] is reported only up to that run; the numbers after it are never
/// reported at all. When such a never-reported number arrives late, the generator still counts it as recovered.
@DisplayName("RFC 8888 reported-loss counts after a gap longer than the reported lost run")
class RecoveredCountsSkippedLossTest {
    private static final long SSRC = 1234;

    @Test
    @DisplayName("count as recovered only the numbers a report said were not received")
    void recoveredOnlyReportedLost() {
        var clock = new FakeClock(1_000_000_000L);
        var messages = new ArrayList<CongestionControlFeedback>();
        var generator = CongestionControlFeedbackGenerator.create(1, clock, new InstantSource() {
            @Override
            public Instant instant() {
                return Instant.ofEpochSecond(1_700_000_000L).plusNanos(clock.nanos());
            }
        }, packet -> messages.add((CongestionControlFeedback) packet), Duration.ofMillis(100));
        generator.onPacketReceived(SSRC, 0, clock.nanos());
        generator.sendFeedback();
        // a 599-packet gap: the next report says 1..256 were not received and skips 257..599
        clock.set(clock.nanos() + 100_000_000L);
        generator.onPacketReceived(SSRC, 600, clock.nanos());
        generator.sendFeedback();
        var notReceived = new ArrayList<Integer>();
        for (var message : messages) {
            for (var report : message.reports()) {
                var sequence = report.beginSequence();
                for (var metric : report.metrics()) {
                    if (!metric.received()) {
                        notReceived.add(sequence);
                    }
                    sequence = (sequence + 1) & 0xFFFF;
                }
            }
        }
        // the tail of the skipped run arrives late, none of the numbers a report said were not received
        clock.set(clock.nanos() + 10_000_000L);
        var lateFrom = 345;
        for (var sequence = lateFrom; sequence < 600; sequence++) {
            generator.onPacketReceived(SSRC, sequence, clock.nanos());
        }
        generator.sendFeedback();
        var reportedLostThenReceived = 0;
        for (var sequence = lateFrom; sequence < 600; sequence++) {
            if (notReceived.contains(sequence)) {
                reportedLostThenReceived++;
            }
        }
        var loss = generator.reportedLoss(SSRC).orElseThrow();
        assertEquals(new ReportedLoss(notReceived.size(), reportedLostThenReceived), loss,
                "reports said " + notReceived.size() + " numbers (" + notReceived.getFirst() + ".."
                        + notReceived.getLast() + ") were not received, and " + reportedLostThenReceived
                        + " of them arrived later");
    }
}
