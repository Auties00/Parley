package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// [CongestionControlFeedbackGenerator#MAX_METRICS_PER_FEEDBACK] is documented to keep one RFC 8888 message "well
/// under a typical MTU", but it bounds the metrics of a message, not its bytes: every stream report also costs an
/// 8-byte header and up to 2 bytes of padding. A transport that receives many sources (the generator tracks up to
/// [CongestionControlFeedbackGenerator#MAX_SSRCS] of them, "room for every source of a large conference") puts a
/// report per source into one message, which then grows to several kilobytes.
@DisplayName("RFC 8888 feedback for a transport receiving many sources")
class CongestionControlFeedbackOverMtuTest {
    /// The typical Ethernet MTU the generator's documentation refers to.
    private static final int TYPICAL_MTU = 1500;

    @ParameterizedTest(name = "{0} sources, {1} packets each per feedback interval")
    @CsvSource({"120, 5", "300, 1", "500, 1"})
    @DisplayName("keeps every message under a typical MTU")
    void underMtu(int sources, int packetsPerRound) {
        var clock = new FakeClock(1_000_000_000L);
        var messages = new ArrayList<CongestionControlFeedback>();
        var generator = CongestionControlFeedbackGenerator.create(1, clock, new InstantSource() {
            @Override
            public Instant instant() {
                return Instant.ofEpochSecond(1_700_000_000L).plusNanos(clock.nanos());
            }
        }, packet -> messages.add((CongestionControlFeedback) packet), Duration.ofMillis(100));
        for (var round = 0; round < 3; round++) {
            for (var packet = 0; packet < packetsPerRound; packet++) {
                // audio from every source every 20 ms, so one feedback interval holds a few packets of each
                clock.set(clock.nanos() + 20_000_000L);
                for (var source = 0; source < sources; source++) {
                    generator.onPacketReceived(1_000 + source, round * packetsPerRound + packet, clock.nanos());
                }
            }
            generator.sendFeedback();
        }
        var oversized = new ArrayList<String>();
        for (var message : messages) {
            if (message.encodedLength() >= TYPICAL_MTU) {
                oversized.add(message.encodedLength() + " bytes (" + message.reports().size() + " stream reports)");
            }
        }
        assertEquals(new ArrayList<String>(), oversized, "RFC 8888 messages at or over a " + TYPICAL_MTU
                + "-byte MTU, of " + messages.size() + " sent");
    }
}
