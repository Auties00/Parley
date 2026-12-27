package com.github.auties00.parley.rtp;

import com.github.auties00.parley.fuzz.FuzzInputs;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.RepetitionInfo;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers serial number arithmetic, the counter unwrapper and the NTP conversions.
@DisplayName("sequence numbers and NTP time")
class SequenceAndTimeTest {
    @ParameterizedTest
    @CsvSource({"1,0,true", "0,1,false", "0,65535,true", "65535,0,false", "32767,0,true", "32768,0,true",
            "0,32768,false", "5,5,false"})
    @DisplayName("orders sequence numbers across the wrap")
    void isNewer(int sequence, int reference, boolean newer) {
        assertEquals(newer, SequenceNumbers.isNewer(sequence, reference));
    }

    @Test
    @DisplayName("computes signed differences and wrapped sums")
    void arithmetic() {
        assertEquals(1, SequenceNumbers.difference(0, 65535));
        assertEquals(-1, SequenceNumbers.difference(65535, 0));
        assertEquals(2, SequenceNumbers.add(65535, 3));
        assertEquals(65535, SequenceNumbers.add(0, -1));
        assertTrue(SequenceNumbers.isNewerTimestamp(5, 0xFFFFFFF0L));
        assertFalse(SequenceNumbers.isNewerTimestamp(0xFFFFFFF0L, 5));
        assertEquals(21, SequenceNumbers.timestampDifference(5, 0xFFFFFFF0L));
    }

    @Test
    @DisplayName("unwraps sequence numbers forward and backward across wraps")
    void unwrapSequences() {
        var unwrapper = SequenceUnwrapper.forSequenceNumbers();
        assertEquals(65534, unwrapper.unwrap(65534));
        assertEquals(65535, unwrapper.unwrap(65535));
        assertEquals(65536, unwrapper.unwrap(0));
        assertEquals(65535, unwrapper.unwrap(65535));
        assertEquals(65536 + 100, unwrapper.unwrap(100));
        assertEquals(65536 + 5, unwrapper.peek(5));
        assertEquals(65536 + 100, unwrapper.last().orElseThrow());
    }

    @Test
    @DisplayName("unwraps a late packet from before the wrap below the first one, not a cycle ahead")
    void unwrapBeforeFirst() {
        var unwrapper = SequenceUnwrapper.forSequenceNumbers();
        assertEquals(1, unwrapper.unwrap(1));
        assertEquals(-2, unwrapper.unwrap(65534));
        assertEquals(2, unwrapper.unwrap(2));
        assertEquals(3, unwrapper.unwrap(3));
        assertEquals(-1, unwrapper.peek(65535));
    }

    @RepeatedTest(20)
    @DisplayName("unwraps a random walk of timestamps back to the walk")
    void unwrapWalk(RepetitionInfo repetition) {
        var random = FuzzInputs.random(0x5E00L + repetition.getCurrentRepetition());
        var unwrapper = SequenceUnwrapper.forTimestamps();
        var position = 3_000_000_000L;
        assertEquals(position, unwrapper.unwrap(position));
        for (var i = 0; i < FuzzInputs.iterations(1000); i++) {
            position += random.nextLong(-500_000_000L, 1_000_000_000L);
            assertEquals(position, unwrapper.unwrap(position & 0xFFFFFFFFL));
        }
    }

    @Test
    @DisplayName("converts instants to NTP and back within the fraction resolution")
    void ntp() {
        var instant = Instant.parse("2026-11-21T10:15:30.123456789Z");
        var ntp = NtpTime.fromInstant(instant);
        // RFC 5905 section 6: 1 January 1970 is NTP second 2,208,988,800
        assertEquals(instant.getEpochSecond() + 2_208_988_800L, ntp >>> 32);
        var back = NtpTime.toInstant(ntp);
        assertTrue(Duration.between(back, instant).abs().toNanos() <= 1);
        assertEquals((ntp >>> 16) & 0xFFFFFFFFL, NtpTime.compact(ntp));
    }

    @Test
    @DisplayName("converts durations to the compact format and back")
    void compact() {
        assertEquals(0x00018000L, NtpTime.compactOf(Duration.ofMillis(1500)));
        assertEquals(1_500_000_000L, NtpTime.compactToNanos(0x00018000L));
        assertEquals(0xFFFFFFFFL, NtpTime.compactOfNanos(Long.MAX_VALUE));
        // saturated, where the probe of the finding got ArithmeticException past the nanosecond range
        assertEquals(0xFFFFFFFFL, NtpTime.compactOf(Duration.ofSeconds(Long.MAX_VALUE)));
        assertEquals(0xFFFFFFFFL, NtpTime.compactOf(Duration.ofSeconds(65536)));
        assertEquals(0xFFFF0000L, NtpTime.compactOf(Duration.ofSeconds(65535)));
        assertEquals(0, NtpTime.compactOfNanos(-5));
    }

    @Test
    @DisplayName("saturates the compact format for durations too long to count in nanoseconds")
    void compactSaturates() {
        assertEquals(0xFFFFFFFFL, NtpTime.compactOf(Duration.ofDays(200_000)));
        assertEquals(0xFFFFFFFFL, NtpTime.compactOf(Duration.ofSeconds(Long.MAX_VALUE, 999_999_999)));
        assertEquals(0xFFFFFFFFL, NtpTime.compactOf(Duration.ofSeconds(65536)));
        assertEquals(0xFFFFFFFFL - 0xFFFFL + ((999_999_999L << 16) / 1_000_000_000L),
                NtpTime.compactOf(Duration.ofSeconds(65535, 999_999_999)));
    }
}
