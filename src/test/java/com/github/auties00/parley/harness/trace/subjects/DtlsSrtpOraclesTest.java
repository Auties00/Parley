package com.github.auties00.parley.harness.trace.subjects;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// The readings [DtlsSrtpSubject] judges by, checked on hand-built headers and on the cases RFC 3711 Appendix A and RFC
/// 9147 section 4.2.2 spell out, never on Parley's output.
@DisplayName("trace harness: the DTLS and SRTP oracles")
class DtlsSrtpOraclesTest {
    @Nested
    @DisplayName("record headers")
    class Headers {
        @Test
        @DisplayName("reads two plaintext records: type, epoch and the 48-bit sequence number (RFC 6347 4.1)")
        void plaintext() {
            var datagram = new byte[]{
                    22, (byte) 0xFE, (byte) 0xFD, 0, 0, 0, 0, 0, 0, 0, 5, 0, 2, 1, 2,
                    23, (byte) 0xFE, (byte) 0xFD, 0, 1, 0x12, 0x34, 0x56, 0x78, (byte) 0x9A, (byte) 0xBC, 0, 1, 9};
            var headers = DtlsSrtpOracles.headers(datagram);
            assertEquals(2, headers.size());
            assertEquals(new DtlsSrtpOracles.Header(false, 22, 0, 5), headers.get(0));
            assertEquals(new DtlsSrtpOracles.Header(false, 23, 1, 0x123456789ABCL), headers.get(1));
        }

        @Test
        @DisplayName("reads a unified header with a length and one without, which runs to the end (RFC 9147 4)")
        void unified() {
            // 0b00101111: S (16-bit sequence), L (length), epoch bits 3; then 0b00100000: 8-bit sequence, no length
            var datagram = new byte[]{0x2F, 0x00, 0x07, 0x00, 0x02, 1, 2, 0x20, 0x09, 7, 7, 7};
            var headers = DtlsSrtpOracles.headers(datagram);
            assertEquals(2, headers.size());
            assertEquals(new DtlsSrtpOracles.Header(true, -1, 3, -1), headers.get(0));
            assertEquals(new DtlsSrtpOracles.Header(true, -1, 0, -1), headers.get(1));
        }

        @Test
        @DisplayName("refuses a length past the end, a connection id and a byte that opens no record")
        void malformed() {
            assertNull(DtlsSrtpOracles.headers(new byte[]{23, (byte) 0xFE, (byte) 0xFD, 0, 1, 0, 0, 0, 0, 0, 0, 0, 5,
                    1}));
            assertNull(DtlsSrtpOracles.headers(new byte[]{0x3C, 0, 0, 1, 0}));
            assertNull(DtlsSrtpOracles.headers(new byte[]{64, 1, 2}));
        }
    }

    @ParameterizedTest(name = "low bits {0} after epoch {1} name epoch {2}")
    @CsvSource({"2, 2, 2", "3, 2, 3", "3, 3, 3", "0, 3, 4", "2, 3, 2", "1, 4, 5", "3, 4, 3", "0, 7, 8", "3, 8, 7"})
    @DisplayName("reconstructs a DTLS 1.3 epoch from its two low bits: the closest, at most one past the newest")
    void epoch(int lowBits, long current, long expected) {
        assertEquals(expected, DtlsSrtpOracles.epoch(lowBits, current));
    }

    @ParameterizedTest(name = "highest {0}, sequence {1}: index {2}")
    @CsvSource({
            // no packet yet: the rollover counter is 0 (RFC 3711 3.3.1)
            "-1, 1000, 1000",
            // s_l < 2^15: a sequence more than 2^15 above is the previous rollover
            "100, 200, 200", "100, 40000, -1", "65636, 40000, 40000", "65636, 300, 65836",
            // s_l >= 2^15: a sequence more than 2^15 below is the next rollover
            "60000, 10, 65546", "60000, 30000, 30000", "60000, 65535, 65535", "131000, 5, 131077"})
    @DisplayName("estimates an SRTP index as RFC 3711 Appendix A does")
    void estimate(long highest, int sequence, long expected) {
        assertEquals(expected, DtlsSrtpOracles.estimate(highest, sequence));
    }

    @Test
    @DisplayName("bounds a handshake on a clean quick path by twice its trips, and adds a doubling timer per loss")
    void bound() {
        var ms = 1_000_000L;
        assertEquals(2 * 6 * ms, DtlsSrtpOracles.handshakeBound(6, ms, 0, 400 * ms, 60_000 * ms));
        assertEquals(2 * (6 * ms + 400 * ms + 800 * ms + 1600 * ms),
                DtlsSrtpOracles.handshakeBound(6, ms, 3, 400 * ms, 60_000 * ms));
        // a trip of 300 ms makes a 600 ms round trip, past the 400 ms timer: one expiry per trip before it doubles
        assertEquals(2 * (6 * 300 * ms + 400 * ms + 800 * ms + 1600 * ms + 3200 * ms + 6400 * ms + 12_800 * ms),
                DtlsSrtpOracles.handshakeBound(6, 300 * ms, 0, 400 * ms, 60_000 * ms));
        assertTrue(DtlsSrtpOracles.handshakeBound(6, ms, 40, 400 * ms, 60_000 * ms) < 2 * (6 * ms + 40 * 60_000 * ms));
    }
}
