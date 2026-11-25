package com.github.auties00.parley.jitter;

import com.github.auties00.parley.payload.TestPackets;
import com.github.auties00.parley.rtp.NtpTime;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalInt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Bounds the allocation of [CaptureClock#observe(RtpPacket)], which runs for every received packet of a stream
/// that negotiated `abs-capture-time` or `playout-delay`: a packet that carries neither costs nothing, although
/// earlier packets carried both, as a sender stamping the capture time once a second makes them. A lambda and a
/// method reference per packet cost 40 bytes each time (round 39 perf probe Asm3).
@DisplayName("capture clock allocation")
class CaptureClockAllocationTest {
    /// The extension id of `abs-capture-time`.
    private static final int ABS_CAPTURE_TIME = 5;
    /// The extension id of `playout-delay`.
    private static final int PLAYOUT_DELAY = 6;
    /// The capture time of the carrying packet.
    private static final Instant CAPTURE = Instant.parse("2026-11-21T10:00:00Z");

    @Test
    @DisplayName("reads nothing and allocates nothing for a packet without the negotiated timing extensions")
    void packetWithoutExtensions() {
        var clock = new CaptureClock(90_000, OptionalInt.of(ABS_CAPTURE_TIME), OptionalInt.of(PLAYOUT_DELAY));
        var payload = ByteBuffer.wrap(new byte[]{1, 2, 3, 4});
        // a 16-byte abs-capture-time with a capture clock offset of half a second, and a playout delay of 20..400 ms
        var carrying = TestPackets.packet(96, false, 1, 3000, 1, payload, Map.of(
                ABS_CAPTURE_TIME, ByteBuffer.allocate(16).putLong(NtpTime.fromInstant(CAPTURE)).putLong(1L << 31)
                        .array(),
                PLAYOUT_DELAY, new byte[]{0x00, 0x20, 0x28}), List.of());
        var plain = TestPackets.packet(96, false, 2, 6000, 1, payload, Map.of(), List.of());
        // The carrying packets come first, so both branches are loaded and taken before the measurement
        for (var index = 0; index < 100; index++) {
            clock.observe(carrying);
            clock.observe(plain);
        }
        var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        var thread = Thread.currentThread().threadId();
        var packets = 20_000;
        var before = bean.getThreadAllocatedBytes(thread);
        for (var index = 0; index < packets; index++) {
            clock.observe(plain);
        }
        var allocated = bean.getThreadAllocatedBytes(thread) - before;
        assertTrue(allocated < packets, packets + " packets without the extensions allocated " + allocated
                + " bytes");
        assertEquals(Optional.of(CAPTURE.minusMillis(500)), clock.captureTimeOf(3000));
        assertEquals(20_000_000L, clock.minimumDelayNanos());
        assertEquals(400_000_000L, clock.maximumDelayNanos());
    }
}
