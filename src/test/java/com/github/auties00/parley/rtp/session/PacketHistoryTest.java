package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.RtpPacketWriter;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.LinkedHashMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Checks the send history's ring against a map in storage order: stores in sequence order with wraps, repeated
/// numbers and jumps, lookups, the newest packets, and pruning by age.
@DisplayName("packet history")
class PacketHistoryTest {
    private static ByteBuffer packet(int sequence) {
        return RtpPacketWriter.into(ByteBuffer.allocate(32)).payloadType(96).ssrc(1).sequence(sequence).timestamp(0)
                .payload(ByteBuffer.allocate(1)).finish();
    }

    @Test
    @DisplayName("keeps the writer's array and parses a packet only when it is asked for, as a resend does")
    void lazyParse() {
        var history = new PacketHistory(1_000_000_000L);
        var buffer = packet(4242);
        history.store(buffer, 0, OutgoingPacketScheduler.Priority.VIDEO);
        var entry = history.find(4242, 0).orElseThrow();
        assertEquals(buffer.remaining(), entry.length);
        assertFalse(entry.isParsed());
        assertEquals(4242, entry.packet().sequence());
        assertTrue(entry.isParsed());
        assertSame(entry.packet(), entry.packet());
    }

    @Test
    @DisplayName("finds, lists and prunes what a map in storage order would")
    void matchesReference() {
        var random = FuzzInputs.random(0x5E9);
        var maxAge = 1_000_000_000L;
        var history = new PacketHistory(maxAge);
        var reference = new LinkedHashMap<Integer, Long>();
        var sequence = 65_000;
        var now = 0L;
        for (var round = 0; round < FuzzInputs.iterations(100_000); round++) {
            now += random.nextInt(2_000_000);
            switch (random.nextInt(10)) {
                case 0 -> sequence = (sequence + random.nextInt(1, 300)) & 0xFFFF;
                case 1 -> sequence = (sequence - random.nextInt(1, 50)) & 0xFFFF;
                default -> sequence = (sequence + 1) & 0xFFFF;
            }
            history.store(packet(sequence), now, OutgoingPacketScheduler.Priority.VIDEO);
            reference.remove(sequence);
            reference.put(sequence, now);
            var cutoff = now;
            reference.values().removeIf(stored -> cutoff - stored > maxAge);
            var probe = (sequence - random.nextInt(4_000)) & 0xFFFF;
            var found = history.find(probe, now);
            assertEquals(reference.containsKey(probe), found.isPresent(), "sequence " + probe);
            found.ifPresent(entry -> assertEquals(reference.get(probe), entry.storedNanos));
            if (round % 997 == 0) {
                assertEquals(reference.size(), history.size());
                var expected = new ArrayList<>(reference.keySet()).reversed().subList(0, Math.min(64,
                        reference.size()));
                var newest = new PacketHistory.Entry[64];
                var count = history.newest(newest);
                assertEquals(expected, java.util.Arrays.stream(newest, 0, count)
                        .map(entry -> entry.packet().sequence()).toList());
            }
        }
    }

    @Test
    @DisplayName("keeps packets for three round trips when they last longer than its length, and back to its length after")
    void followsRoundTrip() {
        var second = 1_000_000_000L;
        var history = new PacketHistory(second);
        assertEquals(second, history.followRoundTrip(-1));
        assertEquals(second, history.followRoundTrip(200_000_000L));
        assertEquals(3 * 1_400_000_000L, history.followRoundTrip(1_400_000_000L));
        history.store(packet(7), 0, OutgoingPacketScheduler.Priority.VIDEO);
        assertTrue(history.find(7, 4 * second).isPresent());
        assertFalse(history.find(7, 5 * second).isPresent());
        assertEquals(PacketHistory.MAX_ROUND_TRIP_AGE_NANOS, history.followRoundTrip(Long.MAX_VALUE));
        assertEquals(second, history.followRoundTrip(0));
        var replacement = new PacketHistory(second);
        history.followRoundTrip(2 * second);
        replacement.takeOver(history);
        assertEquals(6 * second, replacement.ageNanos());
    }
}
