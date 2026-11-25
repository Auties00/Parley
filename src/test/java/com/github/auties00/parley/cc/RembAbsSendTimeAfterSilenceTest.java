package com.github.auties00.parley.cc;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertTrue;

/// The 24-bit `abs-send-time` wraps every 64 s and is unwrapped against the previous packet. After a silence of 32 to
/// 64 s the first packet unwraps up to 32 s into the past, behind the packet group the inter-arrival filter still
/// holds, and every packet is then dropped as reordered until the send time catches up with that group: the REMB
/// generator measures no delay at all and keeps reporting its old estimate while the path is congested.
@DisplayName("REMB estimate after a long silence")
class RembAbsSendTimeAfterSilenceTest {
    private static final long MS = 1_000_000L;

    @ParameterizedTest(name = "silence of {0} ms")
    @ValueSource(longs = {10_000, 40_000, 50_000})
    @DisplayName("lowers the estimate when media resumes into a congested path")
    void silence(long silenceMillis) {
        var clock = new FakeClock(1_000 * MS);
        var generator = RembGenerator.create(1, clock, _ -> {
        });
        // 5 s of 1 Mbit/s (a 1250-byte packet every 10 ms) over a 10 Mbit/s path, 30 ms one way
        var linkFree = 0L;
        var t = 0L;
        for (; t < 5_000 * MS; t += 10 * MS) {
            linkFree = Math.max(linkFree, t) + MS;
            receive(generator, clock, t, linkFree + 30 * MS);
        }
        var before = generator.currentEstimate().orElseThrow();
        assertTrue(before >= 1_000_000, "estimate before the silence: " + before);
        t += silenceMillis * MS;
        linkFree = t;
        // then 4 s of 1 Mbit/s into a 300 kbit/s bottleneck: the queue grows by 70 ms every 100 ms
        for (var end = t + 4_000 * MS; t < end; t += 10 * MS) {
            linkFree = Math.max(linkFree, t) + 1250L * 8 * 1_000_000_000L / 300_000;
            receive(generator, clock, t, linkFree + 30 * MS);
        }
        var after = generator.currentEstimate().orElseThrow();
        assertTrue(after < 600_000, "estimate after 4 s into a 300 kbit/s bottleneck: " + after + " bps (before the "
                + silenceMillis + " ms silence " + before + " bps)");
    }

    private static void receive(RembGenerator generator, FakeClock clock, long sendNanos, long arrivalNanos) {
        clock.set(1_000 * MS + arrivalNanos);
        var absSendTime = (int) ((sendNanos * (1L << 18) / 1_000_000_000L) & 0xFFFFFF);
        generator.onPacketReceived(5, absSendTime, 1250, clock.nanos());
    }
}
