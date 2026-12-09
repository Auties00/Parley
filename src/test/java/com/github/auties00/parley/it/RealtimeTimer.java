package com.github.auties00.parley.it;

import java.util.Arrays;

import static org.junit.jupiter.api.Assumptions.assumeTrue;

/// Whether this host wakes sleeping threads on time, which the tests of real-time pacing need (DTMF packet spacing,
/// retransmission within a round trip, SCTP recovery within a deadline), as do the tests comparing wall-clock timings.
///
/// The virtual macOS runners of GitHub Actions overshoot a 20 ms sleep by 40 to 160 ms, so a sender paced by sleeps
/// leaves gaps a receiver rightly reads as loss. Those tests skip there and still run on every other system. The
/// measurement is made once per JVM; `-Dparley.test.realtime=true` or `false` overrides it.
public final class RealtimeTimer {
    /// The longest a 20 ms sleep may take at the 80th percentile for the host to count as real-time.
    private static final long LIMIT_NANOS = 35_000_000L;

    private static volatile Boolean precise;

    private RealtimeTimer() {
    }

    /// Skips the calling test unless this host wakes sleeping threads on time.
    public static void assumeRealtime() {
        assumeTrue(precise(), "this host overshoots short sleeps too far for a real-time pacing test");
    }

    /// {@return whether this host wakes sleeping threads on time}
    public static boolean precise() {
        var known = precise;
        if (known != null) {
            return known;
        }
        synchronized (RealtimeTimer.class) {
            if (precise == null) {
                var property = System.getProperty("parley.test.realtime");
                precise = property != null ? Boolean.parseBoolean(property) : measure();
            }
            return precise;
        }
    }

    private static boolean measure() {
        var samples = new long[15];
        try {
            for (var index = 0; index < samples.length; index++) {
                var start = System.nanoTime();
                Thread.sleep(20);
                samples[index] = System.nanoTime() - start;
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            return true;
        }
        Arrays.sort(samples);
        return samples[samples.length * 4 / 5] <= LIMIT_NANOS;
    }
}
