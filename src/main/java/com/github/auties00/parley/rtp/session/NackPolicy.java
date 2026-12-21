package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.Objects;

/// How a receive stream asks for the packets it misses with generic NACKs: how often, how many times, how many at
/// once, and how long a gap may be a reordering before it is a loss.
///
/// A packet missing from the media sequence is NACKed once the reorder tolerance has passed since its gap was seen,
/// then again each time the retry interval passes without it, until it arrives, its retries run out, a key frame
/// makes it useless ([RtpReceiveStream#keyFrameReceived(int)]), or it falls 10,000 sequence numbers behind the
/// newest one. The retry interval is the session's round-trip time times `rttMultiplier`, 100 ms times it while no
/// round trip is known, never shorter than 10 ms. A gap that would take the missing packets past `maxListSize`
/// clears the list instead, and the stream's [KeyFrameEscalationPolicy] decides whether a key frame is asked for.
///
/// The defaults ([#DEFAULT]) are those browsers use: a retry each round trip, ten retries, a thousand packets, and a
/// NACK as soon as a gap is seen. Other deployments tune them: a game stream that would rather skip a frame than wait
/// lowers the retries; a satellite or long-haul path whose round trip varies widely raises the multiplier, so a
/// retransmission still on its way is not asked for again; a path that reorders, such as one bonding several links,
/// sets a reorder tolerance so packets that are merely late are not NACKed, at the cost of that much more latency
/// for those really lost.
///
/// @param rttMultiplier    the retry interval in round trips, a finite value in `0.1..100`
/// @param maxRetries       how many NACKs ask for one missing packet before it is given up, `1..255`
/// @param maxListSize      the most packets missing at once, `1..10000`
/// @param reorderTolerance how long a new gap waits before its first NACK, so a packet that arrives within it is not
///                         asked for; zero, the default, NACKs at once; at most one day
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html#section-6.2.1 RFC 4585 section 6.2.1: Generic NACK
public record NackPolicy(double rttMultiplier, int maxRetries, int maxListSize, Duration reorderTolerance) {
    /// The NACK retries browsers allow per missing packet.
    public static final int DEFAULT_MAX_RETRIES = 10;

    /// The most missing packets browsers track before giving the gap up for a key frame.
    public static final int DEFAULT_MAX_LIST_SIZE = 1000;

    /// The largest `maxListSize`: the missing packets kept span at most this many sequence numbers behind the newest
    /// one, the age past which a packet is no longer asked for.
    public static final int MAX_LIST_SIZE = 10_000;

    /// The policy browsers follow: a retry each round trip, [#DEFAULT_MAX_RETRIES] retries,
    /// [#DEFAULT_MAX_LIST_SIZE] missing packets, no reorder tolerance.
    public static final NackPolicy DEFAULT = new NackPolicy(1.0, DEFAULT_MAX_RETRIES, DEFAULT_MAX_LIST_SIZE,
            Duration.ZERO);

    /// Validates the ranges.
    ///
    /// @throws IllegalArgumentException if a field is out of range
    public NackPolicy {
        if (!(rttMultiplier >= 0.1 && rttMultiplier <= 100)) {
            throw new IllegalArgumentException("rttMultiplier must be in 0.1..100: " + rttMultiplier);
        }
        if (maxRetries < 1 || maxRetries > 255) {
            throw new IllegalArgumentException("maxRetries must be in 1..255: " + maxRetries);
        }
        if (maxListSize < 1 || maxListSize > MAX_LIST_SIZE) {
            throw new IllegalArgumentException("maxListSize must be in 1.." + MAX_LIST_SIZE + ": " + maxListSize);
        }
        Objects.requireNonNull(reorderTolerance, "reorderTolerance cannot be null");
        if (reorderTolerance.isNegative()) {
            throw new IllegalArgumentException("reorderTolerance cannot be negative: " + reorderTolerance);
        }
        Timeouts.checkSetting(reorderTolerance, "reorderTolerance");
    }

    /// {@return a copy with another retry interval, in round trips}
    ///
    /// @param rttMultiplier the retry interval in round trips, `0.1..100`
    /// @throws IllegalArgumentException if `rttMultiplier` is out of range
    public NackPolicy withRttMultiplier(double rttMultiplier) {
        return new NackPolicy(rttMultiplier, maxRetries, maxListSize, reorderTolerance);
    }

    /// {@return a copy with another number of retries}
    ///
    /// @param maxRetries the NACKs per missing packet, `1..255`
    /// @throws IllegalArgumentException if `maxRetries` is out of range
    public NackPolicy withMaxRetries(int maxRetries) {
        return new NackPolicy(rttMultiplier, maxRetries, maxListSize, reorderTolerance);
    }

    /// {@return a copy with another bound on the missing packets}
    ///
    /// @param maxListSize the most packets missing at once, `1..10000`
    /// @throws IllegalArgumentException if `maxListSize` is out of range
    public NackPolicy withMaxListSize(int maxListSize) {
        return new NackPolicy(rttMultiplier, maxRetries, maxListSize, reorderTolerance);
    }

    /// {@return a copy with another reorder tolerance}
    ///
    /// @param reorderTolerance how long a new gap waits before its first NACK, zero to at most one day
    /// @throws IllegalArgumentException if `reorderTolerance` is negative or longer than one day
    public NackPolicy withReorderTolerance(Duration reorderTolerance) {
        return new NackPolicy(rttMultiplier, maxRetries, maxListSize, reorderTolerance);
    }
}
