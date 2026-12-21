package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.Objects;

/// How a send stream answers NACKs: how long and how many sent packets it keeps for them, how often one packet is
/// resent, and how many bytes retransmissions may cost against the media.
///
/// A stream that negotiated [FeedbackMechanism#NACK] keeps each packet it sends for `historyLength`, or for three
/// round trips of the path when that is longer (at most one minute), and never more than `maxHistoryPackets` of
/// them, the oldest leaving first. A NACKed packet still kept is resent, over RTX when negotiated, unless it was
/// resent less than a round trip ago (5 ms at least), it was already resent `maxResends` times, or the bytes resent
/// over the history's window would pass `budgetPercent` percent of the media bytes sent over it; a packet declined by
/// the budget is counted ([SendStreamStatistics]) and may be resent for a later NACK.
///
/// The defaults ([#DEFAULT]) keep one second of packets, the `rtx-time` RFC 4588 suggests for interactive video,
/// resend a packet as often as it is NACKed, and let retransmissions at most double the stream's rate. A deployment
/// on a lossy path with spare capacity (a satellite link, a contribution feed) raises the budget; one sending to many
/// receivers that NACK independently caps the resends of each packet; a low-latency stream whose receivers never
/// wait a second for a packet keeps a shorter or smaller history.
///
/// @param historyLength     the shortest time a sent packet stays available for retransmission, positive, at most
///                          one day
/// @param maxHistoryPackets the most sent packets kept, `1..32768`; half the sequence space, so a NACKed sequence
///                          number is never ambiguous
/// @param maxResends        how many times one packet is resent, at least `1`; [#UNLIMITED_RESENDS] for no limit
/// @param budgetPercent     the bytes retransmitted over the history's window, in percent of the media bytes sent
///                          over it, `0..10000`; `0` resends nothing
/// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
public record RetransmissionPolicy(Duration historyLength, int maxHistoryPackets, int maxResends,
                                   int budgetPercent) {
    /// The default history length, the `rtx-time` RFC 4588 suggests for interactive video.
    public static final Duration DEFAULT_HISTORY_LENGTH = Duration.ofSeconds(1);

    /// The largest `maxHistoryPackets`, half the 16-bit sequence space.
    public static final int MAX_HISTORY_PACKETS = 1 << 15;

    /// The `maxResends` that never stops resending a packet while it is kept.
    public static final int UNLIMITED_RESENDS = Integer.MAX_VALUE;

    /// The default budget: retransmissions at most double the stream's rate.
    public static final int DEFAULT_BUDGET_PERCENT = 100;

    /// The policy browsers follow: a one-second history of at most [#MAX_HISTORY_PACKETS] packets, no limit on the
    /// resends of one packet, and a budget of [#DEFAULT_BUDGET_PERCENT] percent.
    public static final RetransmissionPolicy DEFAULT = new RetransmissionPolicy(DEFAULT_HISTORY_LENGTH,
            MAX_HISTORY_PACKETS, UNLIMITED_RESENDS, DEFAULT_BUDGET_PERCENT);

    /// Validates the ranges.
    ///
    /// @throws IllegalArgumentException if a field is out of range
    public RetransmissionPolicy {
        Objects.requireNonNull(historyLength, "historyLength cannot be null");
        if (historyLength.isNegative() || historyLength.isZero()) {
            throw new IllegalArgumentException("historyLength must be positive: " + historyLength);
        }
        Timeouts.checkSetting(historyLength, "historyLength");
        if (maxHistoryPackets < 1 || maxHistoryPackets > MAX_HISTORY_PACKETS) {
            throw new IllegalArgumentException("maxHistoryPackets must be in 1.." + MAX_HISTORY_PACKETS + ": "
                    + maxHistoryPackets);
        }
        if (maxResends < 1) {
            throw new IllegalArgumentException("maxResends must be positive: " + maxResends);
        }
        if (budgetPercent < 0 || budgetPercent > 10_000) {
            throw new IllegalArgumentException("budgetPercent must be in 0..10000: " + budgetPercent);
        }
    }

    /// {@return a copy with another history length}
    ///
    /// @param historyLength the shortest time a sent packet is kept, positive, at most one day
    /// @throws IllegalArgumentException if `historyLength` is out of range
    public RetransmissionPolicy withHistoryLength(Duration historyLength) {
        return new RetransmissionPolicy(historyLength, maxHistoryPackets, maxResends, budgetPercent);
    }

    /// {@return a copy with another bound on the packets kept}
    ///
    /// @param maxHistoryPackets the most sent packets kept, `1..32768`
    /// @throws IllegalArgumentException if `maxHistoryPackets` is out of range
    public RetransmissionPolicy withMaxHistoryPackets(int maxHistoryPackets) {
        return new RetransmissionPolicy(historyLength, maxHistoryPackets, maxResends, budgetPercent);
    }

    /// {@return a copy with another limit on the resends of one packet}
    ///
    /// @param maxResends the resends of one packet, at least `1`, or [#UNLIMITED_RESENDS]
    /// @throws IllegalArgumentException if `maxResends` is not positive
    public RetransmissionPolicy withMaxResends(int maxResends) {
        return new RetransmissionPolicy(historyLength, maxHistoryPackets, maxResends, budgetPercent);
    }

    /// {@return a copy with another retransmission budget}
    ///
    /// @param budgetPercent the bytes resent, in percent of the media bytes sent, `0..10000`
    /// @throws IllegalArgumentException if `budgetPercent` is out of range
    public RetransmissionPolicy withBudgetPercent(int budgetPercent) {
        return new RetransmissionPolicy(historyLength, maxHistoryPackets, maxResends, budgetPercent);
    }
}
