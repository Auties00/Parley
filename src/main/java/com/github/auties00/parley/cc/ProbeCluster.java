package com.github.auties00.parley.cc;

/// A probe the pacer sends: a short burst of packets at a rate above the current estimate whose arrival spacing
/// tells whether the link can carry that rate.
///
/// A controller hands one to [Pacer#addProbe(ProbeCluster)]; the pacer sends the clusters one after the other, each
/// with queued media and, when the queue runs dry, padding from the session, and while it hands a packet of a cluster
/// to the session, [Pacer#currentProbe()] names the cluster, so the controller's
/// [CongestionController#onPacketSent(com.github.auties00.parley.rtp.session.SentPacket)] can attribute the packet to
/// it and measure the cluster's rate from the feedback.
///
/// @param id           the cluster id the sent packets are attributed to, non-negative; a controller keeps the ids of
///                     the clusters it still waits for apart
/// @param bitrateBps   the rate the burst is sent at, in bits per second, positive
/// @param minPackets   the fewest packets the burst contains, positive
/// @param minBytes     the fewest bytes the burst contains, positive
/// @param createdNanos when the cluster was created, on the controller's clock
public record ProbeCluster(int id, long bitrateBps, int minPackets, long minBytes, long createdNanos) {
    /// The fewest packets in a probe [#of(int, long, long)] creates: 5.
    public static final int MIN_PACKETS = 5;

    /// The burst duration [#of(int, long, long)] sizes a probe's byte count for: 15 ms.
    public static final long DURATION_NANOS = 15_000_000L;

    /// Validates the cluster.
    ///
    /// @throws IllegalArgumentException if `id` is negative or `bitrateBps`, `minPackets` or `minBytes` is not
    ///                                  positive
    public ProbeCluster {
        if (id < 0) {
            throw new IllegalArgumentException("id must not be negative: " + id);
        }
        if (bitrateBps <= 0) {
            throw new IllegalArgumentException("bitrateBps must be positive: " + bitrateBps);
        }
        if (minPackets <= 0) {
            throw new IllegalArgumentException("minPackets must be positive: " + minPackets);
        }
        if (minBytes <= 0) {
            throw new IllegalArgumentException("minBytes must be positive: " + minBytes);
        }
    }

    /// {@return a cluster of at least [#MIN_PACKETS] packets and [#DURATION_NANOS] worth of bytes at `bitrateBps`}
    ///
    /// @param id           the cluster id, non-negative
    /// @param bitrateBps   the probe rate, positive
    /// @param createdNanos the creation time
    /// @throws IllegalArgumentException if `id` is negative or `bitrateBps` is not positive
    public static ProbeCluster of(int id, long bitrateBps, long createdNanos) {
        var minBytes = Math.max(1, bitrateBps * DURATION_NANOS / 8 / 1_000_000_000L);
        return new ProbeCluster(id, bitrateBps, MIN_PACKETS, minBytes, createdNanos);
    }
}
