package com.github.auties00.parley.cc;

/// The state of a delay-based over-use detector, the signal that drives a rate controller: what an
/// [OveruseDetector] or a [TrendlineEstimator] reports, and what
/// [AimdRateController#update(BandwidthUsage, long, long, long)] takes.
///
/// The constants are declared from the mildest to the most severe, so [#compareTo(Enum)] tells which of the states of
/// several detectors, such as one per stream, should drive a shared rate controller: the greatest.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
public enum BandwidthUsage {
    /// The one-way delay gradient is within the adaptive threshold.
    NORMAL,
    /// The delay gradient is below the negative threshold: queues are draining.
    UNDERUSING,
    /// The delay gradient is above the threshold: queues are building up.
    OVERUSING
}
