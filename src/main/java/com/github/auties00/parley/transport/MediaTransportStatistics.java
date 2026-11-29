package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.DtlsTransportStatistics;

import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/// A snapshot of the counters of a [MediaTransport] and its layers.
///
/// @param rtp            the counters of the RTP layer, SRTP or plain, absent before the transport was established
/// @param dtls           the DTLS counters, absent unless DTLS-SRTP keys the transport
/// @param lastMediaNanos the clock time the last media packet arrived, absent before any: an authenticated RTP or
///                       RTCP packet, or on a plain transport any well-formed one
public record MediaTransportStatistics(Optional<RtpTransportStatistics> rtp, Optional<DtlsTransportStatistics> dtls,
                                       OptionalLong lastMediaNanos) {
    /// Creates a snapshot.
    ///
    /// @param rtp            the RTP layer's counters
    /// @param dtls           the DTLS counters
    /// @param lastMediaNanos the last media arrival
    public MediaTransportStatistics {
        Objects.requireNonNull(rtp, "rtp cannot be null");
        Objects.requireNonNull(dtls, "dtls cannot be null");
        Objects.requireNonNull(lastMediaNanos, "lastMediaNanos cannot be null");
    }
}
