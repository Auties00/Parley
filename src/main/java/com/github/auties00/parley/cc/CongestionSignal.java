package com.github.auties00.parley.cc;

/// Congestion information that does not come from RTP or RTCP, as a [CongestionController] can take it besides
/// feedback: the bytes waiting below the RTP layer, loss measured by another layer, and an estimate made elsewhere.
///
/// Every [CongestionController] is a signal, so whatever produces such information hands it to the controller
/// directly: a [com.github.auties00.parley.datachannel.DataChannelDatagramTransport] given one with
/// [com.github.auties00.parley.datachannel.DataChannelDatagramTransport#setCongestionSignal(CongestionSignal, com.github.auties00.parley.net.MonotonicClock)]
/// reports the channel's buffered amount after every datagram it sends, and an application reports a server's rate
/// cap, a receiver's estimate carried by its own signaling, or the loss a relay or a tunnel measured. Each method has
/// its own types, so a controller overrides those it understands and the rest stay no-ops.
///
/// Uses beyond the built-in estimator include a controller for a path whose bottleneck is a send buffer (media
/// tunnelled through a data channel, a TCP or TLS relay), research estimators that weigh several inputs, a peer that
/// reports its estimate out of band, and a deployment whose server tunes the rate of each call.
///
/// # Threading
///
/// The methods are called from any thread, often a sending or network thread that carries traffic, possibly once per
/// packet: an implementation must not block and should not allocate, and it hands slow work to a thread of its own.
///
/// @implSpec Every method is a no-op by default. An implementation keeps the times on one monotonic clock, that of
/// the controller, which the callers are given along with the signal.
public interface CongestionSignal {
    /// Reports how many bytes wait to be sent below the RTP layer, such as the buffered amount of the data channel
    /// that carries the packets, or the unsent bytes of a TCP or TLS connection: a level that keeps rising means the
    /// sender sends faster than that layer drains, whatever the RTP feedback says yet.
    ///
    /// @implSpec The default implementation ignores the report.
    ///
    /// @param bytes the bytes waiting, zero or positive
    /// @param nanos when the level was read, on the controller's clock
    default void onSendBufferLevel(long bytes, long nanos) {
    }

    /// Reports loss measured outside RTCP, such as by a relay, a tunnel's own acknowledgements, or an
    /// application-level probe.
    ///
    /// @implSpec The default implementation ignores the report.
    ///
    /// @param expectedPackets the packets the measurement covers, positive
    /// @param lostPackets     how many of them were lost, `0..expectedPackets`
    /// @param nanos           when the measurement ended, on the controller's clock
    default void onExternalLoss(long expectedPackets, long lostPackets, long nanos) {
    }

    /// Reports an estimate of the rate the path or the receiver takes that was made outside this connection's
    /// feedback, such as a receiver's estimate carried by the application's own signaling or a rate a server sets
    /// for the call.
    ///
    /// @implSpec The default implementation ignores the report.
    ///
    /// @param bitsPerSecond the estimate, in bits per second, positive
    /// @param nanos         when the estimate was made or received, on the controller's clock
    default void onExternalEstimate(long bitsPerSecond, long nanos) {
    }

    /// {@return a signal that ignores every report, the same instance on every call}
    static CongestionSignal none() {
        return NoCongestionSignal.INSTANCE;
    }
}
