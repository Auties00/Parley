package com.github.auties00.parley.cc;

/// Creates the [CongestionController] of an RTP session, from the configuration the owner of the session fills in:
/// the bitrate bounds, the clock and thread factory, and the listeners the controller must call.
///
/// A peer connection takes one in
/// [com.github.auties00.parley.peer.Configuration.Builder#congestionControllerFactory(CongestionControllerFactory)]
/// and calls it once for every transport whose RTP session it builds, and an RTP session built on its own takes one
/// in [com.github.auties00.parley.rtp.session.RtpSession.Builder#congestionController(CongestionControllerFactory, CongestionConfig)].
/// The caller owns the controller the factory returns and closes it with the session.
///
/// A factory may also tune the built-in estimator per deployment, here with a lower pacing factor and the
/// congestion window off:
///
/// {@snippet lang = java :
/// CongestionControllerFactory tuned = config -> CongestionController.gcc(config
///         .withPacingFactor(1.5)
///         .withCongestionWindow(false));
/// var configuration = Configuration.builder()
///         .congestionControllerFactory(tuned)
///         .build();
/// }
@FunctionalInterface
public interface CongestionControllerFactory {
    /// Creates a controller and starts its pacer.
    ///
    /// @implSpec The controller honours `config`: it keeps its target within the bitrate bounds, reads time from
    /// the clock, starts its threads from the thread factory, tells the target listener of every new target, and
    /// tells the failure listener when its pacer stops after a failure. It is called on the thread that builds the
    /// session, possibly with a lock of the owner held, so it must not block on other work of the owner.
    ///
    /// @param config the configuration, listeners included
    /// @return the controller, a new one on every call
    CongestionController create(CongestionConfig config);

    /// {@return the factory of the built-in Google Congestion Control estimator,
    /// [CongestionController#gcc(CongestionConfig)]; the same instance on every call}
    static CongestionControllerFactory gcc() {
        return GccFactory.INSTANCE;
    }
}
