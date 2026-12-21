package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.session.SentPacket;

/// A [CongestionController] the application implements: its own estimator, run by an RTP session, a peer connection
/// or a transport in place of the built-in Google Congestion Control.
///
/// It reuses the controller contract as it is: [#pacer()] is the [Pacer] every outgoing packet is scheduled on,
/// [#currentTarget()] and [#bytesInFlight()] are what the allocator and the statistics read, the observer methods of
/// [com.github.auties00.parley.rtp.session.TransportFeedbackObserver] bring every sent packet and every piece of
/// feedback, and the [CongestionSignal] methods bring what other layers measure. An implementation composes it from
/// Parley's pieces, any of which it may replace: a pacer from [Pacer#builder(com.github.auties00.parley.net.MonotonicClock, java.util.concurrent.ThreadFactory)],
/// and the estimators of the built-in controller, [InterArrival], [TrendlineEstimator], [OveruseDetector],
/// [AimdRateController], [LossBasedController] and [AlrDetector]. Uses include congestion control research (BBR,
/// learned estimators, SCReAM), a sender whose peer only sends REMB, low-latency profiles for games, links with long
/// or variable delay such as satellite paths, and rate policies a server tunes per call.
///
/// {@snippet lang = java :
/// final class FixedRateController implements CustomCongestionController {
///     private final Pacer pacer;
///     private final long rateBps;
///     private volatile TargetBitrate target;
///
///     FixedRateController(CongestionConfig config) {
///         this.rateBps = config.startBitrateBps();
///         this.pacer = Pacer.builder(config.clock(), config.threadFactory())
///                 .pacingRate((long) (rateBps * config.pacingFactor()))
///                 .failureListener(config.failureListener())
///                 .build();
///         this.target = new TargetBitrate(rateBps, rateBps, 0, Duration.ofMillis(100), config.clock().nanos());
///     }
///
///     @Override public Pacer pacer() { return pacer; }
///     @Override public TargetBitrate currentTarget() { return target; }
///     @Override public long bytesInFlight() { return 0; }
///     @Override public void onRouteChanged() { }
///     @Override public void onPacketSent(SentPacket packet) { }
///     @Override public void onTransportFeedback(TransportFeedback feedback, long arrivalNanos) { }
///     @Override public void onRemb(Remb remb, long arrivalNanos) { }
///     @Override public void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos) { }
///     @Override public void close() { pacer.close(); }
///
///     // The ceiling always applies, even to a fixed rate; a real controller tells its target listener of the change
///     @Override
///     public void setMaxBitrate(long maxBitrateBps) {
///         var rate = Math.min(rateBps, maxBitrateBps);
///         target = new TargetBitrate(rate, rate, 0, target.rtt(), target.atNanos());
///         pacer.setPacingRate(rate);
///     }
///
///     RtpSession sessionOver(RtpTransport transport) {
///         return RtpSession.builder(transport)
///                 .congestionController(FixedRateController::new, CongestionConfig.defaults())
///                 .build();
///     }
/// }
/// }
///
/// # Contract
///
/// - [#onPacketSent(SentPacket)] runs on the thread that sent the packet, the pacer's or, for inline audio, the
///   thread that scheduled it, from inside the pacer's call to the packet's sink, so [Pacer#currentProbe()] names
///   the probe cluster the packet belongs to. It runs once per packet: it must not block and should not allocate.
/// - The feedback methods run on the transport's reader thread or the session's timer thread, and the signal
///   methods on whatever thread measured the signal; none may block.
/// - The controller tells the target listener of its [CongestionConfig] of each new target, as
///   [CongestionController] describes: never while it holds a lock, never concurrently with itself, in order.
/// - [#close()] closes the pacer, which drops its queue; a session that built the controller from a
///   [CongestionControllerFactory] closes it when the session closes.
///
/// @implSpec Every method of [CongestionController] may be called from several threads at once, so an implementation
/// guards its state; the building blocks it composes are not thread-safe and run under that guard. Its pacer must be
/// the one [#pacer()] returns for its whole life, since the session gives it its padding source once.
public non-sealed interface CustomCongestionController extends CongestionController {
}
