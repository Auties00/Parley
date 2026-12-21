package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;
import com.github.auties00.parley.rtp.session.SentPacket;
import com.github.auties00.parley.rtp.session.TransportFeedbackObserver;

import java.time.Duration;
import java.util.function.Consumer;
import java.util.function.UnaryOperator;

/// A send-side bandwidth estimator: observes every packet the RTP session sends and every piece of congestion
/// feedback it receives (transport-wide feedback, RFC 8888 congestion control feedback, REMB, receiver reports), and
/// turns them into a [TargetBitrate] for the encoders and a pacing rate for its [Pacer]. It also takes the
/// [CongestionSignal]s other layers measure, such as the level of the send buffer under the RTP layer.
///
/// [#gcc(CongestionConfig)] creates the built-in estimator. An application brings its own as a
/// [CustomCongestionController], built from the same contract and, if it likes, from the building blocks of this
/// package; an RTP session or a peer connection creates either through a [CongestionControllerFactory].
///
/// {@snippet lang = java :
/// var controller = CongestionController.gcc(CongestionConfig.defaults()
///         .withTargetListener(target -> allocator.allocate(target.bitsPerSecond(), demands)));
/// // give controller.pacer() to the RTP session as its OutgoingPacketScheduler,
/// // and the controller itself as its TransportFeedbackObserver
/// }
///
/// # Threading
///
/// Every method may be called from any thread. The target listener of the [CongestionConfig] is called on the thread
/// whose call changed the target, or on a thread still telling it an earlier target, never while the controller
/// holds a lock, and never concurrently with itself; targets are delivered in the order they were computed. A
/// target that changes while the listener runs, through the listener's own call or another thread's, is told after
/// the listener returns, so the listener may wait for threads that call the controller.
///
/// @implSpec The RTP session must call [#onPacketSent(SentPacket)] synchronously from inside the
/// [OutgoingPacketScheduler.PacketSink#send(java.nio.ByteBuffer)] call the pacer made, which is how a packet sent as
/// part of a probe is attributed to its probe cluster.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-rmcat-gcc-02 A Google Congestion Control Algorithm for Real-Time Communication
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
public sealed interface CongestionController extends TransportFeedbackObserver, CongestionSignal, AutoCloseable
        permits GoogleCongestionController, CustomCongestionController {
    /// The queuing time the congestion window allows on top of one round trip and two feedback intervals at the target
    /// rate: 100 ms.
    Duration WINDOW_QUEUE_ALLOWANCE = Duration.ofMillis(100);

    /// Creates a Google Congestion Control estimator and starts its pacer.
    ///
    /// The estimator ignores the [CongestionSignal] reports: its estimate comes from RTCP feedback alone.
    ///
    /// @param config the configuration, listeners included
    /// @return the controller
    static CongestionController gcc(CongestionConfig config) {
        return new GoogleCongestionController(config, true);
    }

    /// {@return the pacer every outgoing RTP packet should be scheduled on}
    Pacer pacer();

    /// {@return the current target}
    TargetBitrate currentTarget();

    /// {@return the bytes sent and not yet reported received or lost by feedback, the quantity the congestion window
    /// bounds}
    long bytesInFlight();

    /// Changes the highest target, as when the remote description's bandwidth line or the senders' `maxBitrate`
    /// change; raising it while the estimate sits at the old ceiling probes the new one.
    ///
    /// A ceiling below the configured minimum lowers the floor to it, so the target never exceeds the latest
    /// ceiling; a later, higher ceiling restores the configured floor.
    ///
    /// @implSpec An implementation keeps every later target at or below the new ceiling.
    ///
    /// @param maxBitrateBps the new ceiling, in bits per second
    /// @throws IllegalArgumentException if `maxBitrateBps` is not positive
    void setMaxBitrate(long maxBitrateBps);

    /// {@return the configuration in force, which [#reconfigure(UnaryOperator)] changes}
    ///
    /// @implSpec The default implementation throws [UnsupportedOperationException]: a controller configured otherwise
    /// than through a [CongestionConfig] retunes through its own API. A controller that takes a [CongestionConfig]
    /// overrides this method and [#reconfigure(UnaryOperator)] together.
    /// @throws UnsupportedOperationException if the controller is not configured through a [CongestionConfig]
    default CongestionConfig config() {
        throw new UnsupportedOperationException("this controller is not configured through a CongestionConfig");
    }

    /// Changes the configuration of the running controller: applies `update` to the configuration in force and
    /// installs the result at once, as one change, as a deployment whose server tunes its calls does mid-call. Calls
    /// from several threads are applied one after the other, each to the configuration the previous one installed.
    ///
    /// The built-in estimator ([#gcc(CongestionConfig)]) takes new bitrate bounds, pacing factor, queue time bound,
    /// audio pacing and congestion window; the clock, the pacer's thread factory and the listeners are fixed when it
    /// is created. New bitrate bounds replace a ceiling set by [#setMaxBitrate(long)] and clamp the target at once,
    /// telling the target listener when that moves it; a higher ceiling probes toward itself as
    /// [#setMaxBitrate(long)] does. A new start bitrate applies at the next [#onRouteChanged()]. The pacer takes the
    /// new pacing factor with the next target and the queue settings at once. Bounds left unchanged keep a ceiling
    /// set by [#setMaxBitrate(long)].
    ///
    /// @implSpec The default implementation throws [UnsupportedOperationException], as [#config()] does. An
    /// implementation that overrides it applies the change atomically, rejects a change to a setting it cannot
    /// change with [IllegalArgumentException] and nothing changed, and keeps every later target within the new
    /// bounds.
    /// @param update computes the new configuration from the one in force; called once, holding the controller's
    ///               lock, so it must be quick and must not call back into the controller
    /// @return the configuration installed
    /// @throws IllegalArgumentException      if the new configuration changes a fixed setting; nothing changes then
    /// @throws UnsupportedOperationException if the controller is not configured through a [CongestionConfig]
    default CongestionConfig reconfigure(UnaryOperator<CongestionConfig> update) {
        throw new UnsupportedOperationException("this controller is not configured through a CongestionConfig");
    }

    /// Starts the estimate over for a new network route, as when ICE selects a pair on another interface, address
    /// family or relay: the delay, loss and acknowledged-rate estimators, the send history and the round-trip time
    /// describe the old path, so they are reset, the target returns to the configured start rate (at most the
    /// current target), and the next packet sent starts the initial probes again.
    void onRouteChanged();

    /// Stops the pacer and drops its queue. Idempotent.
    @Override
    void close();
}
