package com.github.auties00.parley.jitter;

/// Decides how long an [AudioPlayoutBuffer] holds audio back and when it adapts that delay: the delay estimate a
/// playout buffer is built around, which research on playout quality, a deployment tuned for one network (a satellite
/// link, a gaming client that trades robustness for latency) or a learned model replaces.
///
/// The buffer keeps everything that is not a decision: it reorders and times the packets, re-anchors its timeline at
/// a discontinuity, conceals, fills silence, dates frames and counts its statistics. It tells the policy of every
/// packet through [#onPacket(long, long, boolean)], asks it for its estimate through [#targetDelayNanos()], and, while
/// audio plays, asks it through [#decide(long, long, long)] whether to play the next frame as it is due, skip it to
/// shrink the delay, or conceal one more frame in front of it to grow the delay. The buffer never decodes audio, so
/// the policy decides on times alone, a frame at a time.
///
/// [#adaptive()], the default, is the buffer's own estimate: the 95th percentile of the recent packet delays or
/// twice the RFC 3550 interarrival jitter, whichever is larger, with the delay kept between the target and two frames
/// above it, adapted at most once per ten frames. An application implements [CustomPlayoutDelayPolicy] for another.
///
/// {@snippet lang = java :
/// // A fixed delay of 60 ms that adapts at every frame, as a low-latency deployment on a known path might want
/// final class FixedDelay implements CustomPlayoutDelayPolicy {
///     public void onPacket(long transitNanos, long arrivalNanos, boolean marker) { }
///     public long targetDelayNanos() { return 60_000_000L; }
///     public Decision decide(long bufferedNanos, long targetNanos, long frameNanos) {
///         return bufferedNanos > targetNanos + frameNanos ? Decision.ACCELERATE
///                 : bufferedNanos < targetNanos ? Decision.DECELERATE : Decision.PLAY;
///     }
/// }
///
/// AudioPlayoutConfig config = AudioPlayoutConfig.defaults().withDelayPolicy(clockRate -> new FixedDelay());
/// }
///
/// # Bounds
///
/// [#targetDelayNanos()] is the policy's estimate alone. The buffer keeps the target it plays to between the
/// [AudioPlayoutConfig]'s minimum and maximum delay, never below the application's `jitterBufferTarget`, within the
/// bounds of the `playout-delay` header extension when the stream carries it, and adds the lip-sync delay of a
/// [SyncGroup] the buffer belongs to; [#decide(long, long, long)] receives that target. A policy cannot take the
/// buffer outside the bounds the application and the sender set.
///
/// # Threading
///
/// A policy belongs to one buffer: [Factory#create(int)] is called once per buffer, so a policy keeps the state of one
/// stream without synchronization. The buffer calls it holding its lock, [#onPacket(long, long, boolean)] on the
/// thread that inserts packets and the other methods on the thread that pulls outcomes (or reads the statistics), one
/// call at a time. A call must be quick, must not block, and must not call back into the buffer.
///
/// @apiNote Experimental in 0.x.
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#appendix-A.8 RFC 3550 appendix A.8: Estimating the Interarrival Jitter
public sealed interface PlayoutDelayPolicy permits AdaptivePlayoutDelayPolicy, CustomPlayoutDelayPolicy {
    /// What the buffer does with the next frame ([#decide(long, long, long)]).
    enum Decision {
        /// Plays the next frame as it is due.
        PLAY,
        /// Skips the next frame, shrinking the delay by its duration
        /// ([AudioPlayoutStatistics#removedSamplesForAcceleration()]); the buffer plays the frame after it instead.
        ACCELERATE,
        /// Conceals one frame in front of the next, growing the delay by one frame duration
        /// ([AudioPlayoutStatistics#insertedSamplesForDeceleration()]); the next frame waits for the instant after
        /// it.
        DECELERATE
    }

    /// Creates the policy of one buffer.
    @FunctionalInterface
    interface Factory {
        /// {@return a new policy, for one buffer only}
        ///
        /// @param clockRate the RTP clock rate of the buffer's stream, in hertz, which the timestamps the buffer
        ///                  derives the transit times from are counted in
        PlayoutDelayPolicy create(int clockRate);
    }

    /// {@return the factory of the default policy: the target is the 95th percentile of the last 100 packet delays
    /// (each packet's transit time above the fastest of them) or twice the RFC 3550 interarrival jitter, whichever is
    /// larger; the delay is grown when it falls below the target and shrunk when it is more than two frames above it,
    /// at most once per ten frames}
    static Factory adaptive() {
        return AdaptivePlayoutDelayPolicy.FACTORY;
    }

    /// Takes in one packet the buffer accepted into its timeline, late and duplicate packets included (they still
    /// tell the network's delay), in the order the buffer received them.
    ///
    /// @param transitNanos the packet's transit time: its arrival less its RTP timestamp converted to nanoseconds on
    ///                     the buffer's timeline, so only the differences between packets mean anything, and a
    ///                     larger value is a packet that took longer
    /// @param arrivalNanos the packet's arrival time on the buffer's clock
    /// @param marker       whether the packet has the RTP marker bit, which in audio starts a talkspurt
    void onPacket(long transitNanos, long arrivalNanos, boolean marker);

    /// {@return the delay the policy wants playout to run at, in nanoseconds, before the buffer applies its bounds}
    ///
    /// The buffer calls it as each playout instant comes, when its schedule starts and when the statistics or the
    /// target delay are read. A negative value is taken as zero.
    long targetDelayNanos();

    /// Decides what the buffer does with the next frame, which is buffered and due now.
    ///
    /// The buffer acts on [Decision#ACCELERATE] only when it holds a frame after the next one, and on
    /// [Decision#DECELERATE] only when the last frame it played was not silence (concealment after silence would play
    /// noise where the sender sent none); otherwise, and for a `null` decision, it plays the frame.
    ///
    /// @param bufferedNanos how long the buffered audio delays playout now: from the newest buffered packet's arrival,
    ///                      had it taken the fastest recent transit time, to its scheduled playout, less the delay
    ///                      the buffer added itself by concealing (to grow the delay, or across an underrun) that
    ///                      playout has not given back yet
    /// @param targetNanos   the target delay, the policy's estimate within the buffer's bounds, plus any lip-sync
    ///                      delay
    /// @param frameNanos    the duration of the last frame played, or of the configured default before one
    /// @return the decision
    Decision decide(long bufferedNanos, long targetNanos, long frameNanos);

    /// {@return the fewest frames the buffer plays between two adaptations, at least one; the buffer asks
    /// [#decide(long, long, long)] only once that many frames played since the last adaptation or the start of the
    /// schedule}
    ///
    /// @implSpec The default implementation returns `1`, which asks for a decision before every frame. The buffer
    /// reads the value once, when it creates the policy; a value below one is taken as one.
    default int adaptationSpacing() {
        return 1;
    }
}
