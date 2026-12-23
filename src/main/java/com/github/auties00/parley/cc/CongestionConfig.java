package com.github.auties00.parley.cc;

import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ThreadFactory;
import java.util.function.Consumer;

/// The configuration of a [CongestionController] and its [Pacer], listeners included, so nothing the controller
/// computes can be raised before a listener exists.
///
/// The built-in controller runs every estimator block at the defaults of its `Parameters` record, such as
/// [AimdRateController.Parameters#DEFAULT], and this configuration does not change them; a deployment that tunes a
/// block runs it in a [CustomCongestionController].
///
/// {@snippet lang = java :
/// var config = CongestionConfig.defaults()
///         .withBitrates(50_000, 800_000, 4_000_000)
///         .withThreadFactory(Thread.ofVirtual().name("parley-pacer-", 0).factory())
///         .withTargetListener(target -> allocator.allocate(target.bitsPerSecond(), demands))
///         .withFailureListener(cause -> connection.fail(cause));
/// var controller = CongestionController.gcc(config);
/// }
///
/// @param minBitrateBps    the lowest target the controller ever reports, in bits per second
/// @param startBitrateBps  the target before any feedback arrives
/// @param maxBitrateBps    the highest target the controller ever reports, and the cap of every probe
/// @param pacingFactor     the pacer's rate as a multiple of the target, so encoder overshoot drains quickly; at
///                         least `1`
/// @param maxQueueTime     the longest a packet should wait in the pacer: when the queue would take longer to drain,
///                         the pacer raises its rate above the target to meet this bound, and it drops packets that
///                         waited twice as long; positive, at most one day
/// @param paceAudio        whether audio packets wait for the pacing budget; when `false` (the default) they are sent
///                         as soon as they are scheduled, since audio is small and latency-critical
/// @param congestionWindow whether the congestion window pushback runs: when more bytes are in flight than the
///                         target rate sends in one round trip, two intervals between feedback messages and
///                         [CongestionController#WINDOW_QUEUE_ALLOWANCE],
///                         the pacer holds every packet but audio and the target is lowered until the window drains
/// @param clock            the clock every time in the controller is read from
/// @param threadFactory    the factory of the pacer's thread, the only thread the controller starts; one taken from a
///                         [ParleyRuntime] starts it from the runtime's [ParleyThreadRole#PACER] role
/// @param targetListener   told of every new target; see [CongestionController] for its threading
/// @param failureListener  told once, on the pacer's thread, when the pacer stops after a failure it cannot go on
///                         from; the controller then sends nothing more
/// @param scheduler        the scheduler the pacer runs on instead of its own thread, which `threadFactory` then
///                         does not start; empty by default
public record CongestionConfig(long minBitrateBps, long startBitrateBps, long maxBitrateBps, double pacingFactor,
                               Duration maxQueueTime, boolean paceAudio, boolean congestionWindow,
                               MonotonicClock clock, ThreadFactory threadFactory,
                               Consumer<? super TargetBitrate> targetListener,
                               Consumer<? super Throwable> failureListener, Optional<Scheduler> scheduler) {
    /// The default lowest target: 30 kbit/s.
    public static final long DEFAULT_MIN_BITRATE_BPS = 30_000;

    /// The default start target: 300 kbit/s.
    public static final long DEFAULT_START_BITRATE_BPS = 300_000;

    /// The default highest target: 10 Mbit/s.
    public static final long DEFAULT_MAX_BITRATE_BPS = 10_000_000;

    /// The default pacing factor, 2.5.
    public static final double DEFAULT_PACING_FACTOR = 2.5;

    /// The default queue time bound: 2 s.
    public static final Duration DEFAULT_MAX_QUEUE_TIME = Duration.ofSeconds(2);

    /// The default factory of the pacer's thread, shared by every configuration that keeps it, so
    /// [#withRuntime(ParleyRuntime)] tells it apart from one set on purpose.
    private static final ThreadFactory DEFAULT_THREAD_FACTORY = Thread.ofVirtual().name("parley-pacer-", 0).factory();

    /// Validates the configuration.
    ///
    /// @throws IllegalArgumentException if `minBitrateBps` is not positive, the bitrates are not ordered
    ///                                  `min <= start <= max`, `pacingFactor` is below `1` or `maxQueueTime` is not
    ///                                  positive
    public CongestionConfig {
        Objects.requireNonNull(maxQueueTime, "maxQueueTime");
        Objects.requireNonNull(clock, "clock");
        Objects.requireNonNull(threadFactory, "threadFactory");
        Objects.requireNonNull(targetListener, "targetListener");
        Objects.requireNonNull(failureListener, "failureListener");
        Objects.requireNonNull(scheduler, "scheduler");
        if (minBitrateBps <= 0) {
            throw new IllegalArgumentException("minBitrateBps must be positive: " + minBitrateBps);
        }
        if (startBitrateBps < minBitrateBps || maxBitrateBps < startBitrateBps) {
            throw new IllegalArgumentException("bitrates must satisfy min <= start <= max: "
                    + minBitrateBps + ", " + startBitrateBps + ", " + maxBitrateBps);
        }
        if (!(pacingFactor >= 1)) {
            throw new IllegalArgumentException("pacingFactor must be at least 1: " + pacingFactor);
        }
        if (maxQueueTime.isNegative() || maxQueueTime.isZero()) {
            throw new IllegalArgumentException("maxQueueTime must be positive: " + maxQueueTime);
        }
        Timeouts.checkSetting(maxQueueTime, "maxQueueTime");
    }

    /// {@return the default configuration: 30 kbit/s to 10 Mbit/s starting at 300 kbit/s, pacing factor 2.5, a 2 s
    /// queue bound, unpaced audio, the congestion window on, the system clock, virtual threads named
    /// `parley-pacer-<n>`, and listeners that ignore what they are told}
    public static CongestionConfig defaults() {
        return new CongestionConfig(DEFAULT_MIN_BITRATE_BPS, DEFAULT_START_BITRATE_BPS, DEFAULT_MAX_BITRATE_BPS,
                DEFAULT_PACING_FACTOR, DEFAULT_MAX_QUEUE_TIME, false, true, MonotonicClock.system(),
                DEFAULT_THREAD_FACTORY, _ -> {
        }, _ -> {
        }, Optional.empty());
    }

    /// {@return a copy with the given bitrate bounds}
    ///
    /// @param minBitrateBps   the lowest target
    /// @param startBitrateBps the start target
    /// @param maxBitrateBps   the highest target
    /// @throws IllegalArgumentException if the bitrates are not positive and ordered
    public CongestionConfig withBitrates(long minBitrateBps, long startBitrateBps, long maxBitrateBps) {
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock, threadFactory, targetListener, failureListener, scheduler);
    }

    /// {@return a copy with the given pacing factor}
    ///
    /// @param pacingFactor the pacing factor, at least `1`
    /// @throws IllegalArgumentException if `pacingFactor` is below `1`
    public CongestionConfig withPacingFactor(double pacingFactor) {
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock, threadFactory, targetListener, failureListener, scheduler);
    }

    /// {@return a copy with the given queue time bound}
    ///
    /// @param maxQueueTime the queue time bound, positive
    /// @throws IllegalArgumentException if `maxQueueTime` is not positive
    public CongestionConfig withMaxQueueTime(Duration maxQueueTime) {
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock, threadFactory, targetListener, failureListener, scheduler);
    }

    /// {@return a copy that paces audio or not}
    ///
    /// @param paceAudio whether audio waits for the pacing budget
    public CongestionConfig withPaceAudio(boolean paceAudio) {
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock, threadFactory, targetListener, failureListener, scheduler);
    }

    /// {@return a copy with the congestion window pushback on or off}
    ///
    /// @param congestionWindow whether the congestion window pushback runs
    public CongestionConfig withCongestionWindow(boolean congestionWindow) {
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock, threadFactory, targetListener, failureListener, scheduler);
    }

    /// {@return a copy reading time from `clock`}
    ///
    /// @param clock the clock
    public CongestionConfig withClock(MonotonicClock clock) {
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock, threadFactory, targetListener, failureListener, scheduler);
    }

    /// {@return a copy starting the pacer's thread from `threadFactory`}
    ///
    /// @param threadFactory the thread factory
    public CongestionConfig withThreadFactory(ThreadFactory threadFactory) {
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock, threadFactory, targetListener, failureListener, scheduler);
    }

    /// {@return a copy taking from `runtime` the settings still at their defaults: the clock when it is
    /// [MonotonicClock#system()], the factory of the pacer's thread, from the runtime's [ParleyThreadRole#PACER]
    /// role, when it is the default one, and the runtime's [scheduler][ParleyRuntime#scheduler()] when none is set}
    ///
    /// A clock or a factory set with [#withClock(MonotonicClock)] or [#withThreadFactory(ThreadFactory)], before or
    /// after this call, wins over the runtime's. A record cannot tell a component set to its default from one left
    /// there, so a clock set to [MonotonicClock#system()] before this call counts as unset and is replaced.
    ///
    /// @param runtime the runtime
    public CongestionConfig withRuntime(ParleyRuntime runtime) {
        Objects.requireNonNull(runtime, "runtime cannot be null");
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock == MonotonicClock.system() ? runtime.clock() : clock,
                threadFactory == DEFAULT_THREAD_FACTORY ? runtime.threads(ParleyThreadRole.PACER) : threadFactory,
                targetListener, failureListener, scheduler.isPresent() ? scheduler : runtime.scheduler());
    }

    /// {@return a copy telling `targetListener` of every new target}
    ///
    /// @param targetListener the listener
    public CongestionConfig withTargetListener(Consumer<? super TargetBitrate> targetListener) {
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock, threadFactory, targetListener, failureListener, scheduler);
    }

    /// {@return a copy running the pacer on `scheduler` instead of a thread of its own}
    ///
    /// @param scheduler the scheduler, which should read [#clock()]
    public CongestionConfig withScheduler(Scheduler scheduler) {
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock, threadFactory, targetListener, failureListener,
                Optional.of(scheduler));
    }

    /// {@return a copy telling `failureListener` when the pacer stops after a failure}
    ///
    /// @param failureListener the listener
    public CongestionConfig withFailureListener(Consumer<? super Throwable> failureListener) {
        return new CongestionConfig(minBitrateBps, startBitrateBps, maxBitrateBps, pacingFactor, maxQueueTime,
                paceAudio, congestionWindow, clock, threadFactory, targetListener, failureListener, scheduler);
    }
}
