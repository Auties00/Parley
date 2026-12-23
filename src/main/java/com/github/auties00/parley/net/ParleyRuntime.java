package com.github.auties00.parley.net;

import java.time.InstantSource;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ThreadFactory;

/// The time and threads the layers of a composed stack share: a monotonic clock, a wall clock, a thread factory for
/// each [ParleyThreadRole], and optionally the [NetworkStack] sockets are opened through and the [Scheduler] timers
/// run on.
///
/// Every layer takes a runtime: [com.github.auties00.parley.ice.IceAgent.Builder#runtime(ParleyRuntime)],
/// [com.github.auties00.parley.rtp.session.RtpSession.Builder#runtime(ParleyRuntime)],
/// [com.github.auties00.parley.transport.MediaTransport.Builder#runtime(ParleyRuntime)], the `withRuntime` method
/// of the DTLS, SCTP, congestion control and jitter buffer configurations, the `start` method of the feedback
/// generators, and [com.github.auties00.parley.turn.TurnClient#connect(com.github.auties00.parley.turn.TurnServer,com.github.auties00.parley.turn.TurnCredentials,ParleyRuntime,java.time.Duration)].
/// Passing one runtime to each layer gives the whole stack one clock, one thread and naming policy, and one place to
/// count the threads of each role.
///
/// {@snippet lang = java :
/// var runtime = ParleyRuntime.builder()
///         .threads(Thread.ofVirtual().name("call-", 0).factory())
///         .threads(ParleyThreadRole.READER, Thread.ofPlatform()
///                 .name(ParleyThreadRole.READER.nameHint(), 0)
///                 .priority(Thread.MAX_PRIORITY)
///                 .daemon(true)
///                 .factory())
///         .build();
/// var agent = IceAgent.builder()
///         .runtime(runtime)
///         .build();
/// var dtls = DtlsTransport.over(agent, DtlsConfig.of(certificate).withRuntime(runtime));
/// }
///
/// # Precedence
///
/// A layer takes from its runtime every setting it was not given directly: a clock, a thread factory or a network
/// stack set on the layer itself wins over the runtime, and the runtime wins over the layer's defaults. A builder
/// applies this whatever order its setters are called in. A configuration record holds plain values, so its
/// `withRuntime` replaces only the components still at their defaults: a component set before or after it keeps
/// the value it was set to, unless it was set to the default value itself ([MonotonicClock#system()], or the
/// configuration's own default factory), which counts as unset.
///
/// A [ThreadFactory] given to a layer creates exactly the threads of that layer, whatever it is and wherever it came
/// from: a layer given one factory where it starts threads of several roles (a configuration's `threadFactory`
/// component, a [NetworkStack#threadFactory()]) starts them all from it. The one exception is the factory
/// [#asSingleFactory(ParleyThreadRole)] returns, which is made to be passed where only one factory fits and carries
/// its runtime: the layer takes the threads of its other roles from that runtime
/// ([#roleThreads(ThreadFactory,ParleyThreadRole)]). A configuration's `withRuntime` installs such a factory where
/// its layer starts threads of several roles.
///
/// # Network stack
///
/// A layer that opens sockets uses the stack set on the layer, else the runtime's [#networkStack()], else a system
/// stack the runtime builds once ([#networkStackOrSystem()]). The socket readers of a stack
/// [NetworkStack#system(ThreadFactory)] returned (or [NetworkStack#withPortRange(PortRange)] wrapped around one)
/// come from the runtime's [ParleyThreadRole#READER] role; a stack of the application's own keeps its own
/// [NetworkStack#threadFactory()] for socket I/O ([#readerThreads(NetworkStack)]). Every other role still comes
/// from the runtime.
///
/// # Scheduler
///
/// Without a [scheduler][#scheduler()] every layer runs its timers on threads of its own, from the runtime's
/// [ParleyThreadRole#TIMER] and [ParleyThreadRole#PACER] roles. With one, the layers that honour it run their timers
/// as tasks on it instead and start none of those threads; `net`'s package documentation lists which layers do. A
/// runtime given a scheduler and no clock takes the scheduler's [clock][Scheduler#clock()], so a
/// [DeterministicScheduler] drives the timers and timestamps of those layers; a DTLS handshake still times out on
/// real time as well, as [DeterministicScheduler] says:
///
/// {@snippet lang = java :
/// var scheduler = Scheduler.deterministic();
/// var runtime = ParleyRuntime.builder()
///         .scheduler(scheduler)
///         .build();
/// // runtime.clock() is scheduler.clock(); scheduler.advance(...) fires the timers
/// }
///
/// # Threading
///
/// A runtime is immutable and safe to share among any number of layers and threads. It starts no thread itself:
/// the factories it holds create every thread a layer starts, and `net`'s package documentation lists the threads
/// each layer starts in each role.
public final class ParleyRuntime {
    /// The default factory of each role, by ordinal: virtual threads named by the role's hint; initialized before
    /// [#DEFAULTS], which reads it.
    private static final ThreadFactory[] DEFAULT_THREADS = defaultThreads();

    /// The runtime [#defaults()] returns.
    private static final ParleyRuntime DEFAULTS = new Builder().build();

    /// The monotonic clock.
    private final MonotonicClock clock;

    /// The wall clock.
    private final InstantSource wallClock;

    /// The factory of each role, by ordinal: the one the builder was given, or the role's default.
    private final ThreadFactory[] threads;

    /// The factory [#asSingleFactory(ParleyThreadRole)] returns for each role, by ordinal, each carrying this runtime.
    private final RoleThreadFactory[] singleFactories;

    /// The network stack set on the builder, or `null`.
    private final NetworkStack networkStack;

    /// The scheduler set on the builder, or `null`.
    private final Scheduler scheduler;

    /// The system stack [#networkStackOrSystem()] built, or `null` before the first call; guarded by [#stackLock].
    private NetworkStack systemStack;

    /// Guards [#systemStack].
    private final Object stackLock = new Object();

    /// Creates a runtime from a builder.
    private ParleyRuntime(Builder builder) {
        this.clock = builder.clock != null ? builder.clock
                : builder.scheduler != null ? builder.scheduler.clock() : MonotonicClock.system();
        this.wallClock = builder.wallClock;
        this.networkStack = builder.networkStack;
        this.scheduler = builder.scheduler;
        var roles = ParleyThreadRole.values();
        this.threads = new ThreadFactory[roles.length];
        this.singleFactories = new RoleThreadFactory[roles.length];
        for (var role : roles) {
            var factory = builder.threads[role.ordinal()];
            threads[role.ordinal()] = factory != null ? factory : DEFAULT_THREADS[role.ordinal()];
            singleFactories[role.ordinal()] = new RoleThreadFactory(this, role, threads[role.ordinal()]);
        }
    }

    /// {@return the runtime of the defaults: the system clocks, virtual threads named by each role's
    /// [hint][ParleyThreadRole#nameHint()], and no network stack; the same instance on every call}
    public static ParleyRuntime defaults() {
        return DEFAULTS;
    }

    /// {@return a builder with the defaults of [#defaults()]}
    public static Builder builder() {
        return new Builder();
    }

    /// {@return a builder holding this runtime's settings}
    ///
    /// The clock is copied as a clock set on purpose, so a scheduler set on the builder afterwards does not replace
    /// it.
    public Builder toBuilder() {
        var builder = new Builder()
                .clock(clock)
                .wallClock(wallClock);
        for (var role : ParleyThreadRole.values()) {
            builder.threads[role.ordinal()] = threads[role.ordinal()];
        }
        builder.networkStack = networkStack;
        builder.scheduler = scheduler;
        return builder;
    }

    /// {@return the clock of every timer and timestamp of the layers given this runtime}
    public MonotonicClock clock() {
        return clock;
    }

    /// {@return the wall clock sender reports, reference times and feedback are stamped with}
    public InstantSource wallClock() {
        return wallClock;
    }

    /// {@return the factory of the threads of `role`: the one the builder was given for it, or the role's default;
    /// the same instance on every call}
    ///
    /// The factory is a plain one: given to a layer, it creates every thread of that layer, of whatever role.
    ///
    /// @param role the role
    public ThreadFactory threads(ParleyThreadRole role) {
        Objects.requireNonNull(role, "role cannot be null");
        return threads[role.ordinal()];
    }

    /// {@return a factory that creates threads of `role` and spreads the threads of a layer given it over this
    /// runtime's roles: the same instance on every call}
    ///
    /// It is for a setting that takes one factory where the layer behind it starts threads of several roles: the layer
    /// starts each of its threads from this runtime's factory of the thread's role
    /// ([#roleThreads(ThreadFactory,ParleyThreadRole)]), and only a layer that does not know the roles of its threads
    /// starts them as threads of `role`. Each thread is created through [#threads(ParleyThreadRole)], so a factory
    /// that counts or names threads sees every one.
    ///
    /// @param role the role of the threads it creates itself
    public ThreadFactory asSingleFactory(ParleyThreadRole role) {
        Objects.requireNonNull(role, "role cannot be null");
        return singleFactories[role.ordinal()];
    }

    /// {@return the network stack set on the builder, or empty when layers open their sockets through a system stack}
    public Optional<NetworkStack> networkStack() {
        return Optional.ofNullable(networkStack);
    }

    /// {@return the scheduler the layers given this runtime run their timers on, or empty when each runs them on
    /// threads of its own}
    public Optional<Scheduler> scheduler() {
        return Optional.ofNullable(scheduler);
    }

    /// {@return the network stack set on the builder or, when none was, a system stack whose own threads come from
    /// this runtime's roles (name resolution from [ParleyThreadRole#SHORT_LIVED], writers from
    /// [ParleyThreadRole#WRITER]), its factory being [#asSingleFactory(ParleyThreadRole)] of
    /// [ParleyThreadRole#SHORT_LIVED]: built on the first call, the same instance on every later one}
    ///
    /// @throws IllegalStateException if no stack was set and the JDK has no default `SSLContext`
    public NetworkStack networkStackOrSystem() {
        if (networkStack != null) {
            return networkStack;
        }
        synchronized (stackLock) {
            if (systemStack == null) {
                systemStack = NetworkStack.system(asSingleFactory(ParleyThreadRole.SHORT_LIVED));
            }
            return systemStack;
        }
    }

    /// {@return the factory of the socket readers of `stack`: this runtime's [ParleyThreadRole#READER] factory for a
    /// system stack, the stack's own [NetworkStack#threadFactory()] for any other}
    ///
    /// A system stack is one [NetworkStack#system(ThreadFactory)] returned, possibly behind
    /// [NetworkStack#withPortRange(PortRange)]. A stack whose own factory came from
    /// [#asSingleFactory(ParleyThreadRole)] of some runtime gives that runtime's reader factory.
    ///
    /// @param stack the stack the sockets are opened through
    public ThreadFactory readerThreads(NetworkStack stack) {
        Objects.requireNonNull(stack, "stack cannot be null");
        if (isSystem(stack)) {
            return threads(ParleyThreadRole.READER);
        }
        return roleThreads(stack.threadFactory(), ParleyThreadRole.READER);
    }

    /// {@return the factory of `role` that goes with `factory`: the factory of `role` of the runtime `factory` came
    /// from when [#asSingleFactory(ParleyThreadRole)] returned it, `factory` itself otherwise}
    ///
    /// A layer that is given one factory and starts threads of several roles calls this for each role, so a factory
    /// made to spread a layer's threads over a runtime's roles does so, and any other factory creates them all.
    ///
    /// @param factory the factory the layer was given
    /// @param role    the role of the thread the layer is about to start
    public static ThreadFactory roleThreads(ThreadFactory factory, ParleyThreadRole role) {
        Objects.requireNonNull(factory, "factory cannot be null");
        Objects.requireNonNull(role, "role cannot be null");
        return factory instanceof RoleThreadFactory tagged ? tagged.runtime.threads(role) : factory;
    }

    /// {@return whether `stack` is a system stack, possibly restricted to a port range}
    private static boolean isSystem(NetworkStack stack) {
        var current = stack;
        while (current instanceof PortRangeNetworkStack(var delegate, _)) {
            current = delegate;
        }
        return current instanceof SystemNetworkStack;
    }

    /// {@return the default factory of each role, by ordinal}
    private static ThreadFactory[] defaultThreads() {
        var roles = ParleyThreadRole.values();
        var factories = new ThreadFactory[roles.length];
        for (var role : roles) {
            factories[role.ordinal()] = Thread.ofVirtual().name(role.nameHint(), 0).factory();
        }
        return factories;
    }

    /// The factory [#asSingleFactory(ParleyThreadRole)] returns: it creates threads through the runtime's factory of
    /// its role and lets [#roleThreads(ThreadFactory,ParleyThreadRole)] find the runtime it belongs to.
    private static final class RoleThreadFactory implements ThreadFactory {
        /// The runtime the role belongs to.
        private final ParleyRuntime runtime;

        /// The role.
        private final ParleyThreadRole role;

        /// The factory threads are created with.
        private final ThreadFactory delegate;

        /// Creates the factory of `role` of `runtime`, creating threads with `delegate`.
        private RoleThreadFactory(ParleyRuntime runtime, ParleyThreadRole role, ThreadFactory delegate) {
            this.runtime = runtime;
            this.role = role;
            this.delegate = delegate;
        }

        @Override
        public Thread newThread(Runnable task) {
            return delegate.newThread(task);
        }

        @Override
        public String toString() {
            return "ParleyRuntime.asSingleFactory(" + role + ")";
        }
    }

    /// Configures and builds a [ParleyRuntime].
    ///
    /// Every setting has a default: [MonotonicClock#system()], or the clock of the [scheduler][#scheduler(Scheduler)]
    /// when one is set, [InstantSource#system()], virtual threads named by each role's hint, no network stack and no
    /// scheduler.
    public static final class Builder {
        /// The monotonic clock, or `null` for the scheduler's or the system clock.
        private MonotonicClock clock;

        /// The wall clock.
        private InstantSource wallClock = InstantSource.system();

        /// The factory set for each role, by ordinal, `null` for the role's default.
        private final ThreadFactory[] threads = new ThreadFactory[ParleyThreadRole.values().length];

        /// The network stack, or `null`.
        private NetworkStack networkStack;

        /// The scheduler, or `null`.
        private Scheduler scheduler;

        /// Creates a builder with the defaults.
        private Builder() {
        }

        /// Sets the clock of every timer and timestamp; it wins over the clock of a
        /// [scheduler][#scheduler(Scheduler)], whatever the order of the calls.
        ///
        /// @param clock the clock
        /// @return this builder
        public Builder clock(MonotonicClock clock) {
            this.clock = Objects.requireNonNull(clock, "clock cannot be null");
            return this;
        }

        /// Sets the wall clock reports and feedback are stamped with.
        ///
        /// @param wallClock the wall clock
        /// @return this builder
        public Builder wallClock(InstantSource wallClock) {
            this.wallClock = Objects.requireNonNull(wallClock, "wallClock cannot be null");
            return this;
        }

        /// Sets the factory of the threads of every role, replacing the factories set for single roles before.
        ///
        /// A factory taken from [ParleyRuntime#asSingleFactory(ParleyThreadRole)] of another runtime sets each role
        /// to that runtime's factory of the same role; any other factory, one [ParleyRuntime#threads(ParleyThreadRole)]
        /// returned included, is set for every role as it is.
        ///
        /// @param factory the factory
        /// @return this builder
        public Builder threads(ThreadFactory factory) {
            Objects.requireNonNull(factory, "factory cannot be null");
            for (var role : ParleyThreadRole.values()) {
                threads[role.ordinal()] = roleThreads(factory, role);
            }
            return this;
        }

        /// Sets the factory of the threads of one role.
        ///
        /// A factory taken from [ParleyRuntime#asSingleFactory(ParleyThreadRole)] of another runtime sets the role to
        /// that runtime's factory of the same role.
        ///
        /// @param role    the role
        /// @param factory the factory
        /// @return this builder
        public Builder threads(ParleyThreadRole role, ThreadFactory factory) {
            Objects.requireNonNull(role, "role cannot be null");
            threads[role.ordinal()] = roleThreads(Objects.requireNonNull(factory, "factory cannot be null"), role);
            return this;
        }

        /// Sets the network stack layers open their sockets through when they are given none of their own.
        ///
        /// @param stack the stack
        /// @return this builder
        public Builder networkStack(NetworkStack stack) {
            this.networkStack = Objects.requireNonNull(stack, "stack cannot be null");
            return this;
        }

        /// Sets the scheduler the layers run their timers on instead of threads of their own.
        ///
        /// Without a [clock][#clock(MonotonicClock)] set on this builder, the runtime takes the scheduler's
        /// [clock][Scheduler#clock()]. A clock set on purpose wins; it should then be the time base the scheduler
        /// reads, or timers fire early or late by the difference.
        ///
        /// @param scheduler the scheduler, which the application owns and closes after the layers that use it
        /// @return this builder
        public Builder scheduler(Scheduler scheduler) {
            this.scheduler = Objects.requireNonNull(scheduler, "scheduler cannot be null");
            return this;
        }

        /// {@return the runtime}
        public ParleyRuntime build() {
            return new ParleyRuntime(this);
        }
    }
}
