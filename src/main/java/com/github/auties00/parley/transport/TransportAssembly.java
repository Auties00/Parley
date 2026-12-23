package com.github.auties00.parley.transport;

import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.datachannel.SctpTransportState;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceEvent;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.net.DatagramDemux;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.SwitchableDatagramTransport;
import com.github.auties00.parley.rtp.session.RtpSession;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.InetSocketAddress;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Supplier;

/// A stack of layers composed by hand, with one lifecycle: one shared [ParleyRuntime], one aggregated state, one
/// list of statistics, and one [#close()] that closes the layers top-down.
///
/// An assembly is the convenience over composing the raw layers ([UdpPath], [IceAgent], [DtlsTransport],
/// [SctpTransport], [DatagramDemux], [SrtpTransport], [RtpSession], [SwitchableDatagramTransport], or a layer of the
/// application's own), for applications that do not negotiate with SDP and so do not use a peer connection. It
/// adds nothing the raw layers cannot do: each method builds one layer exactly as the application would, gives it
/// the assembly's runtime, hooks the layer's state into the assembly's, and registers it to be closed. Layers are
/// added bottom-up, each over one added before it, and the assembly is its own builder: a failure while adding a
/// layer leaves the layers added before it registered, so closing the assembly releases them.
///
/// A relay reached at a fixed address, with keys from signaling and no ICE:
///
/// {@snippet lang = java :
/// try (var assembly = TransportAssembly.create(runtime, state -> log(state))) {
///     var path = assembly.udp(new InetSocketAddress(0), true);
///     path.connect(relayAddress);
///     var srtp = assembly.srtpKeyed(path, SrtpKeying.symmetric(masterKey), SrtpOptions.DEFAULT);
///     srtp.setAuthenticatedObserver(arrivalNanos -> path.confirmSource());
///     var session = assembly.rtpSession(RtpSession.builder(srtp));
///     // ... send and receive media; closing the assembly closes the session, SRTP and the socket, in that order
/// }
/// }
///
/// ICE and DTLS without SRTP, a data channel used as a datagram path, a demultiplexer splitting it, keyed SRTP on
/// one route and an RTP session over it:
///
/// {@snippet lang = java :
/// try (var assembly = TransportAssembly.create(runtime, state -> log(state))) {
///     var ice = assembly.ice(IceAgent.builder()
///             .role(IceRole.CONTROLLING)
///             .remoteCredentials(serverCredentials));
///     ice.addRemoteCandidate(serverCandidate);
///     ice.endOfRemoteCandidates();
///     var dtls = assembly.dtls(ice, DtlsConfig.of(certificate).withSrtpProfiles(List.of()));
///     dtls.handshakeWithoutSrtp(DtlsRole.CLIENT, serverFingerprints, Duration.ofSeconds(10));
///     var sctp = assembly.sctp(dtls, SctpConfig.defaults());
///     sctp.start(DtlsRole.CLIENT, 5000, Duration.ofSeconds(10));
///     var channel = sctp.createDataChannel("media", DataChannelInit.reliable()
///             .withNegotiatedId(0).withOrdered(false).withMaxRetransmits(0));
///     var carrier = assembly.add("carrier", channel.asDatagramTransport(53));
///     var demux = assembly.demux(carrier, PacketClassifier.RFC7983);
///     var srtp = assembly.srtpKeyed(demux.route(PacketClassifier.RTP_RTCP), keying, SrtpOptions.DEFAULT);
///     var session = assembly.rtpSession(RtpSession.builder(srtp));
///     // demux.route(PacketClassifier.STUN) carries the application's own control messages
/// }
/// }
///
/// # State
///
/// Each layer with a state of its own (an ICE agent, a DTLS transport, an SCTP transport, a UDP path) reports it
/// through its listener, which the assembly installs when it adds the layer, and a layer of the application's own
/// reports it through [#reportState(String,State)]. [#state()] folds the states of those layers into one:
/// [State#FAILED] when a layer failed, [State#CLOSED] when a layer closed or the assembly did,
/// [State#DISCONNECTED] when a layer lost its path, [State#CONNECTED] when every layer is connected, [State#NEW]
/// while every layer is new, and [State#CONNECTING] otherwise. The layers without a state of their own (a
/// demultiplexer, an SRTP transport, an RTP session) take no part in it, and an assembly of only such layers is
/// [State#CONNECTED] once it has one. The listener given to [#create(ParleyRuntime,Consumer)] is told of every change of the folded state,
/// in order, never twice the same state in a row.
///
/// # Threading
///
/// Safe for use by several threads at once. The state listener runs on the thread of the layer whose change moved
/// the folded state (an ICE dispatcher, a DTLS handshake or receive thread, an SCTP listener thread), one call at a
/// time; it must not block for long. Each layer keeps its own threading contract.
///
/// # Lifecycle
///
/// [#close()] closes the layers in the reverse of the order they were added, each one once, logging a failure and
/// going on, and leaves the runtime and its scheduler to the application. A layer closed on its own before is
/// closed again, which every Parley layer allows.
public final class TransportAssembly implements AutoCloseable {
    /// The logger of the assembly.
    private static final System.Logger LOGGER = ContextLogger.of(TransportAssembly.class);

    /// The folded state of an assembly.
    public enum State {
        /// No layer has started connecting.
        NEW,

        /// At least one layer is connecting, or some are connected and others not yet.
        CONNECTING,

        /// Every layer is connected.
        CONNECTED,

        /// A layer lost its path, which it may find again: an ICE agent whose checks stopped succeeding.
        DISCONNECTED,

        /// A layer failed: the assembly carries no more traffic.
        FAILED,

        /// A layer closed, or the assembly did.
        CLOSED
    }

    /// The state of one layer of an assembly.
    ///
    /// @param name  the name the layer was registered under
    /// @param state the layer's state, mapped onto the assembly's states
    public record LayerState(String name, State state) {
        /// Checks the components.
        public LayerState {
            Objects.requireNonNull(name, "name cannot be null");
            Objects.requireNonNull(state, "state cannot be null");
        }
    }

    /// The runtime every layer is built with.
    private final ParleyRuntime runtime;

    /// The listener of the folded state.
    private final Consumer<? super State> listener;

    /// Guards the layers and the state.
    private final Object lock = new Object();

    /// The layers, bottom-up; guarded by [#lock].
    private final List<Layer> layers = new ArrayList<>();

    /// The layers by name; guarded by [#lock].
    private final Map<String, Layer> byName = new HashMap<>();

    /// The folded states not yet given to the listener; guarded by [#lock].
    private final ArrayDeque<State> pendingStates = new ArrayDeque<>();

    /// Whether a thread gives the listener the pending states; guarded by [#lock].
    private boolean notifying;

    /// The folded state the listener was last told; guarded by [#lock].
    private State reported = State.NEW;

    /// Whether [#close()] ran; guarded by [#lock].
    private boolean closed;

    /// Creates an assembly.
    private TransportAssembly(ParleyRuntime runtime, Consumer<? super State> listener) {
        this.runtime = runtime;
        this.listener = listener;
    }

    /// {@return an empty assembly whose layers share `runtime`, telling `listener` of every change of its folded
    /// state}
    ///
    /// @param runtime  the runtime every layer is built with
    /// @param listener the listener of the folded state, which must not block for long
    public static TransportAssembly create(ParleyRuntime runtime, Consumer<? super State> listener) {
        return new TransportAssembly(Objects.requireNonNull(runtime, "runtime cannot be null"),
                Objects.requireNonNull(listener, "listener cannot be null"));
    }

    /// {@return an empty assembly whose layers share `runtime`, with no state listener}
    ///
    /// @param runtime the runtime every layer is built with
    public static TransportAssembly create(ParleyRuntime runtime) {
        return create(runtime, _ -> {
        });
    }

    /// {@return the runtime every layer of the assembly is built with}
    public ParleyRuntime runtime() {
        return runtime;
    }

    /// Opens a [UdpPath] through the runtime's network stack and adds it, named `udp`.
    ///
    /// Its state is [State#CONNECTED] once open and [State#FAILED] when its socket can no longer be read. The
    /// assembly follows the path through a failure listener of its own, so a layer built over the path, such as a
    /// [MediaTransport] built with
    /// [MediaTransport.Builder#buildOver(com.github.auties00.parley.net.DatagramTransport)], adds its own beside it.
    ///
    /// @param bind     the local address; port `0` for an ephemeral one
    /// @param latching whether the remote address follows the confirmed sources of datagrams
    /// @return the path
    /// @throws IOException           if the socket cannot be bound
    /// @throws IllegalStateException if the assembly is closed; nothing is opened then
    public UdpPath udp(InetSocketAddress bind, boolean latching) throws IOException {
        checkOpen();
        var path = UdpPath.open(runtime, bind, latching);
        var layer = register("udp", path, null, State.CONNECTED, true);
        path.addFailureListener(_ -> update(layer, State.FAILED));
        return path;
    }

    /// Builds an ICE agent from `builder` with the assembly's runtime and adds it, named `ice`.
    ///
    /// The builder's event listener is replaced by one that follows the agent's state; [#ice(IceAgent.Builder,Consumer)]
    /// keeps a listener of the application's own.
    ///
    /// @param builder the builder, configured but for its runtime and event listener
    /// @return the agent
    /// @throws IllegalStateException if the assembly is closed; nothing is built then
    public IceAgent ice(IceAgent.Builder builder) {
        return ice(builder, _ -> {
        });
    }

    /// Builds an ICE agent from `builder` with the assembly's runtime and adds it, named `ice`, telling
    /// `eventListener` of every event of the agent before the assembly follows its state.
    ///
    /// @param builder       the builder, configured but for its runtime and event listener
    /// @param eventListener the application's listener of the agent's events, called as
    ///                      [IceAgent.Builder#eventListener(Consumer)] says
    /// @return the agent
    /// @throws IllegalStateException if the assembly is closed; nothing is built then
    public IceAgent ice(IceAgent.Builder builder, Consumer<? super IceEvent> eventListener) {
        Objects.requireNonNull(builder, "builder cannot be null");
        Objects.requireNonNull(eventListener, "eventListener cannot be null");
        checkOpen();
        // the agent reports events from its own threads, which may run before the layer is registered
        var registered = new AtomicReference<Layer>();
        var agent = builder.runtime(runtime)
                .eventListener(event -> {
                    eventListener.accept(event);
                    if (event instanceof IceEvent.StateChanged(var state)) {
                        var layer = registered.get();
                        if (layer != null) {
                            update(layer, stateOf(state));
                        }
                    }
                })
                .build();
        var layer = register("ice", agent, unique -> new AssemblyLayerStatistics.Ice(unique, agent.statistics()),
                stateOf(agent.state()), true);
        registered.set(layer);
        update(layer, stateOf(agent.state()));
        return agent;
    }

    /// Creates a [DtlsTransport] over `lower` with `config` given the assembly's runtime, and adds it, named `dtls`.
    ///
    /// The transport's state listener is the assembly's; [DtlsTransport#setStateListener(Consumer)] replaces it, which
    /// stops the assembly following the transport.
    ///
    /// @param lower  the path below, typically an ICE agent added before
    /// @param config the configuration; [DtlsConfig#withRuntime(ParleyRuntime)] is applied to it
    /// @return the transport, its handshake not started
    /// @throws IllegalStateException if the assembly is closed; nothing is created then
    public DtlsTransport dtls(DatagramTransport lower, DtlsConfig config) {
        Objects.requireNonNull(lower, "lower cannot be null");
        Objects.requireNonNull(config, "config cannot be null");
        checkOpen();
        var transport = DtlsTransport.over(lower, config.withRuntime(runtime));
        var layer = register("dtls", transport,
                unique -> new AssemblyLayerStatistics.Dtls(unique, transport.statistics()),
                stateOf(transport.state()), true);
        transport.setStateListener(state -> update(layer, stateOf(state)));
        update(layer, stateOf(transport.state()));
        return transport;
    }

    /// Creates an [SctpTransport] over `dtls` with `config` given the assembly's runtime, and adds it, named `sctp`.
    ///
    /// @param dtls   the DTLS transport below
    /// @param config the configuration; [SctpConfig#withRuntime(ParleyRuntime)] is applied to it
    /// @return the transport, its association not started
    /// @throws IllegalStateException if the assembly is closed; nothing is created then
    public SctpTransport sctp(DtlsTransport dtls, SctpConfig config) {
        Objects.requireNonNull(dtls, "dtls cannot be null");
        Objects.requireNonNull(config, "config cannot be null");
        checkOpen();
        var transport = SctpTransport.over(dtls, config.withRuntime(runtime));
        var layer = register("sctp", transport, null, stateOf(transport.state()), true);
        transport.addListener(state -> update(layer, stateOf(state)));
        return transport;
    }

    /// Creates a [DatagramDemux] over `lower` and adds it, named `demux`.
    ///
    /// @param lower      the path below
    /// @param classifier the classifier of the path's datagrams
    /// @return the demultiplexer
    /// @throws IllegalStateException if the assembly is closed; nothing is created then
    public DatagramDemux demux(DatagramTransport lower, PacketClassifier classifier) {
        Objects.requireNonNull(lower, "lower cannot be null");
        Objects.requireNonNull(classifier, "classifier cannot be null");
        checkOpen();
        var demux = DatagramDemux.over(lower, classifier);
        register("demux", demux, null, State.CONNECTED);
        return demux;
    }

    /// Creates a [SwitchableDatagramTransport] over `initial` and adds it, named `switch`, so the layers added over
    /// it can be moved to another path by [com.github.auties00.parley.net.PathMigration].
    ///
    /// @param initial the first path
    /// @return the switchable transport, which owns `initial`
    /// @throws IllegalStateException if the assembly is closed; nothing is created then
    public SwitchableDatagramTransport switchable(DatagramTransport initial) {
        Objects.requireNonNull(initial, "initial cannot be null");
        checkOpen();
        var transport = SwitchableDatagramTransport.over(initial);
        register("switch", transport, null, State.CONNECTED);
        return transport;
    }

    /// Creates an SRTP transport over `lower` keyed with master keys the application brings, as
    /// [SrtpTransport#keyed(DatagramTransport,SrtpKeying,SrtpOptions)] does, and adds it, named `srtp`.
    ///
    /// @param lower   the path below
    /// @param keying  the master keys and how they are used
    /// @param options the SRTP settings
    /// @return the transport
    /// @throws IllegalStateException if the assembly is closed; nothing is created then
    public SrtpTransport srtpKeyed(DatagramTransport lower, SrtpKeying keying, SrtpOptions options) {
        checkOpen();
        var transport = SrtpTransport.keyed(lower, keying, options);
        registerRtp("srtp", transport);
        return transport;
    }

    /// Creates an SRTP transport keyed by the handshake of `dtls`, as
    /// [SrtpTransport#dtlsSrtp(DtlsTransport,SrtpOptions)] does, and adds it, named `srtp`.
    ///
    /// @param dtls    the DTLS transport whose handshake negotiated an SRTP profile
    /// @param options the SRTP settings
    /// @return the transport
    /// @throws IllegalStateException if the assembly is closed, or `dtls` negotiated no SRTP profile
    public SrtpTransport srtpDtls(DtlsTransport dtls, SrtpOptions options) {
        checkOpen();
        var transport = SrtpTransport.dtlsSrtp(dtls, options);
        registerRtp("srtp", transport);
        return transport;
    }

    /// Builds an [RtpSession] from `builder` with the assembly's runtime and adds it, named `rtp-session`.
    ///
    /// @param builder the builder, configured but for its runtime
    /// @return the session
    /// @throws IllegalStateException if the assembly is closed; nothing is built then
    public RtpSession rtpSession(RtpSession.Builder builder) {
        Objects.requireNonNull(builder, "builder cannot be null");
        checkOpen();
        var session = builder.runtime(runtime).build();
        register("rtp-session", session, null, State.CONNECTED);
        return session;
    }

    /// Adds a layer the application built, to be closed with the assembly; it takes no part in the folded state until
    /// [#reportState(String,State)] reports one, and reports no statistics unless it is an [RtpTransport] or a
    /// [MediaTransport], whose statistics are listed as [AssemblyLayerStatistics.Rtp] and
    /// [AssemblyLayerStatistics.Media].
    ///
    /// @param name  the name of the layer; a name taken already gets a suffix, `-2` and so on
    /// @param layer the layer
    /// @param <T>   the type of the layer
    /// @return `layer`
    /// @throws IllegalStateException if the assembly is closed; `layer` is closed then
    public <T extends AutoCloseable> T add(String name, T layer) {
        Objects.requireNonNull(name, "name cannot be null");
        Objects.requireNonNull(layer, "layer cannot be null");
        closeIfClosed(layer);
        switch (layer) {
            case RtpTransport rtp -> registerRtp(name, rtp);
            case MediaTransport media -> register(name, media,
                    unique -> new AssemblyLayerStatistics.Media(unique, media.statistics()), State.CONNECTED);
            default -> register(name, layer, null, State.CONNECTED);
        }
        return layer;
    }

    /// Adds a layer the application built, to be closed with the assembly, whose statistics `statistics` reads.
    ///
    /// @param name       the name of the layer; a name taken already gets a suffix, `-2` and so on
    /// @param layer      the layer
    /// @param statistics reads the layer's statistics each time [#statistics()] is called
    /// @param <T>        the type of the layer
    /// @return `layer`
    /// @throws IllegalStateException if the assembly is closed; `layer` is closed then
    public <T extends AutoCloseable> T add(String name, T layer,
                                           Supplier<? extends AssemblyLayerStatistics.Custom> statistics) {
        Objects.requireNonNull(name, "name cannot be null");
        Objects.requireNonNull(layer, "layer cannot be null");
        Objects.requireNonNull(statistics, "statistics cannot be null");
        closeIfClosed(layer);
        register(name, layer, _ -> statistics.get(), State.CONNECTED);
        return layer;
    }

    /// Reports the state of a layer the application added, which the assembly cannot follow on its own, such as a
    /// tunnel of its own that connects and fails.
    ///
    /// @param name  the name the layer was registered under
    /// @param state its new state
    /// @throws IllegalArgumentException if no layer has that name
    public void reportState(String name, State state) {
        Objects.requireNonNull(name, "name cannot be null");
        Objects.requireNonNull(state, "state cannot be null");
        Layer layer;
        synchronized (lock) {
            layer = byName.get(name);
        }
        if (layer == null) {
            throw new IllegalArgumentException("no layer is named " + name);
        }
        update(layer, state);
    }

    /// {@return the layer registered under `name`, if it is a `type`}
    ///
    /// @param name the name
    /// @param type the type the layer must have
    /// @param <T>  the type
    public <T> Optional<T> layer(String name, Class<T> type) {
        Objects.requireNonNull(name, "name cannot be null");
        Objects.requireNonNull(type, "type cannot be null");
        synchronized (lock) {
            var layer = byName.get(name);
            return layer != null && type.isInstance(layer.value) ? Optional.of(type.cast(layer.value)) : Optional.empty();
        }
    }

    /// {@return the state of each layer, bottom-up}
    public List<LayerState> layerStates() {
        synchronized (lock) {
            var states = new ArrayList<LayerState>(layers.size());
            for (var layer : layers) {
                states.add(new LayerState(layer.name, layer.state));
            }
            return List.copyOf(states);
        }
    }

    /// {@return the folded state of the layers}
    public State state() {
        synchronized (lock) {
            return foldLocked();
        }
    }

    /// {@return the statistics of each layer that has them, bottom-up, read now}
    public List<AssemblyLayerStatistics> statistics() {
        List<Layer> snapshot;
        synchronized (lock) {
            snapshot = List.copyOf(layers);
        }
        var statistics = new ArrayList<AssemblyLayerStatistics>(snapshot.size());
        for (var layer : snapshot) {
            var reader = layer.statistics;
            if (reader != null) {
                statistics.add(Objects.requireNonNull(reader.apply(layer.name), "a statistics supplier returned null"));
            }
        }
        return List.copyOf(statistics);
    }

    /// Closes the layers top-down, each once, logging a failure and going on; calling it again has no effect.
    @Override
    public void close() {
        List<Layer> closing;
        synchronized (lock) {
            if (closed) {
                return;
            }
            closed = true;
            closing = List.copyOf(layers);
        }
        for (var index = closing.size() - 1; index >= 0; index--) {
            var layer = closing.get(index);
            try {
                layer.value.close();
            } catch (Exception exception) {
                if (exception instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                }
                if (LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "closing the layer " + layer.name + " failed", exception);
                }
            }
        }
        changed();
    }

    /// Registers an RTP transport, whose statistics are listed.
    private void registerRtp(String name, RtpTransport transport) {
        register(name, transport, unique -> new AssemblyLayerStatistics.Rtp(unique, transport.statistics()),
                State.CONNECTED);
    }

    /// Registers a layer under a free name derived from `name`.
    ///
    /// @param statistics reads the layer's statistics given the name it was registered under, or `null` for none
    /// @throws IllegalStateException if the assembly is closed; the layer is closed then
    private Layer register(String name, AutoCloseable value,
                           Function<String, ? extends AssemblyLayerStatistics> statistics, State state) {
        return register(name, value, statistics, state, false);
    }

    /// Registers a layer under a free name derived from `name`, taking part in the folded state when `stateful`.
    ///
    /// The statistics reader takes the unique name rather than the layer, so [#statistics()], which may read it as
    /// soon as the layer is published, never depends on a write the registering thread makes afterwards.
    ///
    /// @param statistics reads the layer's statistics given the name it was registered under, or `null` for none
    /// @throws IllegalStateException if the assembly is closed; the layer is closed then
    private Layer register(String name, AutoCloseable value,
                           Function<String, ? extends AssemblyLayerStatistics> statistics, State state,
                           boolean stateful) {
        Layer layer;
        synchronized (lock) {
            if (closed) {
                layer = null;
            } else {
                var unique = name;
                for (var suffix = 2; byName.containsKey(unique); suffix++) {
                    unique = name + "-" + suffix;
                }
                layer = new Layer(unique, value, statistics, state);
                layer.stateful = stateful;
                layers.add(layer);
                byName.put(unique, layer);
            }
        }
        if (layer == null) {
            closeQuietly(value);
            throw new IllegalStateException("the assembly is closed");
        }
        changed();
        return layer;
    }

    /// Closes `layer` and throws when the assembly is closed.
    private void closeIfClosed(AutoCloseable layer) {
        synchronized (lock) {
            if (!closed) {
                return;
            }
        }
        closeQuietly(layer);
        throw new IllegalStateException("the assembly is closed");
    }

    /// Throws when the assembly is closed.
    private void checkOpen() {
        synchronized (lock) {
            if (closed) {
                throw new IllegalStateException("the assembly is closed");
            }
        }
    }

    /// Records a layer's new state and tells the listener when the folded state moved.
    private void update(Layer layer, State state) {
        synchronized (lock) {
            if (layer.stateful && layer.state == state) {
                return;
            }
            layer.stateful = true;
            layer.state = state;
        }
        changed();
    }

    /// Folds the states and gives every change to the listener, one call at a time, on the calling thread or on
    /// the thread already giving changes.
    private void changed() {
        synchronized (lock) {
            var folded = foldLocked();
            var last = pendingStates.isEmpty() ? reported : pendingStates.peekLast();
            if (folded != last) {
                pendingStates.add(folded);
            }
            if (notifying || pendingStates.isEmpty()) {
                return;
            }
            notifying = true;
        }
        while (true) {
            State next;
            synchronized (lock) {
                next = pendingStates.poll();
                if (next == null) {
                    notifying = false;
                    return;
                }
                reported = next;
            }
            try {
                listener.accept(next);
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "an assembly state listener failed", exception);
                }
            }
        }
    }

    /// {@return the folded state}; the caller holds [#lock]
    private State foldLocked() {
        if (closed) {
            return State.CLOSED;
        }
        if (layers.isEmpty()) {
            return State.NEW;
        }
        var failed = false;
        var closedLayer = false;
        var disconnected = false;
        var allConnected = true;
        var allNew = true;
        var stateful = false;
        for (var layer : layers) {
            if (!layer.stateful) {
                continue;
            }
            stateful = true;
            switch (layer.state) {
                case FAILED -> failed = true;
                case CLOSED -> closedLayer = true;
                case DISCONNECTED -> disconnected = true;
                default -> {
                }
            }
            allConnected &= layer.state == State.CONNECTED;
            allNew &= layer.state == State.NEW;
        }
        if (!stateful) {
            return State.CONNECTED;
        }
        if (failed) {
            return State.FAILED;
        }
        if (closedLayer) {
            return State.CLOSED;
        }
        if (disconnected) {
            return State.DISCONNECTED;
        }
        if (allConnected) {
            return State.CONNECTED;
        }
        return allNew ? State.NEW : State.CONNECTING;
    }

    /// {@return the assembly state of an ICE state}
    private static State stateOf(IceTransportState state) {
        return switch (state) {
            case NEW -> State.NEW;
            case CHECKING -> State.CONNECTING;
            case CONNECTED, COMPLETED -> State.CONNECTED;
            case DISCONNECTED -> State.DISCONNECTED;
            case FAILED -> State.FAILED;
            case CLOSED -> State.CLOSED;
        };
    }

    /// {@return the assembly state of a DTLS state}
    private static State stateOf(DtlsState state) {
        return switch (state) {
            case NEW -> State.NEW;
            case CONNECTING -> State.CONNECTING;
            case CONNECTED -> State.CONNECTED;
            case CLOSED -> State.CLOSED;
            case FAILED -> State.FAILED;
        };
    }

    /// {@return the assembly state of an SCTP state}
    private static State stateOf(SctpTransportState state) {
        return switch (state) {
            case CONNECTING -> State.CONNECTING;
            case CONNECTED -> State.CONNECTED;
            case CLOSED -> State.CLOSED;
        };
    }

    /// Closes a layer, logging a failure.
    private static void closeQuietly(AutoCloseable layer) {
        try {
            layer.close();
        } catch (Exception exception) {
            if (exception instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "closing a layer failed", exception);
            }
        }
    }

    @Override
    public String toString() {
        synchronized (lock) {
            var names = new ArrayList<String>(layers.size());
            for (var layer : layers) {
                names.add(layer.name);
            }
            return "TransportAssembly[" + String.join(" > ", names) + ", " + foldLocked() + "]";
        }
    }

    /// One registered layer.
    private static final class Layer {
        /// The unique name.
        private final String name;

        /// The layer.
        private final AutoCloseable value;

        /// Reads the layer's statistics given its name, or `null` when it has none.
        private final Function<String, ? extends AssemblyLayerStatistics> statistics;

        /// The layer's state; guarded by the assembly's lock.
        private State state;

        /// Whether the layer reports a state, which then takes part in the folded one; guarded by the assembly's
        /// lock.
        private boolean stateful;

        /// Creates a layer.
        private Layer(String name, AutoCloseable value, Function<String, ? extends AssemblyLayerStatistics> statistics,
                      State state) {
            this.name = name;
            this.value = value;
            this.statistics = statistics;
            this.state = state;
        }
    }
}
