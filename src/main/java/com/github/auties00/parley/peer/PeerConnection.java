package com.github.auties00.parley.peer;

import com.github.auties00.parley.bytes.UsvString;
import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.DataChannelState;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.datachannel.SctpTransportState;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.jfr.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.event.Subscription;
import com.github.auties00.parley.ice.IceGatheringState;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.RtpCodecParameters;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.stats.PeerConnectionStats;
import com.github.auties00.parley.stats.RtcStats;
import com.github.auties00.parley.stats.StatsReport;
import com.github.auties00.parley.timeout.Timeouts;

import java.lang.System.Logger.Level;
import java.net.URI;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.Supplier;
import java.util.stream.Collectors;

/// A WebRTC peer connection, the W3C `RTCPeerConnection`: it negotiates media and data with a remote peer through
/// JSEP offers and answers, and runs the ICE, DTLS, SRTP, RTP and SCTP transports the negotiation calls for.
///
/// The application carries the descriptions and candidates to the peer over its own signaling channel; Parley never
/// signals by itself. Media flows as encoded frames: [LocalTrack]s in, [RemoteTrack]s out.
///
/// {@snippet lang = java :
/// var pc = PeerConnection.create(Configuration.builder()
///         .iceServers(IceServer.of("stun:stun.example.org"))
///         .bundlePolicy(BundlePolicy.MAX_BUNDLE)
///         .build());
/// var events = pc.events();               // the first stream gets every event, even those raised before it
/// pc.addTrack(LocalTrack.audio("mic"), "stream-1");
/// var offer = pc.createOffer();
/// pc.setLocalDescription(offer);
/// signaling.send(offer.sdp());
/// pc.setRemoteDescription(JsepDescription.answer(signaling.receiveAnswer()));
/// try (events) {
///     for (var event : events) {
///         switch (event) {
///             case PeerConnectionEvent.IceCandidateGathered candidate -> signaling.send(candidate.candidate());
///             case PeerConnectionEvent.Track track -> play(track.receiver().track());
///             default -> { }
///         }
///     }
/// }
/// }
///
/// A server that does not trickle candidates (WHIP, WHEP) waits for them instead:
/// [#awaitIceGatheringComplete(Duration)] returns once the local description holds every candidate, and
/// [#awaitConnectionState(PeerConnectionState, Duration)] once the transports connect.
///
/// # Perfect negotiation
///
/// A remote offer applied while a local offer is pending rolls the local offer back first, and
/// [#setLocalDescription()] creates the right description for the signaling state, as the W3C perfect negotiation
/// pattern needs. Its other half is the application's: descriptions and candidates go to the peer over one ordered
/// channel, a candidate never before the description that carries its username fragment. A browser gets that order
/// from its event loop; here a [PeerConnectionEvent.IceCandidateGathered] is raised only once
/// `setLocalDescription` has applied the description, but a listener runs on a thread of its own and can still
/// overtake the caller that sends the description, so a listener that forwards candidates holds each one until the
/// description of its [IceCandidateInit#usernameFragment()] was sent. Reading the events from one [EventStream] on
/// the thread that sends the descriptions, as the example above does, needs no such care.
///
/// # Threading
///
/// Every method is safe for concurrent use; the signaling methods run one at a time, as the W3C operations chain
/// orders them. None blocks on the network but [#close()], which waits a bounded time for the transports to shut
/// down: transports connect on threads of the configured factory and report through events, and apart from `close`
/// only the `await` methods wait. Events go to every [EventStream] and listener in the order
/// they were raised; the first stream opened, by [#events()] or [#addListener(Consumer)], also receives every event
/// raised since the connection was created. Every stream and listener is bounded: one that falls more than
/// [EventSource#DEFAULT_CAPACITY] events behind loses the oldest, counted by [EventStream#dropped()] and
/// [Subscription#dropped()], except a [PeerConnectionEvent.RemoteDataChannel] whose channel is not closed, the only
/// handle to that channel, which is kept. While every stream and listener holds
/// [SctpTransport#MAX_PENDING_INCOMING_CHANNELS] such events, the connection takes no more channels the peer opens:
/// as many more wait in the association, and a `DATA_CHANNEL_OPEN` past those is refused by resetting its stream, so
/// an application that leaves the stream of [#events()] unread closes it. The other events can be recovered: a lost
/// [PeerConnectionEvent.Track] from [#getTransceivers()], a lost candidate from [#localDescription()], a lost state
/// change from the state getters.
///
/// # Lifecycle
///
/// [#close()] stops every transceiver, closes the transports and data channels, ends the event streams and moves the
/// connection to the `CLOSED` states; afterwards most methods throw [InvalidStateException].
///
/// # Errors
///
/// Misuse throws the W3C exceptions, each extending the JDK type Java callers already catch:
/// [InvalidStateException] and [OperationErrorException] extend [IllegalStateException], [InvalidAccessException]
/// and [InvalidModificationException] extend [IllegalArgumentException]. Transport failures are not thrown: they
/// move the connection to [PeerConnectionState#FAILED] and raise its events.
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
/// @spec https://www.w3.org/TR/webrtc-extensions/ WebRTC Extensions
public final class PeerConnection implements AutoCloseable {
    private static final System.Logger LOGGER = ContextLogger.of(PeerConnection.class);

    /// The source of the identifiers of the connections the process creates, which name them in the logs and the
    /// JFR events: `pc-1` for the first.
    private static final AtomicLong CONNECTIONS = new AtomicLong();

    /// The diagnostic context of the connection: bound on every thread the connection starts and in every
    /// operation that changes it, so the transports created under it carry the connection's identifier.
    private final LogContext logContext;

    /// The lock that guards the connection's state, shared with the transceivers; never held while the transports
    /// are applied or closed, and never taken by media threads.
    private final Object lock = new Object();
    /// Serializes the signaling operations (creating and applying descriptions, which applies a negotiation to the
    /// transports) and [#close()], as the W3C operations chain does, so the implicit [#setLocalDescription()] creates
    /// and applies its description as one step; taken before [#lock].
    private final ReentrantLock operations = new ReentrantLock();
    /// The source of synchronization sources.
    private final SecureRandom random = new SecureRandom();
    /// The events, buffered from construction for the first stream; a data channel the peer opened is never dropped
    /// while it is open, since its event is the only handle the application gets to it.
    private final EventSource<PeerConnectionEvent> events = new EventSource<>(EventSource.DEFAULT_CAPACITY,
            EventSource.DEFAULT_CAPACITY, event -> Optional.empty(),
            event -> event instanceof PeerConnectionEvent.RemoteDataChannel(var channel)
                    && channel.readyState() != DataChannelState.CLOSED);
    /// The transceivers, in creation order; guarded by [#lock].
    private final List<RtpTransceiver> transceivers = new ArrayList<>();
    /// The media sources of the tracks attached to the senders, which [#refreshMediaSources()] keeps current.
    private final MediaSources mediaSources = new MediaSources();
    /// The synchronization sources in use; guarded by [#lock].
    private final Set<Long> ssrcs = new HashSet<>();
    /// The ICE state of each transport; guarded by [#lock].
    private final Map<String, IceTransportState> iceStates = new HashMap<>();
    /// The DTLS state of each transport; guarded by [#lock].
    private final Map<String, DtlsState> dtlsStates = new HashMap<>();
    /// The gathering state of each transport; guarded by [#lock].
    private final Map<String, IceGatheringState> gatheringStates = new HashMap<>();
    /// Whether [#setLocalDescription(JsepDescription)] is applying a description, whose candidates wait in
    /// [#heldGathering] until it is applied; guarded by [#lock].
    private boolean applyingLocalDescription;
    /// The candidates the transports reported while a local description was being applied, and every gathering
    /// report that followed one, in order, each as the call that delivers it; guarded by [#lock].
    private final List<Runnable> heldGathering = new ArrayList<>();
    /// The JSEP engine; guarded by [#lock].
    private final JsepEngine engine;
    /// The transports.
    private final PeerBackend backend;
    /// The configuration; guarded by [#lock].
    private Configuration configuration;
    /// The origin through which the times stamped on the connection's clock, which a reconfiguration cannot change,
    /// become instants: one for the connection, so a stored stamp reports the same instant on every call.
    private final ClockAnchor clockAnchor;
    /// Whether a `negotiationneeded` event was raised and not yet answered; guarded by [#lock].
    private boolean negotiationNeeded;
    /// Whether a negotiation-needed update was deferred because a signaling operation held [#operations]; guarded
    /// by [#lock].
    private boolean negotiationNeededUpdatePending;
    /// The aggregate gathering state; guarded by [#lock].
    private IceGatheringState iceGatheringState = IceGatheringState.NEW;
    /// The aggregate ICE state; guarded by [#lock].
    private IceTransportState iceConnectionState = IceTransportState.NEW;
    /// The aggregate connection state; guarded by [#lock].
    private PeerConnectionState connectionState = PeerConnectionState.NEW;
    /// Whether the connection is closed; guarded by [#lock].
    private boolean closed;
    /// The transports that failed for a reason neither ICE nor DTLS reports; guarded by [#lock].
    private final Set<String> failedTransports = new HashSet<>();
    /// The data channels that became open; counted on the channels' own threads, so lock-free.
    private final AtomicLong dataChannelsOpened = new AtomicLong();
    /// The data channels that closed after being open; counted on the channels' own threads, so lock-free.
    private final AtomicLong dataChannelsClosed = new AtomicLong();

    /// Creates a connection whose transports `backendFactory` creates; the caller binds `logContext`.
    ///
    /// @throws InvalidAccessException if a certificate of `configuration` has expired
    private PeerConnection(Configuration configuration, PeerBackend.Factory backendFactory, LogContext logContext) {
        this.logContext = logContext;
        this.configuration = Objects.requireNonNull(configuration, "configuration cannot be null");
        this.clockAnchor = ClockAnchor.of(configuration.clock());
        var now = Instant.now();
        for (var certificate : configuration.certificates()) {
            if (certificate.isExpired(now)) {
                throw new InvalidAccessException("the certificate expired at " + certificate.expires());
            }
        }
        this.engine = new JsepEngine(this);
        this.backend = backendFactory.create(configuration, new BackendListener());
    }

    /// {@return a connection with `configuration`}
    ///
    /// @param configuration the configuration, which [Configuration#builder()] builds
    /// @throws InvalidAccessException if a certificate of `configuration` has expired, as W3C `RTCPeerConnection`
    ///                                construction requires
    public static PeerConnection create(Configuration configuration) {
        return create(configuration, TransportBackend::new);
    }

    /// {@return a connection with the default configuration, which [Configuration#builder()] describes}
    public static PeerConnection create() {
        return create(Configuration.builder().build());
    }

    /// {@return a connection whose transports `backendFactory` creates, for tests that exercise the signaling alone}
    static PeerConnection create(Configuration configuration, PeerBackend.Factory backendFactory) {
        Objects.requireNonNull(backendFactory);
        var context = LogContext.EMPTY.withConnection("pc-" + CONNECTIONS.incrementAndGet());
        return context.call(() -> new PeerConnection(configuration, backendFactory, context));
    }


    /// Creates an offer, the W3C `createOffer`.
    ///
    /// A first offer carries no candidate and the placeholder address `0.0.0.0` with port 9, since nothing gathers
    /// before a local description is applied. An offer created once the transports gather carries, for each section
    /// whose transport keeps its ICE credentials, the default candidate in its `m=` and `c=` lines (the selected
    /// pair's local candidate once there is one) and the candidates gathered so far, with `a=end-of-candidates` once
    /// gathering finished; an ICE restart starts again from the placeholder.
    ///
    /// @return the offer, to apply with [#setLocalDescription(JsepDescription)] and send to the peer
    /// @throws InvalidStateException if the connection is closed or the signaling state is neither `STABLE` nor
    ///                               `HAVE_LOCAL_OFFER`
    public JsepDescription createOffer() {
        return createOffer(OfferOptions.DEFAULT);
    }

    /// Creates an offer with options, the W3C `createOffer`.
    ///
    /// @param options the options
    /// @return the offer
    /// @throws InvalidStateException if the connection is closed or the signaling state is neither `STABLE` nor
    ///                               `HAVE_LOCAL_OFFER`
    public JsepDescription createOffer(OfferOptions options) {
        return logContext.call(() -> {
            Objects.requireNonNull(options, "options cannot be null");
            operations.lock();
            try {
                synchronized (lock) {
                    checkOpen();
                    return engine.createOffer(options);
                }
            } finally {
                releaseOperations();
            }
        });
    }

    /// Creates an answer to the applied remote offer, the W3C `createAnswer`.
    ///
    /// Like an offer, an answer created once the transports gather carries their default candidates and the
    /// candidates gathered so far, as [#createOffer()] describes.
    ///
    /// @return the answer, to apply with [#setLocalDescription(JsepDescription)] and send to the peer
    /// @throws InvalidStateException if the connection is closed or no remote offer is applied
    public JsepDescription createAnswer() {
        return logContext.call(() -> {
            operations.lock();
            try {
                synchronized (lock) {
                    checkOpen();
                    return engine.createAnswer();
                }
            } finally {
                releaseOperations();
            }
        });
    }

    /// Applies a local description, the W3C `setLocalDescription`.
    ///
    /// The description must be the last one [#createOffer()] or [#createAnswer()] returned, edited at most as RFC 9429
    /// section 5.4 allows; one with an empty SDP stands for a new one of its type, created then. Applying an offer
    /// starts candidate gathering; applying an answer starts the transports. The candidates of the description are
    /// raised as [PeerConnectionEvent.IceCandidateGathered] only once it is applied, at the end of this call; a
    /// listener, which runs on its own thread, must still not send one to the peer before the description itself.
    ///
    /// @param description the description
    /// @throws InvalidStateException        if the connection is closed or the type does not fit the signaling state
    /// @throws InvalidModificationException if the SDP was edited beyond what is allowed
    /// @throws OperationErrorException      if the SDP cannot be parsed
    public void setLocalDescription(JsepDescription description) {
        logContext.run(() -> {
            Objects.requireNonNull(description, "description cannot be null");
            operations.lock();
            try {
                Optional<Negotiated> result;
                List<String> discarded;
                synchronized (lock) {
                    checkOpen();
                    applyingLocalDescription = true;
                    result = engine.setLocalDescription(description);
                    result.ifPresent(negotiated -> trackTransports(negotiated, description.type() == JsepType.ANSWER));
                    discarded = untrackDiscardedTransports();
                }
                // Outside the connection's lock, as the backend takes the locks of the transports' wiring
                discarded.forEach(backend::discardTransport);
                applyNegotiation(result, description.type() == JsepType.ANSWER);
            } finally {
                releaseHeldGathering();
                releaseOperations();
            }
        });
    }

    /// Creates and applies the description the signaling state calls for, the W3C implicit `setLocalDescription()`:
    /// an answer in [SignalingState#HAVE_REMOTE_OFFER] and [SignalingState#HAVE_LOCAL_PRANSWER], an offer in
    /// [SignalingState#STABLE] and [SignalingState#HAVE_LOCAL_OFFER].
    ///
    /// @return the applied description, to send to the peer
    /// @throws InvalidStateException if the connection is closed, or the signaling state is
    ///                               [SignalingState#HAVE_REMOTE_PRANSWER], where the offer the state calls for
    ///                               cannot be applied until the peer's final answer arrives
    public JsepDescription setLocalDescription() {
        return logContext.call(() -> {
            operations.lock();
            try {
                JsepDescription description;
                synchronized (lock) {
                    checkOpen();
                    var state = engine.state();
                    description = state == SignalingState.HAVE_REMOTE_OFFER
                            || state == SignalingState.HAVE_LOCAL_PRANSWER
                            ? engine.createAnswer() : engine.createOffer(OfferOptions.DEFAULT);
                }
                setLocalDescription(description);
                synchronized (lock) {
                    return engine.localDescription().orElse(description);
                }
            } finally {
                releaseOperations();
            }
        });
    }

    /// Applies a remote description, the W3C `setRemoteDescription`.
    ///
    /// A remote offer applied while a local offer is pending rolls the local offer back first, before the offer is
    /// parsed or checked, so the rollback stands even when the offer then fails: the state is `STABLE` and a
    /// [PeerConnectionEvent.SignalingStateChanged] to `STABLE` was raised. A remote offer applied while another is
    /// pending replaces it: a transceiver the replaced offer created for a section the new one does not carry is
    /// stopped and removed, its receiver track ended, and one it bound to such a section loses its identification
    /// tag, as a rollback leaves them. Applying an answer
    /// starts the transports; applying a description in which the peer starts sending raises a
    /// [PeerConnectionEvent.Track] event.
    ///
    /// @param description the description
    /// @throws InvalidStateException   if the connection is closed or the type does not fit the signaling state
    /// @throws InvalidAccessException  if an answer does not match the pending offer, or an RTP section lacks
    ///                                 `a=rtcp-mux`, which the `require` [RtcpMuxPolicy] refuses
    /// @throws OperationErrorException if the SDP cannot be parsed or lacks what the transports need, or an answer
    ///                                 that follows a provisional answer changes the DTLS fingerprint or `a=tls-id`
    ///                                 of a transport without giving it other ICE credentials, as only the answer
    ///                                 of another peer may (RFC 9429 section 5.11)
    public void setRemoteDescription(JsepDescription description) {
        logContext.run(() -> {
            Objects.requireNonNull(description, "description cannot be null");
            operations.lock();
            try {
                Optional<Negotiated> result = Optional.empty();
                List<String> stopped;
                var discarded = new ArrayList<String>();
                RuntimeException failure = null;
                boolean rollsBack;
                synchronized (lock) {
                    checkOpen();
                    rollsBack = description.type() == JsepType.OFFER
                            && engine.state() == SignalingState.HAVE_LOCAL_OFFER;
                    if (rollsBack) {
                        // The implicit rollback completes first, the states of the transports it discards included,
                        // so every event it raises comes before those of the offer
                        engine.rollbackLocalOffer();
                        discarded.addAll(untrackDiscardedTransports());
                    }
                    try {
                        result = engine.setRemoteDescription(description);
                        result.ifPresent(negotiated -> trackTransports(negotiated,
                                description.type() == JsepType.ANSWER));
                    } catch (RuntimeException exception) {
                        // An offer can fail after the implicit rollback of a pending local offer, which stands on
                        // its own as the chained rollback of webrtc-pc does: its dropped transports still close
                        failure = exception;
                    }
                    stopped = engine.takeRemotelyStopped();
                    discarded.addAll(untrackDiscardedTransports());
                }
                // Outside the connection's lock, as the backend takes the locks of the transports' wiring
                discarded.forEach(backend::discardTransport);
                for (var mid : stopped) {
                    backend.stopMedia(mid);
                }
                if (failure != null) {
                    if (rollsBack) {
                        // What an explicit rollback hands the transports and the negotiation-needed flag
                        applyNegotiation(Optional.empty(), false);
                    }
                    throw failure;
                }
                applyNegotiation(result, description.type() == JsepType.ANSWER);
            } finally {
                releaseOperations();
            }
        });
    }

    /// Delivers, in order, the candidates and gathering reports held while a local description was being applied,
    /// so no [PeerConnectionEvent.IceCandidateGathered] of a description is raised before the call that applied it
    /// is about to return, as webrtc-pc queues the ICE agent's candidates after the description is set.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void releaseHeldGathering() {
        synchronized (lock) {
            applyingLocalDescription = false;
            if (heldGathering.isEmpty()) {
                return;
            }
            var held = List.copyOf(heldGathering);
            heldGathering.clear();
            held.forEach(Runnable::run);
        }
    }

    /// Releases [#operations] and, once no signaling operation holds it any longer, runs the negotiation-needed update
    /// a change made during the operation deferred, as W3C webrtc-pc does when the operations chain becomes empty.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void releaseOperations() {
        operations.unlock();
        if (operations.isHeldByCurrentThread()) {
            return;
        }
        synchronized (lock) {
            if (negotiationNeededUpdatePending && !operations.isLocked()) {
                negotiationNeededUpdatePending = false;
                updateNegotiationNeeded(false);
            }
        }
    }

    /// Registers the transports of a negotiation outcome for the aggregate states; the caller holds [#lock].
    private void trackTransports(Negotiated negotiated, boolean finalAnswer) {
        for (var transport : negotiated.transports()) {
            iceStates.putIfAbsent(transport.id(), IceTransportState.NEW);
            dtlsStates.putIfAbsent(transport.id(), DtlsState.NEW);
        }
        if (finalAnswer) {
            var ids = new HashSet<String>();
            negotiated.transports().forEach(transport -> ids.add(transport.id()));
            iceStates.keySet().retainAll(ids);
            dtlsStates.keySet().retainAll(ids);
            gatheringStates.keySet().retainAll(ids);
            // A transport the answer retired takes its failure with it: the connection state follows only the
            // transports the connection still has
            failedTransports.retainAll(ids);
        }
    }

    /// Removes the transports a rollback dropped from the aggregate states and recomputes them; the caller holds
    /// [#lock].
    ///
    /// @return the dropped transports, which the caller closes through the backend once it released [#lock]
    private List<String> untrackDiscardedTransports() {
        var discarded = engine.takeDiscardedTransports();
        if (!discarded.isEmpty()) {
            discarded.forEach(gatheringStates::remove);
            discarded.forEach(iceStates::remove);
            discarded.forEach(dtlsStates::remove);
            discarded.forEach(failedTransports::remove);
            updateAggregateStates();
        }
        return discarded;
    }

    /// Hands a negotiation outcome to the transports without holding [#lock], then recomputes the states; the caller
    /// holds [#operations].
    private void applyNegotiation(Optional<Negotiated> negotiated, boolean finalAnswer) {
        Optional<String> proposedData;
        boolean movesData;
        synchronized (lock) {
            proposedData = engine.proposedDataTransport();
            movesData = engine.proposedDataMoves();
        }
        backend.proposeDataTransport(proposedData, movesData, finalAnswer && negotiated.isPresent());
        if (negotiated.isPresent()) {
            backend.apply(negotiated.get(), finalAnswer);
        }
        synchronized (lock) {
            updateAggregateStates();
            updateNegotiationNeeded(engine.state() == SignalingState.STABLE);
        }
    }

    /// {@return the pending local description if any, else the current one, with the candidates gathered so far}
    public Optional<JsepDescription> localDescription() {
        synchronized (lock) {
            return engine.localDescription();
        }
    }

    /// {@return the local description of the last completed exchange, with the candidates gathered so far}
    public Optional<JsepDescription> currentLocalDescription() {
        synchronized (lock) {
            return engine.currentLocalDescription();
        }
    }

    /// {@return the local description of the exchange in progress}
    public Optional<JsepDescription> pendingLocalDescription() {
        synchronized (lock) {
            return engine.pendingLocalDescription();
        }
    }

    /// {@return the pending remote description if any, else the current one, with the candidates added so far}
    public Optional<JsepDescription> remoteDescription() {
        synchronized (lock) {
            return engine.remoteDescription();
        }
    }

    /// {@return the remote description of the last completed exchange}
    public Optional<JsepDescription> currentRemoteDescription() {
        synchronized (lock) {
            return engine.currentRemoteDescription();
        }
    }

    /// {@return the remote description of the exchange in progress}
    public Optional<JsepDescription> pendingRemoteDescription() {
        synchronized (lock) {
            return engine.pendingRemoteDescription();
        }
    }

    /// {@return the signaling state}
    public SignalingState signalingState() {
        synchronized (lock) {
            return engine.state();
        }
    }

    /// {@return the aggregate candidate gathering state of the transports}
    public IceGatheringState iceGatheringState() {
        synchronized (lock) {
            return iceGatheringState;
        }
    }

    /// {@return the aggregate ICE state of the transports, the W3C `iceConnectionState`}
    public IceTransportState iceConnectionState() {
        synchronized (lock) {
            return iceConnectionState;
        }
    }

    /// {@return the aggregate ICE and DTLS state of the transports}
    public PeerConnectionState connectionState() {
        synchronized (lock) {
            return connectionState;
        }
    }

    /// {@return whether the peer trickles candidates, from `a=ice-options:trickle` in its description, or an empty
    /// optional before a remote description is applied}
    public Optional<Boolean> canTrickleIceCandidates() {
        synchronized (lock) {
            return engine.remoteTrickles();
        }
    }

    /// Adds a candidate the peer trickled, the W3C `addIceCandidate`; an empty candidate string ends the peer's
    /// candidates for its media section, or, with neither a media section tag nor an index
    /// ([IceCandidateInit#endOfCandidates()]), for every section. A late candidate of the generation a pending
    /// remote description restarts, whose username fragment is the current remote description's, is accepted and
    /// ignored.
    ///
    /// @param candidate the candidate
    /// @throws InvalidStateException   if the connection is closed or no remote description is applied
    /// @throws OperationErrorException if the candidate matches no media section, its username fragment is that of
    ///                                 no applied remote description, or it does not follow the RFC 8839
    ///                                 `candidate-attribute` grammar (a transport or candidate type Parley does not
    ///                                 know is not malformed: the candidate is kept and not used)
    /// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
    public void addIceCandidate(IceCandidateInit candidate) {
        logContext.run(() -> {
            Objects.requireNonNull(candidate, "candidate cannot be null");
            // Chained after the description being applied, as webrtc-pc chains addIceCandidate on the operations
            // chain: a candidate of a remote description the transports have not taken yet would reach the ICE
            // agent of the old generation, which drops it
            operations.lock();
            try {
                synchronized (lock) {
                    checkOpen();
                    if (candidate.isEndOfCandidates() && candidate.sdpMid().isEmpty()
                            && candidate.sdpMLineIndex().isEmpty()) {
                        endOfRemoteCandidates(candidate);
                        return;
                    }
                    addRemoteCandidate(engine.addIceCandidate(candidate));
                }
            } finally {
                releaseOperations();
            }
        });
    }

    /// Ends the peer's candidates on every media section of the remote description; the caller holds [#lock].
    private void endOfRemoteCandidates(IceCandidateInit candidate) {
        var description = engine.remoteDescription()
                .orElseThrow(() -> new InvalidStateException("addIceCandidate needs a remote description"));
        // A username fragment no section of an applied remote description carries ends nothing: it is the caller's
        // error, not a section that takes no end of candidates
        if (candidate.usernameFragment().isPresent()
                && !engine.isRemoteUsernameFragment(candidate.usernameFragment().get())) {
            throw new OperationErrorException("the candidate belongs to another ICE generation");
        }
        var sections = description.sdp().lines().filter(line -> line.startsWith("m=")).count();
        for (var index = 0; index < sections; index++) {
            try {
                addRemoteCandidate(engine.addIceCandidate(new IceCandidateInit("", Optional.empty(),
                        OptionalInt.of(index), candidate.usernameFragment())));
            } catch (OperationErrorException exception) {
                LOGGER.log(Level.DEBUG, "section {0} takes no end of candidates", index);
            }
        }
    }

    /// Hands what the engine accepted to the transport it belongs to; the caller holds [#lock].
    private void addRemoteCandidate(Optional<Map.Entry<String, String>> target) {
        if (target.isPresent()) {
            if (target.get().getValue().isEmpty()) {
                backend.endOfRemoteCandidates(target.get().getKey());
            } else {
                backend.addRemoteCandidate(target.get().getKey(), target.get().getValue());
            }
        }
    }

    /// Asks for an ICE restart, the W3C `restartIce`: the next offer carries fresh credentials and a
    /// [PeerConnectionEvent.NegotiationNeeded] event follows. The selected pairs keep working until new ones are
    /// nominated. On a closed connection the call does nothing, as the W3C algorithm prescribes, and neither does it
    /// while no local description has ICE credentials to replace: before the first one, or with every media section
    /// rejected.
    public void restartIce() {
        logContext.run(() -> {
            synchronized (lock) {
                if (closed) {
                    return;
                }
                engine.requestIceRestart();
                updateNegotiationNeeded();
            }
        });
    }

    /// {@return the codecs and header extensions this connection can negotiate for `kind`: those of its
    /// [Configuration#codecs()] and [Configuration#headerExtensions()] that apply to the kind, the set
    /// [RtpTransceiver#setCodecPreferences(List)] accepts codecs from}
    ///
    /// The static [RtpSender#getCapabilities(MediaKind)] lists the library's defaults instead, which equal these
    /// for a connection that keeps the default codecs and header extensions.
    ///
    /// @param kind the media kind
    public RtpCapabilities getCapabilities(MediaKind kind) {
        Objects.requireNonNull(kind, "kind cannot be null");
        synchronized (lock) {
            return new RtpCapabilities(codecCapabilities(kind), configuration.headerExtensions().stream()
                    .filter(extension -> CodecCatalog.extensionApplies(extension.uri(), kind)).toList());
        }
    }

    /// {@return the configuration}
    public Configuration getConfiguration() {
        synchronized (lock) {
            return configuration;
        }
    }

    /// Changes the configuration, the W3C `setConfiguration`.
    ///
    /// The ICE servers, the ICE transport policy and the host candidate policy apply to the next gathering phase: the
    /// gathering of a transport created later, or the next ICE restart of an existing one, which gathers again from the
    /// new servers (so a switch to [com.github.auties00.parley.ice.IceTransportPolicy#RELAY] followed by
    /// [#restartIce()] signals relayed candidates only). The handshake timeout applies to the next handshake, and the
    /// bitrate range to the transports created later, its ceiling to the existing ones at once. The candidate pool size
    /// can change only before the first local description. An empty [Configuration#certificates()] keeps the
    /// connection's certificates, which [#getConfiguration()] then still returns; a non-empty list must equal them.
    /// Every other setting must be unchanged: a configuration copied from [#getConfiguration()] with
    /// [Configuration#toBuilder()] qualifies, as does one built afresh with [Configuration#builder()] that sets the
    /// changeable settings and repeats every other setting the connection was created with, certificates aside.
    ///
    /// @param newConfiguration the configuration
    /// @throws InvalidStateException        if the connection is closed
    /// @throws InvalidModificationException if a fixed setting differs
    public void setConfiguration(Configuration newConfiguration) {
        logContext.run(() -> {
            Objects.requireNonNull(newConfiguration, "newConfiguration cannot be null");
            synchronized (lock) {
                checkOpen();
                var current = configuration;
                var keepsCertificates = newConfiguration.certificates().isEmpty();
                if (current.bundlePolicy() != newConfiguration.bundlePolicy()
                        || current.rtcpMuxPolicy() != newConfiguration.rtcpMuxPolicy()
                        || !keepsCertificates && !current.certificates().equals(newConfiguration.certificates())
                        || current.iceLite() != newConfiguration.iceLite()
                        || !current.dtlsVersions().equals(newConfiguration.dtlsVersions())
                        || !current.srtpProfiles().equals(newConfiguration.srtpProfiles())
                        || !current.codecs().equals(newConfiguration.codecs())
                        || !current.headerExtensions().equals(newConfiguration.headerExtensions())
                        || current.remoteTrackMode() != newConfiguration.remoteTrackMode()
                        || !current.networkStack().equals(newConfiguration.networkStack())
                        || current.threadFactory() != newConfiguration.threadFactory()
                        || current.clock() != newConfiguration.clock()
                        || current.congestionControllerFactory() != newConfiguration.congestionControllerFactory()
                        || current.iceAgentCustomizer() != newConfiguration.iceAgentCustomizer()
                        || current.dtlsConfigCustomizer() != newConfiguration.dtlsConfigCustomizer()
                        || current.rtpTransportFactory() != newConfiguration.rtpTransportFactory()
                        || !current.packetClassifier().equals(newConfiguration.packetClassifier())
                        || !current.payloadFormats().equals(newConfiguration.payloadFormats())
                        || current.tcpCandidates() != newConfiguration.tcpCandidates()
                        || current.loopbackCandidates() != newConfiguration.loopbackCandidates()
                        || current.addressFilter() != newConfiguration.addressFilter()
                        || current.remoteAddressFilter() != newConfiguration.remoteAddressFilter()
                        || current.linkLocalCandidates() != newConfiguration.linkLocalCandidates()
                        || current.virtualInterfaceCandidates() != newConfiguration.virtualInterfaceCandidates()
                        || current.maxCandidatePairs() != newConfiguration.maxCandidatePairs()
                        || !current.networkPollInterval().equals(newConfiguration.networkPollInterval())
                        || !current.portRange().equals(newConfiguration.portRange())
                        || !current.announcedAddresses().equals(newConfiguration.announcedAddresses())
                        || !current.udpMuxes().equals(newConfiguration.udpMuxes())
                        || !current.tcpMuxes().equals(newConfiguration.tcpMuxes())
                        || !current.dataChannels().withThreadFactory(current.threadFactory())
                                .withClock(current.clock()).equals(newConfiguration.dataChannels()
                                        .withThreadFactory(current.threadFactory()).withClock(current.clock()))) {
                    throw new InvalidModificationException("only the ICE servers, the ICE transport and host "
                            + "candidate policies, the candidate pool size, the bitrates and the handshake timeout can "
                            + "change");
                }
                if (current.iceCandidatePoolSize() != newConfiguration.iceCandidatePoolSize()
                        && engine.localDescription().isPresent()) {
                    throw new InvalidModificationException("the candidate pool size is fixed once a local description "
                            + "is applied");
                }
                var updated = keepsCertificates && !current.certificates().isEmpty()
                        ? newConfiguration.toBuilder().certificates(current.certificates()).build()
                        : newConfiguration;
                configuration = updated;
                backend.updateConfiguration(updated);
            }
        });
    }


    /// Sends a track, the W3C `addTrack`: reuses a transceiver of the track's kind that never sent and is not
    /// stopped, or creates a `SENDRECV` one.
    ///
    /// @param track   the track
    /// @param streams the ids of the media streams the peer sees the track in, each 1 to 64 visible ASCII
    ///                characters other than `-`
    /// @return the sender of the track
    /// @throws IllegalArgumentException if a stream id is not a valid `a=msid` id
    /// @throws InvalidStateException    if the connection is closed
    /// @throws InvalidAccessException   if a sender of the connection already sends the track, or another track with
    ///                                  the same id, which `a=msid` could not tell apart
    /// @throws OperationErrorException  if [Configuration#codecs()] has no media codec of the track's kind, which
    ///                                  would leave its media section with no format to offer
    public RtpSender addTrack(LocalTrack track, List<String> streams) {
        return logContext.call(() -> {
            Objects.requireNonNull(track, "track cannot be null");
            Objects.requireNonNull(streams, "streams cannot be null");
            if (streams.stream().anyMatch(Objects::isNull)) {
                throw new NullPointerException("streams cannot contain null");
            }
            var streamIds = RtpSender.distinct(streams);
            synchronized (lock) {
                checkOpen();
                requireMediaCodec(track.kind());
                for (var transceiver : transceivers) {
                    if (!transceiver.stopped && transceiver.sender().trackOrNull() == track) {
                        throw new InvalidAccessException("the track is already sent");
                    }
                }
                requireUniqueTrackId(track);
                for (var transceiver : transceivers) {
                    if (transceiver.kind() == track.kind() && !transceiver.stopping && !transceiver.stopped
                            && transceiver.sender().trackOrNull() == null && !transceiver.hasEverSent) {
                        var sender = transceiver.sender();
                        sender.setTrack(track);
                        sender.setStreams(streamIds);
                        transceiver.usedByAddTrack = true;
                        if (!transceiver.direction.sends()) {
                            transceiver.direction = TransceiverDirection.of(true, transceiver.direction.receives());
                        }
                        updateNegotiationNeeded();
                        return sender;
                    }
                }
                var transceiver = newTransceiver(track.kind(), TransceiverDirection.SENDRECV, streamIds, List.of(),
                        Optional.empty());
                transceiver.usedByAddTrack = true;
                transceiver.sender().setTrack(track);
                updateNegotiationNeeded();
                return transceiver.sender();
            }
        });
    }

    /// Sends a track, the W3C `addTrack`, as [#addTrack(LocalTrack, List)] does.
    ///
    /// @param track     the track
    /// @param streamIds the ids of the media streams the peer sees the track in, each 1 to 64 visible ASCII
    ///                  characters other than `-`; none for a track in no stream
    /// @return the sender of the track
    /// @throws IllegalArgumentException if a stream id is not a valid `a=msid` id
    /// @throws InvalidStateException    if the connection is closed
    /// @throws InvalidAccessException   if a sender of the connection already sends the track, or another track with
    ///                                  the same id
    /// @throws OperationErrorException  if [Configuration#codecs()] has no media codec of the track's kind
    public RtpSender addTrack(LocalTrack track, String... streamIds) {
        Objects.requireNonNull(streamIds, "streamIds cannot be null");
        return addTrack(track, Arrays.asList(streamIds));
    }

    /// Stops sending a sender's track, the W3C `removeTrack`: detaches the track and drops the sending half of the
    /// transceiver's direction, which makes a negotiation needed.
    ///
    /// A sender whose transceiver is stopping or stopped, or was removed by a negotiation that rejected its section
    /// or by a rollback, is left as it is.
    ///
    /// @param sender the sender
    /// @throws InvalidStateException  if the connection is closed
    /// @throws InvalidAccessException if the sender belongs to another connection
    public void removeTrack(RtpSender sender) {
        logContext.run(() -> {
            Objects.requireNonNull(sender, "sender cannot be null");
            synchronized (lock) {
                checkOpen();
                if (sender.connection() != this) {
                    throw new InvalidAccessException("the sender belongs to another connection");
                }
                var transceiver = transceivers.stream().filter(candidate -> candidate.sender() == sender).findFirst()
                        .orElse(null);
                if (transceiver == null || transceiver.stopping || transceiver.stopped
                        || sender.trackOrNull() == null) {
                    return;
                }
                sender.setTrack(null);
                transceiver.direction = TransceiverDirection.of(false, transceiver.direction.receives());
                updateNegotiationNeeded();
            }
        });
    }

    /// Adds a `SENDRECV` transceiver of a media kind, without a track, the W3C `addTransceiver`.
    ///
    /// @param kind the media kind
    /// @return the transceiver
    /// @throws InvalidStateException   if the connection is closed
    /// @throws OperationErrorException if [Configuration#codecs()] has no media codec of `kind`
    public RtpTransceiver addTransceiver(MediaKind kind) {
        return addTransceiver(kind, TransceiverInit.of(TransceiverDirection.SENDRECV));
    }

    /// Adds a `SENDRECV` transceiver that sends a track, the W3C `addTransceiver`.
    ///
    /// @param track the track
    /// @return the transceiver
    /// @throws InvalidStateException   if the connection is closed
    /// @throws OperationErrorException if [Configuration#codecs()] has no media codec of the track's kind
    public RtpTransceiver addTransceiver(LocalTrack track) {
        return addTransceiver(track, TransceiverInit.of(TransceiverDirection.SENDRECV));
    }

    /// Adds a transceiver of a media kind, without a track, the W3C `addTransceiver`.
    ///
    /// @param kind the media kind
    /// @param init the options
    /// @return the transceiver
    /// @throws IllegalArgumentException if a video encoding sets `adaptivePtime`
    /// @throws OperationErrorException  if an encoding sets a `scalabilityMode` no codec of its kind supports, as
    ///                                  `setParameters` refuses it, more than one encoding is active and an active
    ///                                  one has an S scalability mode, an encoding names a `codec` that matches none of
    ///                                  the codecs of [#getCapabilities(MediaKind)], or [Configuration#codecs()] has
    ///                                  no media codec of the kind
    /// @throws InvalidStateException    if the connection is closed
    public RtpTransceiver addTransceiver(MediaKind kind, TransceiverInit init) {
        return logContext.call(() -> {
            Objects.requireNonNull(kind, "kind cannot be null");
            Objects.requireNonNull(init, "init cannot be null");
            synchronized (lock) {
                checkOpen();
                requireMediaCodec(kind);
                var transceiver = newTransceiver(kind, init.direction(), init.streams(), init.sendEncodings(),
                        init.remoteTrackMode());
                transceiver.applyInit(init);
                updateNegotiationNeeded();
                return transceiver;
            }
        });
    }

    /// Adds a transceiver that sends a track, the W3C `addTransceiver`.
    ///
    /// @param track the track
    /// @param init  the options
    /// @return the transceiver
    /// @throws IllegalArgumentException if a video encoding sets `adaptivePtime`
    /// @throws OperationErrorException  if an encoding sets a `scalabilityMode` no codec of its kind supports, as
    ///                                  `setParameters` refuses it, more than one encoding is active and an active
    ///                                  one has an S scalability mode, an encoding names a `codec` that matches none of
    ///                                  the codecs of [#getCapabilities(MediaKind)], or [Configuration#codecs()] has
    ///                                  no media codec of the kind
    /// @throws InvalidAccessException   if a sender of the connection sends another track with the same id, which
    ///                                  `a=msid` could not tell apart
    /// @throws InvalidStateException    if the connection is closed
    public RtpTransceiver addTransceiver(LocalTrack track, TransceiverInit init) {
        return logContext.call(() -> {
            Objects.requireNonNull(track, "track cannot be null");
            Objects.requireNonNull(init, "init cannot be null");
            synchronized (lock) {
                checkOpen();
                requireMediaCodec(track.kind());
                requireUniqueTrackId(track);
                var transceiver = newTransceiver(track.kind(), init.direction(), init.streams(), init.sendEncodings(),
                        init.remoteTrackMode());
                transceiver.applyInit(init);
                transceiver.sender().setTrack(track);
                updateNegotiationNeeded();
                return transceiver;
            }
        });
    }

    /// Refuses a track whose id a sender of the connection already announces for another track: two media sections
    /// with the same `a=msid` stream and track id are not permitted, and the peer could not tell the tracks apart.
    /// The same track sent by several transceivers keeps one id, as W3C `addTransceiver` allows; the caller holds
    /// the lock.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8830.html RFC 8830: WebRTC MediaStream Identification in the Session Description Protocol
    private void requireUniqueTrackId(LocalTrack track) {
        for (var transceiver : transceivers) {
            var sent = transceiver.sender().trackOrNull();
            if (!transceiver.stopped && sent != null && sent != track && sent.id().equals(track.id())) {
                throw new InvalidAccessException("another track with the id " + track.id() + " is already sent");
            }
        }
    }

    /// {@return whether a sender of the connection other than `sender`, whose transceiver is not stopped, announces
    /// `trackId` in `a=msid`; the caller holds the lock}
    boolean isMsidTrackIdTaken(RtpSender sender, String trackId) {
        for (var transceiver : transceivers) {
            var other = transceiver.sender();
            if (other != sender && !transceiver.stopped
                    && other.fixedMsidTrackId().filter(trackId::equals).isPresent()) {
                return true;
            }
        }
        return false;
    }

    /// Brings the media sources up to the tracks the senders of the transceivers not yet stopped hold: webrtc-stats
    /// creates a source when a track is attached to a sender of the connection and ends it once the track is attached
    /// to none; the caller holds [#lock]. Once the connection is closed the sources stay as they were: [#close()]
    /// stops every transceiver but leaves each sender its track, so the tracks are still attached and the objects
    /// that name their sources keep naming them.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    void refreshMediaSources() {
        if (closed) {
            return;
        }
        var tracks = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<LocalTrack, Boolean>());
        for (var transceiver : transceivers) {
            var track = transceiver.sender().trackOrNull();
            if (track != null && !transceiver.stopped) {
                tracks.add(track);
            }
        }
        mediaSources.update(tracks, configuration.clock().nanos());
    }

    /// {@return the transceivers, in creation order; a stopped one disappears once the negotiation that rejects its
    /// section completes}
    public List<RtpTransceiver> getTransceivers() {
        synchronized (lock) {
            return List.copyOf(transceivers);
        }
    }

    /// {@return the senders of the transceivers that are not stopped}
    public List<RtpSender> getSenders() {
        synchronized (lock) {
            return transceivers.stream().filter(transceiver -> !transceiver.stopped).map(RtpTransceiver::sender)
                    .toList();
        }
    }

    /// {@return the receivers of the transceivers that are not stopped}
    public List<RtpReceiver> getReceivers() {
        synchronized (lock) {
            return transceivers.stream().filter(transceiver -> !transceiver.stopped).map(RtpTransceiver::receiver)
                    .toList();
        }
    }

    /// Creates a reliable, ordered data channel with the default options, the W3C `createDataChannel`. It behaves as
    /// [#createDataChannel(String, DataChannelInit)] with [DataChannelInit#reliable()].
    ///
    /// @param label the channel label, at most 65535 UTF-8 bytes
    /// @return the channel, which opens once the data section is negotiated and SCTP is established
    /// @throws IllegalArgumentException if the label is longer than 65535 UTF-8 bytes
    /// @throws InvalidStateException    if the connection is closed
    /// @throws OperationErrorException  if no stream id is left
    public DataChannel createDataChannel(String label) {
        return createDataChannel(label, DataChannelInit.reliable());
    }

    /// Creates a data channel, the W3C `createDataChannel`. The first channel makes a negotiation needed.
    ///
    /// @param label the channel label, at most 65535 UTF-8 bytes
    /// @param init  the options
    /// @return the channel, which opens once the data section is negotiated and SCTP is established
    /// @throws IllegalArgumentException if the label or protocol is longer than 65535 UTF-8 bytes, both
    ///                                  retransmission limits are set, a negotiated channel has no id, or the id is
    ///                                  above 65534
    /// @throws InvalidStateException    if the connection is closed
    /// @throws OperationErrorException  if a negotiated id is already in use or, once SCTP is established, not below
    ///                                  the association's stream count, or no stream id is left
    public DataChannel createDataChannel(String label, DataChannelInit init) {
        return logContext.call(() -> {
            Objects.requireNonNull(label, "label cannot be null");
            Objects.requireNonNull(init, "init cannot be null");
            // Measured as the USVStrings the channel sends, an unpaired surrogate as the three bytes of U+FFFD
            if (UsvString.utf8Length(label) > 65535 || UsvString.utf8Length(init.protocol()) > 65535) {
                throw new IllegalArgumentException("labels and protocols are at most 65535 bytes");
            }
            if (init.maxRetransmits().isPresent() && init.maxPacketLifeTime().isPresent()) {
                throw new IllegalArgumentException("maxRetransmits and maxPacketLifeTime are mutually exclusive");
            }
            if (init.negotiated() && init.id().isEmpty()) {
                throw new IllegalArgumentException("a negotiated channel needs an id");
            }
            if (init.id().isPresent() && (init.id().getAsInt() < 0 || init.id().getAsInt() > 65534)) {
                throw new IllegalArgumentException("data channel ids are within 0..65534");
            }
            synchronized (lock) {
                checkOpen();
                engine.requestData();
                var channel = backend.createDataChannel(label, init);
                updateNegotiationNeeded();
                return channel;
            }
        });
    }


    /// {@return a snapshot of every statistic of the connection, the W3C `getStats()`}
    ///
    /// Every timestamp of a report, the report's own and those of the remote objects included, is a reading of the
    /// connection's [Configuration#clock()] counted from the wall-clock time at which the connection was created, as
    /// webrtc-stats measures timestamps on a monotonic timeline: a step of the wall clock after the creation does not
    /// show in them, and no object is stamped after the report that holds it.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    public StatsReport getStats() {
        return logContext.call(() -> {
            MonotonicClock clock;
            synchronized (lock) {
                clock = configuration.clock();
            }
            // read before anything is measured, and converted through the connection's anchor like every stamp the
            // backend converts, so the report and all its objects share one base however the wall clock moves
            var nowNanos = clock.nanos();
            var now = clockAnchor.instantOf(nowNanos);
            var objects = new ArrayList<RtcStats>();
            List<MediaSources.Source> sources;
            synchronized (lock) {
                refreshMediaSources();
                sources = mediaSources.sources();
            }
            // the outbound streams name the sources of this snapshot only, so every id they name is reported
            var transports = backend.statistics(now, nowNanos, clockAnchor,
                    track -> MediaSources.idOf(sources, track));
            synchronized (lock) {
                objects.add(new PeerConnectionStats("P", now, dataChannelsOpened.get(), dataChannelsClosed.get()));
            }
            for (var source : sources) {
                objects.add(StatsMapper.mediaSource(now, nowNanos, source));
            }
            objects.addAll(transports);
            return StatsReport.of(objects);
        });
    }

    /// {@return the statistics of one sender and the objects they reference}
    StatsReport getStats(RtpSender sender) {
        List<Long> sources;
        synchronized (lock) {
            sources = sender.layers().stream().map(Negotiated.SendLayer::ssrc).toList();
        }
        return StatsSelection.selectSender(getStats(), sources);
    }

    /// {@return the statistics of one receiver and the objects they reference}
    StatsReport getStats(RtpReceiver receiver) {
        return StatsSelection.selectReceiver(getStats(), receiver.track().id());
    }


    /// {@return a stream of the connection's events}
    ///
    /// Each call opens a new stream. The first stream ever opened (by this method or [#addListener(Consumer)])
    /// receives every event raised since the connection was created, so it may be opened after the calls that raise
    /// the first candidates and tracks; later streams receive the events raised from their opening on. A stream
    /// ends when the connection closes.
    public EventStream<PeerConnectionEvent> events() {
        return events.open();
    }

    /// Calls `listener` with every event, in order, on a thread of the configured factory; the first stream opened
    /// on the connection also gets the events raised before it, as [#events()] describes.
    ///
    /// The listener queues at most [EventSource#DEFAULT_CAPACITY] events it has not handled yet: one that
    /// falls further behind (blocked on a signaling write, a decoder or a lock) loses the oldest, which
    /// [Subscription#dropped()] counts, except the events the class doc lists as kept.
    ///
    /// @param listener the listener; one that throws a [RuntimeException] is logged and keeps receiving the
    ///                 following events
    /// @return the registration, which stops the listener when closed
    /// @throws IllegalStateException if the configured factory refuses to create the thread
    public Subscription addListener(Consumer<? super PeerConnectionEvent> listener) {
        return logContext.call(() -> {
            return events.addListener(listener, configuration.threadFactory());
        });
    }

    /// Waits until the connection reaches `state`, the blocking counterpart of the W3C `connectionstatechange`
    /// event.
    ///
    /// Only `CLOSED` is terminal. `FAILED` is not: [#close()] leaves it for `CLOSED`, and an ICE restart
    /// ([#restartIce()] and a new exchange) for `CONNECTING` and then `CONNECTED`. A wait that starts while the
    /// connection is `FAILED` therefore runs until the state is reached or the timeout elapses, while a wait for a
    /// state other than `CLOSED` that sees the connection fail ends at once.
    ///
    /// @param state   the state to wait for
    /// @param timeout the longest time to wait
    /// @return `true` once the connection is in `state`; `false` when the timeout elapsed, the connection closed
    ///         while waiting for another state, or it entered `FAILED` during a wait for a state other than `CLOSED`
    /// @throws InterruptedException if the calling thread is interrupted while waiting
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    public boolean awaitConnectionState(PeerConnectionState state, Duration timeout) throws InterruptedException {
        Objects.requireNonNull(state, "state cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var sawNonFailed = new boolean[]{false};
        return await(timeout, () -> {
            var current = connectionState;
            if (current == state) {
                return Optional.of(true);
            }
            if (current == PeerConnectionState.CLOSED) {
                return Optional.of(false);
            }
            if (current != PeerConnectionState.FAILED) {
                sawNonFailed[0] = true;
                return Optional.empty();
            }
            return sawNonFailed[0] && state != PeerConnectionState.CLOSED ? Optional.of(false) : Optional.empty();
        });
    }

    /// Waits until every transport finished gathering candidates, so [#localDescription()] holds them all, as a
    /// peer that does not trickle (WHIP, WHEP) needs.
    ///
    /// @param timeout the longest time to wait
    /// @return `true` once the gathering state is `COMPLETE`, or at once when the applied local description gives no
    ///         section a transport (it has no media section, or rejects every one), since it then already holds
    ///         every candidate there is; `false` when the timeout elapsed or the connection closed
    /// @throws InterruptedException if the calling thread is interrupted while waiting
    public boolean awaitIceGatheringComplete(Duration timeout) throws InterruptedException {
        Objects.requireNonNull(timeout, "timeout cannot be null");
        return await(timeout, () -> {
            if (iceGatheringState == IceGatheringState.COMPLETE || engine.gathersNothing()) {
                return Optional.of(true);
            }
            return closed ? Optional.of(false) : Optional.empty();
        });
    }

    /// Waits on [#lock] until `outcome` decides, or the timeout elapses (`false`).
    private boolean await(Duration timeout, Supplier<Optional<Boolean>> outcome) throws InterruptedException {
        var deadline = System.nanoTime() + saturatedNanos(timeout);
        synchronized (lock) {
            while (true) {
                var decided = outcome.get();
                if (decided.isPresent()) {
                    return decided.get();
                }
                var left = deadline - System.nanoTime();
                if (left <= 0) {
                    return false;
                }
                lock.wait(Math.max(1, left / 1_000_000));
            }
        }
    }

    /// {@return `timeout` in nanoseconds, floored at zero and capped far below overflow}
    private static long saturatedNanos(Duration timeout) {
        return Timeouts.nanos(timeout);
    }

    /// {@return the SCTP transport of the data channels, the W3C `RTCPeerConnection.sctp`, or an empty optional
    /// until a description proposes a data section}
    ///
    /// A local offer with a data section makes it present, in state [SctpTransportState#CONNECTING] over the DTLS
    /// transport the offer proposes, as the W3C "set the session description" steps create it for an offer; a
    /// rollback of that offer, when the last completed exchange negotiated no data section, empties it again. The
    /// answerer's transports exist once its local answer is applied, so a remote offer makes it present then, as it
    /// does the transports of the receivers. The same object is returned for as long as the data section runs on
    /// one transport. After [#close()] the transport stays, in state [SctpTransportState#CLOSED] over a closed DTLS
    /// transport.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    public Optional<PeerSctpTransport> sctp() {
        return backend.sctpTransport();
    }

    /// Closes the connection, the W3C `close`: stops every transceiver, closes the transports and data channels,
    /// and ends the event streams. Idempotent; never throws, whatever a transport does while closing.
    ///
    /// Every event source the connection owns raises its final `CLOSED` state before its streams end: the
    /// connection raises [PeerConnectionEvent.IceConnectionStateChanged] and
    /// [PeerConnectionEvent.ConnectionStateChanged] to `CLOSED`, then a last
    /// [PeerConnectionEvent.SignalingStateChanged] to `CLOSED`; each [PeerIceTransport], [PeerDtlsTransport] and
    /// [PeerSctpTransport] raises its `CLOSED` state, and each open data channel its close. A source already in
    /// `CLOSED` raises nothing more.
    ///
    /// The connection's states are `CLOSED` and its data channels closed before anything waits; a signaling method
    /// called meanwhile waits for `close`, as the W3C operations chain orders them, and the final event follows the
    /// waits. The data channels close abruptly and each SCTP association is aborted, as W3C "close the connection"
    /// requires: no queued message is sent and nothing waits for the peer's SCTP. `close` returns once the
    /// transports are closed, so their sockets and threads are released by then, except an established ICE-TCP
    /// connection: it lingers, writing what is still queued (the DTLS `close_notify`) and discarding what it reads,
    /// until the peer ends its side or at most five seconds, since closing it over unread bytes would reset it and
    /// make the peer discard the goodbye. With every transport closing in
    /// parallel, the one network wait left is up to about a second while a TURN client waits for an allocation still
    /// in progress. An interrupt ends that wait at once and stays set; the transports then finish closing on threads
    /// of the configured factory.
    ///
    /// @apiNote An application closing many connections at once, such as a server whose peers all leave, closes each
    ///          on a thread of its own (a virtual thread is enough) instead of paying the waits one after the other.
    /// @implNote This implementation raises the final `CLOSED` states, which W3C "close the connection" sets without
    ///           firing an event, so that an application that follows any one source sees the teardown on it as an
    ///           event and not only as the end of the stream, whichever source it follows.
    @Override
    public void close() {
        logContext.run(() -> {
            operations.lock();
            try {
                List<RtpTransceiver> stopped;
                boolean iceChanged;
                boolean connectionChanged;
                synchronized (lock) {
                    if (closed) {
                        return;
                    }
                    closed = true;
                    iceChanged = iceConnectionState != IceTransportState.CLOSED;
                    connectionChanged = connectionState != PeerConnectionState.CLOSED;
                    stopped = List.copyOf(transceivers);
                    for (var transceiver : stopped) {
                        if (!transceiver.stopped) {
                            transceiver.closed = true;
                        }
                        transceiver.stopped = true;
                        transceiver.stopping = false;
                        transceiver.currentDirection = null;
                    }
                    iceConnectionState = IceTransportState.CLOSED;
                    connectionState = PeerConnectionState.CLOSED;
                    lock.notifyAll();
                }
                try {
                    for (var transceiver : stopped) {
                        closeQuietly(transceiver.sender()::close, "a sender");
                        closeQuietly(transceiver.receiver().track()::end, "a remote track");
                    }
                    synchronized (lock) {
                        closeQuietly(engine::close, "the negotiation engine");
                    }
                    closeQuietly(backend::close, "the transports");
                } finally {
                    Diagnostics.peerConnectionState(logContext, "connection", PeerConnectionState.CLOSED);
                    Diagnostics.peerConnectionState(logContext, "iceConnection", IceTransportState.CLOSED);
                    Diagnostics.peerConnectionState(logContext, "signaling", SignalingState.CLOSED);
                    if (iceChanged) {
                        events.publish(new PeerConnectionEvent.IceConnectionStateChanged(IceTransportState.CLOSED));
                    }
                    if (connectionChanged) {
                        events.publish(new PeerConnectionEvent.ConnectionStateChanged(PeerConnectionState.CLOSED));
                    }
                    events.publish(new PeerConnectionEvent.SignalingStateChanged(SignalingState.CLOSED));
                    events.end();
                }
            } finally {
                releaseOperations();
            }
        });
    }

    /// Runs one step of [#close()], logging a failure at `DEBUG` instead of propagating it.
    private static void closeQuietly(Runnable step, String what) {
        try {
            step.run();
        } catch (RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> what + " failed to close", exception);
        }
    }


    /// {@return the lock the transceivers synchronize on}
    Object lock() {
        return lock;
    }

    /// {@return the backend}
    PeerBackend backend() {
        return backend;
    }

    /// {@return the origin through which a reading of the connection's clock becomes an instant}
    ClockAnchor clockAnchor() {
        return clockAnchor;
    }

    /// {@return the configuration; the caller holds the lock}
    Configuration configuration() {
        return configuration;
    }

    /// {@return the live transceiver list; the caller holds the lock}
    List<RtpTransceiver> transceiverList() {
        return transceivers;
    }

    /// Fails when the connection is closed.
    void checkOpen() {
        if (closed) {
            throw new InvalidStateException("the connection is closed");
        }
    }

    /// Fails when the configuration has no media codec of `kind` (only repair, redundancy or telephone-event formats,
    /// or none): a section of that kind would have no format to offer, and an `m=` line needs one (RFC 8866).
    ///
    /// @throws OperationErrorException if there is no such codec
    /// @spec https://www.rfc-editor.org/rfc/rfc8866.html RFC 8866: SDP: Session Description Protocol
    private void requireMediaCodec(MediaKind kind) {
        var found = codecCapabilities(kind).stream().anyMatch(codec -> !CodecCatalog.isAuxiliary(codec)
                && !CodecCatalog.subtype(codec).equals(CodecCatalog.TELEPHONE_EVENT));
        if (!found) {
            throw new OperationErrorException("the configuration has no " + kind.name().toLowerCase(Locale.ROOT)
                    + " codec");
        }
    }

    /// {@return the codec capabilities of `kind`: the configured codecs of that kind}
    List<Codec> codecCapabilities(MediaKind kind) {
        return CodecCatalog.ofKind(configuration.codecs(), kind);
    }

    /// {@return a new encoding with fresh, unique media, retransmission and FlexFEC sources}
    Negotiated.SendLayer allocateLayer(Encoding encoding) {
        var ssrc = newSsrc();
        var rtx = newSsrc();
        var fec = newSsrc();
        return new Negotiated.SendLayer(encoding.rid(), ssrc, OptionalLong.of(rtx), OptionalLong.of(fec), encoding);
    }

    /// Frees the media, retransmission and FlexFEC sources of an encoding the connection no longer sends, so a later
    /// encoding may take them; the caller holds the lock.
    void releaseLayer(Negotiated.SendLayer layer) {
        ssrcs.remove(layer.ssrc());
        layer.rtxSsrc().ifPresent(ssrcs::remove);
        layer.fecSsrc().ifPresent(ssrcs::remove);
    }

    /// {@return a synchronization source no stream of the connection uses}
    private long newSsrc() {
        while (true) {
            var candidate = random.nextLong(1, 0x1_0000_0000L);
            if (ssrcs.add(candidate)) {
                return candidate;
            }
        }
    }

    /// Creates and registers a transceiver whose remote track delivers media in `mode`, or in the configuration's
    /// mode when it is empty.
    ///
    /// The encodings are checked as `setParameters` checks them later: a scalability mode must be one a codec of the
    /// kind supports, and an active encoding in an S mode cannot sit beside another active encoding. An audio
    /// transceiver keeps its first encoding only, since browsers accept no audio simulcast, and drops
    /// `scaleResolutionDownBy` and `maxFramerate`, as webrtc-pc `addTransceiver` does; a lone encoding of either kind
    /// loses its RTP stream id, as the description signals none for it.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private RtpTransceiver newTransceiver(MediaKind kind, TransceiverDirection direction, List<String> streams,
                                          List<Encoding> encodings, Optional<RemoteTrackMode> mode) {
        if (kind != MediaKind.AUDIO && encodings.stream().anyMatch(Encoding::adaptivePtime)) {
            throw new IllegalArgumentException("adaptivePtime applies to audio encodings only");
        }
        var capabilities = codecCapabilities(kind);
        for (var encoding : encodings) {
            if (encoding.codec().isPresent() && capabilities.stream()
                    .noneMatch(codec -> CodecCatalog.matches(codec, encoding.codec().get()))) {
                throw new OperationErrorException("no " + kind + " codec capability matches " + encoding.codec().get());
            }
        }
        var codecNames = capabilities.stream()
                .map(codec -> codec.name().toLowerCase(java.util.Locale.ROOT)).collect(Collectors.toSet());
        for (var encoding : encodings) {
            encoding.scalabilityMode().ifPresent(value -> RtpSender.checkScalabilityMode(kind, value,
                    encoding.codec(), codecNames, OperationErrorException::new));
        }
        if (RtpSender.combinesSModeWithSimulcast(encodings)) {
            throw new OperationErrorException("an active encoding in an S scalability mode cannot be combined with "
                    + "other active encodings");
        }
        if (kind == MediaKind.AUDIO && !encodings.isEmpty()) {
            encodings = List.of(encodings.getFirst().withoutScaleResolutionDownBy().withoutMaxFramerate());
        }
        if (encodings.size() == 1) {
            encodings = List.of(encodings.getFirst().withoutRid());
        }
        var defaultScales = kind == MediaKind.VIDEO && encodings.size() > 1
                && encodings.stream().allMatch(encoding -> encoding.scaleResolutionDownBy().isEmpty());
        var sender = new RtpSender(this, kind, streams, kind == MediaKind.VIDEO ? withDefaultScales(encodings)
                : encodings);
        sender.defaultScales = defaultScales;
        var receiver = new RtpReceiver(this, kind, UUID.randomUUID().toString(),
                mode.orElse(configuration.remoteTrackMode()));
        var transceiver = new RtpTransceiver(this, kind, direction, sender, receiver);
        transceivers.add(transceiver);
        return transceiver;
    }

    /// {@return the video encodings with the resolution divisors `addTransceiver` gives the ones that have none}
    ///
    /// When no encoding sets one, encoding `i` of `n` gets `2^(n - i - 1)`, so the layers go from the smallest to
    /// the full resolution; otherwise each encoding without one gets `1`.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    static List<Encoding> withDefaultScales(List<Encoding> encodings) {
        var none = encodings.stream().allMatch(encoding -> encoding.scaleResolutionDownBy().isEmpty());
        var result = new ArrayList<Encoding>(encodings.size());
        for (var index = 0; index < encodings.size(); index++) {
            var encoding = encodings.get(index);
            if (encoding.scaleResolutionDownBy().isPresent()) {
                result.add(encoding);
            } else {
                result.add(encoding.withScaleResolutionDownBy(none
                        ? Math.scalb(1.0, encodings.size() - index - 1) : 1.0));
            }
        }
        return List.copyOf(result);
    }

    /// Creates a `RECVONLY` transceiver for a section of a remote offer no transceiver takes.
    RtpTransceiver createRemoteTransceiver(MediaKind kind) {
        var transceiver = newTransceiver(kind, TransceiverDirection.RECVONLY, List.of(), List.of(), Optional.empty());
        transceiver.createdByRemote = true;
        return transceiver;
    }

    /// Removes a transceiver, as when its section is rejected after `stop()` or a rollback undoes its creation, and
    /// ends its DTMF sender's event streams and listeners: no tone is sent on it again, and [#close()] closes only
    /// the transceivers still listed.
    void removeTransceiver(RtpTransceiver transceiver) {
        transceivers.remove(transceiver);
        transceiver.sender().dtmf().ifPresent(DtmfSender::close);
        refreshMediaSources();
        for (var layer : transceiver.sender().layers()) {
            ssrcs.remove(layer.ssrc());
            layer.rtxSsrc().ifPresent(ssrcs::remove);
            layer.fecSsrc().ifPresent(ssrcs::remove);
        }
    }

    /// Raises the track event of a transceiver the peer started sending on.
    void announceTrack(RtpTransceiver transceiver, List<String> streams) {
        events.publish(new PeerConnectionEvent.Track(transceiver.receiver(), streams, transceiver));
    }

    /// Raises a change of the streams of a remote track the application was told of.
    void trackStreamsChanged(RtpTransceiver transceiver, List<String> streams, List<String> added,
                             List<String> removed) {
        events.publish(new PeerConnectionEvent.TrackStreamsChanged(transceiver.receiver(), streams, added, removed,
                transceiver));
    }

    /// Marks a transport as gathering as soon as it starts or restarts, so [#iceGatheringState()] does not report
    /// the previous generation's `COMPLETE` until the transport's own events arrive; the caller holds [#lock], which
    /// those events wait for, so they can only move the state on from here.
    void gatheringStarted(String transportId) {
        if (closed) {
            return;
        }
        gatheringStates.put(transportId, IceGatheringState.GATHERING);
        updateAggregateStates();
    }

    /// Raises a signaling state change.
    void signalingStateChanged(SignalingState state) {
        Diagnostics.peerConnectionState(logContext, "signaling", state);
        events.publish(new PeerConnectionEvent.SignalingStateChanged(state));
    }

    /// Recomputes whether a negotiation is needed and raises the event when it becomes needed.
    void updateNegotiationNeeded() {
        updateNegotiationNeeded(false);
    }

    /// Recomputes whether a negotiation is needed and raises the event when it becomes needed, or, right after a
    /// description returned the signaling state to `STABLE`, whenever it is still needed.
    ///
    /// A change made while an offer is in flight cannot be negotiated before the state is stable again, so the flag
    /// stays set across the exchange; on the return to stable the event is raised again if the flag is still needed,
    /// and the flag is cleared if it is not.
    ///
    /// @param returnedToStable whether a description just returned the signaling state to `STABLE`
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private void updateNegotiationNeeded(boolean returnedToStable) {
        if (closed) {
            return;
        }
        if (!returnedToStable && operations.isLocked() && !operations.isHeldByCurrentThread()) {
            // The W3C operations chain is not empty: the update waits for it to drain, as
            // [[UpdateNegotiationNeededFlagOnEmptyChain]] does, so an operation returning to stable raises the event
            // once
            negotiationNeededUpdatePending = true;
            return;
        }
        var needed = engine.isNegotiationNeeded();
        if (needed && (!negotiationNeeded || returnedToStable)) {
            negotiationNeeded = true;
            events.publish(new PeerConnectionEvent.NegotiationNeeded());
        } else if (!needed && engine.state() == SignalingState.STABLE) {
            negotiationNeeded = false;
        }
    }

    /// {@return the parameters of a sender, with a transaction id}
    RtpSendParameters sendParameters(RtpSender sender, String transactionId) {
        var media = negotiatedMedia(sender);
        var encodings = sender.layers().stream().map(Negotiated.SendLayer::encoding).toList();
        return new RtpSendParameters(transactionId, encodings, headerExtensions(media, true),
                new RtcpParameters(engine.cname(), media.map(Negotiated.Media::reducedSizeRtcp).orElse(false)),
                codecParameters(media.map(Negotiated.Media::formats)), sender.degradationPreference());
    }

    /// {@return the parameters of a receiver}
    RtpReceiveParameters receiveParameters(RtpReceiver receiver) {
        synchronized (lock) {
            var media = transceivers.stream().filter(transceiver -> transceiver.receiver() == receiver)
                    .map(transceiver -> transceiver.negotiated).filter(Objects::nonNull).findFirst();
            return new RtpReceiveParameters(headerExtensions(media, false),
                    new RtcpParameters(engine.cname(), media.map(Negotiated.Media::reducedSizeRtcp).orElse(false)),
                    codecParameters(media.map(Negotiated.Media::receiveFormats)));
        }
    }

    /// {@return the RTP stream ids of the simulcast layers the negotiated section of a receiver's transceiver receives}
    List<String> receiveRids(RtpReceiver receiver) {
        synchronized (lock) {
            return transceivers.stream().filter(transceiver -> transceiver.receiver() == receiver)
                    .map(transceiver -> transceiver.negotiated).filter(Objects::nonNull).findFirst()
                    .map(media -> media.receiveLayers().stream().flatMap(layer -> layer.rid().stream()).toList())
                    .orElse(List.of());
        }
    }

    /// {@return the negotiated section of a sender's transceiver}
    private Optional<Negotiated.Media> negotiatedMedia(RtpSender sender) {
        return transceivers.stream().filter(transceiver -> transceiver.sender() == sender)
                .map(transceiver -> transceiver.negotiated).filter(Objects::nonNull).findFirst();
    }

    /// {@return the header extensions of a negotiated section that this side sends, or receives, as the answer's
    /// direction of each states}
    private static List<RtpHeaderExtensionParameters> headerExtensions(Optional<Negotiated.Media> media,
                                                                       boolean send) {
        var result = new ArrayList<RtpHeaderExtensionParameters>();
        media.ifPresent(value -> value.extensions().entrySet().stream()
                .filter(entry -> {
                    var direction = value.extensionDirections().get(entry.getValue());
                    return direction == null || (send ? direction.sends() : direction.receives());
                })
                .sorted(Map.Entry.comparingByKey())
                .forEach(entry -> result.add(new RtpHeaderExtensionParameters(entry.getValue(), entry.getKey(), false))));
        return result;
    }

    /// {@return the payload formats of a negotiated section in the answer's order: the media codecs, and the RTX
    /// (with its `apt`), RED, FEC and telephone-event entries, as webrtc-pc lists them in `codecs`}
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private static List<RtpCodecParameters> codecParameters(Optional<List<Negotiated.CodecEntry>> formats) {
        var result = new ArrayList<RtpCodecParameters>();
        formats.ifPresent(value -> value.forEach(entry ->
                result.add(new RtpCodecParameters(entry.payloadType(), entry.codec(), entry.feedback()))));
        return result;
    }

    /// {@return whether a sender's transceiver currently sends}
    boolean isSending(RtpSender sender) {
        synchronized (lock) {
            return transceivers.stream().filter(transceiver -> transceiver.sender() == sender).findFirst()
                    .map(transceiver -> transceiver.currentDirection != null && transceiver.currentDirection.sends()
                            && !transceiver.stopping && !transceiver.stopped)
                    .orElse(false);
        }
    }

    /// {@return whether the negotiation of a sender's section agreed on a telephone-event format}
    boolean negotiatedTelephoneEvent(RtpSender sender) {
        synchronized (lock) {
            return negotiatedMedia(sender).filter(media -> !media.codecs().isEmpty())
                    .map(media -> !media.telephoneEvents().isEmpty()).orElse(false);
        }
    }

    /// {@return the DTLS transport of a sender's negotiated section}
    Optional<PeerDtlsTransport> transportOf(RtpSender sender) {
        return transportOf(transceiver -> transceiver.sender() == sender);
    }

    /// {@return the DTLS transport of a receiver's negotiated section}
    Optional<PeerDtlsTransport> transportOf(RtpReceiver receiver) {
        return transportOf(transceiver -> transceiver.receiver() == receiver);
    }

    /// {@return the DTLS transport of the negotiated section of the first transceiver `filter` accepts}
    private Optional<PeerDtlsTransport> transportOf(Predicate<RtpTransceiver> filter) {
        String transportId;
        synchronized (lock) {
            // Before an answer, the transport the applied local description proposes for the section, as webrtc-pc
            // sets [[SenderTransport]] and [[ReceiverTransport]] for a local description of any type
            transportId = transceivers.stream().filter(filter).findFirst()
                    .flatMap(transceiver -> transceiver.negotiated != null
                            ? Optional.of(transceiver.negotiated.transportId())
                            : Optional.ofNullable(transceiver.mid).flatMap(engine::localTransportOf))
                    .orElse(null);
        }
        return transportId == null ? Optional.empty() : backend.dtlsTransport(transportId);
    }

    /// {@return the lowercase names of the codecs [#sendCodecs(RtpSender)] lists; the caller holds the lock}
    Set<String> sendCodecNames(RtpSender sender) {
        return sendCodecs(sender).stream().map(codec -> codec.name().toLowerCase(java.util.Locale.ROOT))
                .collect(Collectors.toUnmodifiableSet());
    }

    /// {@return the codecs a sender can send, the webrtc-pc `choosableCodecs`: the negotiated ones, or before the
    /// first negotiation its transceiver's codec preferences, or the capabilities of its kind when it has none; the
    /// caller holds the lock}
    ///
    /// @spec https://www.w3.org/TR/webrtc/#dom-rtcrtpsender-setparameters WebRTC: Real-Time Communication in Browsers, setParameters
    List<Codec> sendCodecs(RtpSender sender) {
        var media = negotiatedMedia(sender);
        if (media.isPresent() && !media.get().codecs().isEmpty()) {
            return media.get().codecs().stream().map(Negotiated.CodecEntry::codec).toList();
        }
        var preferences = transceivers.stream().filter(transceiver -> transceiver.sender() == sender)
                .map(transceiver -> transceiver.codecPreferences).findFirst().orElse(List.of());
        return preferences.isEmpty() ? codecCapabilities(sender.kind()) : preferences;
    }

    /// Recomputes the aggregate gathering, ICE and connection states and raises their changes; the caller holds
    /// [#lock].
    private void updateAggregateStates() {
        if (closed) {
            return;
        }
        var gathering = aggregateGathering();
        if (gathering != iceGatheringState) {
            iceGatheringState = gathering;
            Diagnostics.peerConnectionState(logContext, "iceGathering", gathering);
            events.publish(new PeerConnectionEvent.IceGatheringStateChanged(gathering));
            if (gathering == IceGatheringState.COMPLETE) {
                events.publish(new PeerConnectionEvent.EndOfCandidates());
            }
        }
        var ice = aggregateIce();
        if (ice != iceConnectionState) {
            iceConnectionState = ice;
            Diagnostics.peerConnectionState(logContext, "iceConnection", ice);
            events.publish(new PeerConnectionEvent.IceConnectionStateChanged(ice));
        }
        var connection = aggregateConnection();
        if (connection != connectionState) {
            connectionState = connection;
            Diagnostics.peerConnectionState(logContext, "connection", connection);
            events.publish(new PeerConnectionEvent.ConnectionStateChanged(connection));
        }
        lock.notifyAll();
    }

    /// {@return the W3C `RTCIceGatheringState` of the transports}
    private IceGatheringState aggregateGathering() {
        var states = gatheringStates.values();
        if (states.contains(IceGatheringState.GATHERING)) {
            return IceGatheringState.GATHERING;
        }
        if (!states.isEmpty() && states.stream().allMatch(state -> state == IceGatheringState.COMPLETE)) {
            return IceGatheringState.COMPLETE;
        }
        return IceGatheringState.NEW;
    }

    /// {@return the W3C `RTCIceConnectionState` of the transports}
    private IceTransportState aggregateIce() {
        var states = iceStates.values();
        if (states.contains(IceTransportState.FAILED)) {
            return IceTransportState.FAILED;
        }
        if (states.contains(IceTransportState.DISCONNECTED)) {
            return IceTransportState.DISCONNECTED;
        }
        if (states.stream().allMatch(state -> state == IceTransportState.NEW || state == IceTransportState.CLOSED)) {
            return IceTransportState.NEW;
        }
        if (states.stream().anyMatch(state -> state == IceTransportState.NEW || state == IceTransportState.CHECKING)) {
            return IceTransportState.CHECKING;
        }
        if (states.stream().allMatch(state -> state == IceTransportState.COMPLETED
                || state == IceTransportState.CLOSED)) {
            return IceTransportState.COMPLETED;
        }
        return IceTransportState.CONNECTED;
    }

    /// {@return the W3C `RTCPeerConnectionState` of the transports}
    private PeerConnectionState aggregateConnection() {
        var ice = iceStates.values();
        var dtls = dtlsStates.values();
        if (ice.contains(IceTransportState.FAILED) || dtls.contains(DtlsState.FAILED)
                || !failedTransports.isEmpty()) {
            return PeerConnectionState.FAILED;
        }
        if (ice.contains(IceTransportState.DISCONNECTED)) {
            return PeerConnectionState.DISCONNECTED;
        }
        var iceIdle = ice.stream().allMatch(state -> state == IceTransportState.NEW
                || state == IceTransportState.CLOSED);
        var dtlsIdle = dtls.stream().allMatch(state -> state == DtlsState.NEW || state == DtlsState.CLOSED);
        if (iceIdle && dtlsIdle) {
            return PeerConnectionState.NEW;
        }
        var iceUp = ice.stream().allMatch(state -> state == IceTransportState.CONNECTED
                || state == IceTransportState.COMPLETED || state == IceTransportState.CLOSED);
        var dtlsUp = dtls.stream().allMatch(state -> state == DtlsState.CONNECTED || state == DtlsState.CLOSED);
        return iceUp && dtlsUp ? PeerConnectionState.CONNECTED : PeerConnectionState.CONNECTING;
    }

    /// {@return the connection's log identifier, the `pc-N` its log lines carry, and its signaling and connection
    /// states}
    @Override
    public String toString() {
        synchronized (lock) {
            return "PeerConnection[id=" + logContext.connection().orElse("?") + ", signalingState=" + engine.state()
                    + ", connectionState=" + connectionState + (closed ? ", closed" : "") + "]";
        }
    }

    /// Receives the backend's transport events.
    private final class BackendListener implements PeerBackend.Listener {
        @Override
        public void onLocalCandidate(String transportId, String candidate, Optional<URI> url,
                                     Optional<IceProtocol> relayProtocol) {
            synchronized (lock) {
                if (closed) {
                    return;
                }
                if (applyingLocalDescription) {
                    heldGathering.add(() -> onLocalCandidate(transportId, candidate, url, relayProtocol));
                    return;
                }
                engine.localCandidate(transportId, candidate).ifPresent(init -> events.publish(
                        new PeerConnectionEvent.IceCandidateGathered(init, url, relayProtocol)));
            }
        }

        @Override
        public void onGatheringState(String transportId, IceGatheringState state) {
            synchronized (lock) {
                if (closed) {
                    return;
                }
                // The end of candidates waits with the candidates held before it, and whatever follows a held
                // report waits behind it
                if (applyingLocalDescription && (state == IceGatheringState.COMPLETE || !heldGathering.isEmpty())) {
                    heldGathering.add(() -> onGatheringState(transportId, state));
                    return;
                }
                // A late event of a transport a rollback dropped
                if (!engine.gathers(transportId)) {
                    return;
                }
                if (state == IceGatheringState.COMPLETE) {
                    engine.localGatheringComplete(transportId).ifPresent(init -> events.publish(
                            new PeerConnectionEvent.IceCandidateGathered(init, Optional.empty(), Optional.empty())));
                }
                gatheringStates.put(transportId, state);
                updateAggregateStates();
            }
        }

        @Override
        public void onCandidateError(String transportId, Optional<String> address, OptionalInt port, URI server,
                                     int errorCode, String reason) {
            synchronized (lock) {
                if (closed) {
                    return;
                }
                events.publish(new PeerConnectionEvent.IceCandidateError(address, port, server, errorCode, reason));
            }
        }

        @Override
        public void onIceState(String transportId, IceTransportState state) {
            synchronized (lock) {
                if (closed || !iceStates.containsKey(transportId)) {
                    return;
                }
                iceStates.put(transportId, state);
                updateAggregateStates();
            }
        }

        @Override
        public void onDtlsState(String transportId, DtlsState state) {
            synchronized (lock) {
                if (closed || !dtlsStates.containsKey(transportId)) {
                    return;
                }
                dtlsStates.put(transportId, state);
                updateAggregateStates();
            }
        }

        @Override
        public void onDataChannel(DataChannel channel) {
            synchronized (lock) {
                if (closed) {
                    return;
                }
                events.publish(new PeerConnectionEvent.RemoteDataChannel(channel));
            }
        }

        @Override
        public boolean acceptsDataChannel() {
            return events.fewestRetained() < SctpTransport.MAX_PENDING_INCOMING_CHANNELS;
        }

        @Override
        public void onDataChannelOpened() {
            dataChannelsOpened.incrementAndGet();
        }

        @Override
        public void onDataChannelClosed() {
            dataChannelsClosed.incrementAndGet();
        }

        @Override
        public void onSsrcChanged(RtpSender sender, long oldSsrc, long newSsrc) {
            synchronized (lock) {
                if (closed) {
                    return;
                }
                ssrcs.add(newSsrc);
                sender.replaceSsrc(oldSsrc, newSsrc);
                updateNegotiationNeeded();
            }
        }

        @Override
        public void onTransportFailed(String transportId) {
            synchronized (lock) {
                if (closed || !dtlsStates.containsKey(transportId)) {
                    return;
                }
                failedTransports.add(transportId);
                updateAggregateStates();
            }
        }

        @Override
        public void onTransportRetrying(String transportId) {
            synchronized (lock) {
                if (closed || !dtlsStates.containsKey(transportId)) {
                    return;
                }
                failedTransports.remove(transportId);
                dtlsStates.replace(transportId, DtlsState.FAILED, DtlsState.NEW);
                updateAggregateStates();
            }
        }

        @Override
        public ClockAnchor clockAnchor() {
            return clockAnchor;
        }
    }
}
