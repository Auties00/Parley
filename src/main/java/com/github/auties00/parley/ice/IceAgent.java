package com.github.auties00.parley.ice;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.jfr.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.framing.FrameWriter;
import com.github.auties00.parley.ice.IcePath.RelayPath;
import com.github.auties00.parley.ice.IcePath.TcpActivePath;
import com.github.auties00.parley.ice.IcePath.TcpLink;
import com.github.auties00.parley.ice.IcePath.TcpPassivePath;
import com.github.auties00.parley.ice.IcePath.UdpPath;
import com.github.auties00.parley.mdns.MdnsResolver;
import com.github.auties00.parley.mdns.MdnsResponder;
import com.github.auties00.parley.net.DatagramEndpoint;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.net.Scheduler;
import com.github.auties00.parley.net.StreamConnection;
import com.github.auties00.parley.stun.StunAddressFamily;
import com.github.auties00.parley.stun.StunAttribute.ErrorCode;
import com.github.auties00.parley.stun.StunAttribute.IceControlled;
import com.github.auties00.parley.stun.StunAttribute.IceControlling;
import com.github.auties00.parley.stun.StunAttribute.Priority;
import com.github.auties00.parley.stun.StunAttribute.UseCandidate;
import com.github.auties00.parley.stun.StunAttribute.Username;
import com.github.auties00.parley.stun.StunAttribute.XorMappedAddress;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunClientTransactions;
import com.github.auties00.parley.stun.StunDialect;
import com.github.auties00.parley.stun.StunFormatException;
import com.github.auties00.parley.stun.StunIntegrity;
import com.github.auties00.parley.stun.StunKey;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import com.github.auties00.parley.stun.StunPacketReceiver;
import com.github.auties00.parley.stun.StunRetransmission;
import com.github.auties00.parley.stun.StunServer;
import com.github.auties00.parley.stun.StunTransactionId;
import com.github.auties00.parley.stun.StunUnknownAttributeException;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.Timeouts;
import com.github.auties00.parley.turn.TurnAllocation;
import com.github.auties00.parley.turn.TurnAllocationOptions;
import com.github.auties00.parley.turn.TurnClient;
import com.github.auties00.parley.turn.TurnCredentials;
import com.github.auties00.parley.turn.TurnException;
import com.github.auties00.parley.turn.TurnServer;
import com.github.auties00.parley.turn.TurnTransport;

import java.io.IOException;
import java.net.BindException;
import java.lang.System.Logger.Level;
import java.net.Inet4Address;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.SocketTimeoutException;
import java.net.URI;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.OptionalLong;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.LockSupport;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.LongSupplier;
import java.util.function.Predicate;

/// An ICE agent for one component, full or lite, that gathers candidates, runs connectivity checks, selects a pair
/// and then carries datagrams over it.
///
/// # Lifecycle
///
/// {@snippet lang = java :
/// var agent = IceAgent.builder()
///         .iceServers(List.of(IceServer.of("stun:stun.example.org")))
///         .role(IceRole.CONTROLLING)
///         .receiver((packet, arrival) -> handle(packet))   // set before any datagram can arrive
///         .eventListener(event -> {
///             if (event instanceof IceEvent.CandidateGathered(var candidate, var server)) {
///                 signaling.send(candidate.toSdp());
///             }
///         })
///         .build();
/// agent.gather();                                   // trickles candidates through the listener
/// agent.setRemoteParameters(remoteParameters);      // from the peer's a=ice-ufrag/a=ice-pwd
/// remoteCandidates.forEach(agent::addRemoteCandidate);
/// agent.endOfRemoteCandidates();
/// if (!agent.awaitConnected(Duration.ofSeconds(10))) {
///     throw new IOException("ICE timed out");
/// }
/// agent.send(datagram);
/// }
///
/// [#gather()] starts gathering in the background: host candidates on every usable interface (UDP, and TCP when
/// enabled), server-reflexive candidates from `stun:` servers (and, with TCP candidates, active and passive TCP
/// server-reflexive ones from `stuns:` servers, whose binding runs over TLS, the passive one from the port its
/// candidate listens on where the [NetworkStack] can share it) and relayed candidates from `turn:` and `turns:`
/// servers (an IPv4 and an IPv6 one from a single dual-stack allocation when the host has both families), each
/// reported by an [IceEvent.CandidateGathered] as soon as it exists (trickle ICE), then
/// [IceEvent.GatheringStateChanged] with [IceGatheringState#COMPLETE]. Checks start as soon as the remote parameters
/// and a remote candidate are known, whether or not gathering finished. [#close()] stops everything, deletes TURN
/// allocations and closes every socket.
///
/// # Connectivity checks
///
/// A full agent forms candidate pairs (same family, matching protocol and TCP direction, at most 100), orders them by
/// pair priority, and unfreezes them by foundation as RFC 8445 section 6.1.2.6 describes. It sends one check every
/// `Ta` (50 ms, or the peer's larger `a=ice-pacing` once [#setRemotePacing(Duration)] passes it), triggered checks
/// first, retransmitting over UDP on the STUN schedule. Requests from the peer are answered at once and trigger a
/// check of their pair; a request from an unknown address creates a peer-reflexive remote candidate, and a response
/// that reveals an unknown mapped address a peer-reflexive local one. Role conflicts are resolved by the
/// tie-breakers, with 487 Role Conflict errors as section 7.3.1.1 requires; a pair whose checks keep drawing 487
/// after four role switches fails.
///
/// The controlling agent nominates with regular nomination: once the best pair it can expect has succeeded (or half
/// a second after the first valid pair), it repeats the check on the best valid pair with `USE-CANDIDATE`. Before
/// that nomination completes it already sends on the best valid pair. Under [Nomination#AGGRESSIVE]
/// ([Builder#nomination(Nomination)]) every check it sends carries `USE-CANDIDATE` instead, so the first pair that
/// succeeds is selected at once and a higher-priority one that succeeds later takes over. The controlled agent selects
/// the highest-priority pair the peer nominated; a peer that nominates aggressively is handled the same way.
///
/// The peer's credentials come from its `a=ice-ufrag` and `a=ice-pwd` ([#setRemoteParameters(IceParameters)]), or,
/// for a peer that hands them out otherwise, from [IceCredentials] given to
/// [#setRemoteCredentials(IceCredentials,boolean)] or [Builder#remoteCredentials(IceCredentials)], which may be
/// [lenient][IceCredentials#lenient(String,byte\[\])]: a username fragment RFC 8839 refuses and a raw key.
///
/// A lite agent ([Builder#lite(boolean)]) gathers host candidates only, sends no checks, and against a full peer is
/// controlled and selects the pair a nominating check arrives on. When both agents are lite no check is ever sent:
/// the agent that made the offer takes the controlling role through [#setRole(IceRole)], and each agent selects the
/// pair of the highest-priority local and remote UDP candidates, the pair the controlling agent's rule names, without
/// checks or consent freshness.
///
/// # Selection and topology
///
/// The agent can check a pool of peers rather than one, and the application can steer which of them it uses:
///
/// - **Per-candidate credentials.** [#addRemoteCandidate(IceCandidate,IceCredentials)] gives a remote candidate a
///   username fragment and key of its own, as each server of a pool hands out its own: the checks to it and the
///   responses from it use them, and checks may start before any peer parameters are set.
/// - **Selection policy.** A [PairSelectionPolicy] ([Builder#pairSelectionPolicy(PairSelectionPolicy)]) decides, at
///   check rate, which valid pair a controlling agent nominates and moves to, such as the server with the lowest
///   round-trip time or the one an edge-selection service names; [#renominate(IceCandidatePair)] moves the nomination
///   by hand. Both move make-before-break: the selected pair carries the data until the nominating check of the new
///   one succeeds.
/// - **Probes.** [#measure(List, Duration)] measures the round-trip time to a set of remote candidates without
///   nominating anything, so an application chooses before or while it uses one.
/// - **Staging and fallback.** [Builder#pairStartDelay(Predicate, Duration)] gives some pairs a head start over others
///   (UDP before TCP, direct before relayed), and [#setPairFilter(Predicate)] enables and disables pairs at run time,
///   which moves a transport between exclusive alternatives (UDP, then TCP after a window, then back) or takes a server
///   of a pool out of use.
///
/// The predicates and the policy run when pairs are formed, when the filter changes and at the rate of checks, never
/// per datagram: the packet paths read only fields the agent already kept.
///
/// # Other STUN on the checked paths
///
/// The agent reads STUN in [StunDialect#RFC8489] unless [Builder#stunDialect(StunDialect)] gives it another, whose
/// attribute types it then accepts in checks and whose custom attributes it can send. It answers Binding requests and
/// matches the responses to its own checks; every other STUN message from the remote address of a candidate pair (a
/// request or indication of another method, any indication, a response to no check of the agent) goes to the
/// [Builder#stunReceiver(StunPacketReceiver)], or is dropped without one. An [IceCheckCustomizer]
/// ([Builder#checkCustomizer(IceCheckCustomizer)]) adds attributes to the checks the agent sends and answers, and
/// may refuse authentic checks. These extension points never stop the agent: a message a codec of the dialect fails
/// to decode is dropped, a check or answer whose customizer attributes cannot be encoded goes out without them, and
/// a receiver or customizer that throws is logged.
///
/// # Untrusted input
///
/// Remote candidates come from signaling and peer-reflexive ones from connectivity checks: at most
/// [#MAX_REMOTE_CANDIDATES] signalled candidates are kept per ICE generation, and the rest are dropped and counted in
/// [IceTransportStatistics#remoteCandidatesDropped()]; candidates waiting for their `.local` name to resolve count
/// toward that limit. Peer-reflexive candidates have a budget of their own, [#MAX_PEER_REFLEXIVE_CANDIDATES], so
/// checks from unknown addresses never crowd out the candidates the peer signals: a new one beyond it replaces the
/// oldest whose pairs never succeeded or, when every one did, the one heard from longest ago that carries neither
/// the selection nor a nomination in progress, so the agent keeps following a peer whose NAT rebinds again and
/// again; it is dropped and counted only when none can go. A candidate on a port of the
/// Fetch bad port list is never checked, whether signalled or peer-reflexive (see [#addRemoteCandidate(IceCandidate)]). A Binding request whose
/// transaction id the agent already answered on another candidate or from another address is a replay of a check
/// someone captured (`MESSAGE-INTEGRITY` covers neither the source nor the time), and is dropped without an answer,
/// a peer-reflexive candidate or a nomination; the peer's own retransmissions keep their source and are answered.
/// At most [#MAX_PENDING_RESOLUTIONS] `.local` names wait for multicast DNS at once, each resolved
/// once however many candidates carry it, all of them concurrently, so a name that never answers delays no other
/// name's candidates. Candidates at a wildcard, multicast or broadcast
/// address are dropped and counted the same way. At most 32 connections accepted on passive TCP candidates wait for
/// a valid check at once, at most 4 from one IP address; a new connection beyond either limit closes the oldest
/// waiting one, so connections that never send a check cannot lock the peer out, and one no valid check claims
/// within two seconds is closed then.
///
/// # Consent and restart
///
/// Once a pair is selected, a full agent sends a consent check every four to six seconds (RFC 7675), and does the same
/// on up to three other valid pairs, its standby pairs. The controlling agent's consent checks on its nominated
/// selected pair carry `USE-CANDIDATE`, so a peer they reach from a new address (a NAT rebinding of this agent, an
/// ICE-TCP connection it reopened) nominates and selects that path. After ten seconds without an answer on the selected pair the
/// state turns [IceTransportState#DISCONNECTED]; the agent then gives the pair up at its next consent check when a
/// standby pair still answers, and otherwise after thirty seconds, when consent expires. It does not wait that long
/// when a pair from the selected pair's own UDP candidate to another address of the peer becomes valid, as after a NAT
/// rebinding or a network handover of the peer: it then checks the selected pair twice, a second apart, and gives it
/// up when neither check is answered.
/// An authenticated 403 (Forbidden) answer to a consent check revokes consent on the pair at once (RFC 7675 section
/// 5.2). Either way it stops
/// sending on the pair and falls back to the best valid pair that still answers, which the controlling agent
/// nominates so the controlled one follows; with none left it turns [IceTransportState#FAILED] under the failure
/// rules below. [#restart(IceParameters)] starts an ICE restart with new local parameters; the
/// selected pair keeps carrying data (and consent) under the old credentials until a pair of the new generation is
/// selected.
///
/// [Builder#consent(ConsentPolicy)] changes how consent is kept: [ConsentPolicy#every(Duration,Duration)] runs the
/// checks above at another interval and expiry, and [ConsentPolicy#disabled(LongSupplier,Duration)] sends no consent
/// check at all and keeps consent on the selected pair while the application reports authenticated packets from the
/// peer, which suits a peer that answers no consent check. Without consent checks no standby pair is kept fresh, no
/// rebinding probe is sent, and consent on the selected pair expires once the application's signal is older than the
/// policy's expiry, with the fallback and failure rules above.
///
/// # Failure
///
/// The agent turns [IceTransportState#FAILED] once gathering is complete, no pair is left that may still work, and
/// the patiently-awaiting-connectivity timer of RFC 8863 has run out: the transaction timeout of one connectivity
/// check (39.5 seconds), counted from the arrival of the remote generation's parameters. The timer also stands in
/// for an end-of-candidates indication the peer never sends, so a peer that goes away is reported as failed even
/// then. [IceTransportState#FAILED] is terminal for the generation: the agent then sends and answers no
/// connectivity check and selects no pair, even for a candidate that arrives later, and only new remote parameters
/// (an ICE restart) leave it.
///
/// An [IceUdpMux] serves one agent for each remote transport address. An agent that authenticates a check from, or
/// a response to its own check from, an address the mux keeps bound to another agent answers that check with a `403`
/// error, failed or not, fails the pair of its own check and logs a warning naming the address, since the DTLS and
/// SRTP from it would never reach this agent. Once that happened, the agent does not wait for the timer after the peer signalled
/// the end of its candidates: it turns [IceTransportState#FAILED] as soon as no pair is left that may still work.
///
/// # Threading
///
/// Every thread comes from the [NetworkStack#threadFactory()] of the agent's stack, or, for an agent given a
/// [ParleyRuntime], from the runtime's role of each thread (see [Builder#runtime(ParleyRuntime)]): one reader per
/// socket and TCP connection, one writer per TCP connection, one timer that runs checks and consent (none when the
/// runtime has a [scheduler][ParleyRuntime#scheduler()], which runs them instead), one dispatcher
/// that delivers events serially to the builder's listener and then to those of [#addEventListener(Consumer)], a
/// network poller when polls are on, and short-lived threads for gathering, the
/// resolution of each `.local` name and ICE-TCP connects. Every public method is safe for concurrent use and returns without waiting on the network, except
/// [#awaitConnected(Duration)] and [#send(ByteBuffer)]; over a TCP pair even [#send(ByteBuffer)] only queues the
/// datagram for the writer, so a peer that stops reading never blocks a sender or the timer.
///
/// [#close()] waits for the receivers' calls in progress, for its TURN allocations to be deleted, and, at most one
/// second for them all, for the timer, the readers of the host UDP sockets and the event listener's call in progress;
/// an interrupt ends that last wait at once. A listener still busy after it takes the remaining events on its own, so
/// a close must not be called while holding something the listener needs, such as a lock the listener takes.
///
/// @implNote This implementation keeps checking the pairs of the checklist after a pair is nominated, where RFC 8445
/// section 8.1.2 removes the ones not yet checked, and nominates a fallback pair after the nominated one lost
/// consent, which RFC 8445 leaves to an ICE restart: a call whose active interface goes down then moves to another
/// path within seconds, as browsers do, instead of failing.
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc8421.html RFC 8421: Guidelines for Multihomed and IPv4/IPv6 Dual-Stack Interactive Connectivity Establishment (ICE)
/// @spec https://www.rfc-editor.org/rfc/rfc8838.html RFC 8838: Trickle ICE: Incremental Provisioning of Candidates for the Interactive Connectivity Establishment (ICE) Protocol
/// @spec https://www.rfc-editor.org/rfc/rfc8863.html RFC 8863: Interactive Connectivity Establishment Patiently Awaiting Connectivity (ICE PAC)
/// @spec https://www.rfc-editor.org/rfc/rfc7675.html RFC 7675: Session Traversal Utilities for NAT (STUN) Usage for Consent Freshness
/// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
/// @spec https://datatracker.ietf.org/doc/html/draft-ietf-mmusic-mdns-ice-candidates-03 draft-ietf-mmusic-mdns-ice-candidates-03: Using Multicast DNS to protect privacy when exposing ICE candidates
/// @spec https://fetch.spec.whatwg.org/#port-blocking Fetch Standard
public final class IceAgent implements IceTransport {
    /// The logger of the agent.
    private static final System.Logger LOGGER = ContextLogger.of(IceAgent.class);

    /// The diagnostic context of the agent, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("ice");

    /// The component every candidate belongs to: WebRTC multiplexes RTP and RTCP.
    private static final int COMPONENT = 1;

    /// The most candidate pairs a checklist holds unless [Builder#maxCandidatePairs(int)] sets another limit, the
    /// value RFC 8445 section 6.1.2.5 recommends.
    public static final int DEFAULT_MAX_CANDIDATE_PAIRS = 100;

    /// The most signalled remote candidates kept per ICE generation, those waiting for their `.local` name included.
    public static final int MAX_REMOTE_CANDIDATES = 100;

    /// The most peer-reflexive remote candidates kept per ICE generation, beside the signalled ones: a peer's checks
    /// reveal one per NAT mapping or relay it reaches this agent through, a handful in practice.
    public static final int MAX_PEER_REFLEXIVE_CANDIDATES = 16;

    /// The most `.local` names that wait for multicast DNS resolution at once.
    public static final int MAX_PENDING_RESOLUTIONS = 32;

    /// The type preference of an active TCP server-reflexive candidate, below UDP server-reflexive ones.
    private static final int TCP_SRFLX_TYPE_PREFERENCE = 70;

    /// The source of the mDNS candidate error reported when the responder cannot be opened.
    static final URI MDNS_SERVER = URI.create("mdns:224.0.0.251:5353");

    /// The datagram budget before a pair is selected, small enough for any path.
    private static final int DEFAULT_MAX_DATAGRAM = 1200;

    /// The type preference of TCP host candidates, below UDP host and server-reflexive candidates.
    private static final int TCP_HOST_TYPE_PREFERENCE = 90;

    /// The type preference of TCP peer-reflexive candidates.
    private static final int TCP_PRFLX_TYPE_PREFERENCE = 80;

    /// The port of an active TCP candidate (RFC 6544 section 4.5).
    private static final int ACTIVE_TCP_PORT = 9;

    /// The largest datagram a reader accepts.
    private static final int MAX_DATAGRAM = 0x10000;

    /// The most connections accepted on passive TCP candidates that no valid check claimed yet; a new one beyond it
    /// closes the oldest, so a flood of connections cannot exhaust threads and buffers or lock the peer out.
    static final int MAX_UNCLAIMED_TCP = 32;

    /// The most unclaimed connections from one IP address; a new one beyond it closes that address's oldest.
    static final int MAX_UNCLAIMED_TCP_PER_ADDRESS = 4;

    /// How long an accepted connection may wait for a valid check before it is closed: a peer sends its first check
    /// as soon as its connection opens, so a connection still unclaimed after a few round trips is not the peer's.
    static final Duration UNCLAIMED_TCP_TIMEOUT = Duration.ofSeconds(2);

    /// The first pause before an accept that failed is retried.
    private static final Duration ACCEPT_RETRY_MIN = Duration.ofMillis(50);

    /// The longest pause before an accept that failed is retried.
    private static final Duration ACCEPT_RETRY_MAX = Duration.ofSeconds(1);

    /// The longest [#close()] waits, all together, for the timer thread, the readers of the host UDP sockets and the
    /// event listener's call in progress to end: one second, the time a TURN client of the agent gets to delete its
    /// allocation, since a listener that blocks, or waits for something the closer holds, must not hold the close up
    /// for good.
    static final Duration CLOSE_THREAD_WAIT = Duration.ofSeconds(1);

    /// How long a reader waiting for [#receiveLock] waits between two looks at [#deliveriesStopped], so a reader
    /// queued behind a receiver that closes the agent gives up its datagram soon after the close starts.
    private static final long RECEIVE_LOCK_POLL_NANOS = 10_000_000L;

    /// The failed receives in a row after which a host UDP socket is given up, about four seconds of retries.
    static final int MAX_READ_FAILURES = 8;

    /// The largest `Ta` a peer's `a=ice-pacing` can impose; a larger value is taken as this one.
    private static final Duration MAX_REMOTE_PACING = Duration.ofMinutes(1);

    /// The valid pairs besides the selected one whose consent checks keep running, so one can take over at once when
    /// the selected pair stops answering.
    static final int MAX_STANDBY_PAIRS = 3;

    /// The consent checks sent on the selected pair, one every [#REBINDING_PROBE_INTERVAL], once a pair from its local
    /// candidate to another address of the peer became valid; the pair is given up when none is answered.
    private static final int REBINDING_PROBES = 2;

    /// The wait for the answer to each of the [#REBINDING_PROBES].
    private static final Duration REBINDING_PROBE_INTERVAL = Duration.ofSeconds(1);

    /// The interval between the Binding requests that keep the NAT mapping of a server-reflexive candidate alive
    /// until ICE completes (RFC 8445 section 5.1.1.4); the default `Tr` of RFC 8445 section 11, well under the two
    /// minutes RFC 4787 section 4.3 lets a NAT forget an idle UDP mapping after.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4787.html RFC 4787: Network Address Translation (NAT) Behavioral Requirements for Unicast UDP
    private static final Duration REFLEXIVE_KEEPALIVE_INTERVAL = Duration.ofSeconds(15);

    /// The silence after which a pair of two lite agents carries a keepalive, the default `Tr` of RFC 8445 section 11.
    private static final Duration KEEPALIVE_INTERVAL = Duration.ofSeconds(15);

    /// The waits before each retry of a failed TURN channel binding of the selected pair, the last one repeated for as
    /// long as the pair stays selected.
    private static final List<Duration> CHANNEL_RETRY_DELAYS = List.of(Duration.ofSeconds(1), Duration.ofSeconds(2),
            Duration.ofSeconds(4), Duration.ofSeconds(30));

    /// The most 487 Role Conflict answers one pair takes before it fails: a peer that keeps answering 487 after the
    /// role switch RFC 8445 section 7.2.5.1 asks for would otherwise keep the pair checking forever.
    static final int MAX_ROLE_CONFLICTS = 4;

    /// The network stack.
    private final NetworkStack stack;

    /// The clock of every timer and timestamp.
    private final MonotonicClock clock;

    /// The factories of the agent's threads by role: the runtime the builder was given or, without one, a runtime
    /// whose every role is the stack's own factory.
    private final ParleyRuntime runtime;

    /// The factory of the socket readers, [ParleyRuntime#readerThreads(NetworkStack)] of [#runtime] over [#stack].
    private final ThreadFactory readerThreads;

    /// The STUN and TURN servers; replaced by [#setServers(List, IceTransportPolicy, HostCandidatePolicy)].
    private volatile List<IceServer> servers;

    /// The candidate policy; replaced by [#setServers(List, IceTransportPolicy, HostCandidatePolicy)].
    private volatile IceTransportPolicy transportPolicy;

    /// How host candidates are exposed; replaced by [#setServers(List, IceTransportPolicy, HostCandidatePolicy)].
    private volatile HostCandidatePolicy hostPolicy;

    /// Whether this agent is lite.
    private final boolean lite;

    /// The integrity key of each password the agent signs or verifies with, so the keyed HMAC state a key builds is
    /// reused by every check and response of the session rather than derived per message.
    private final ConcurrentHashMap<String, StunKey> keys = new ConcurrentHashMap<>();

    /// Whether TCP host candidates are gathered.
    private final boolean tcpCandidates;

    /// Whether a `stuns:` server is configured, so passive TCP listeners share their port with the TLS connection
    /// that learns their server-reflexive address.
    private final boolean secureStun;

    /// Whether loopback addresses are used when others exist.
    private final boolean loopback;

    /// Whether link-local addresses are used.
    private final boolean linkLocal;

    /// Whether virtual interfaces are used.
    private final boolean virtualInterfaces;

    /// The application filter of host addresses.
    private final Predicate<? super NetworkInterfaceAddress> addressFilter;

    /// The filter every remote candidate's address passes.
    private final Predicate<? super InetSocketAddress> remoteAddressFilter;

    /// The shared UDP sockets host candidates are gathered on instead of sockets of their own; empty for none.
    private final List<IceUdpMux> udpMuxes;

    /// The shared listening sockets passive TCP host candidates are gathered on; empty for none.
    private final List<IceTcpMux> tcpMuxes;

    /// The address a one-to-one NAT maps each host address to, keyed by the host address or by the wildcard of a
    /// family for every host address of it.
    private final Map<InetAddress, InetAddress> announcedAddresses;

    /// The shares of the muxes the host candidates use, which follow the local username fragment across restarts;
    /// guarded by [#lock].
    private final List<IceMuxShare> muxShares = new ArrayList<>();

    /// The listener of events.
    private final Consumer<? super IceEvent> listener;

    /// The timer.
    private final IceScheduler scheduler;

    /// The timing constants.
    private final IceTimers timers;

    /// Opens the mDNS responder on first use.
    private final MdnsFactory mdnsFactory;

    /// The tie-breaker of role conflicts, compared as unsigned; drawn again when a 487 Role Conflict switches the
    /// role (RFC 8445 section 7.2.5.1); guarded by [#lock].
    private long tieBreaker;

    /// The lock that guards the agent state below.
    private final ReentrantLock lock = new ReentrantLock();

    /// Held while the host candidates are gathered or refreshed, so that overlapping gatherings (the initial one, a
    /// restart's, a network poll's) never open two host candidates on one address; taken before [#lock], never while
    /// holding it.
    private final Object hostGatherLock = new Object();

    /// Signalled when [#state] changes.
    private final Condition stateChanged = lock.newCondition();

    /// Signalled when [#gatheringState] changes, when pooled candidates are reported and when the agent closes.
    private final Condition gatheringChanged = lock.newCondition();

    /// The role; guarded by [#lock].
    private IceRole role;

    /// The local parameters; guarded by [#lock].
    private IceParameters localParameters;
    /// The ICE generation of the pairs formed from now on: `0` at first, one more after each [#restart(IceParameters)];
    /// guarded by [#lock].
    private long generation;

    /// The peer's credentials and lite flag, or `null` before they are set; guarded by [#lock].
    private Remote remoteParameters;

    /// The local parameters of the generation before an ICE restart, while its pair is retained; guarded by
    /// [#lock].
    private IceParameters retainedLocal;

    /// The peer's credentials of the generation before an ICE restart; guarded by [#lock].
    private Remote retainedRemote;

    /// The peer's credentials of one ICE generation.
    ///
    /// @param credentials the username fragment and key the agent's checks carry and the peer's responses verify under
    /// @param lite        whether the peer is a lite agent
    /// @param parameters  the parameters the credentials came from, or `null` when the application gave credentials
    private record Remote(IceCredentials credentials, boolean lite, IceParameters parameters) {
        /// {@return the peer's username fragment}
        String usernameFragment() {
            return credentials.usernameFragment();
        }

        /// {@return the key of the peer's checks}
        StunKey key() {
            return credentials.integrityKey();
        }
    }

    /// How a controlling agent nominates.
    private final boolean aggressiveNomination;

    /// The policy a controlling agent asks which pair to nominate and move to; [PairSelectionPolicy#standard()],
    /// recognized by identity, skips every call.
    private final PairSelectionPolicy selectionPolicy;

    /// The start delays of [Builder#pairStartDelay(Predicate, Duration)], in the order they were given.
    private final List<StartDelay> startDelays;

    /// The filter of [#setPairFilter(Predicate)], or `null` while every pair is enabled; guarded by [#lock].
    private Predicate<? super IceCandidatePair> pairFilter;

    /// Whether a remote candidate of the current generation carries credentials of its own, so checks may run before
    /// the peer's credentials are set; guarded by [#lock].
    private boolean candidateCredentials;

    /// The pair [#renominate(IceCandidatePair)] or the selection policy is nominating in place of a nominated one,
    /// meaningful only while it is [#nominating]; guarded by [#lock].
    private CheckPair renomination;

    /// Signalled when a [#measure(List, Duration)] probe is answered or given up, and when the agent closes.
    private final Condition measured;

    /// The listeners added with [#addEventListener(Consumer)], called after the builder's listener.
    private final CopyOnWriteArrayList<Consumer<? super IceEvent>> eventListeners = new CopyOnWriteArrayList<>();

    /// The application's liveness signal under [ConsentPolicy#disabled(LongSupplier,Duration)], or `null` while the
    /// agent sends consent checks.
    private final LongSupplier externalLiveness;

    /// The transport state; guarded by [#lock].
    private IceTransportState state = IceTransportState.NEW;

    /// The gathering state; guarded by [#lock].
    private IceGatheringState gatheringState = IceGatheringState.NEW;

    /// Whether gathering runs; guarded by [#lock].
    private boolean gatheringStarted;

    /// Whether gathered candidates are held back (a candidate pool before [#gather()]); guarded by [#lock].
    private boolean pooling;

    /// The events held back while pooling; guarded by [#lock].
    private final List<IceEvent> pooledEvents = new ArrayList<>();

    /// The transaction ids of the Binding requests answered, which tell replays from retransmissions; guarded by
    /// [#lock].
    private final RequestReplayCache answeredRequests = new RequestReplayCache();

    /// The Binding requests dropped as replays; guarded by [#lock].
    private long replayedRequests;

    /// The scratch set of the foundations with a check waiting or in progress, filled and emptied by each
    /// [#nextPairToCheck()]; guarded by [#lock].
    private final Set<String> busyFoundations = new HashSet<>();

    /// The gathering tasks still running; guarded by [#lock].
    private int pendingGatherTasks;

    /// The server gathering candidates are gathered for, one more at each regathering of an ICE restart; guarded by
    /// [#lock].
    ///
    /// A server-reflexive or relayed candidate a superseded gathering reveals after the restart is dropped, with its
    /// allocation, so the new generation holds only the candidates of its own gathering.
    private long gatherEpoch;

    /// The threads of the gathering tasks still running, interrupted by [#close()] so a task blocked in a server's
    /// name resolution or connection ends with the agent; guarded by [#lock].
    private final Set<Thread> gatherThreads = new HashSet<>();

    /// The threads still opening the TCP connection of an active ICE-TCP pair, interrupted by [#close()] so a connect
    /// to an unreachable peer ends with the agent, closing its socket, instead of at its timeout; guarded by [#lock].
    private final Set<Thread> connectorThreads = new HashSet<>();

    /// The threads releasing the allocations an ICE restart or the end of a retained pair left, joined by [#close()]
    /// so their deleting Refresh ends with the agent; guarded by [#lock].
    private final Set<Thread> releaserThreads = new HashSet<>();

    /// The readers of the host UDP sockets, each added as it starts and removed as it ends, which [#close()] interrupts
    /// once it closed their sockets and waits for; guarded by [#lock].
    private final Set<Thread> hostReaders = new HashSet<>();

    /// The TURN clients [#releaseResource(AutoCloseable)] took out of [#resources] and is still closing, waited for by
    /// [#close()]; guarded by [#lock].
    private int closingReleases;

    /// Signalled when [#closingReleases] drops to zero.
    private final Condition releasesClosed = lock.newCondition();

    /// Whether the peer signalled the end of its candidates; guarded by [#lock].
    private boolean remoteEndOfCandidates;

    /// Whether the patiently-awaiting-connectivity timer of the current remote generation started, which it does when
    /// the generation's remote parameters arrive; guarded by [#lock].
    ///
    /// A flag of its own rather than a negative [#pacStartNanos], since a [MonotonicClock] reading may be negative.
    private boolean pacStarted;

    /// When the patiently-awaiting-connectivity timer of the current remote generation started, meaningful only while
    /// [#pacStarted]; guarded by [#lock].
    private long pacStartNanos;

    /// Whether, in the current remote generation, a UDP mux refused this agent a remote address another agent of the
    /// mux holds, so the pairs with that address cannot carry data; guarded by [#lock].
    private boolean muxRouteRefused;

    /// The local candidates, pairable and server-reflexive; guarded by [#lock].
    private final List<LocalCandidate> locals = new ArrayList<>();

    /// The remote candidates with a usable address; guarded by [#lock].
    private final List<RemoteCandidate> remotes = new ArrayList<>();

    /// The remote candidates by address and protocol, the index of [#remotes]; guarded by [#lock].
    private final Map<RemoteKey, RemoteCandidate> remoteIndex = new HashMap<>();

    /// The remote candidates dropped because the generation already held [#MAX_REMOTE_CANDIDATES], or because the
    /// resolution queue was full; guarded by [#lock].
    private long remoteCandidatesDropped;

    /// The `.local` names waiting for resolution, by lower-cased name, in arrival order; guarded by [#lock].
    private final Map<String, PendingResolution> pendingResolutions = new java.util.LinkedHashMap<>();

    /// The peer's `a=ice-pacing`, the lower bound it sets on `Ta`, or `null` when it signalled none; guarded by
    /// [#lock].
    private Duration remotePacing;

    /// The DSCP value of the sockets, from [#setTrafficClass(int)]; guarded by [#lock].
    private int trafficClass;

    /// The checklist, highest priority first after [#sortPairs()]; guarded by [#lock].
    private final List<CheckPair> pairs = new ArrayList<>();

    /// The pairs a full checklist could not take yet, formed as failed or removed pairs make room; guarded
    /// by [#lock].
    private final List<CheckPair> deferred = new ArrayList<>();

    /// The state update a lite agent without a selected pair schedules for when the peer's last fresh check runs
    /// out, or `null`; guarded by [#lock].
    private Scheduler.Scheduled liteSilenceTimer;

    /// Whether a task that forms deferred pairs is scheduled; guarded by [#lock].
    private boolean promotionScheduled;

    /// The triggered-check queue; guarded by [#lock].
    private final ArrayDeque<CheckPair> triggered = new ArrayDeque<>();

    /// The outstanding checks by transaction id; guarded by [#lock].
    private final Map<StunTransactionId, Check> checks = new HashMap<>();

    /// Whether the pacing task is scheduled; guarded by [#lock].
    private boolean ticking;

    /// Whether a pair of the current generation became valid; guarded by [#lock].
    private boolean firstValidSeen;

    /// When the first valid pair appeared, meaningful only while [#firstValidSeen]; guarded by [#lock].
    private long firstValidNanos;

    /// Whether the nomination timer is scheduled; guarded by [#lock].
    private boolean nominationScheduled;

    /// Whether the checklist concluded: a nominated pair is selected, so no pair is formed for a later candidate
    /// (RFC 8445 section 8.1.2) until the selected pair is lost ([#reopen()]); guarded by [#lock].
    private boolean concluded;

    /// The pair the controlling agent is nominating, or `null`; guarded by [#lock].
    private CheckPair nominating;

    /// The nominations so far, which order them; guarded by [#lock].
    private long nominations;

    /// The pair selected before an ICE restart, kept until the new generation selects one; guarded by [#lock].
    private CheckPair retained;

    /// How many times the selected pair changed; guarded by [#lock].
    private long selectedChanges;

    /// The application packets sent on pairs the agent no longer holds, which [#statistics()] keeps counting so the
    /// transport counters never decrease; guarded by [#lock].
    private long retiredPacketsSent;

    /// The application packets received on pairs the agent no longer holds; guarded by [#lock].
    private long retiredPacketsReceived;

    /// The application bytes sent on pairs the agent no longer holds; guarded by [#lock].
    private long retiredBytesSent;

    /// The application bytes received on pairs the agent no longer holds; guarded by [#lock].
    private long retiredBytesReceived;

    /// The foundations by candidate kind; guarded by [#lock].
    private final Map<String, String> foundations = new HashMap<>();

    /// Whether [#close()] ran; guarded by [#lock].
    private boolean closed;

    /// The pair datagrams are sent on.
    private volatile CheckPair selected;

    /// The receiver of application datagrams, `null` when none is set.
    private volatile PacketReceiver receiver;

    /// The classifier that decides which first bytes are tried as STUN.
    private final PacketClassifier classifier;

    /// The dialect STUN on the candidates is read and checks are written in.
    private final StunDialect stunDialect;

    /// The receiver of the STUN messages the agent does not handle, or `null` to drop them.
    private final StunPacketReceiver stunReceiver;

    /// What the agent adds to its checks and which authentic checks it answers.
    private final IceCheckCustomizer checkCustomizer;

    /// Whether [#close()] stopped the delivery of application datagrams; set before it waits on
    /// [#startingDeliveries], so a delivery that counts itself after that wait sees it.
    private volatile boolean deliveriesStopped;

    /// The deliveries that passed no [#deliveriesStopped] check yet or are in a receiver call, which [#close()]
    /// waits to drop to those of its own thread, so no receiver call starts after it returns.
    private final AtomicInteger startingDeliveries = new AtomicInteger();

    /// Held for each call of the packet receiver and of the STUN receiver, so the readers of every socket, TCP link
    /// and TURN allocation call them one packet at a time, as the [PacketReceiver] and [StunPacketReceiver]
    /// contracts require; never taken by [#close()], so a receiver that closes the agent does not wait for itself. A
    /// reader waiting for it gives up its datagram once [#deliveriesStopped] is set (see [#acquireReceiveLock()]), so
    /// a close made by a receiver, which holds it, can wait for the other readers to end.
    private final ReentrantLock receiveLock = new ReentrantLock();

    /// The deliveries of each thread counted in [#startingDeliveries], so a receiver that closes the agent does not
    /// wait for its own call; one element, allocated once per thread.
    private final ThreadLocal<int[]> threadDeliveries = ThreadLocal.withInitial(() -> new int[1]);

    /// The pair each (local candidate, remote address) routes to, for the reading threads.
    private final Map<PairKey, CheckPair> routes = new ConcurrentHashMap<>();

    /// The version of [#routes], incremented after every change, so a cached route is used only while it is current.
    private final AtomicInteger routesVersion = new AtomicInteger();

    /// The route the last application datagram took, or `null`: media arrives from one remote address on one local
    /// candidate, so this spares a lookup key per datagram.
    private volatile CachedRoute lastRoute;

    /// Datagrams queued under the lock and sent after it is released.
    private final ConcurrentLinkedQueue<Outgoing> outgoing = new ConcurrentLinkedQueue<>();

    /// The accepted ICE-TCP connections no valid check claimed yet, oldest first; guarded by [#lock].
    private final ArrayDeque<TcpLink> unclaimedTcp = new ArrayDeque<>();

    /// The remote candidates waiting for their `.local` name to resolve; guarded by [#lock].
    private int pendingResolutionCandidates;

    /// The STUN transactions of server-reflexive gathering.
    private final StunClientTransactions gatherTransactions;

    /// The server-reflexive gathering requests in flight, so a host socket of an agent with a STUN dialect of its own
    /// reads a STUN response in [StunDialect#RFC8489] only while one may answer it.
    private final AtomicInteger gatherRequests = new AtomicInteger();

    /// The events waiting for the dispatcher.
    private final LinkedBlockingQueue<Optional<IceEvent>> events = new LinkedBlockingQueue<>();

    /// The thread that delivers [#events], which [#close()] waits for; `null` only while a failed constructor closes
    /// the agent.
    private final Thread dispatcher;

    /// The sockets, listeners, connections and TURN clients to close; guarded by [#lock].
    private final List<AutoCloseable> resources = new ArrayList<>();

    /// The mDNS responder, or `null` before first use; guarded by [#lock].
    private MdnsResponder responder;

    /// Whether opening the mDNS responder failed; guarded by [#lock].
    private boolean responderFailed;

    /// The mDNS resolver, or `null` before first use; guarded by [#lock].
    private MdnsResolver resolver;

    /// How often the interfaces are listed to follow network changes, or `null` when they are not.
    private final Duration networkPollInterval;

    /// The most candidate pairs the checklist holds.
    private final int maxPairs;

    /// The interfaces the last gathering or poll saw; guarded by [#lock].
    private Set<NetworkInterfaceAddress> knownInterfaces = Set.of();

    /// Creates an agent from a builder and starts its timer and dispatcher.
    private IceAgent(Builder builder) {
        var given = builder.runtime;
        this.stack = builder.stack != null ? builder.stack
                : given != null ? given.networkStackOrSystem()
                : NetworkStack.system(Thread.ofVirtual().name("parley-ice-", 0).factory());
        this.clock = builder.clock != null ? builder.clock : given != null ? given.clock() : MonotonicClock.system();
        // the agent's runtime carries the agent's clock, which a clock set on the builder overrides, so the TURN
        // clients it connects measure time with it too
        this.runtime = given == null ? ParleyRuntime.builder().threads(stack.threadFactory()).clock(clock).build()
                : given.clock() == clock ? given : given.toBuilder().clock(clock).build();
        this.readerThreads = runtime.readerThreads(stack);
        this.servers = List.copyOf(builder.servers);
        this.transportPolicy = builder.transportPolicy;
        this.hostPolicy = builder.hostPolicy;
        this.lite = builder.lite;
        this.tcpCandidates = builder.tcpCandidates;
        this.secureStun = servers.stream().flatMap(server -> server.stunServers().stream()).anyMatch(StunServer::secure);
        this.loopback = builder.loopback;
        this.linkLocal = builder.linkLocal;
        this.virtualInterfaces = builder.virtualInterfaces;
        this.addressFilter = builder.addressFilter;
        this.remoteAddressFilter = builder.remoteAddressFilter;
        this.udpMuxes = builder.udpMuxes;
        this.tcpMuxes = builder.tcpMuxes;
        this.announcedAddresses = builder.announcedAddresses;
        this.listener = builder.listener;
        this.receiver = builder.receiver;
        this.classifier = builder.classifier;
        this.stunDialect = builder.stunDialect;
        this.stunReceiver = builder.stunReceiver;
        this.checkCustomizer = builder.checkCustomizer;
        this.timers = timersOf(builder.timers, builder.consent);
        this.externalLiveness = builder.consent instanceof ConsentPolicy.External external
                ? external.lastAuthenticNanos() : null;
        this.aggressiveNomination = builder.nomination == Nomination.AGGRESSIVE;
        this.selectionPolicy = builder.selectionPolicy;
        this.startDelays = List.copyOf(builder.startDelays);
        this.measured = lock.newCondition();
        this.networkPollInterval = builder.networkPollInterval;
        this.maxPairs = builder.maxCandidatePairs;
        this.mdnsFactory = builder.mdnsFactory != null ? builder.mdnsFactory
                : MdnsFactory.multicast(stack, runtime);
        this.role = builder.lite ? IceRole.CONTROLLED : builder.role;
        this.localParameters = builder.localParameters != null
                ? new IceParameters(builder.localParameters.usernameFragment(), builder.localParameters.password(), builder.lite)
                : IceParameters.generate(builder.lite);
        this.tieBreaker = new SecureRandom().nextLong();
        this.gatherTransactions = new StunClientTransactions(clock);
        var shared = runtime.scheduler().orElse(null);
        this.scheduler = builder.scheduler != null ? builder.scheduler
                : shared != null ? logContext.call(() -> new IceScheduler.OnScheduler(shared, clock))
                : logContext.call(() -> IceScheduler.OnScheduler.owning(Scheduler.ofThread(clock,
                        runtime.threads(ParleyThreadRole.TIMER))));
        try {
            var dispatcher = runtime.threads(ParleyThreadRole.DISPATCHER).newThread(logContext.bind(this::dispatchLoop));
            if (dispatcher == null) {
                throw new IllegalStateException("the thread factory refused the ICE event dispatcher thread");
            }
            this.dispatcher = dispatcher;
            dispatcher.start();
            if (builder.candidatePoolSize > 0) {
                lock.lock();
                try {
                    pooling = true;
                    startGathering();
                } finally {
                    lock.unlock();
                }
            }
        } catch (Throwable failure) {
            // the scheduler's thread, and whatever gathering started, end with the agent
            close();
            throw failure;
        }
    }

    /// {@return a builder of agents}
    public static Builder builder() {
        return new Builder();
    }

    /// Starts gathering local candidates in the background and returns at once.
    ///
    /// Candidates are reported by [IceEvent.CandidateGathered] and the end by [IceEvent.GatheringStateChanged] with
    /// [IceGatheringState#COMPLETE], which [#awaitGatheringComplete(Duration)] waits for. When the builder asked for a candidate pool, the candidates it already gathered
    /// are reported now. Calling it again, or after an ICE restart re-reported the candidates, has no effect.
    ///
    /// @throws IllegalStateException if the agent is closed
    public void gather() {
        lock.lock();
        try {
            ensureOpen();
            if (pooling) {
                pooling = false;
                var held = List.copyOf(pooledEvents);
                pooledEvents.clear();
                emit(new IceEvent.GatheringStateChanged(IceGatheringState.GATHERING));
                if (gatheringState == IceGatheringState.NEW) {
                    gatheringState = IceGatheringState.GATHERING;
                }
                for (var event : held) {
                    if (event instanceof IceEvent.CandidateGathered(var candidate, var server)) {
                        emit(new IceEvent.CandidateGathered(candidate.withUsernameFragment(localParameters.usernameFragment()), server));
                    }
                }
                if (gatheringState == IceGatheringState.COMPLETE) {
                    emit(new IceEvent.GatheringStateChanged(IceGatheringState.COMPLETE));
                }
                gatheringChanged.signalAll();
                return;
            }
            if (!gatheringStarted) {
                startGathering();
            }
        } finally {
            lock.unlock();
        }
    }

    /// Sets the peer's ICE parameters, from its `a=ice-ufrag`, `a=ice-pwd` and `a=ice-lite`.
    ///
    /// Parameters equal to the current ones change nothing. New parameters after earlier ones mean the peer
    /// restarted ICE: remote candidates of the old generation are dropped and the selected pair is retained until a
    /// new one is selected. When the peer is lite and this agent is full, this agent takes the controlling role; when
    /// the peer is full and this agent is lite, this agent takes the controlled role.
    ///
    /// @param remote the peer's parameters
    /// @throws IllegalStateException if the agent is closed
    public void setRemoteParameters(IceParameters remote) {
        Objects.requireNonNull(remote, "remote cannot be null");
        setRemote(new Remote(IceCredentials.strict(remote), remote.lite(), remote));
    }

    /// Sets the peer's credentials directly, for a peer whose credentials do not come from SDP.
    ///
    /// Behaves as [#setRemoteParameters(IceParameters)], except that the credentials may be
    /// [lenient][IceCredentials#lenient(String,byte\[\])] and that [#remoteParameters()] stays empty, since no
    /// parameters were given.
    ///
    /// @param credentials the peer's username fragment and integrity key
    /// @param lite        whether the peer is a lite agent
    /// @throws IllegalStateException if the agent is closed
    public void setRemoteCredentials(IceCredentials credentials, boolean lite) {
        Objects.requireNonNull(credentials, "credentials cannot be null");
        setRemote(new Remote(credentials, lite, null));
    }

    /// Applies the peer's credentials of a new or the current generation.
    private void setRemote(Remote remote) {
        lock.lock();
        try {
            ensureOpen();
            if (remoteParameters != null && remoteParameters.credentials().equals(remote.credentials())) {
                // the same generation: the key object, and the HMAC state it built, is kept
                remoteParameters = new Remote(remoteParameters.credentials(), remote.lite(), remote.parameters());
                return;
            }
            var supersededLocal = retainedLocal;
            var supersededRemote = new Remote[]{remoteParameters, retainedRemote};
            if (remoteParameters != null) {
                retainSelected(localParameters, remoteParameters);
                dropGeneration();
                // the end of candidates of the replaced generation says nothing of the new one; candidates and their
                // end given before the first parameters belong to the generation these parameters start
                remoteEndOfCandidates = false;
                muxRouteRefused = false;
            }
            remoteParameters = remote;
            forgetCredentials(supersededLocal);
            forgetRemoteKeys(supersededRemote);
            startPacTimer();
            if (state == IceTransportState.FAILED) {
                // the new generation is the ICE restart that ends a failure
                setState(pairs.isEmpty() ? IceTransportState.NEW : IceTransportState.CHECKING);
            }
            if (remote.lite() && !lite && role != IceRole.CONTROLLING) {
                changeRole(IceRole.CONTROLLING);
            } else if (!remote.lite() && lite && role != IceRole.CONTROLLED) {
                changeRole(IceRole.CONTROLLED);
            }
            if (state == IceTransportState.NEW && !pairs.isEmpty()) {
                setState(IceTransportState.CHECKING);
            }
            ensureTicking();
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// Starts a new remote generation under the current remote parameters, for a peer that started its ICE agent
    /// anew without new credentials.
    ///
    /// A browser that moves a BUNDLE group to a transport of its own, as when the section carrying the group is
    /// rejected, runs the group on a new agent and new ports, and may keep its username fragment and password: the
    /// old remote candidates are gone, and the peer waits for a new nomination. As after new credentials, the remote
    /// candidates and pairs of the old generation are dropped and the selected pair is retained until a new one is
    /// selected. Does nothing before the first remote parameters.
    ///
    /// @throws IllegalStateException if the agent is closed
    public void restartRemote() {
        lock.lock();
        try {
            ensureOpen();
            if (remoteParameters == null) {
                return;
            }
            retainSelected(localParameters, remoteParameters);
            dropGeneration();
            remoteEndOfCandidates = false;
            muxRouteRefused = false;
            startPacTimer();
            if (state == IceTransportState.FAILED) {
                setState(IceTransportState.NEW);
            }
            ensureTicking();
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// Adds a remote candidate, at any time (trickle ICE).
    ///
    /// A candidate whose `ufrag` names another generation than the remote parameters is ignored, as are candidates of
    /// another component, FQDN addresses, simultaneous-open TCP candidates and, under the relay policy, `.local`
    /// candidates. A `.local` candidate is resolved with multicast DNS in the background and paired once resolved; a
    /// name already waiting is not queried again, and a candidate beyond [#MAX_PENDING_RESOLUTIONS] waiting names or
    /// [#MAX_REMOTE_CANDIDATES] candidates of the generation is dropped and counted.
    ///
    /// A candidate the agent would send checks to on a port of the Fetch bad port list, such as SMTP's 25 or SIP's
    /// 5060, is administratively prohibited: it is dropped and counted in
    /// [IceTransportStatistics#remoteCandidatesDropped()], without an error, so it behaves as an address that never
    /// answers. The same holds for a TCP candidate the agent would connect to on a port below 1024 other than 80 and
    /// 443, and for a peer-reflexive candidate a check reveals on such a port, whose check is still answered. An
    /// active TCP candidate is exempt, since the agent never sends to its port.
    ///
    /// @spec https://fetch.spec.whatwg.org/#port-blocking Fetch Standard
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    ///
    /// @param candidate the candidate
    /// @throws IllegalStateException if the agent is closed
    public void addRemoteCandidate(IceCandidate candidate) {
        Objects.requireNonNull(candidate, "candidate cannot be null");
        addRemoteCandidate0(candidate, null);
    }

    /// Adds a remote candidate that carries credentials of its own, at any time: a server of a pool whose servers each
    /// hand out their own username fragment and key, or any peer address the application learned with its own
    /// credentials.
    ///
    /// The checks the agent sends to the candidate carry `credentials`' username fragment in their `USERNAME` and are
    /// signed with its key, and the responses to them verify under that key, whatever the peer's credentials given to
    /// [#setRemoteParameters(IceParameters)] or [#setRemoteCredentials(IceCredentials,boolean)] are; checks from the
    /// candidate still verify under this agent's local password, as every check does. The candidate belongs to the
    /// current remote generation: new remote parameters (an ICE restart of the peer), [#restartRemote()] and
    /// [#restart(IceParameters)] drop it with the others. Checks may start before any remote parameters are set, as
    /// soon as a candidate with credentials of its own is known; the patiently-awaiting-connectivity timer then starts
    /// with the first one.
    ///
    /// Adding the same candidate again with other credentials replaces its credentials from the next check on, as for
    /// a server that rotated its token; a check already sent keeps verifying its response under the key it was signed
    /// with. A peer-reflexive candidate that a check reveals inherits the credentials of the candidate whose username
    /// fragment the check names, so a server whose checks arrive from another address is checked back with its own.
    /// Every other rule of [#addRemoteCandidate(IceCandidate)] applies, but the candidate's `ufrag`, when it has one,
    /// must name `credentials` rather than the peer's parameters.
    ///
    /// @param candidate   the candidate
    /// @param credentials the username fragment and key of the candidate's checks, strict or
    ///                    [lenient][IceCredentials#lenient(String,byte\[\])]
    /// @throws IllegalArgumentException if the candidate's `ufrag` is present and is not `credentials`' username
    ///                                  fragment
    /// @throws IllegalStateException    if the agent is closed
    public void addRemoteCandidate(IceCandidate candidate, IceCredentials credentials) {
        Objects.requireNonNull(candidate, "candidate cannot be null");
        Objects.requireNonNull(credentials, "credentials cannot be null");
        if (candidate.usernameFragment().isPresent()
                && !candidate.usernameFragment().get().equals(credentials.usernameFragment())) {
            throw new IllegalArgumentException("the candidate's ufrag names other credentials than the ones given");
        }
        addRemoteCandidate0(candidate, credentials);
    }

    /// Adds a remote candidate with its own credentials, or with `null` to check it with the peer's.
    private void addRemoteCandidate0(IceCandidate candidate, IceCredentials credentials) {
        lock.lock();
        try {
            ensureOpen();
            if (candidate.component() != COMPONENT || candidate.tcpType().orElse(null) == IceTcpType.SO) {
                return;
            }
            if (credentials == null && candidate.usernameFragment().isPresent() && remoteParameters != null
                    && !candidate.usernameFragment().get().equals(remoteParameters.usernameFragment())) {
                return;
            }
            if (candidate.protocol() == IceProtocol.TCP && !tcpCandidates) {
                return;
            }
            var address = candidate.socketAddress();
            if (address.isPresent()) {
                addRemote(candidate, address.get(), credentials);
                return;
            }
            if (!candidate.isMdns() || transportPolicy == IceTransportPolicy.RELAY || !MdnsResolver.isIceName(candidate.address())) {
                return;
            }
            queueResolution(candidate, credentials);
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// Records that the peer will send no more candidates (`a=end-of-candidates`).
    ///
    /// Without it the agent never turns [IceTransportState#COMPLETED], since a candidate that works may still arrive;
    /// it turns [IceTransportState#FAILED] either way only once the patiently-awaiting-connectivity timer has run out
    /// (see the `Failure` section of the class documentation).
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8838.html RFC 8838: Trickle ICE: Incremental Provisioning of Candidates for the Interactive Connectivity Establishment (ICE) Protocol
    public void endOfRemoteCandidates() {
        lock.lock();
        try {
            remoteEndOfCandidates = true;
            updateState();
        } finally {
            lock.unlock();
        }
    }

    /// Moves the nomination to another valid pair, make-before-break; controlling agents only.
    ///
    /// The agent sends a nominating check (`USE-CANDIDATE`) on `pair` at once, ahead of every other check, and keeps
    /// sending on the selected pair meanwhile. When that check succeeds, `pair` becomes the only nominated pair and is
    /// selected ([IceEvent.SelectedPairChanged]); the pair it replaces stays valid and becomes a standby pair whose
    /// consent is kept fresh, so it can take over again. When the check fails, the nomination and the selection stay
    /// as they were. A later call, or a [selection policy][Builder#pairSelectionPolicy(PairSelectionPolicy)] that
    /// prefers another pair, replaces a renomination still in progress. Renominating the pair that is already
    /// nominated and selected does nothing.
    ///
    /// @apiNote RFC 8445 lets a controlling agent nominate once per generation. A peer that follows the latest
    /// nomination, as many ICE-lite servers and media servers do, moves to `pair` when the nominating check reaches
    /// it; a peer that keeps the nominated pair of highest priority, as an RFC 8445 controlled agent does (this
    /// library's included), keeps sending on a nominated pair of higher priority until it stops answering, while this
    /// agent sends on `pair` and still receives on both. An ICE restart moves both agents for certain.
    /// @param pair a valid pair of the checklist, as [#selectedPair()] or [#statistics()] name it: its check succeeded,
    ///             its consent did not expire, and the [pair filter][#setPairFilter(Predicate)] enables it
    /// @throws IllegalArgumentException if `pair` is not a valid pair of the current checklist
    /// @throws IllegalStateException    if the agent is lite, not controlling, or closed
    /// @spec https://www.rfc-editor.org/rfc/rfc8445.html#section-8.1.1 RFC 8445 section 8.1.1: Nominating Pairs
    public void renominate(IceCandidatePair pair) {
        Objects.requireNonNull(pair, "pair cannot be null");
        lock.lock();
        try {
            ensureOpen();
            if (lite) {
                throw new IllegalStateException("a lite agent nominates no pair");
            }
            if (role != IceRole.CONTROLLING) {
                throw new IllegalStateException("only the controlling agent nominates");
            }
            var target = findPublic(pair);
            if (target == null || !usable(target, clock.nanos())) {
                throw new IllegalArgumentException("not a valid pair of the checklist: " + pair);
            }
            if (target == selected && target.nominated && (nominating == null || nominating == target)) {
                return;
            }
            startRenomination(target);
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// Measures the round-trip time to each of `candidates` with one probe each, nominating nothing; blocks until
    /// every probe is answered or has timed out, and at most for `timeout`.
    ///
    /// A probe is a Binding request on the pair of highest priority to the candidate that the agent can send on at
    /// once (a UDP or relayed pair, or a TCP pair whose connection is open), signed with the candidate's credentials:
    /// its own, given to [#addRemoteCandidate(IceCandidate,IceCredentials)], or the peer's. It carries no
    /// `USE-CANDIDATE` and changes neither the pair's checklist state, its consent, the nomination nor the selection;
    /// its round-trip time is recorded in the pair's statistics, where a
    /// [selection policy][Builder#pairSelectionPolicy(PairSelectionPolicy)] reads it. A probe is retransmitted on the
    /// schedule of a connectivity check over UDP. A candidate the checklist has no pair to yet, as one added after the
    /// checklist concluded, is paired first, and those pairs then join the checklist: they are checked like the others
    /// but their own checks never nominate them, under [Nomination#AGGRESSIVE] either, so only a nomination the agent
    /// or the application chooses, such as [#renominate(IceCandidatePair)], a selection policy or a fallback when the
    /// selected pair fails, moves the selection to one. This suits an application that chooses among the servers of a
    /// pool, or tests a path, before or while it uses one.
    ///
    /// The timeout runs on the agent's clock and timer, so an agent driven by a simulated clock measures on simulated
    /// time.
    ///
    /// @param candidates the remote candidates to measure, each one the agent holds, as [#remoteCandidates()] lists
    ///                   them; a candidate given twice is measured once
    /// @param timeout    the longest the measurement waits for the probes, positive
    /// @return the round-trip time of each candidate whose probe a success response answered, timed from the first
    ///         transmission of the probe, in the order of `candidates`; a candidate without one (no answer in time, an
    ///         error response, no pair the agent can send on, no credentials yet, or a close of the agent while it
    ///         waits) is absent. The map is unmodifiable.
    /// @throws IllegalArgumentException if a candidate is not a remote candidate of the agent, or `timeout` is not
    ///                                  positive
    /// @throws IllegalStateException    if the agent is lite or closed
    /// @throws InterruptedException     if the calling thread is interrupted while it waits; the probes are then
    ///                                  abandoned
    public Map<IceCandidate, Duration> measure(List<IceCandidate> candidates, Duration timeout)
            throws InterruptedException {
        var wanted = List.copyOf(Objects.requireNonNull(candidates, "candidates cannot be null"));
        Objects.requireNonNull(timeout, "timeout cannot be null");
        if (timeout.isNegative() || timeout.isZero()) {
            throw new IllegalArgumentException("timeout must be positive: " + timeout);
        }
        var measurement = new Measurement();
        lock.lock();
        try {
            ensureOpen();
            if (lite) {
                throw new IllegalStateException("a lite agent sends no checks");
            }
            var targets = new LinkedHashMap<IceCandidate, RemoteCandidate>();
            for (var candidate : wanted) {
                var remote = findMeasured(candidate);
                if (remote == null) {
                    throw new IllegalArgumentException("not a remote candidate of the agent: " + candidate);
                }
                targets.put(candidate, remote);
            }
            for (var target : targets.entrySet()) {
                var pair = probePair(target.getValue());
                var credentials = pair == null ? null : credentialsOf(pair);
                if (credentials == null) {
                    continue;
                }
                var local = pair == retained && retainedLocal != null ? retainedLocal : localParameters;
                var check = newCheck(pair, local, credentials, false, false, measurement);
                measurement.pending.put(check, target.getKey());
                checks.put(check.id, check);
                pair.requestsSent++;
                transmitCheck(check);
            }
            if (!measurement.pending.isEmpty()) {
                measurement.deadline = scheduler.schedule(Timeouts.nanos(timeout), () -> {
                    lock.lock();
                    try {
                        abandon(measurement);
                    } finally {
                        lock.unlock();
                    }
                });
            }
        } finally {
            lock.unlock();
            drainOutgoing();
        }
        lock.lock();
        try {
            while (!measurement.done() && !closed) {
                measured.await();
            }
            var results = new LinkedHashMap<IceCandidate, Duration>();
            for (var candidate : wanted) {
                var rtt = measurement.results.get(candidate);
                if (rtt != null) {
                    results.put(candidate, rtt);
                }
            }
            return Collections.unmodifiableMap(results);
        } finally {
            if (!measurement.done()) {
                abandon(measurement);
            }
            if (measurement.deadline != null) {
                measurement.deadline.cancel();
            }
            lock.unlock();
        }
    }

    /// {@return the remote candidate of the generation `candidate` names: the one it equals, else the one at its
    /// address and protocol, or `null`}; the caller holds [#lock].
    private RemoteCandidate findMeasured(IceCandidate candidate) {
        for (var remote : remotes) {
            if (remote.candidate.equals(candidate)) {
                return remote;
            }
        }
        var address = candidate.socketAddress();
        return address.isEmpty() ? null : findRemote(address.get(), candidate.protocol());
    }

    /// {@return the enabled pair of highest priority to `remote` that a probe can leave on at once, pairing `remote`
    /// first when the checklist holds no pair to it, or `null` when there is none}; the caller holds [#lock].
    private CheckPair probePair(RemoteCandidate remote) {
        var paired = false;
        for (var pair : pairs) {
            if (pair.remote == remote) {
                paired = true;
                if (!pair.disabled && (pair.local.path instanceof UdpPath || pair.local.path instanceof RelayPath
                        || pair.link != null)) {
                    return pair;
                }
            }
        }
        if (paired || closed) {
            return null;
        }
        var formed = false;
        for (var local : List.copyOf(locals)) {
            if (!local.isPairable()) {
                continue;
            }
            var pair = formPair(local, remote, true);
            if (pair != null) {
                pair.measuredOnly = true;
                formed = true;
            }
        }
        if (!formed) {
            return null;
        }
        sortPairs();
        ensureTicking();
        return probePair(remote);
    }

    /// Ends a measurement before its probes were all answered: the probes still pending are cancelled and the waiting
    /// caller woken; the caller holds [#lock].
    private void abandon(Measurement measurement) {
        measurement.abandoned = true;
        for (var check : measurement.pending.keySet()) {
            check.cancel();
            checks.remove(check.id, check);
        }
        measurement.pending.clear();
        measured.signalAll();
    }

    /// Records the answer to a probe of [#measure(List, Duration)]: a success response that arrives from the address
    /// the probe went to, where it left from, and carries no comprehension-required attribute the agent does not
    /// understand gives the candidate its round-trip time; any other answer leaves it unmeasured. The caller holds
    /// [#lock].
    private void completeProbe(Check check, StunMessage response, LocalCandidate local, TcpLink link,
                               InetSocketAddress source, long arrival) {
        var pair = check.pair;
        if (response.messageClass() == StunClass.SUCCESS_RESPONSE && response.unknownComprehensionRequired().isEmpty()
                && source.equals(pair.remoteAddress) && arrivedOn(pair, local, link)) {
            var rtt = Math.max(0, arrival - check.firstSentAt);
            pair.responsesReceived++;
            pair.currentRtt = Duration.ofNanos(rtt);
            pair.totalRtt = pair.totalRtt.plusNanos(rtt);
            check.measurement.answered(check, pair.currentRtt);
        } else {
            check.measurement.unanswered(check);
        }
        measured.signalAll();
    }

    /// Enables and disables candidate pairs at run time: from now on only the pairs `filter` accepts are checked,
    /// nominated and selected.
    ///
    /// The filter is applied at once to every pair of the checklist, and then to each pair as it is formed, the pairs
    /// of candidates added later included; it sees the pair as [#statistics()] names it, so it can decide on the
    /// remote candidate (a server of a pool, its address), on the protocol of either candidate (UDP or TCP) or on their
    /// types (host, relayed). A pair it disables loses its check in flight, any nomination in progress on it, its
    /// place among the standby pairs and its nomination; a selected pair it disables is given up for the best enabled
    /// valid pair, which the controlling agent nominates, or, with none, leaves the agent without a selected pair until
    /// one is enabled again. A pair it enables again is checked anew before it carries data, as is every pair it
    /// leaves enabled that has failed: a call is also how an application retries the paths it allows once the network
    /// that failed them recovered. A disabled pair that has not failed keeps the agent from failing, since it may be
    /// enabled again; [IceTransportState#FAILED] follows only from the pairs the filter lets work. A pair retained
    /// across an ICE restart is left alone.
    ///
    /// Together with [Builder#pairStartDelay(Predicate, Duration)], which staggers the first checks of a set of
    /// pairs, the filter expresses transport fallbacks: UDP alone first, TCP alone once a window passed with nothing
    /// valid, and UDP again after another, each step one call; or a server of a pool taken out of use and put back.
    ///
    /// {@snippet lang = java :
    /// agent.setPairFilter(pair -> pair.remote().protocol() == IceProtocol.UDP);   // UDP first
    /// if (!agent.awaitConnected(Duration.ofSeconds(3))) {
    ///     agent.setPairFilter(pair -> pair.remote().protocol() == IceProtocol.TCP);   // then TCP alone
    ///     if (!agent.awaitConnected(Duration.ofSeconds(6))) {
    ///         agent.setPairFilter(pair -> pair.remote().protocol() == IceProtocol.UDP);   // and back
    ///     }
    /// }
    /// }
    ///
    /// The filter runs with the agent's lock held, when it is set and as pairs are formed, never per check or per
    /// datagram; it must be quick and must not call the agent. One that throws is logged and taken as accepting the
    /// pair.
    ///
    /// @param filter the filter; `pair -> true` enables every pair, as an agent without a filter does
    /// @throws IllegalStateException if the agent is closed
    public void setPairFilter(Predicate<? super IceCandidatePair> filter) {
        Objects.requireNonNull(filter, "filter cannot be null");
        lock.lock();
        try {
            ensureOpen();
            pairFilter = filter;
            var changed = false;
            for (var pair : List.copyOf(pairs)) {
                if (filter(pair)) {
                    changed = true;
                    if (pair.disabled) {
                        disable(pair);
                    } else {
                        enable(pair);
                    }
                } else if (!pair.disabled && pair.state == IceCandidatePairState.FAILED) {
                    changed = true;
                    enable(pair);
                }
            }
            if (!changed) {
                return;
            }
            updateSelection();
            scheduleNomination();
            ensureTicking();
            updateState();
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// Stops a pair the filter just disabled from taking part in checks, nomination and standby; the caller holds
    /// [#lock]. The selection gives it up at the next [#updateSelection()].
    ///
    /// The pair stops being nominated too, so once enabled again it carries data only after a check confirms it and
    /// a nomination selects it, never on the consent it had before it was disabled.
    private void disable(CheckPair pair) {
        pair.nominated = false;
        var check = pair.inFlight;
        if (check != null) {
            pair.inFlight = null;
            check.cancel();
            checks.remove(check.id);
        }
        if (pair.state == IceCandidatePairState.IN_PROGRESS) {
            setPairState(pair, IceCandidatePairState.WAITING);
        }
        triggered.remove(pair);
        if (nominating == pair) {
            nominating = null;
            renomination = null;
        }
        if (pair != selected && pair != retained && pair.consentTimer != null) {
            pair.consentTimer.cancel();
            pair.consentTimer = null;
        }
    }

    /// Gives a pair the filter just enabled again a fresh check; the caller holds [#lock].
    ///
    /// A pair still valid from before it was disabled waits for that check too: until a check answers it carries no
    /// data and is neither selected nor nominated, however recent the consent it had.
    private void enable(CheckPair pair) {
        switch (pair.state) {
            case FAILED -> {
                pair.consentExpired = false;
                pair.roleConflicts = 0;
                setPairState(pair, IceCandidatePairState.WAITING);
            }
            case SUCCEEDED -> {
                pair.unconfirmed = true;
                if (!triggered.contains(pair)) {
                    triggered.add(pair);
                }
            }
            default -> {
            }
        }
    }

    /// {@return the pair of the checklist that `pair` names, or `null`}; the caller holds [#lock].
    private CheckPair findPublic(IceCandidatePair pair) {
        for (var candidate : pairs) {
            if (candidate.toPublic().equals(pair)) {
                return candidate;
            }
        }
        return null;
    }

    /// {@inheritDoc}
    ///
    /// The listener is called after the [builder's][Builder#eventListener(Consumer)], on the agent's dispatcher
    /// thread, and receives every [IceEvent] the agent raises, the ones held back by a candidate pool included once
    /// [#gather()] releases them.
    @Override
    public void addEventListener(Consumer<? super IceEvent> listener) {
        Objects.requireNonNull(listener, "listener cannot be null");
        lock.lock();
        try {
            ensureOpen();
            eventListeners.add(listener);
        } finally {
            lock.unlock();
        }
    }

    @Override
    public void removeEventListener(Consumer<? super IceEvent> listener) {
        Objects.requireNonNull(listener, "listener cannot be null");
        eventListeners.remove(listener);
    }

    /// Replaces the STUN and TURN servers, the candidate policy and the host candidate policy, as the W3C
    /// `setConfiguration` does.
    ///
    /// They apply from the next gathering phase: an agent that has not started gathering gathers with them, and one
    /// that has gathers again from them at its next [#restart(IceParameters)]. Candidates and pairs of the current
    /// generation are left alone, so switching to [IceTransportPolicy#RELAY] hides the host and server-reflexive
    /// candidates from the restart on, and an application that wants it at once restarts ICE.
    ///
    /// @param newServers       the servers, copied
    /// @param newPolicy        the candidate policy
    /// @param newHostPolicy    how host candidates are exposed
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
    public void setServers(List<IceServer> newServers, IceTransportPolicy newPolicy, HostCandidatePolicy newHostPolicy) {
        var copied = List.copyOf(newServers);
        Objects.requireNonNull(newPolicy, "newPolicy cannot be null");
        Objects.requireNonNull(newHostPolicy, "newHostPolicy cannot be null");
        lock.lock();
        try {
            if (copied.equals(servers) && newPolicy == transportPolicy && newHostPolicy == hostPolicy) {
                return;
            }
            servers = copied;
            transportPolicy = newPolicy;
            hostPolicy = newHostPolicy;
        } finally {
            lock.unlock();
        }
    }

    /// Starts an ICE restart with new local parameters.
    ///
    /// Gathering starts again under the new username fragment (it goes back to [IceGatheringState#GATHERING] and
    /// then [IceGatheringState#COMPLETE]): the host candidates are reported again under the current policies, and
    /// the server-reflexive and relayed ones are gathered again from the current servers, as a NAT may have rebound
    /// or a TURN allocation died since the last gathering. The host addresses are listed again too: addresses that
    /// appeared since gathering, such as the cellular interface after a Wi-Fi handover, get host and
    /// server-reflexive candidates, and the candidates of addresses that are gone are removed with their sockets.
    /// The remote parameters are cleared until
    /// [#setRemoteParameters(IceParameters)] supplies the peer's new ones. The selected pair keeps carrying data,
    /// and consent checks under the old credentials, until a pair of the new generation is selected.
    ///
    /// @param newLocal the new local parameters, which must differ from the current ones
    /// @throws IllegalArgumentException if `newLocal` has the current username fragment and password
    /// @throws IllegalStateException    if the agent is closed
    public void restart(IceParameters newLocal) {
        Objects.requireNonNull(newLocal, "newLocal cannot be null");
        lock.lock();
        try {
            ensureOpen();
            if (newLocal.sameCredentials(localParameters)) {
                throw new IllegalArgumentException("an ICE restart needs new credentials");
            }
            var superseded = new IceParameters[]{localParameters, retainedLocal};
            var supersededRemote = new Remote[]{remoteParameters, retainedRemote};
            if (remoteParameters != null) {
                retainSelected(localParameters, remoteParameters);
            }
            dropGeneration();
            generation++;
            localParameters = new IceParameters(newLocal.usernameFragment(), newLocal.password(), lite);
            claimOnMuxes(localParameters.usernameFragment());
            remoteParameters = null;
            forgetCredentials(superseded);
            forgetRemoteKeys(supersededRemote);
            remoteEndOfCandidates = false;
            muxRouteRefused = false;
            pacStarted = false;
            if (gatheringStarted && !pooling) {
                setGatheringState(IceGatheringState.GATHERING);
                // the server candidates of the last gathering may be dead: a TURN allocation expired or lost its
                // connection, or the NAT rebound and the old mapping is gone, so they are asked for again
                regather();
                // a restart often follows a network change: gather on addresses that appeared, drop the gone ones
                launchGatherTask(this::refreshHosts);
                if (pendingGatherTasks == 0) {
                    setGatheringState(IceGatheringState.COMPLETE);
                }
            }
        } finally {
            lock.unlock();
        }
    }

    /// Reports the host candidates again under the current policies and gathers server-reflexive and relayed
    /// candidates again from the current servers; the caller holds [#lock].
    ///
    /// The server-reflexive and relayed candidates of the last gathering are forgotten, so the new generation neither
    /// pairs them nor keeps a mapping the servers reveal again from being reported. Their allocations are released
    /// on a thread of their own, except the one of a pair retained across the restart, which stays open so the pair
    /// keeps its path; it is released once the pair stops being retained.
    private void regather() {
        gatherEpoch++;
        var epoch = gatherEpoch;
        var udpBases = new ArrayList<LocalCandidate>();
        var passiveBases = new ArrayList<LocalCandidate>();
        var staleRelays = new ArrayList<AutoCloseable>();
        var retainedPath = retained == null ? null : retained.local.path;
        for (var local : List.copyOf(locals)) {
            if (local.announcedFrom != null) {
                local.signaled = signaledAnnounced(local);
                if (local.signaled != null) {
                    emit(new IceEvent.CandidateGathered(local.signaled.withUsernameFragment(localParameters.usernameFragment()), local.server));
                }
                continue;
            }
            if (local.type != IceCandidateType.HOST) {
                local.signaled = null;
                locals.remove(local);
                if (local.path instanceof RelayPath relay && relay != retainedPath
                        && !staleRelays.contains(relay.client())) {
                    staleRelays.add(relay.client());
                }
                continue;
            }
            local.signaled = signaledHost(local);
            if (local.signaled != null) {
                emit(new IceEvent.CandidateGathered(local.signaled.withUsernameFragment(localParameters.usernameFragment()), local.server));
            }
            if (local.protocol == IceProtocol.UDP) {
                udpBases.add(local);
            } else if (local.tcpType.orElse(null) == IceTcpType.PASSIVE) {
                passiveBases.add(local);
            }
        }
        if (!staleRelays.isEmpty()) {
            // releasing an allocation waits for the server, so it runs off the caller's thread; a refused thread
            // leaves the allocations to the agent's close
            startReleaser(() -> staleRelays.forEach(this::releaseResource));
        }
        if (lite) {
            return;
        }
        pendingGatherTasks++;
        startGatherThread(() -> gatherFromServers(udpBases, passiveBases, true, epoch));
    }

    /// Changes the role, as JSEP does when the session description roles change; pair priorities are recomputed.
    ///
    /// A lite agent takes the controlling role only while its peer is lite too, as the agent that made the offer of
    /// a lite-to-lite session does, and otherwise stays controlled. A full agent whose peer is lite stays
    /// controlling, since a lite agent never nominates.
    ///
    /// @param newRole the role
    /// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
    public void setRole(IceRole newRole) {
        Objects.requireNonNull(newRole, "newRole cannot be null");
        lock.lock();
        try {
            var remoteLite = remoteParameters != null && remoteParameters.lite();
            if (lite ? newRole == IceRole.CONTROLLED || remoteLite : newRole == IceRole.CONTROLLING || !remoteLite) {
                changeRole(newRole);
            }
        } finally {
            lock.unlock();
        }
    }

    /// Sets the pacing the peer signalled with `a=ice-pacing`, a lower bound on `Ta`, the interval between two
    /// connectivity checks: the agent paces its checks with the larger of its own value (50 ms) and the peer's, and
    /// the retransmission timeout of a check grows with it.
    ///
    /// It applies from the next check on, and stays across ICE restarts until [#clearRemotePacing()] or a new value.
    /// A value above one minute is taken as one minute.
    ///
    /// @param pacing the peer's pacing, positive
    /// @throws IllegalArgumentException if `pacing` is zero or negative
    /// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
    /// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
    public void setRemotePacing(Duration pacing) {
        Objects.requireNonNull(pacing, "pacing cannot be null");
        if (pacing.isNegative() || pacing.isZero()) {
            throw new IllegalArgumentException("pacing must be positive: " + pacing);
        }
        lock.lock();
        try {
            remotePacing = pacing.compareTo(MAX_REMOTE_PACING) > 0 ? MAX_REMOTE_PACING : pacing;
        } finally {
            lock.unlock();
        }
    }

    /// Forgets the pacing the peer signalled, for a peer whose new description has no `a=ice-pacing`: checks go back
    /// to the agent's own `Ta`.
    public void clearRemotePacing() {
        lock.lock();
        try {
            remotePacing = null;
        } finally {
            lock.unlock();
        }
    }

    /// {@return `Ta`, the interval between two connectivity checks the agent uses now}
    public Duration pacing() {
        lock.lock();
        try {
            return Duration.ofNanos(pacingNanos());
        } finally {
            lock.unlock();
        }
    }

    /// Blocks until a pair is selected.
    ///
    /// @param timeout the longest time to wait
    /// @return `true` once the state is [IceTransportState#CONNECTED] or [IceTransportState#COMPLETED], `false` when
    ///         the timeout elapsed first
    /// @throws IceException         if the transport fails or closes first
    /// @throws InterruptedException if the calling thread is interrupted
    public boolean awaitConnected(Duration timeout) throws IceException, InterruptedException {
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var nanos = Timeouts.nanos(timeout);
        lock.lock();
        try {
            while (true) {
                switch (state) {
                    case CONNECTED, COMPLETED -> {
                        return true;
                    }
                    case FAILED -> throw new IceException("ICE failed: no candidate pair works");
                    case CLOSED -> throw new IceException("the ICE agent is closed");
                    default -> {
                    }
                }
                if (nanos <= 0) {
                    return false;
                }
                nanos = stateChanged.awaitNanos(nanos);
            }
        } finally {
            lock.unlock();
        }
    }

    /// Blocks until candidate gathering has ended, as a caller whose peer does not trickle candidates needs before
    /// it signals them.
    ///
    /// Gathering ends when [#gatheringState()] is [IceGatheringState#COMPLETE] and the candidates have been reported,
    /// so [#localCandidates()] then holds every local candidate; an agent that pooled candidates reports them only
    /// once [#gather()] is called. A negative timeout waits not at all, and one too long to represent waits without
    /// limit.
    ///
    /// @param timeout the longest time to wait
    /// @return `true` once gathering has ended, at once when it already had; `false` when the timeout elapsed first or
    ///         the agent is closed
    /// @throws InterruptedException if the calling thread is interrupted while waiting
    public boolean awaitGatheringComplete(Duration timeout) throws InterruptedException {
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var nanos = Timeouts.nanos(timeout);
        lock.lock();
        try {
            while (true) {
                if (closed) {
                    return false;
                }
                if (gatheringState == IceGatheringState.COMPLETE && !pooling) {
                    return true;
                }
                if (nanos <= 0) {
                    return false;
                }
                nanos = gatheringChanged.awaitNanos(nanos);
            }
        } finally {
            lock.unlock();
        }
    }

    /// Sends one datagram on the selected pair.
    ///
    /// Over a relayed pair the datagram goes through the TURN server, over a TCP pair it is framed; the caller sees
    /// neither.
    ///
    /// Consent is enforced at the deadline RFC 7675 sets: once 30 seconds passed since the last consent response on
    /// the selected pair, and since consent checks started on it, the datagram is not sent and consent on the pair
    /// expires, whenever the next consent check would have run.
    ///
    /// Over a TCP pair, or a pair relayed over a TCP or TLS connection to the TURN server, the datagram is queued and
    /// the call returns at once: the pair's statistics count it as sent once it is written to the connection, and as
    /// discarded on send when the queue, full behind a stalled connection, drops it to make room for newer datagrams
    /// or the connection fails or closes first.
    ///
    /// @param datagram the datagram
    /// @throws IceException if no pair is selected, consent on it expired, or the agent is closed
    /// @throws IOException  if the network refused the datagram, which the pair's statistics count as discarded on
    ///                      send
    /// @spec https://www.rfc-editor.org/rfc/rfc7675.html RFC 7675: Session Traversal Utilities for NAT (STUN) Usage for Consent Freshness
    @Override
    public void send(ByteBuffer datagram) throws IOException {
        Objects.requireNonNull(datagram, "datagram cannot be null");
        var pair = selected;
        if (pair == null) {
            throw new IceException("no ICE candidate pair is selected");
        }
        var now = clock.nanos();
        if (pair.consentExpired || consentDeadlinePassed(pair, now)) {
            throw new IceException("consent to send on the selected pair expired");
        }
        var length = datagram.remaining();
        var queued = isStream(pair.local.path);
        try {
            if (queued) {
                transmitQueued(pair, datagram);
            } else {
                transmit(pair.local, pair.link, pair.remoteAddress, datagram);
            }
        } catch (IOException exception) {
            pair.discarded(length);
            throw exception;
        }
        if (!queued) {
            pair.written(length);
        }
        pair.lastPacketSentNanos = now;
    }

    /// {@inheritDoc}
    ///
    /// Prefer [Builder#receiver(PacketReceiver)], which is in place before the first datagram can arrive; a datagram
    /// that arrives while no receiver is set is dropped.
    @Override
    public void setReceiver(PacketReceiver receiver) {
        this.receiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    /// Sets the DSCP value of the packets this agent sends, on every UDP socket it has and will open.
    ///
    /// @param dscp the differentiated services code point, `0..63`; RFC 8837 maps each WebRTC priority to one
    /// @return whether every socket accepted the value; a platform may ignore it
    /// @throws IllegalArgumentException if `dscp` is outside `0..63`
    /// @spec https://www.rfc-editor.org/rfc/rfc8837.html RFC 8837: Differentiated Services Code Point (DSCP) Packet Markings for WebRTC QoS
    public boolean setTrafficClass(int dscp) {
        if (dscp < 0 || dscp > 63) {
            throw new IllegalArgumentException("dscp must be in 0..63: " + dscp);
        }
        List<AutoCloseable> sockets;
        lock.lock();
        try {
            trafficClass = dscp;
            sockets = resources.stream()
                    .filter(resource -> resource instanceof DatagramEndpoint || resource instanceof TurnClient)
                    .toList();
        } finally {
            lock.unlock();
        }
        var accepted = true;
        for (var socket : sockets) {
            accepted &= switch (socket) {
                case DatagramEndpoint endpoint -> markQuietly(endpoint, dscp);
                case TurnClient client -> client.setTrafficClass(dscp);
                default -> true;
            };
        }
        return accepted;
    }

    /// Sets the DSCP value of one endpoint; a platform refusal is reported as `false`, never thrown.
    private static boolean markQuietly(DatagramEndpoint endpoint, int dscp) {
        try {
            return endpoint.setTrafficClass(dscp);
        } catch (RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> "the traffic class could not be set: " + exception);
            return false;
        }
    }

    @Override
    public int maxDatagramSize() {
        var pair = selected;
        if (pair == null) {
            return DEFAULT_MAX_DATAGRAM;
        }
        var ipHeader = pair.remoteAddress.getAddress() instanceof Inet4Address ? 20 : 40;
        return switch (pair.local.path) {
            case UdpPath _ -> 1500 - ipHeader - 8;
            case RelayPath relay -> relay.allocation().maxPayloadSize();
            case TcpPassivePath _, TcpActivePath _ -> 1500 - ipHeader - 20 - 2;
        };
    }

    /// {@return the current role, which a role conflict can change}
    public IceRole role() {
        lock.lock();
        try {
            return role;
        } finally {
            lock.unlock();
        }
    }

    @Override
    public IceTransportState state() {
        lock.lock();
        try {
            return state;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the gathering state}
    public IceGatheringState gatheringState() {
        lock.lock();
        try {
            return gatheringState;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the local ICE parameters}
    public IceParameters localParameters() {
        lock.lock();
        try {
            return localParameters;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the remote ICE parameters, or an empty optional before they are set}
    ///
    /// Empty also while the peer's credentials were given by [#setRemoteCredentials(IceCredentials,boolean)] or
    /// [Builder#remoteCredentials(IceCredentials)], which name no parameters; [#remoteCredentials()] returns them.
    public Optional<IceParameters> remoteParameters() {
        lock.lock();
        try {
            return remoteParameters == null ? Optional.empty() : Optional.ofNullable(remoteParameters.parameters());
        } finally {
            lock.unlock();
        }
    }

    /// {@return the credentials the agent checks the peer with, absent before they were set}
    ///
    /// Present whether they came from [#setRemoteParameters(IceParameters)] or from
    /// [#setRemoteCredentials(IceCredentials,boolean)].
    public Optional<IceCredentials> remoteCredentials() {
        lock.lock();
        try {
            return remoteParameters == null ? Optional.empty() : Optional.of(remoteParameters.credentials());
        } finally {
            lock.unlock();
        }
    }

    @Override
    public Optional<IceCandidatePair> selectedPair() {
        var pair = selected;
        return pair == null ? Optional.empty() : Optional.of(pair.toPublic());
    }

    /// {@return the local candidates gathered so far, as signalled to the peer}
    public List<IceCandidate> localCandidates() {
        lock.lock();
        try {
            return locals.stream()
                    .filter(local -> local.signaled != null && !pooling)
                    .map(local -> local.signaled.withUsernameFragment(localParameters.usernameFragment()))
                    .toList();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the remote candidates known so far, signalled and peer-reflexive}
    public List<IceCandidate> remoteCandidates() {
        lock.lock();
        try {
            return remotes.stream().map(RemoteCandidate::candidate).toList();
        } finally {
            lock.unlock();
        }
    }

    @Override
    public IceTransportStatistics statistics() {
        lock.lock();
        try {
            var current = selected;
            var pairStatistics = new ArrayList<IceCandidatePairStatistics>(pairs.size() + 1);
            var packetsSent = retiredPacketsSent;
            var packetsReceived = retiredPacketsReceived;
            var bytesSent = retiredBytesSent;
            var bytesReceived = retiredBytesReceived;
            var all = new ArrayList<>(pairs);
            if (retained != null && !all.contains(retained)) {
                all.add(retained);
            }
            for (var pair : all) {
                pairStatistics.add(pair.statistics(pair == current));
                packetsSent += pair.packetsSent.get();
                packetsReceived += pair.packetsReceived.get();
                bytesSent += pair.bytesSent.get();
                bytesReceived += pair.bytesReceived.get();
            }
            return new IceTransportStatistics(role, state, gatheringState,
                    current == null ? Optional.empty() : Optional.of(current.toPublic()), selectedChanges,
                    packetsSent, packetsReceived, bytesSent, bytesReceived,
                    locals.stream().filter(local -> local.signaled != null && !pooling)
                            .map(local -> local.signaled.withUsernameFragment(localParameters.usernameFragment()))
                            .toList(),
                    remotes.stream().map(RemoteCandidate::candidate).toList(), pairStatistics, remoteCandidatesDropped);
        } finally {
            lock.unlock();
        }
    }

    /// Closes the agent: the state turns [IceTransportState#CLOSED], TURN allocations are deleted (waiting at most a
    /// second each), and every socket, connection and thread ends; an ICE-TCP connection still being opened is
    /// abandoned at once, its socket closed. An established ICE-TCP connection ends gracefully, as a TCP
    /// stack ends a closed socket, so a goodbye sent just before the close (a DTLS `close_notify`) reaches the peer
    /// over TCP as it does over UDP: after the close returns, the datagrams still queued on it are written, its output
    /// ends, and it is closed once the peer ends its side, or at most five seconds after the close, reading and
    /// discarding what the peer still sends meanwhile, since closing it over unread bytes would reset it and make the
    /// peer discard the goodbye. The close waits for the calls of the packet receiver and of the STUN receiver in
    /// progress on other threads to return, so no receiver call starts after it returns. It then waits, at most one
    /// second for them all, for the timer thread and the readers of the host UDP sockets to end and, unless it runs on
    /// the event listener's thread, for the listener to take the events raised before the close, the change to
    /// [IceTransportState#CLOSED] among them; a listener still busy when that wait ends takes the rest of them on its
    /// own after the close returned. A close must therefore not be called while holding something the listener needs,
    /// such as a lock the listener takes: the close would wait the whole second for it. A receiver that closes the
    /// agent waits neither for its own call nor for the TURN allocations and the agent's threads, whose readers may be
    /// waiting for that call to return: they end in the background once it does. A caller whose thread is
    /// interrupted, before or during the close, still waits for the TURN allocations to be deleted, since cutting that
    /// wait short could leave an allocation on its server, but the interrupt ends the wait for the agent's threads at
    /// once; its interrupt status is set again on return. Calling it again has no effect.
    @Override
    public void close() {
        List<AutoCloseable> toClose;
        MdnsResponder closingResponder;
        MdnsResolver closingResolver;
        List<Thread> gathering;
        List<Thread> connectors;
        List<Thread> releasers;
        List<Thread> readers;
        var credentials = new ArrayList<IceParameters>(2);
        var remoteKeys = new ArrayList<StunKey>(2);
        lock.lock();
        try {
            if (closed) {
                return;
            }
            closed = true;
            gatheringChanged.signalAll();
            measured.signalAll();
            for (var parameters : new IceParameters[]{localParameters, retainedLocal}) {
                if (parameters != null) {
                    credentials.add(parameters);
                }
            }
            for (var remote : new Remote[]{remoteParameters, retainedRemote}) {
                if (remote != null) {
                    remoteKeys.add(remote.key());
                }
            }
            setState(IceTransportState.CLOSED);
            selected = null;
            toClose = List.copyOf(resources);
            resources.clear();
            closingResponder = responder;
            closingResolver = resolver;
            checks.clear();
            triggered.clear();
            clearPendingResolutions();
            unclaimedTcp.clear();
            gathering = List.copyOf(gatherThreads);
            gatherThreads.clear();
            connectors = List.copyOf(connectorThreads);
            connectorThreads.clear();
            releasers = List.copyOf(releaserThreads);
            releaserThreads.clear();
            readers = List.copyOf(hostReaders);
        } finally {
            lock.unlock();
        }
        // a reader that already holds a datagram either sees the flag or stays counted until its receiver call
        // returns, since a call that leaves the count before it starts could start after the wait ends; a receiver
        // that closes the agent does not wait for its own call
        deliveriesStopped = true;
        var own = threadDeliveries.get()[0];
        for (var spins = 0; startingDeliveries.get() != own; spins++) {
            if (spins < 1_000) {
                Thread.onSpinWait();
            } else {
                LockSupport.parkNanos(50_000);
            }
        }
        // an interrupt closes the channel a connector waits on, so the connect ends now and the connector, seeing the
        // agent closed, releases what it opened
        for (var thread : connectors) {
            if (thread != Thread.currentThread()) {
                thread.interrupt();
            }
        }
        scheduler.close();
        gatherTransactions.close();
        // each TURN client may wait up to its close timeout for the server to delete its allocation, so they close
        // side by side and the agent waits about one timeout however many servers it uses; the gathering threads are
        // interrupted only once they closed, since an interrupt would abort an Allocate in flight, and with it the
        // deletion of an allocation the server grants while the client closes; so the caller's interrupt, which would
        // end the joins at once, waits until the end of the close
        var interrupted = Thread.interrupted();
        try {
            var closers = new ArrayList<Thread>();
            for (var resource : toClose) {
                if (resource instanceof TurnClient) {
                    try {
                        closers.add(ContextThreads.start(logContext, runtime.threads(ParleyThreadRole.SHORT_LIVED),
                                () -> closeResource(resource)));
                    } catch (IllegalStateException refused) {
                        // A refused closer closes its client here, one timeout later at worst; the client waits for
                        // its readers, which give up a datagram waiting for the receive lock now that deliveries
                        // stopped, so a receiver that closes the agent, holding that lock, does not wait for itself
                        closeResource(resource);
                    }
                }
            }
            // a send over ICE-TCP only queues its frame, so each link ends its output only once it wrote what is queued
            // (the goodbye records of the layers above, sent just before this close); closing a connection over bytes
            // still unread would reset it and make the peer discard the goodbye, so a link whose peer still sends is
            // closed in the background once its reader reads the peer's end of the stream, which the reader's own
            // release does at once, or after the linger time
            var lingering = new ArrayList<TcpLink>();
            for (var resource : toClose) {
                if (resource instanceof TcpLink link) {
                    link.shutdownOutput();
                    lingering.add(link);
                } else if (!(resource instanceof TurnClient)) {
                    closeResource(resource);
                }
            }
            lingering.removeIf(link -> {
                if (!link.readerEnded()) {
                    return false;
                }
                link.close();
                return true;
            });
            if (!lingering.isEmpty()) {
                closeAfterLinger(lingering);
            }
            // their sockets are closed, so the receive each reader returns to fails; the interrupt ends the pause a
            // reader may be taking after an earlier failed receive
            for (var reader : readers) {
                if (reader != Thread.currentThread()) {
                    reader.interrupt();
                }
            }
            // a TURN client waits for its reader, which may wait for the receive lock a receiver that closes the agent
            // holds until it returns, so such a close leaves the TURN clients to end in the background
            if (own > 0) {
                try {
                    ContextThreads.start(logContext, runtime.threads(ParleyThreadRole.SHORT_LIVED),
                            () -> awaitTurnClients(closers, releasers, gathering));
                } catch (IllegalStateException refused) {
                    // The gathering threads end on their own once their exchanges fail on the closed agent
                }
            } else {
                interrupted |= awaitTurnClients(closers, releasers, gathering);
            }
            if (closingResponder != null) {
                closingResponder.close();
            }
            if (closingResolver != null) {
                closingResolver.close();
            }
            for (var parameters : credentials) {
                forgetKey(parameters);
            }
            remoteKeys.forEach(StunKey::forget);
            keys.values().forEach(StunKey::forget);
            keys.clear();
            events.add(Optional.empty());
            // a close from a receiver does not wait, as for the TURN clients, and an interrupted one ends the wait at
            // once; a listener still busy after it takes the events queued before the close on its own
            if (own == 0 && !interrupted) {
                interrupted = awaitAgentThreads(readers);
            }
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /// Waits for the TURN clients a close is closing to end, then interrupts the gathering threads, which an interrupt
    /// would have stopped from deleting an allocation the server grants while its client closes.
    ///
    /// A TURN client an ICE restart or a gathering task took out of the resources is closed by the thread that took
    /// it, which may still wait for the server to delete its allocation.
    ///
    /// @param closers   the threads closing the clients of the resources
    /// @param releasers the threads releasing the allocations of earlier gatherings
    /// @param gathering the gathering threads
    /// @return whether the calling thread was interrupted while it waited, its interrupt status then being clear
    private boolean awaitTurnClients(List<Thread> closers, List<Thread> releasers, List<Thread> gathering) {
        var interrupted = false;
        var joined = new ArrayList<Thread>(closers);
        joined.addAll(releasers);
        joined.remove(Thread.currentThread());
        for (var thread : joined) {
            while (true) {
                try {
                    thread.join();
                    break;
                } catch (InterruptedException exception) {
                    interrupted = true;
                }
            }
        }
        lock.lock();
        try {
            while (closingReleases > 0) {
                try {
                    releasesClosed.await();
                } catch (InterruptedException exception) {
                    interrupted = true;
                }
            }
        } finally {
            lock.unlock();
        }
        for (var thread : gathering) {
            if (thread != Thread.currentThread()) {
                thread.interrupt();
            }
        }
        return interrupted;
    }

    /// Waits, at most [#CLOSE_THREAD_WAIT] for them all, for the timer thread, the readers of the host UDP sockets and
    /// the dispatcher to end, except the calling thread; an interrupt ends the wait at once.
    ///
    /// @param readers the readers of the host UDP sockets the close closed
    /// @return whether the calling thread was interrupted while it waited, its interrupt status then being clear
    private boolean awaitAgentThreads(List<Thread> readers) {
        var deadline = System.nanoTime() + CLOSE_THREAD_WAIT.toNanos();
        var current = Thread.currentThread();
        try {
            scheduler.awaitTermination(deadline);
            for (var reader : readers) {
                if (reader != current) {
                    joinUntil(reader, deadline);
                }
            }
            var dispatching = dispatcher;
            if (dispatching != null && dispatching != current) {
                joinUntil(dispatching, deadline);
            }
            return false;
        } catch (InterruptedException exception) {
            return true;
        }
    }

    /// Waits for `thread` to end, at most until `deadline`, a value of [System#nanoTime()].
    ///
    /// @throws InterruptedException if the calling thread is interrupted while it waits
    static void joinUntil(Thread thread, long deadline) throws InterruptedException {
        var left = deadline - System.nanoTime();
        if (left > 0) {
            thread.join(Duration.ofNanos(left));
        }
    }

    /// Closes a resource of the agent, logging a failure.
    private static void closeResource(AutoCloseable resource) {
        try {
            resource.close();
        } catch (Exception exception) {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "cannot close an ICE resource", exception);
            }
        }
    }

    /// Fails if the agent is closed; the caller holds [#lock].
    private void ensureOpen() {
        if (closed) {
            throw new IllegalStateException("the ICE agent is closed");
        }
    }

    /// Starts the gathering thread; the caller holds [#lock].
    private void startGathering() {
        gatheringStarted = true;
        if (!pooling) {
            setGatheringState(IceGatheringState.GATHERING);
        }
        pendingGatherTasks++;
        var epoch = gatherEpoch;
        startGatherThread(() -> gatherHosts(epoch));
        scheduleNetworkPoll();
    }

    /// Gathers the host candidates, then starts the server-reflexive and relayed gathering; a gathering task, counted
    /// done by its thread.
    ///
    /// @param startEpoch the [#gatherEpoch] the gathering started in; when an ICE restart regathered meanwhile, its
    ///                   regathering already allocates on the TURN servers, so only the server-reflexive candidates
    ///                   of the hosts are gathered here
    private void gatherHosts(long startEpoch) {
        var udpBases = new ArrayList<LocalCandidate>();
        var passiveBases = new ArrayList<LocalCandidate>();
        synchronized (hostGatherLock) {
            if (!gatherOn(chooseAddresses(), udpBases, passiveBases) || lite) {
                return;
            }
        }
        var epoch = currentGatherEpoch();
        gatherFromServers(udpBases, passiveBases, epoch == startEpoch, epoch);
    }

    /// {@return the current [#gatherEpoch]}
    private long currentGatherEpoch() {
        lock.lock();
        try {
            return gatherEpoch;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the socket of a UDP host candidate on `address`: a share of the first UDP mux that covers it, or a
    /// socket of its own on an ephemeral port without muxes, or `null` when muxes are set and none covers it or the
    /// agent already has a candidate on the one that does}
    ///
    /// A mux cannot tell which of its addresses of one family a datagram was sent to, so an agent has one candidate
    /// on each mux for each family: on the best ranked of the addresses of that family it covers, as the addresses
    /// come best first.
    ///
    /// @throws IOException if the socket cannot be bound, or the mux is closed
    private DatagramEndpoint bindHostUdp(InetAddress address) throws IOException {
        if (udpMuxes.isEmpty()) {
            return stack.bindUdp(new InetSocketAddress(address, 0));
        }
        for (var mux : udpMuxes) {
            if (mux.covers(address)) {
                return holdsShareOf(mux, address) ? null : registerShare(mux.share(address, currentUfrag()));
            }
        }
        return null;
    }

    /// {@return the listener of a passive TCP host candidate on `address`: a share of the first TCP mux that covers
    /// it, or a listener of its own on an ephemeral port without muxes, or `null` when muxes are set and none covers
    /// it or the agent already has a candidate on the one that does}
    ///
    /// @throws IOException if the socket cannot be opened, or the mux is closed
    private com.github.auties00.parley.net.StreamListener listenHostTcp(InetAddress address) throws IOException {
        if (tcpMuxes.isEmpty()) {
            return stack.listenTcp(new InetSocketAddress(address, 0), secureStun);
        }
        for (var mux : tcpMuxes) {
            if (mux.covers(address)) {
                return holdsShareOf(mux, address) ? null : registerShare(mux.share(address, currentUfrag()));
            }
        }
        return null;
    }

    /// {@return whether the agent holds an open share of `mux` in the address family of `address`}
    private boolean holdsShareOf(AutoCloseable mux, InetAddress address) {
        var ipv4 = address instanceof Inet4Address;
        lock.lock();
        try {
            muxShares.removeIf(share -> !share.isOpen());
            return muxShares.stream().anyMatch(share -> share.mux() == mux
                    && (share.localAddress().getAddress() instanceof Inet4Address) == ipv4);
        } finally {
            lock.unlock();
        }
    }

    /// {@return the local username fragment}
    private String currentUfrag() {
        lock.lock();
        try {
            return localParameters.usernameFragment();
        } finally {
            lock.unlock();
        }
    }

    /// Records a mux share so it follows the local username fragment, claiming the current one again in case a
    /// restart changed it while the share was made.
    ///
    /// @return `share`
    /// @throws IOException if another agent on the mux claims the current username fragment
    private <S extends IceMuxShare> S registerShare(S share) throws IOException {
        lock.lock();
        try {
            muxShares.add(share);
            share.claim(localParameters.usernameFragment());
        } catch (IOException exception) {
            muxShares.remove(share);
            share.close();
            throw exception;
        } finally {
            lock.unlock();
        }
        return share;
    }

    /// Routes the requests and connections that name `ufrag` to every mux share of the agent; the caller holds
    /// [#lock].
    private void claimOnMuxes(String ufrag) {
        for (var share : muxShares) {
            try {
                share.claim(ufrag);
            } catch (IOException exception) {
                if (LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "another agent on the ICE mux uses the new username fragment", exception);
                }
            }
        }
    }

    /// Adds the server-reflexive candidate an announced address gives a host candidate: the address a one-to-one
    /// NAT maps the host's address to, on the host's port, which a peer reaches the host through.
    ///
    /// The candidate is signaled like one a STUN server revealed, with the host's address as its related address
    /// (hidden unless host addresses are exposed), and pairs through the host's socket.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
    private void addAnnounced(LocalCandidate host) {
        var address = host.base.getAddress();
        var wildcard = address instanceof Inet4Address ? InetAddress.ofLiteral("0.0.0.0") : InetAddress.ofLiteral("::");
        var announced = announcedAddresses.getOrDefault(address, announcedAddresses.get(wildcard));
        if (announced == null || announced.equals(address)
                || (announced instanceof Inet4Address) != (address instanceof Inet4Address)) {
            return;
        }
        var mapped = new InetSocketAddress(announced, host.base.getPort());
        var udp = host.protocol == IceProtocol.UDP;
        var typePreference = udp ? IceCandidateType.SERVER_REFLEXIVE.typePreference() : TCP_SRFLX_TYPE_PREFERENCE;
        var reflexive = new LocalCandidate(host.path, mapped, IceCandidateType.SERVER_REFLEXIVE, host.protocol,
                host.tcpType, IceCandidate.computePriority(typePreference, (int) ((host.priority >>> 8) & 0xFFFF), COMPONENT),
                foundation("srflx", address, udp ? "announced/udp" : "announced/tcp"));
        reflexive.announcedFrom = host.base;
        addLocal(reflexive, signaledAnnounced(reflexive));
    }

    /// {@return the signaled form of an announced server-reflexive candidate, or `null` when the transport policy
    /// signals relayed candidates only}
    private IceCandidate signaledAnnounced(LocalCandidate reflexive) {
        if (transportPolicy == IceTransportPolicy.RELAY) {
            return null;
        }
        return new IceCandidate(reflexive.foundation, COMPONENT, reflexive.protocol, reflexive.priority,
                IceCandidate.hostString(reflexive.base), reflexive.base.getPort(), IceCandidateType.SERVER_REFLEXIVE,
                reflexive.tcpType, Optional.of(relatedAddress(reflexive.announcedFrom, reflexive.base)),
                Optional.empty(), Optional.empty());
    }

    /// {@return the host addresses to gather on, best first, or none when the interfaces cannot be listed}
    private List<HostAddresses.Ranked> chooseAddresses() {
        try {
            var interfaces = stack.interfaceAddresses();
            lock.lock();
            try {
                knownInterfaces = Set.copyOf(interfaces);
            } finally {
                lock.unlock();
            }
            return HostAddresses.choose(interfaces, loopback, linkLocal, virtualInterfaces, addressFilter);
        } catch (IOException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "cannot enumerate the network interfaces", exception);
            }
            return List.of();
        }
    }

    /// Opens the UDP and TCP host candidates of some addresses.
    ///
    /// @param udpBases     receives the UDP host candidates opened
    /// @param passiveBases receives the passive TCP host candidates opened
    /// @return `false` when the agent closed meanwhile
    private boolean gatherOn(List<HostAddresses.Ranked> addresses, List<LocalCandidate> udpBases,
                             List<LocalCandidate> passiveBases) {
        for (var ranked : addresses) {
            var address = ranked.address().address();
            try {
                var endpoint = bindHostUdp(address);
                if (endpoint == null) {
                    if (tcpCandidates && transportPolicy == IceTransportPolicy.ALL) {
                        gatherTcp(ranked).ifPresent(passiveBases::add);
                    }
                    continue;
                }
                var bound = new InetSocketAddress(address, endpoint.localAddress().getPort());
                var host = new LocalCandidate(new UdpPath(endpoint), bound, IceCandidateType.HOST, IceProtocol.UDP,
                        Optional.empty(), IceCandidate.computePriority(IceCandidateType.HOST.typePreference(), ranked.localPreference(), COMPONENT),
                        foundation("host", address, "udp"));
                // the reader exists before the candidate is announced, so a refused thread leaves no candidate that
                // never receives
                var reader = newThreadOrNull(ParleyThreadRole.READER, () -> {
                    try {
                        readUdp(host, endpoint);
                    } finally {
                        lock.lock();
                        try {
                            hostReaders.remove(Thread.currentThread());
                        } finally {
                            lock.unlock();
                        }
                    }
                });
                if (reader == null) {
                    closeResource(endpoint);
                    continue;
                }
                if (!registerResource(endpoint)) {
                    return false;
                }
                int dscp;
                lock.lock();
                try {
                    dscp = trafficClass;
                } finally {
                    lock.unlock();
                }
                if (dscp != 0) {
                    markQuietly(endpoint, dscp);
                }
                addLocal(host, signaledHost(host));
                addAnnounced(host);
                // started under the lock, and only while the agent is open, so a close waits for every reader it
                // started and none starts after it
                lock.lock();
                try {
                    if (closed) {
                        return false;
                    }
                    hostReaders.add(reader);
                    reader.start();
                } finally {
                    lock.unlock();
                }
                udpBases.add(host);
            } catch (IOException exception) {
                // on a mux the failure is another agent holding this agent's username fragment, which loses the
                // candidate on the shared port: worth a warning, where a failed bind of an own socket is not
                var level = udpMuxes.isEmpty() ? Level.DEBUG : Level.WARNING;
                if (LOGGER.isLoggable(level)) {
                    LOGGER.log(level, () -> "cannot bind UDP on " + address, exception);
                }
            }
            if (tcpCandidates && transportPolicy == IceTransportPolicy.ALL) {
                gatherTcp(ranked).ifPresent(passiveBases::add);
            }
        }
        return true;
    }

    /// Starts the server-reflexive gathering of host candidates, and the relayed gathering when asked.
    ///
    /// @param relays whether to allocate on the TURN servers too; the relayed candidates do not depend on the host
    ///               addresses, so a refresh of the hosts keeps the ones it has
    /// @param epoch  the [#gatherEpoch] the candidates are gathered for; they are dropped once it has moved on
    private void gatherFromServers(List<LocalCandidate> udpBases, List<LocalCandidate> passiveBases, boolean relays,
                                   long epoch) {
        var relayIndex = 0;
        for (var server : servers) {
            for (var stunServer : server.stunServers()) {
                if (stunServer.secure()) {
                    if (tcpCandidates && transportPolicy == IceTransportPolicy.ALL) {
                        if (relays) {
                            launchGatherTask(() -> gatherSecureReflexive(stunServer, epoch));
                        }
                        for (var passive : passiveBases) {
                            launchGatherTask(() -> gatherPassiveReflexive(stunServer, passive, epoch));
                        }
                    }
                    continue;
                }
                for (var base : udpBases) {
                    launchGatherTask(() -> gatherServerReflexive(server, stunServer, base, epoch));
                }
            }
            var credentials = server.turnCredentials();
            if (credentials.isEmpty() || !relays) {
                continue;
            }
            var families = udpBases.stream()
                    .map(base -> StunAddressFamily.of(base.base.getAddress()))
                    .distinct()
                    .sorted()
                    .toList();
            for (var turnServer : server.turnServers()) {
                var index = relayIndex++;
                var wanted = families.isEmpty() ? List.of(StunAddressFamily.IPV4) : families;
                launchGatherTask(() -> gatherRelay(turnServer, index, credentials.get(), wanted, epoch));
            }
        }
    }

    /// Brings the host candidates in line with the host's addresses: candidates on an address that is gone are
    /// removed with their pairs and sockets, and addresses that appeared get host and server-reflexive candidates,
    /// reported like any trickled candidate; runs as a gathering task.
    ///
    /// The selected pair, when its local candidate is gone, stops at once as if consent had expired, so the agent
    /// falls back to another valid pair; the checklist reopens so that pairs of new candidates are checked and the
    /// controlling agent nominates again.
    private void refreshHosts() {
        var udpBases = new ArrayList<LocalCandidate>();
        var passiveBases = new ArrayList<LocalCandidate>();
        synchronized (hostGatherLock) {
            if (!refreshHostsOn(udpBases, passiveBases) || lite) {
                return;
            }
        }
        gatherFromServers(udpBases, passiveBases, false, currentGatherEpoch());
    }

    /// Removes the host candidates on addresses that are gone and opens host candidates on the addresses that
    /// appeared; the caller holds [#hostGatherLock].
    ///
    /// @param udpBases     receives the UDP host candidates opened
    /// @param passiveBases receives the passive TCP host candidates opened
    /// @return `false` when the agent closed
    private boolean refreshHostsOn(List<LocalCandidate> udpBases, List<LocalCandidate> passiveBases) {
        var addresses = chooseAddresses();
        var wanted = new java.util.HashSet<InetAddress>();
        addresses.forEach(ranked -> wanted.add(ranked.address().address()));
        var released = new ArrayList<AutoCloseable>();
        var fresh = new ArrayList<HostAddresses.Ranked>();
        lock.lock();
        try {
            if (closed) {
                return false;
            }
            var present = new java.util.HashSet<InetAddress>();
            var vanishedPaths = java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<IcePath, Boolean>());
            for (var local : locals) {
                if (local.type != IceCandidateType.HOST) {
                    continue;
                }
                var address = local.base.getAddress();
                if (wanted.contains(address)) {
                    present.add(address);
                } else {
                    vanishedPaths.add(local.path);
                }
            }
            if (!vanishedPaths.isEmpty()) {
                removeLocals(vanishedPaths, released);
            }
            for (var ranked : addresses) {
                if (!present.contains(ranked.address().address())) {
                    fresh.add(ranked);
                }
            }
            if (!vanishedPaths.isEmpty() || !fresh.isEmpty()) {
                concluded = false;
                if (role == IceRole.CONTROLLING) {
                    scheduleNomination();
                }
                updateState();
            }
        } finally {
            lock.unlock();
            drainOutgoing();
        }
        released.forEach(this::releaseResource);
        return gatherOn(fresh, udpBases, passiveBases);
    }

    /// Removes the local candidates on `paths` with their pairs, stopping a selected or retained pair among them as
    /// if its consent expired, and adds the sockets of the paths to `released` for the caller to close once it lets
    /// go of [#lock], which it holds.
    private void removeLocals(java.util.Set<IcePath> paths, List<AutoCloseable> released) {
        var gone = locals.stream().filter(local -> paths.contains(local.path)).toList();
        locals.removeAll(gone);
        for (var pair : List.copyOf(pairs)) {
            if (gone.contains(pair.local)) {
                removePair(pair);
            }
        }
        if (retained != null && gone.contains(retained.local)) {
            expireConsent(retained);
        }
        for (var path : paths) {
            switch (path) {
                case UdpPath udp -> released.add(udp.endpoint());
                case TcpPassivePath passive -> released.add(passive.listener());
                case RelayPath _, TcpActivePath _ -> {
                }
            }
        }
    }

    /// Removes a pair whose local candidate is gone, with its checks, route and timers, and schedules the forming of
    /// the deferred pairs the room it frees admits; a selected pair stops as if its consent expired; the caller holds
    /// [#lock].
    private void removePair(CheckPair pair) {
        if (pair == selected || pair == retained) {
            expireConsent(pair);
        }
        pairs.remove(pair);
        retire(pair);
        triggered.remove(pair);
        if (routes.values().remove(pair)) {
            routesVersion.incrementAndGet();
        }
        for (var check : List.copyOf(checks.values())) {
            if (check.pair == pair) {
                check.cancel();
                checks.remove(check.id);
            }
        }
        if (pair.consentTimer != null) {
            pair.consentTimer.cancel();
            pair.consentTimer = null;
        }
        if (nominating == pair) {
            nominating = null;
            scheduleNomination();
        }
        releaseUnusedLink(pair.link);
        schedulePromotion();
    }

    /// Lists the interfaces and refreshes the host candidates when they changed; runs every network poll interval
    /// on a thread of its own.
    private void pollNetwork() {
        List<NetworkInterfaceAddress> interfaces;
        try {
            interfaces = stack.interfaceAddresses();
        } catch (IOException exception) {
            return;
        }
        lock.lock();
        try {
            if (closed || pooling || Set.copyOf(interfaces).equals(knownInterfaces)) {
                return;
            }
            knownInterfaces = Set.copyOf(interfaces);
            setGatheringState(IceGatheringState.GATHERING);
            launchGatherTask(this::refreshHosts);
        } finally {
            lock.unlock();
        }
    }

    /// Schedules the next network poll, when the builder asked for them; the caller holds [#lock].
    private void scheduleNetworkPoll() {
        if (networkPollInterval == null || closed) {
            return;
        }
        scheduler.schedule(Timeouts.nanos(networkPollInterval), () -> {
            lock.lock();
            try {
                if (closed) {
                    return;
                }
                scheduleNetworkPoll();
            } finally {
                lock.unlock();
            }
            var poller = newThreadOrNull(ParleyThreadRole.TIMER, this::pollNetwork);
            if (poller != null) {
                poller.start();
            }
        });
    }

    /// {@return a new, unstarted thread of the factory of `role` running `operation` in the agent's context, or
    /// `null` when the factory refused it, which is logged}
    ///
    /// A refusal is a supported outcome of an application's factory (a bounded or shutting-down executor), so each
    /// caller treats it as the failure of what the thread was for, after creating the thread before it publishes
    /// what the thread serves.
    private Thread newThreadOrNull(ParleyThreadRole role, Runnable operation) {
        try {
            var factory = role == ParleyThreadRole.READER ? readerThreads : runtime.threads(role);
            return ContextThreads.newThread(logContext, factory, operation);
        } catch (IllegalStateException refused) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the thread factory refused an ICE thread", refused);
            }
            return null;
        }
    }

    /// Opens the passive and active TCP host candidates of one address.
    ///
    /// @return the passive candidate, or an empty optional when its listener could not be opened
    private Optional<LocalCandidate> gatherTcp(HostAddresses.Ranked ranked) {
        var address = ranked.address().address();
        Optional<LocalCandidate> result = Optional.empty();
        try {
            var listener = listenHostTcp(address);
            if (listener == null) {
                throw new IOException("no ICE-TCP mux covers " + address);
            }
            if (!registerResource(listener)) {
                return Optional.empty();
            }
            var bound = new InetSocketAddress(address, listener.localAddress().getPort());
            var passive = new LocalCandidate(new TcpPassivePath(listener), bound, IceCandidateType.HOST, IceProtocol.TCP,
                    Optional.of(IceTcpType.PASSIVE), IceCandidate.computePriority(TCP_HOST_TYPE_PREFERENCE, tcpLocalPreference(IceTcpType.PASSIVE, ranked.rank()), COMPONENT),
                    foundation("host", address, "tcp"));
            var acceptor = newThreadOrNull(ParleyThreadRole.READER, () -> acceptLoop(passive, listener));
            if (acceptor == null) {
                releaseResource(listener);
            } else {
                addLocal(passive, signaledHost(passive));
                addAnnounced(passive);
                acceptor.start();
                result = Optional.of(passive);
            }
        } catch (IOException exception) {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, () -> "cannot listen on TCP " + address, exception);
            }
        }
        if (lite) {
            return result;
        }
        var active = new LocalCandidate(new TcpActivePath(address), new InetSocketAddress(address, ACTIVE_TCP_PORT),
                IceCandidateType.HOST, IceProtocol.TCP, Optional.of(IceTcpType.ACTIVE),
                IceCandidate.computePriority(TCP_HOST_TYPE_PREFERENCE, tcpLocalPreference(IceTcpType.ACTIVE, ranked.rank()), COMPONENT),
                foundation("host", address, "tcp"));
        addLocal(active, signaledHost(active));
        return result;
    }

    /// {@return the local preference of a TCP candidate, `2^13 * direction + other` per RFC 6544 section 4.2}
    private static int tcpLocalPreference(IceTcpType direction, int rank) {
        var directionPreference = direction == IceTcpType.ACTIVE ? 6 : 4;
        return (directionPreference << 13) + Math.max(0, 8191 - rank);
    }

    /// Queries a STUN server through a host socket and adds the server-reflexive candidate it reveals.
    private void gatherServerReflexive(IceServer server, StunServer stunServer, LocalCandidate base, long epoch) {
        var path = (UdpPath) base.path;
        try {
            var start = clock.nanos();
            var resolved = stack.resolve(stunServer.host(), timers.gatherTimeout()).stream()
                    .filter(address -> sameFamily(address, base.base.getAddress()))
                    .findFirst();
            if (resolved.isEmpty()) {
                return;
            }
            var target = new InetSocketAddress(resolved.get(), stunServer.port());
            var request = StunMessage.request(StunMethod.BINDING, List.of());
            var encoded = request.encode(true);
            var schedule = timers.checkRetransmission().truncatedTo(remainingGatherTime(start));
            StunMessage response;
            gatherRequests.incrementAndGet();
            try {
                response = gatherTransactions.execute(request, _ -> path.endpoint().send(encoded.duplicate(), target),
                        schedule, _ -> true).message();
            } finally {
                gatherRequests.decrementAndGet();
            }
            var mapped = response.attribute(XorMappedAddress.class).map(XorMappedAddress::address)
                    .or(() -> response.attribute(StunAttribute.MappedAddress.class).map(StunAttribute.MappedAddress::address));
            if (response.messageClass() != StunClass.SUCCESS_RESPONSE || mapped.isEmpty()) {
                var error = response.errorCode();
                emitError(stunServer.toUri(), base.base, error.map(ErrorCode::code).orElse(IceEvent.CandidateError.UNREACHABLE),
                        error.map(ErrorCode::reason).orElse("no mapped address"));
                return;
            }
            var reflexive = new LocalCandidate(base.path, mapped.get(), IceCandidateType.SERVER_REFLEXIVE, IceProtocol.UDP,
                    Optional.empty(), IceCandidate.computePriority(IceCandidateType.SERVER_REFLEXIVE.typePreference(),
                    (int) ((base.priority >>> 8) & 0xFFFF), COMPONENT),
                    foundation("srflx", base.base.getAddress(), stunServer.host()));
            lock.lock();
            try {
                if (closed) {
                    return;
                }
                var redundant = locals.stream().anyMatch(local -> local.path == base.path && local.base.equals(mapped.get())
                        && (local.type != IceCandidateType.HOST || hostPolicy == HostCandidatePolicy.EXPOSE));
                if (redundant) {
                    return;
                }
            } finally {
                lock.unlock();
            }
            var signaled = transportPolicy == IceTransportPolicy.ALL
                    ? new IceCandidate(reflexive.foundation, COMPONENT, IceProtocol.UDP, reflexive.priority,
                    IceCandidate.hostString(mapped.get()), mapped.get().getPort(), IceCandidateType.SERVER_REFLEXIVE,
                    Optional.empty(), Optional.of(relatedAddress(base.base, mapped.get())), Optional.empty(),
                    Optional.empty())
                    : null;
            reflexive.server = Optional.of(stunServer.toUri());
            if (addLocal(reflexive, signaled, epoch) && signaled != null) {
                scheduleReflexiveKeepalive(reflexive, target);
            }
        } catch (IOException exception) {
            emitError(stunServer.toUri(), base.base, IceEvent.CandidateError.UNREACHABLE, String.valueOf(exception.getMessage()));
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }

    /// Sends a Binding request from a signalled server-reflexive candidate's base to the STUN server that revealed it
    /// every [#REFLEXIVE_KEEPALIVE_INTERVAL], so the NAT keeps the mapping the candidate names while the peer has yet
    /// to answer or the checks run.
    ///
    /// No request is sent while a pair is selected, whose traffic keeps the mapping it uses alive, and the requests
    /// stop once the candidate is removed (an ICE restart or a refresh of the host addresses) or the agent closes;
    /// the responses are not waited for, and are ignored as answers to no check.
    ///
    /// @param target the address of the STUN server
    /// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
    private void scheduleReflexiveKeepalive(LocalCandidate reflexive, InetSocketAddress target) {
        scheduler.schedule(REFLEXIVE_KEEPALIVE_INTERVAL.toNanos(), () -> {
            lock.lock();
            try {
                if (closed || !locals.contains(reflexive)) {
                    return;
                }
                if (selected == null) {
                    var request = StunMessage.request(StunMethod.BINDING, List.of());
                    outgoing.add(new Outgoing(reflexive, null, target, request.encode(true)));
                }
                scheduleReflexiveKeepalive(reflexive, target);
            } finally {
                lock.unlock();
                drainOutgoing();
            }
        });
    }

    /// Allocates relayed addresses on a TURN server and adds a relayed candidate for each.
    ///
    /// When the host has candidates of both families, one dual-stack Allocate (RFC 8656 `ADDITIONAL-ADDRESS-FAMILY`)
    /// asks for an IPv4 and an IPv6 relayed address. A family the server refuses, reported in
    /// `ADDRESS-ERROR-CODE`, is reported as an [IceEvent.CandidateError] with the server's code and never asked for
    /// again; a server that ignores the attribute (it is comprehension-optional, so RFC 5766 servers do) gets a
    /// second Allocate on its own connection for IPv6, as does one that refuses the whole dual-stack request with
    /// 440 Address Family not Supported.
    ///
    /// @param turnServer  the server
    /// @param index       the position of the server among the TURN URLs of the agent, which keeps the local
    ///                    preference of every relayed candidate unique
    /// @param credentials the credentials
    /// @param families    the families the host has candidates of, sorted, not empty
    /// @param epoch       the [#gatherEpoch] the candidates are gathered for; an allocation that completes after it
    ///                    moved on is released instead of added
    /// @spec https://www.rfc-editor.org/rfc/rfc8656.html RFC 8656: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
    /// @spec https://www.rfc-editor.org/rfc/rfc5766.html RFC 5766: Traversal Using Relays around NAT (TURN): Relay Extensions to Session Traversal Utilities for NAT (STUN)
    private void gatherRelay(TurnServer turnServer, int index, TurnCredentials credentials, List<StunAddressFamily> families,
                             long epoch) {
        var dualStack = families.size() > 1;
        TurnClient client = null;
        try {
            client = TurnClient.connect(turnServer, credentials, stack, runtime, timers.gatherTimeout());
            if (!registerResource(client)) {
                return;
            }
            int dscp;
            lock.lock();
            try {
                dscp = trafficClass;
            } finally {
                lock.unlock();
            }
            if (dscp != 0) {
                client.setTrafficClass(dscp);
            }
            var relays = new ConcurrentHashMap<StunAddressFamily, LocalCandidate>(2);
            var base = dualStack ? TurnAllocationOptions.DUAL_STACK
                    : families.getFirst() == StunAddressFamily.IPV6 ? TurnAllocationOptions.IPV6 : TurnAllocationOptions.IPV4;
            var options = base.withReceiver((peer, data, arrival) -> {
                var candidate = relays.get(StunAddressFamily.of(peer.getAddress()));
                if (candidate != null) {
                    onPacket(candidate, null, data, peer, arrival);
                }
            });
            TurnAllocation allocation;
            try {
                allocation = client.allocate(options, timers.gatherTimeout());
            } catch (TurnException exception) {
                if (!dualStack || exception.errorCode().orElse(0) != StunAttribute.ErrorCode.ADDRESS_FAMILY_NOT_SUPPORTED) {
                    throw exception;
                }
                emitError(turnServer.toUri(), null, StunAttribute.ErrorCode.ADDRESS_FAMILY_NOT_SUPPORTED,
                        "the TURN server relays no IPv4: " + exception.getMessage());
                releaseResource(client);
                gatherRelay(turnServer, index, credentials, List.of(StunAddressFamily.IPV6), epoch);
                return;
            }
            var relayProtocol = switch (turnServer.transport()) {
                case UDP -> IceProtocol.UDP;
                case TCP -> IceProtocol.TCP;
                case TLS -> IceProtocol.TLS;
            };
            var path = new RelayPath(client, allocation);
            for (var relayed : allocation.relayedAddresses()) {
                var family = StunAddressFamily.of(relayed.getAddress());
                if (!families.contains(family)) {
                    continue;
                }
                var relay = new LocalCandidate(path, relayed, IceCandidateType.RELAY, IceProtocol.UDP, Optional.empty(),
                        IceCandidate.computePriority(IceCandidateType.RELAY.typePreference(),
                                relayLocalPreference(index, family, relayProtocol), COMPONENT),
                        foundation("relay", relayed.getAddress(), turnServer.host() + "/" + turnServer.transport()));
                relays.put(family, relay);
                var related = allocation.mappedAddress().map(mapped -> relatedAddress(mapped, relayed));
                var signaled = new IceCandidate(relay.foundation, COMPONENT, IceProtocol.UDP, relay.priority,
                        IceCandidate.hostString(relayed), relayed.getPort(), IceCandidateType.RELAY, Optional.empty(),
                        related, Optional.empty(), Optional.of(relayProtocol));
                relay.server = Optional.of(turnServer.toUri());
                if (!addLocal(relay, signaled, epoch)) {
                    // a restart superseded this gathering, whose allocation the new generation must not hold
                    relays.clear();
                    releaseResource(client);
                    return;
                }
            }
            for (var family : dualStack ? families : List.<StunAddressFamily>of()) {
                if (allocation.relayedAddress(family).isPresent()) {
                    continue;
                }
                var refused = allocation.addressError().filter(error -> error.family() == family);
                if (refused.isPresent()) {
                    emitError(turnServer.toUri(), null, refused.get().code(), "the TURN server refused an "
                            + family + " relayed address: " + refused.get().code() + " " + refused.get().reason());
                } else if (family == StunAddressFamily.IPV6) {
                    launchGatherTask(() -> gatherRelay(turnServer, index, credentials, List.of(StunAddressFamily.IPV6), epoch));
                }
            }
        } catch (TurnException exception) {
            emitError(turnServer.toUri(), null, exception.errorCode().orElse(IceEvent.CandidateError.UNREACHABLE),
                    String.valueOf(exception.getMessage()));
            releaseResource(client);
        } catch (IOException exception) {
            emitError(turnServer.toUri(), null, IceEvent.CandidateError.UNREACHABLE, String.valueOf(exception.getMessage()));
            releaseResource(client);
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            releaseResource(client);
        } catch (IllegalStateException refused) {
            // the stack's thread factory refused a thread of the client, which then holds no allocation
            emitError(turnServer.toUri(), null, IceEvent.CandidateError.UNREACHABLE, String.valueOf(refused.getMessage()));
            releaseResource(client);
        }
    }

    /// {@return the related address a reflexive or relayed candidate is signalled with: its base under
    /// [HostCandidatePolicy#EXPOSE], otherwise the wildcard address and port `9`, as RFC 8839 sets for a related
    /// address withheld for privacy, so the candidate does not reveal what the host policy hides}
    ///
    /// @param base    the base, or the mapped address of a relayed candidate
    /// @param address the candidate address, whose family the wildcard takes
    /// @spec https://www.rfc-editor.org/rfc/rfc8839.html RFC 8839: Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)
    private InetSocketAddress relatedAddress(InetSocketAddress base, InetSocketAddress address) {
        if (hostPolicy == HostCandidatePolicy.EXPOSE) {
            return base;
        }
        var wildcard = address.getAddress() instanceof Inet4Address
                ? InetAddress.ofLiteral("0.0.0.0")
                : InetAddress.ofLiteral("::");
        return new InetSocketAddress(wildcard, 9);
    }

    /// {@return the local preference of a relayed candidate, unique for each server, family and transport}
    ///
    /// The transport to the server takes the top two bits (UDP above TCP above TLS, as relaying over UDP adds the
    /// least delay), the family the next one (IPv6 above IPv4, as RFC 8421 prefers), and the position of the server
    /// the low thirteen bits, the first server highest.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
    static int relayLocalPreference(int serverIndex, StunAddressFamily family, IceProtocol relayProtocol) {
        var transport = switch (relayProtocol) {
            case UDP -> 2;
            case TCP -> 1;
            case TLS -> 0;
        };
        var familyBit = family == StunAddressFamily.IPV6 ? 1 : 0;
        return transport << 14 | familyBit << 13 | (8191 - Math.min(serverIndex, 8191));
    }

    /// Learns the public address of the active TCP candidates through a `stuns:` server: a Binding request over TLS
    /// reveals the address the TCP mapping of the host appears from, signalled as an active TCP server-reflexive
    /// candidate of the host candidate with the connection's local address.
    ///
    /// A TLS mapping gives no UDP candidate; the active TCP candidate it yields lets the peer recognize this side's
    /// connections instead of learning them as peer-reflexive.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
    /// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
    private void gatherSecureReflexive(StunServer stunServer, long epoch) {
        StreamConnection connection = null;
        Scheduler.Scheduled watchdog = null;
        try {
            connection = stack.connectTls(InetSocketAddress.createUnresolved(stunServer.host(), stunServer.port()),
                    stunServer.host(), timers.gatherTimeout());
            if (!registerResource(connection)) {
                return;
            }
            var closing = connection;
            watchdog = scheduler.schedule(timers.gatherTimeout().toNanos(), () -> closeQuietly(closing));
            var mapped = secureBinding(stunServer, connection);
            if (mapped.isEmpty()) {
                return;
            }
            var localAddress = connection.localAddress().getAddress();
            LocalCandidate base = null;
            lock.lock();
            try {
                for (var local : locals) {
                    if (local.type == IceCandidateType.HOST && local.protocol == IceProtocol.TCP
                            && local.tcpType.orElse(null) == IceTcpType.ACTIVE && local.base.getAddress().equals(localAddress)) {
                        base = local;
                    }
                }
            } finally {
                lock.unlock();
            }
            if (base != null) {
                addSecureReflexive(stunServer, base, new InetSocketAddress(mapped.get().getAddress(), ACTIVE_TCP_PORT), epoch);
            }
        } catch (IOException exception) {
            emitError(stunServer.toUri(), connection == null ? null : connection.localAddress(),
                    IceEvent.CandidateError.UNREACHABLE, String.valueOf(exception.getMessage()));
        } finally {
            if (watchdog != null) {
                watchdog.cancel();
            }
            releaseResource(connection);
        }
    }

    /// Learns the server-reflexive address of a passive TCP candidate through a `stuns:` server: the Binding request
    /// runs over a TLS connection bound to the address and port the candidate listens on, so the mapping it reveals
    /// is the one a peer's connection reaches, and the candidate is signalled as a passive TCP server-reflexive one.
    ///
    /// The connection shares the listener's port, which the stack may refuse (the system stack on Windows does
    /// unless the JDK binds non-exclusively, see [NetworkStack#system(ThreadFactory)]) or not support at all; the
    /// candidate is then left out without a candidate error, as nothing is wrong with the server.
    ///
    /// @param base the passive TCP host candidate
    /// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
    /// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
    private void gatherPassiveReflexive(StunServer stunServer, LocalCandidate base, long epoch) {
        StreamConnection connection = null;
        Scheduler.Scheduled watchdog = null;
        try {
            var baseAddress = base.base.getAddress();
            var start = clock.nanos();
            var resolved = stack.resolve(stunServer.host(), timers.gatherTimeout()).stream()
                    .filter(address -> sameFamily(address, baseAddress)
                            && address.isLoopbackAddress() == baseAddress.isLoopbackAddress())
                    .findFirst();
            if (resolved.isEmpty()) {
                return;
            }
            try {
                connection = stack.connectTls(new InetSocketAddress(resolved.get(), stunServer.port()), stunServer.host(),
                        remainingGatherTime(start), base.base);
            } catch (UnsupportedOperationException | BindException exception) {
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "cannot share the port of the passive TCP candidate " + base.base
                            + ", so it gets no server-reflexive candidate", exception);
                }
                return;
            }
            if (!registerResource(connection)) {
                return;
            }
            var closing = connection;
            watchdog = scheduler.schedule(timers.gatherTimeout().toNanos(), () -> closeQuietly(closing));
            var mapped = secureBinding(stunServer, connection);
            if (mapped.isPresent()) {
                addSecureReflexive(stunServer, base, mapped.get(), epoch);
            }
        } catch (IOException exception) {
            emitError(stunServer.toUri(), base.base, IceEvent.CandidateError.UNREACHABLE,
                    String.valueOf(exception.getMessage()));
        } finally {
            if (watchdog != null) {
                watchdog.cancel();
            }
            releaseResource(connection);
        }
    }

    /// Runs a Binding transaction over a `stuns:` connection.
    ///
    /// @return the mapped address, or an empty optional after reporting a candidate error when the server answered
    ///         without one
    /// @throws IOException if the connection fails or the answer is malformed
    /// @throws StunUnknownAttributeException if the answer carries comprehension-required attributes this
    ///                                       implementation does not understand, which fails the transaction
    ///                                       (RFC 8489 section 6.3.4)
    private Optional<InetSocketAddress> secureBinding(StunServer stunServer, StreamConnection connection) throws IOException {
        var request = StunMessage.request(StunMethod.BINDING, List.of());
        connection.write(request.encode(true));
        StunMessage response;
        do {
            response = readStunMessage(connection);
        } while (!response.transactionId().equals(request.transactionId()) || !response.messageClass().isResponse()
                || !StunMethod.BINDING.equals(response.method()));
        var answer = response;
        var unknown = answer.unknownComprehensionRequired();
        if (!unknown.isEmpty()) {
            throw new StunUnknownAttributeException("the response to " + answer.method()
                    + " carries unknown comprehension-required attributes "
                    + unknown.stream().map(type -> String.format("0x%04X", type)).toList(), unknown);
        }
        var mapped = answer.attribute(XorMappedAddress.class).map(XorMappedAddress::address)
                .or(() -> answer.attribute(StunAttribute.MappedAddress.class).map(StunAttribute.MappedAddress::address));
        if (answer.messageClass() != StunClass.SUCCESS_RESPONSE || mapped.isEmpty()) {
            emitError(stunServer.toUri(), connection.localAddress(),
                    answer.errorCode().map(ErrorCode::code).orElse(IceEvent.CandidateError.UNREACHABLE),
                    answer.errorCode().map(ErrorCode::reason).orElse("no mapped address"));
            return Optional.empty();
        }
        return mapped;
    }

    /// Adds the TCP server-reflexive candidate a `stuns:` server revealed for a TCP host candidate, unless it is
    /// redundant with a candidate the agent already signals (RFC 8445 section 5.1.3): the same address on the same
    /// base.
    ///
    /// @param base    the active or passive TCP host candidate, whose direction the candidate takes
    /// @param address the candidate address: the mapped address of a passive base, the mapped IP with port 9 of an
    ///                active one
    /// @param epoch   the [#gatherEpoch] the candidate was gathered for
    private void addSecureReflexive(StunServer stunServer, LocalCandidate base, InetSocketAddress address, long epoch) {
        var direction = base.tcpType.orElseThrow();
        lock.lock();
        try {
            if (closed) {
                return;
            }
            var redundant = locals.stream().anyMatch(local -> local.path == base.path && local.protocol == IceProtocol.TCP
                    && local.tcpType.equals(base.tcpType) && local.base.equals(address)
                    && (local.type != IceCandidateType.HOST || hostPolicy == HostCandidatePolicy.EXPOSE));
            if (redundant) {
                return;
            }
        } finally {
            lock.unlock();
        }
        var reflexive = new LocalCandidate(base.path, address, IceCandidateType.SERVER_REFLEXIVE, IceProtocol.TCP,
                Optional.of(direction), IceCandidate.computePriority(TCP_SRFLX_TYPE_PREFERENCE,
                (int) ((base.priority >>> 8) & 0xFFFF), COMPONENT),
                foundation("srflx", base.base.getAddress(), stunServer.host() + "/tls"));
        reflexive.server = Optional.of(stunServer.toUri());
        var signaled = new IceCandidate(reflexive.foundation, COMPONENT, IceProtocol.TCP, reflexive.priority,
                IceCandidate.hostString(address), address.getPort(), IceCandidateType.SERVER_REFLEXIVE,
                Optional.of(direction), Optional.of(relatedAddress(base.base, address)), Optional.empty(),
                Optional.empty());
        addLocal(reflexive, signaled, epoch);
    }

    /// {@return the next STUN message on a stream, which carries STUN messages back to back}
    ///
    /// @throws IOException if the stream ends or the message is malformed
    private static StunMessage readStunMessage(com.github.auties00.parley.net.StreamConnection connection) throws IOException {
        var header = ByteBuffer.allocate(StunMessage.HEADER_LENGTH);
        readFully(connection, header);
        var length = header.getShort(2) & 0xFFFF;
        if (length > MAX_DATAGRAM) {
            throw new IOException("STUN message of " + length + " bytes");
        }
        var message = ByteBuffer.allocate(StunMessage.HEADER_LENGTH + length);
        message.put(header.flip());
        readFully(connection, message);
        try {
            return StunMessage.decode(message.flip());
        } catch (StunFormatException exception) {
            throw new IOException("malformed STUN response", exception);
        }
    }

    /// Fills a buffer from a stream.
    ///
    /// @throws IOException if the stream ends first
    private static void readFully(com.github.auties00.parley.net.StreamConnection connection, ByteBuffer buffer) throws IOException {
        while (buffer.hasRemaining()) {
            if (connection.read(buffer) < 0) {
                throw new IOException("the STUN server closed the connection");
            }
        }
    }

    /// Queues a remote `.local` candidate for resolution, starting the resolution of its name when no other
    /// candidate of the generation waits for it; the caller holds [#lock].
    ///
    /// @param credentials the candidate's own credentials, or `null` for the peer's
    private void queueResolution(IceCandidate candidate, IceCredentials credentials) {
        var name = candidate.address().toLowerCase(java.util.Locale.ROOT);
        var waiting = pendingResolutions.get(name);
        if (waiting != null && waiting.candidates.containsKey(candidate)) {
            return;
        }
        if (signalledRemotes() + pendingResolutionCandidates >= MAX_REMOTE_CANDIDATES) {
            remoteCandidatesDropped++;
            return;
        }
        var started = waiting == null;
        if (started) {
            if (pendingResolutions.size() >= MAX_PENDING_RESOLUTIONS) {
                remoteCandidatesDropped++;
                return;
            }
            waiting = new PendingResolution();
            pendingResolutions.put(name, waiting);
        }
        waiting.candidates.put(candidate, credentials);
        pendingResolutionCandidates++;
        if (started) {
            var resolution = waiting;
            var resolver = newThreadOrNull(ParleyThreadRole.SHORT_LIVED, () -> resolve(name, resolution));
            if (resolver == null) {
                pendingResolutions.remove(name, resolution);
                pendingResolutionCandidates -= resolution.candidates.size();
                remoteCandidatesDropped += resolution.candidates.size();
                return;
            }
            resolver.start();
        }
    }

    /// Resolves one queued `.local` name and adds its candidates with the resolved address when `resolution` is still
    /// the name's entry.
    ///
    /// Each name resolves on its own thread, so a name nobody answers costs only its own resolve timeout. The entry
    /// is compared by identity, which is also the generation check: a new generation (an ICE restart, new remote
    /// credentials) clears the queue, and the same name arriving again queues a new entry, which this thread neither
    /// removes nor resolves into the old generation.
    private void resolve(String name, PendingResolution resolution) {
        MdnsResolver current;
        lock.lock();
        try {
            if (closed || pendingResolutions.get(name) != resolution) {
                return;
            }
            if (resolver == null) {
                try {
                    resolver = mdnsFactory.openResolver();
                } catch (IOException exception) {
                    if (LOGGER.isLoggable(Level.DEBUG)) {
                        LOGGER.log(Level.DEBUG, "cannot open the mDNS resolver", exception);
                    }
                    clearPendingResolutions();
                    return;
                }
            }
            current = resolver;
        } finally {
            lock.unlock();
        }
        Optional<InetAddress> address;
        try {
            address = current.resolve(name, timers.resolveTimeout());
        } catch (InterruptedException exception) {
            address = Optional.empty();
            Thread.currentThread().interrupt();
        }
        lock.lock();
        try {
            if (pendingResolutions.remove(name, resolution)) {
                pendingResolutionCandidates -= resolution.candidates.size();
                if (address.isPresent() && !closed) {
                    for (var entry : resolution.candidates.entrySet()) {
                        var candidate = entry.getKey();
                        addRemote(candidate, new InetSocketAddress(address.get(), candidate.port()), entry.getValue());
                    }
                }
            }
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// The remote candidates of one generation that wait for the same `.local` name.
    private static final class PendingResolution {
        /// The candidates carrying the name, in arrival order, each with its own credentials or `null` for the peer's;
        /// guarded by the agent's lock.
        private final Map<IceCandidate, IceCredentials> candidates = new LinkedHashMap<>(2);
    }

    /// Forgets every queued `.local` resolution; the caller holds [#lock].
    private void clearPendingResolutions() {
        pendingResolutions.clear();
        pendingResolutionCandidates = 0;
    }

    /// {@return the accepted ICE-TCP connections no valid check claimed yet}
    int unclaimedTcpCount() {
        lock.lock();
        try {
            return unclaimedTcp.size();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the ICE-TCP connections the agent holds open}
    int tcpLinkCount() {
        lock.lock();
        try {
            return (int) resources.stream().filter(resource -> resource instanceof TcpLink).count();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the remote candidates waiting for their `.local` name to resolve}
    int pendingResolutionCandidateCount() {
        lock.lock();
        try {
            return pendingResolutionCandidates;
        } finally {
            lock.unlock();
        }
    }

    /// {@return the Binding requests dropped as replays; for tests}
    int replayedRequestCount() {
        lock.lock();
        try {
            return (int) Math.min(Integer.MAX_VALUE, replayedRequests);
        } finally {
            lock.unlock();
        }
    }

    /// {@return the remote candidates of the generation, signalled and peer-reflexive; for tests}
    int remoteCandidateCount() {
        lock.lock();
        try {
            return remotes.size();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the `.local` names waiting for resolution}
    int pendingResolutionCount() {
        lock.lock();
        try {
            return pendingResolutions.size();
        } finally {
            lock.unlock();
        }
    }

    /// {@return what is left of the gathering timeout of a step that started at `start`, a reading of the agent's
    /// clock}
    ///
    /// @throws SocketTimeoutException if nothing is left
    private Duration remainingGatherTime(long start) throws SocketTimeoutException {
        var left = timers.gatherTimeout().minusNanos(clock.nanos() - start);
        if (left.isNegative() || left.isZero()) {
            throw new SocketTimeoutException("the gathering timeout elapsed");
        }
        return left;
    }

    /// Runs a gathering task on its own thread, counting it until it ends.
    private void launchGatherTask(Runnable task) {
        lock.lock();
        try {
            if (closed) {
                return;
            }
            pendingGatherTasks++;
            startGatherThread(task);
        } finally {
            lock.unlock();
        }
    }

    /// Starts the thread of a gathering task already counted in [#pendingGatherTasks], which counts it as done when
    /// it ends; the caller holds [#lock].
    ///
    /// @throws IllegalStateException if the stack's thread factory refuses the thread; the task is then counted as
    ///                               done
    private void startGatherThread(Runnable task) {
        var thread = runtime.threads(ParleyThreadRole.SHORT_LIVED).newThread(logContext.bind(() -> {
            try {
                task.run();
            } finally {
                finishGatherTask();
            }
        }));
        if (thread == null) {
            finishGatherTask();
            throw new IllegalStateException("the thread factory refused a candidate gathering thread");
        }
        gatherThreads.add(thread);
        thread.start();
    }

    /// Counts a gathering task as done, completing gathering after the last one.
    private void finishGatherTask() {
        lock.lock();
        try {
            gatherThreads.remove(Thread.currentThread());
            pendingGatherTasks--;
            if (pendingGatherTasks == 0 && !closed) {
                setGatheringState(IceGatheringState.COMPLETE);
                updateState();
            }
        } finally {
            lock.unlock();
        }
    }

    /// {@return the candidate a host candidate is signalled as, or `null` when it is not signalled}
    private IceCandidate signaledHost(LocalCandidate host) {
        if (transportPolicy == IceTransportPolicy.RELAY || hostPolicy == HostCandidatePolicy.NONE) {
            return null;
        }
        var address = IceCandidate.hostString(host.base);
        if (hostPolicy == HostCandidatePolicy.MDNS) {
            var name = mdnsName(host.base.getAddress());
            if (name.isEmpty()) {
                emitError(MDNS_SERVER, host.base, IceEvent.CandidateError.UNREACHABLE,
                        "the mDNS responder could not be opened, so the host candidate is withheld");
                return null;
            }
            address = name.get();
        }
        return new IceCandidate(host.foundation, COMPONENT, host.protocol, host.priority, address, host.base.getPort(),
                IceCandidateType.HOST, host.tcpType, Optional.empty(), Optional.empty(), Optional.empty());
    }

    /// {@return the `<uuid>.local` name of a local address, registered with the responder, or an empty optional when
    /// the responder cannot be opened, so that no name nobody answers for is signalled}
    private Optional<String> mdnsName(InetAddress address) {
        lock.lock();
        try {
            if (closed) {
                // close() already released the responder it saw; one opened now would answer for the name forever
                return Optional.empty();
            }
            if (responder == null && !responderFailed) {
                try {
                    responder = mdnsFactory.openResponder();
                } catch (IOException exception) {
                    responderFailed = true;
                    if (LOGGER.isLoggable(Level.WARNING)) {
                        LOGGER.log(Level.WARNING, "cannot open the mDNS responder; .local candidates will not resolve", exception);
                    }
                }
            }
            if (responder == null) {
                return Optional.empty();
            }
            try {
                return Optional.of(responder.register(address));
            } catch (IllegalStateException exception) {
                // The responder lost every socket and closed itself; the next host candidate opens a new one.
                responder = null;
                return Optional.empty();
            }
        } finally {
            lock.unlock();
        }
    }

    /// {@return the foundation of a kind of candidate, the same for the same type, base and server}
    private String foundation(String type, InetAddress base, String server) {
        lock.lock();
        try {
            var key = type + "|" + base.getHostAddress() + "|" + server;
            return foundations.computeIfAbsent(key, _ -> Integer.toString(foundations.size() + 1));
        } finally {
            lock.unlock();
        }
    }

    /// Registers a resource to close with the agent.
    ///
    /// @return `false` when the agent is already closed, in which case the resource is closed
    private boolean registerResource(AutoCloseable resource) {
        lock.lock();
        try {
            if (!closed) {
                resources.add(resource);
                return true;
            }
        } finally {
            lock.unlock();
        }
        closeQuietly(resource);
        return false;
    }

    /// Closes a resource registered with [#registerResource(AutoCloseable)] and forgets it.
    ///
    /// A TURN client stays counted in [#closingReleases] until its close returns, so a [#close()] that no longer finds
    /// it in [#resources] still waits for the deletion of its allocation.
    private void releaseResource(AutoCloseable resource) {
        if (resource == null) {
            return;
        }
        boolean counted;
        lock.lock();
        try {
            counted = resources.remove(resource) && resource instanceof TurnClient;
            if (counted) {
                closingReleases++;
            }
        } finally {
            lock.unlock();
        }
        try {
            closeQuietly(resource);
        } finally {
            if (counted) {
                lock.lock();
                try {
                    if (--closingReleases == 0) {
                        releasesClosed.signalAll();
                    }
                } finally {
                    lock.unlock();
                }
            }
        }
    }

    /// Adds a gathered local candidate, pairs it with the remote candidates, and reports it when signalled.
    private void addLocal(LocalCandidate local, IceCandidate signaled) {
        addLocal(local, signaled, -1);
    }

    /// Adds a local candidate a server revealed, as [#addLocal(LocalCandidate, IceCandidate)] does, unless the
    /// gathering it belongs to was superseded by an ICE restart.
    ///
    /// @param epoch the [#gatherEpoch] the candidate was gathered for, or `-1` for a candidate of any gathering
    /// @return `false` when the candidate was dropped: the agent is closed or `epoch` has moved on
    private boolean addLocal(LocalCandidate local, IceCandidate signaled, long epoch) {
        lock.lock();
        try {
            if (closed || (epoch >= 0 && epoch != gatherEpoch)) {
                return false;
            }
            if (local.type == IceCandidateType.SERVER_REFLEXIVE) {
                var priority = uniqueReflexivePriority(local.priority);
                if (priority != local.priority) {
                    local = local.withPriority(priority);
                    if (signaled != null) {
                        signaled = new IceCandidate(signaled.foundation(), signaled.component(), signaled.protocol(),
                                priority, signaled.address(), signaled.port(), signaled.type(), signaled.tcpType(),
                                signaled.relatedAddress(), signaled.usernameFragment(), signaled.relayProtocol());
                    }
                }
            }
            local.signaled = signaled;
            locals.add(local);
            if (signaled != null) {
                emit(new IceEvent.CandidateGathered(signaled.withUsernameFragment(localParameters.usernameFragment()), local.server));
            }
            if (local.isPairable() && !concluded) {
                for (var remote : List.copyOf(remotes)) {
                    formPair(local, remote, false);
                }
                sortPairs();
                ensureTicking();
            }
            return true;
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// {@return `priority` lowered one local preference at a time until no local candidate has it; the caller holds
    /// [#lock]}
    ///
    /// A server-reflexive candidate takes the local preference of its base, which two of them on one base share: two
    /// STUN servers behind a symmetric NAT map the base to different ports, and an announced address sits next to the
    /// address a STUN server reveals. Every candidate of a type needs a local preference of its own (RFC 8445 section
    /// 5.1.2.1), so the later one takes the next free one below. The priority is kept when the local preference
    /// reaches `0`.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
    private long uniqueReflexivePriority(long priority) {
        var result = priority;
        while (((result >>> 8) & 0xFFFF) > 0 && hasLocalPriority(result)) {
            result -= 1 << 8;
        }
        return hasLocalPriority(result) ? priority : result;
    }

    /// {@return whether a local candidate has `priority`; the caller holds [#lock]}
    private boolean hasLocalPriority(long priority) {
        for (var local : locals) {
            if (local.priority == priority) {
                return true;
            }
        }
        return false;
    }

    /// Adds a remote candidate with its resolved address and pairs it; the caller holds [#lock].
    ///
    /// A candidate whose address no check may go to (the wildcard or a multicast or broadcast address) is dropped, so
    /// a peer cannot make the agent spray checks at a whole network; so is a candidate other than an active TCP one,
    /// whose port the agent never sends to, on a port of the Fetch bad port list ([BadPorts], port `0` included) or,
    /// for TCP, below 1024 other than 80 and 443, the services a peer could otherwise aim the agent's connections and
    /// checks at, and a candidate the [remote address filter][Builder#remoteAddressFilter(Predicate)] refuses.
    ///
    /// @param credentials the candidate's own credentials, or `null` to check it with the peer's
    /// @return the remote candidate, new or existing, or `null` when the candidate was dropped: the generation is
    ///         full, or its address is unusable
    private RemoteCandidate addRemote(IceCandidate candidate, InetSocketAddress address, IceCredentials credentials) {
        if (!usableRemote(candidate, address) || !remoteAddressFilter.test(address)) {
            remoteCandidatesDropped++;
            return null;
        }
        if (credentials != null) {
            startCandidateChecks();
        }
        var key = new RemoteKey(address, candidate.protocol());
        var existing = remoteIndex.get(key);
        if (existing != null) {
            if (existing.candidate.type() != IceCandidateType.PEER_REFLEXIVE && credentials != null
                    && !credentials.equals(existing.credentials)) {
                // the same candidate with rotated credentials: a pair not yet valid is checked again with them at once,
                // and a check in flight is cancelled but still verifies a late response under the key it was signed with
                var rotated = new RemoteCandidate(existing.candidate, address, credentials);
                remotes.set(remotes.indexOf(existing), rotated);
                remoteIndex.put(key, rotated);
                for (var pair : pairs) {
                    if (pair.remote == existing) {
                        pair.replaceRemote(rotated);
                        if (pair.state != IceCandidatePairState.SUCCEEDED && !pair.disabled) {
                            if (pair.inFlight != null) {
                                cancelInFlight(pair);
                            }
                            if (pair.state != IceCandidatePairState.FROZEN) {
                                setPairState(pair, IceCandidatePairState.WAITING);
                                if (!triggered.contains(pair)) {
                                    triggered.add(pair);
                                }
                            }
                        }
                    }
                }
                for (var waiting : deferred) {
                    if (waiting.remote == existing) {
                        waiting.replaceRemote(rotated);
                    }
                }
                ensureTicking();
                return rotated;
            }
            if (existing.candidate.type() == IceCandidateType.PEER_REFLEXIVE && candidate.type() != IceCandidateType.PEER_REFLEXIVE) {
                var replaced = new RemoteCandidate(candidate, address,
                        credentials != null ? credentials : existing.credentials);
                remotes.set(remotes.indexOf(existing), replaced);
                remoteIndex.put(key, replaced);
                // a relayed candidate pairs with a peer-reflexive one only on the relay its check came through, and
                // never with an mDNS candidate, as formPair refuses: the name hides the address from the TURN server
                for (var pair : List.copyOf(pairs)) {
                    if (pair.remote == existing) {
                        if (candidate.isMdns() && pair.local.type == IceCandidateType.RELAY) {
                            removePair(pair);
                        } else {
                            pair.replaceRemote(replaced);
                            filter(pair);
                        }
                    }
                }
                for (var waiting : deferred) {
                    if (waiting.remote == existing) {
                        waiting.replaceRemote(replaced);
                    }
                }
                var paired = pairs.size();
                for (var local : List.copyOf(locals)) {
                    if (local.type == IceCandidateType.RELAY && local.isPairable() && !concluded) {
                        formPair(local, replaced, false);
                    }
                }
                sortPairs();
                if (pairs.size() > paired) {
                    ensureTicking();
                }
                return replaced;
            }
            return existing;
        }
        if (candidate.type() == IceCandidateType.PEER_REFLEXIVE) {
            if (remotes.size() - signalledRemotes() >= MAX_PEER_REFLEXIVE_CANDIDATES && !evictPeerReflexive()) {
                remoteCandidatesDropped++;
                return null;
            }
        } else if (signalledRemotes() >= MAX_REMOTE_CANDIDATES) {
            remoteCandidatesDropped++;
            return null;
        }
        var remote = new RemoteCandidate(candidate, address, credentials);
        remotes.add(remote);
        remoteIndex.put(key, remote);
        for (var local : List.copyOf(locals)) {
            if (local.isPairable() && !concluded) {
                formPair(local, remote, false);
            }
        }
        sortPairs();
        if (canCheck() && state == IceTransportState.NEW && !pairs.isEmpty()) {
            setState(IceTransportState.CHECKING);
        }
        ensureTicking();
        return remote;
    }

    /// Records that a remote candidate of the generation carries credentials of its own, starting the
    /// patiently-awaiting-connectivity timer when no remote parameters started it; the caller holds [#lock].
    private void startCandidateChecks() {
        candidateCredentials = true;
        if (!pacStarted) {
            startPacTimer();
        }
    }

    /// {@return whether the current generation has credentials to check with: the peer's, or a remote candidate's
    /// own}; the caller holds [#lock].
    private boolean canCheck() {
        return remoteParameters != null || candidateCredentials;
    }

    /// {@return the credentials the checks of `pair` carry and its responses verify under: its remote candidate's own,
    /// else the peer's of the pair's generation, or `null` when none are known yet}; the caller holds [#lock].
    private IceCredentials credentialsOf(CheckPair pair) {
        var own = pair.remote.credentials;
        if (own != null) {
            return own;
        }
        var remote = pair == retained && retainedRemote != null ? retainedRemote : remoteParameters;
        return remote == null ? null : remote.credentials();
    }

    /// {@return the remote candidates of the generation that are not peer-reflexive}; the caller holds [#lock].
    private int signalledRemotes() {
        var count = 0;
        for (var remote : remotes) {
            if (remote.candidate.type() != IceCandidateType.PEER_REFLEXIVE) {
                count++;
            }
        }
        return count;
    }

    /// Removes a peer-reflexive remote candidate with its pairs, making room for another; the caller holds [#lock].
    ///
    /// The oldest one whose pairs never succeeded goes first. When every one has a pair that succeeded or was
    /// nominated, the one whose pairs last received a check or consent longest ago goes, unless a pair of it carries
    /// the selection, is retained or is being nominated: a peer whose NAT rebinds leaves pairs behind that stay
    /// valid and nominated, which would otherwise hold the budget for good. Peer-reflexive candidates come from
    /// authenticated checks, so only the peer itself can make this agent drop one.
    ///
    /// @return whether one was removed; `false` when every peer-reflexive candidate has a pair that carries the
    ///         selection, is retained or is being nominated
    private boolean evictPeerReflexive() {
        RemoteCandidate stalest = null;
        var stalestActive = false;
        var stalestActivity = 0L;
        for (var remote : remotes) {
            if (remote.candidate.type() != IceCandidateType.PEER_REFLEXIVE) {
                continue;
            }
            var used = false;
            var held = false;
            var active = false;
            var activity = 0L;
            for (var pair : pairs) {
                if (pair.remote != remote) {
                    continue;
                }
                if (pair == selected || pair == retained || pair == nominating) {
                    held = true;
                    break;
                }
                if (pair.state == IceCandidatePairState.SUCCEEDED || pair.nominated) {
                    used = true;
                }
                var request = pair.lastRequestReceivedNanos;
                if (request != 0 && (!active || request - activity > 0)) {
                    activity = request;
                    active = true;
                }
                var consent = pair.lastConsentNanos;
                if (consent != 0 && (!active || consent - activity > 0)) {
                    activity = consent;
                    active = true;
                }
            }
            if (held) {
                continue;
            }
            if (!used) {
                removeRemote(remote);
                return true;
            }
            // a remote never heard from is staler than any that was
            if (stalest == null || stalestActive && (!active || activity - stalestActivity < 0)) {
                stalest = remote;
                stalestActive = active;
                stalestActivity = activity;
            }
        }
        if (stalest == null) {
            return false;
        }
        removeRemote(stalest);
        return true;
    }

    /// Removes a peer-reflexive remote candidate with its pairs and the checks waiting for it; the caller holds
    /// [#lock].
    private void removeRemote(RemoteCandidate remote) {
        for (var pair : List.copyOf(pairs)) {
            if (pair.remote == remote) {
                removePair(pair);
            }
        }
        deferred.removeIf(waiting -> waiting.remote == remote);
        remotes.remove(remote);
        remoteIndex.values().remove(remote);
    }

    /// {@return whether a remote candidate's address can receive checks}
    private static boolean usableRemote(IceCandidate candidate, InetSocketAddress address) {
        var ip = address.getAddress();
        if (ip == null || ip.isAnyLocalAddress() || ip.isMulticastAddress()) {
            return false;
        }
        if (ip instanceof Inet4Address && ip.equals(InetAddress.ofLiteral("255.255.255.255"))) {
            return false;
        }
        if (candidate.tcpType().orElse(null) == IceTcpType.ACTIVE) {
            // the agent never sends to an active candidate's port: the peer connects from it
            return true;
        }
        var port = address.getPort();
        if (candidate.protocol() == IceProtocol.TCP && port < 1024 && port != 80 && port != 443) {
            return false;
        }
        return !BadPorts.contains(port);
    }

    /// Forms the pair of a local and a remote candidate when they can be paired; the caller holds [#lock].
    ///
    /// @param triggered whether a check from the peer revealed the pair, which is then formed even when the
    ///                  checklist is full and has nothing to drop, past the limit
    /// @return the pair, new or existing, or `null` when they cannot be paired or wait for room in [#deferred]
    private CheckPair formPair(LocalCandidate local, RemoteCandidate remote, boolean triggered) {
        if (!sameFamily(local.base.getAddress(), remote.address.getAddress())) {
            return null;
        }
        if (local.protocol != remote.candidate.protocol()) {
            return null;
        }
        if (local.protocol == IceProtocol.TCP) {
            // A passive candidate pairs with an active one only once its connection arrives, under the address the
            // connection comes from, so only active-to-passive pairs are formed ahead of time.
            var localDirection = local.tcpType.orElseThrow();
            var remoteDirection = remote.candidate.tcpType().orElse(IceTcpType.PASSIVE);
            if (localDirection != IceTcpType.ACTIVE || remoteDirection != IceTcpType.PASSIVE) {
                return null;
            }
        }
        // draft-ietf-mmusic-mdns-ice-candidates section 3.3.2: a relayed candidate never pairs with an mDNS candidate,
        // whose address the TURN server would learn; nor with a peer-reflexive one but on the relay its check came
        // through, since the peer may hide that address behind a name signalled later
        if (local.type == IceCandidateType.RELAY && (remote.candidate.isMdns()
                || (remote.candidate.type() == IceCandidateType.PEER_REFLEXIVE && !triggered))) {
            return null;
        }
        if (transportPolicy == IceTransportPolicy.RELAY && local.type != IceCandidateType.RELAY) {
            return null;
        }
        if (local.base.getAddress().isLoopbackAddress() != remote.address.getAddress().isLoopbackAddress()) {
            return null;
        }
        for (var pair : pairs) {
            if (pair.local == local && pair.remote.address.equals(remote.address)) {
                return pair;
            }
        }
        var pair = new CheckPair(local, remote, generation, localParameters.usernameFragment());
        admit(pair);
        if (pairs.size() >= maxPairs) {
            var victim = evictionVictim(pair);
            if (victim != null) {
                removePair(victim);
            } else if (!triggered) {
                defer(pair);
                return null;
            }
        }
        deferred.removeIf(waiting -> waiting.local == local && waiting.remoteAddress.equals(remote.address));
        var foundation = pair.foundation();
        var active = pairs.stream().anyMatch(other -> other.foundation().equals(foundation)
                && other.state != IceCandidatePairState.FROZEN && other.state != IceCandidatePairState.FAILED);
        setPairState(pair, active ? IceCandidatePairState.FROZEN : IceCandidatePairState.WAITING);
        pairs.add(pair);
        routes.put(new PairKey(local, remote.address), pair);
        routesVersion.incrementAndGet();
        if (local.path instanceof RelayPath relay) {
            installPermission(relay, remote.address);
        }
        return pair;
    }

    /// Applies the start delays and the pair filter to a pair being formed; the caller holds [#lock].
    ///
    /// Both are decided once, when the pair is formed, so the checks that follow read two fields: the predicates run
    /// at the rate pairs are formed, never per check or per datagram.
    private void admit(CheckPair pair) {
        if (!startDelays.isEmpty()) {
            var view = pair.toPublic();
            var delay = 0L;
            for (var rule : startDelays) {
                if (rule.nanos() > delay && test(rule.pairs(), view, false)) {
                    delay = rule.nanos();
                }
            }
            pair.startDelayNanos = delay;
        }
        filter(pair);
    }

    /// Sets whether a pair is disabled from the current [#pairFilter]; the caller holds [#lock].
    ///
    /// @return whether the pair's disabled flag changed
    private boolean filter(CheckPair pair) {
        var current = pairFilter;
        var disabled = current != null && !test(current, pair.toPublic(), true);
        var changed = pair.disabled != disabled;
        pair.disabled = disabled;
        return changed;
    }

    /// {@return what an application predicate answers for a pair, or `fallback` when it throws, which is logged}
    private static boolean test(Predicate<? super IceCandidatePair> predicate, IceCandidatePair pair, boolean fallback) {
        try {
            return predicate.test(pair);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "an ICE pair predicate failed; the pair is taken as "
                        + (fallback ? "matching" : "not matching"), exception);
            }
            return fallback;
        }
    }

    /// {@return the pair a full checklist drops to make room for `candidate`, or `null` when `candidate` is not
    /// formed}; the caller holds [#lock].
    ///
    /// RFC 8445 section 6.1.2.5 drops the lowest-priority pairs, but relay candidates are gathered last and rank
    /// below every host pair, so a checklist filled with host pairs on a host with many interfaces would refuse every
    /// relay pair, the only ones that work behind a symmetric NAT or a UDP block. So the choice keeps the checklist
    /// diverse first: a failed pair goes before any other; a pair that brings a candidate or a combination of
    /// candidate types the checklist has no pair of yet takes the place of the lowest-priority pair whose candidates
    /// and types other pairs still cover, one whose check is in flight only when no idle one is left; otherwise a
    /// pair of higher priority takes the place of that lowest covered idle pair, never of the only pair of a
    /// candidate or type combination, and a refused pair waits in [#deferred] until a failed or removed pair makes
    /// room. A pair that is selected, retained, being nominated, nominated or valid is never dropped, and a dropped
    /// pair takes its checks with it ([#removePair(CheckPair)]), so no answer is credited to a pair the checklist no
    /// longer holds.
    private CheckPair evictionVictim(CheckPair candidate) {
        sortPairs();
        CheckPair failed = null;
        CheckPair redundant = null;
        CheckPair redundantBusy = null;
        var byLocal = new HashMap<LocalCandidate, Integer>();
        var byRemote = new HashMap<InetSocketAddress, Integer>();
        var byTypes = new HashMap<List<IceCandidateType>, Integer>();
        var checked = new java.util.HashSet<CheckPair>();
        for (var check : checks.values()) {
            checked.add(check.pair);
        }
        for (var pair : pairs) {
            byLocal.merge(pair.local, 1, Integer::sum);
            byRemote.merge(pair.remote.address, 1, Integer::sum);
            byTypes.merge(typesOf(pair), 1, Integer::sum);
        }
        for (var index = pairs.size() - 1; index >= 0; index--) {
            var pair = pairs.get(index);
            var covered = byLocal.get(pair.local) > 1 && byRemote.get(pair.remote.address) > 1
                    && byTypes.get(typesOf(pair)) > 1;
            if (!evictable(pair) || checked.contains(pair)) {
                if (redundantBusy == null && covered && pair.state == IceCandidatePairState.IN_PROGRESS
                        && outsideSelection(pair)) {
                    redundantBusy = pair;
                }
                continue;
            }
            if (failed == null && pair.state == IceCandidatePairState.FAILED) {
                failed = pair;
            }
            if (redundant == null && covered) {
                redundant = pair;
            }
        }
        if (failed != null) {
            return failed;
        }
        var bringsNew = !byLocal.containsKey(candidate.local) || !byRemote.containsKey(candidate.remote.address)
                || !byTypes.containsKey(typesOf(candidate));
        if (bringsNew && (redundant != null || redundantBusy != null)) {
            return redundant != null ? redundant : redundantBusy;
        }
        // the lowest idle pair would do for the priority rule, but dropping the only pair of a candidate or a type
        // combination (the relay-to-relay pair, lowest of all) would undo the diversity kept above
        if (redundant != null && redundant.priority(role) < candidate.priority(role)) {
            return redundant;
        }
        return null;
    }

    /// Keeps a pair the full checklist refused, so it is formed once a failed or removed pair makes room; the caller
    /// holds [#lock].
    private void defer(CheckPair pair) {
        for (var waiting : deferred) {
            if (waiting.local == pair.local && waiting.remoteAddress.equals(pair.remoteAddress)) {
                return;
            }
        }
        deferred.add(pair);
    }

    /// Schedules the forming of deferred pairs after a pair failed or left the checklist; the caller holds [#lock].
    private void schedulePromotion() {
        if (deferred.isEmpty() || promotionScheduled || closed) {
            return;
        }
        promotionScheduled = true;
        scheduler.schedule(0, () -> {
            lock.lock();
            try {
                promotionScheduled = false;
                if (closed) {
                    return;
                }
                promoteDeferred();
                ensureTicking();
                updateState();
            } finally {
                lock.unlock();
                drainOutgoing();
            }
        });
    }

    /// Forms the deferred pairs, highest priority first, while the checklist has room or failed pairs to drop;
    /// a pair whose candidate is gone is forgotten. The caller holds [#lock].
    private void promoteDeferred() {
        if (deferred.isEmpty()) {
            return;
        }
        deferred.removeIf(waiting -> !locals.contains(waiting.local) || !remotes.contains(waiting.remote));
        deferred.sort(Comparator.comparingLong((CheckPair waiting) -> waiting.priority(role)).reversed());
        var formed = false;
        while (!deferred.isEmpty()) {
            var next = deferred.removeFirst();
            if (pairs.size() >= maxPairs && pairs.stream().noneMatch(pair -> evictable(pair)
                    && pair.state == IceCandidatePairState.FAILED)) {
                deferred.addFirst(next);
                break;
            }
            if (formPair(next.local, next.remote, false) == null) {
                // still no room: formPair deferred it again
                break;
            }
            formed = true;
        }
        if (formed) {
            sortPairs();
        }
    }

    /// {@return the local and remote candidate types of a pair}
    private static List<IceCandidateType> typesOf(CheckPair pair) {
        return List.of(pair.local.type, pair.remote.candidate.type());
    }

    /// {@return whether a full checklist may drop a pair, given that no check of it is outstanding}; the caller
    /// holds [#lock].
    private boolean evictable(CheckPair pair) {
        return outsideSelection(pair) && pair.inFlight == null && pair.state != IceCandidatePairState.IN_PROGRESS;
    }

    /// {@return whether a pair plays no part in the selection: neither selected, retained, being nominated,
    /// nominated nor valid}; the caller holds [#lock].
    private boolean outsideSelection(CheckPair pair) {
        return pair != selected && pair != retained && pair != nominating && !pair.nominated
                && pair.state != IceCandidatePairState.SUCCEEDED;
    }

    /// Installs a TURN permission for a remote address in the background.
    private void installPermission(RelayPath relay, InetSocketAddress remote) {
        if (relay.allocation().hasPermission(remote.getAddress())) {
            return;
        }
        // a refused thread is a permission that could not be installed: the pair's checks then fail like any check
        // the relay does not carry
        var installer = newThreadOrNull(ParleyThreadRole.SHORT_LIVED, () -> {
            try {
                relay.allocation().createPermission(remote.getAddress(), timers.gatherTimeout());
            } catch (IOException exception) {
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, () -> "cannot install a TURN permission for " + remote, exception);
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            }
        });
        if (installer != null) {
            installer.start();
        }
    }

    /// Orders the checklist by pair priority, highest first; the caller holds [#lock].
    private void sortPairs() {
        var current = role;
        pairs.sort(Comparator.comparingLong((CheckPair pair) -> pair.priority(current)).reversed());
    }

    /// Drops the pairs and remote candidates of the current generation, after a restart; the caller holds [#lock].
    private void dropGeneration() {
        for (var check : List.copyOf(checks.values())) {
            if (check.pair != retained) {
                check.cancel();
                checks.remove(check.id);
            }
        }
        var links = new ArrayList<TcpLink>();
        for (var pair : pairs) {
            if (pair.link != null && (retained == null || pair.link != retained.link)) {
                links.add(pair.link);
            }
        }
        var dropped = List.copyOf(pairs);
        for (var pair : dropped) {
            // a standby pair of the old generation would otherwise keep checking consent under the new credentials
            if (pair != retained && pair != selected && pair.consentTimer != null) {
                pair.consentTimer.cancel();
                pair.consentTimer = null;
            }
        }
        pairs.clear();
        dropped.forEach(this::retire);
        deferred.clear();
        triggered.clear();
        remotes.clear();
        remoteIndex.clear();
        clearPendingResolutions();
        routes.values().removeIf(pair -> pair != retained);
        routesVersion.incrementAndGet();
        nominating = null;
        renomination = null;
        candidateCredentials = false;
        nominationScheduled = false;
        firstValidSeen = false;
        concluded = false;
        // the new generation opens connections of its own, so no frame of the old ones would ever be routed again
        links.forEach(this::releaseResource);
    }

    /// Adds the traffic of `pair` to the retired totals once it is neither in the checklist nor retained, so the
    /// transport counters of [#statistics()] keep it after the pair is gone; a pair is retired at most once, and one
    /// still held is left alone. The caller holds [#lock].
    ///
    /// Datagrams the send and receive paths count on the pair after it is retired are not added; they race with its
    /// removal, and leaving them out keeps the totals from ever decreasing.
    private void retire(CheckPair pair) {
        if (pair.retired || pair == retained || pairs.contains(pair)) {
            return;
        }
        pair.retired = true;
        retiredPacketsSent += pair.packetsSent.get();
        retiredPacketsReceived += pair.packetsReceived.get();
        retiredBytesSent += pair.bytesSent.get();
        retiredBytesReceived += pair.bytesReceived.get();
    }

    /// Releases a TCP link a pair stopped using, unless another pair of the checklist or the retained pair still
    /// uses it; the caller holds [#lock].
    private void releaseUnusedLink(TcpLink link) {
        if (link == null || (retained != null && retained.link == link)) {
            return;
        }
        for (var pair : pairs) {
            if (pair.link == link) {
                return;
            }
        }
        releaseResource(link);
    }

    /// Releases, on a thread of its own, the allocation of a pair that stopped being retained across a restart,
    /// unless a current local candidate still uses it; the caller holds [#lock].
    ///
    /// The restart forgot the relayed local candidate of the pair but kept its allocation open for the pair, so
    /// nothing else releases it before the agent closes.
    private void releaseRetainedRelay(CheckPair pair) {
        if (!(pair.local.path instanceof RelayPath relay)) {
            return;
        }
        for (var local : locals) {
            if (local.path instanceof RelayPath current && current.client() == relay.client()) {
                return;
            }
        }
        // releasing an allocation waits for the server, so it runs off the caller's thread; a refused thread
        // leaves the allocation to the agent's close
        startReleaser(() -> releaseResource(relay.client()));
    }

    /// Starts a thread running `release`, which [#close()] joins; the caller holds [#lock]. A refused thread, or a
    /// closed agent, leaves what `release` would close to the agent's close.
    private void startReleaser(Runnable release) {
        if (closed) {
            return;
        }
        releaserThreads.removeIf(thread -> !thread.isAlive());
        var releaser = newThreadOrNull(ParleyThreadRole.SHORT_LIVED, release);
        if (releaser != null) {
            releaserThreads.add(releaser);
            releaser.start();
        }
    }

    /// {@return the integrity key of `parameters`' password}
    private StunKey keyOf(IceParameters parameters) {
        return keys.computeIfAbsent(parameters.password(), StunKey::shortTerm);
    }

    /// Drops the integrity key of `parameters`' password and the keyed HMAC state it built.
    private void forgetKey(IceParameters parameters) {
        var key = keys.remove(parameters.password());
        if (key != null) {
            key.forget();
        }
    }

    /// Drops the integrity keys of credentials the agent no longer signs or verifies with, so a superseded ICE
    /// password and the HMAC state derived from it do not stay reachable for the life of the agent; the caller holds
    /// [#lock].
    ///
    /// @param dropped credentials that were replaced, any of them `null`; those still in use are kept
    private void forgetCredentials(IceParameters... dropped) {
        for (var parameters : dropped) {
            if (parameters != null && !usesPassword(parameters.password())) {
                forgetKey(parameters);
            }
        }
    }

    /// Drops the keyed HMAC state of the peer's credentials the agent no longer signs or verifies with; the caller
    /// holds [#lock].
    ///
    /// @param dropped credentials that were replaced, any of them `null`; those still in use are kept
    private void forgetRemoteKeys(Remote... dropped) {
        for (var remote : dropped) {
            if (remote != null && (remoteParameters == null || remoteParameters.key() != remote.key())
                    && (retainedRemote == null || retainedRemote.key() != remote.key())) {
                remote.key().forget();
            }
        }
    }

    /// {@return whether current or retained local credentials have `password`, so its key is still in use}; the
    /// caller holds [#lock].
    private boolean usesPassword(String password) {
        for (var current : new IceParameters[]{localParameters, retainedLocal}) {
            if (current != null && current.password().equals(password)) {
                return true;
            }
        }
        return false;
    }

    /// Keeps the selected pair alive across a restart, with the credentials of its generation; the caller holds
    /// [#lock].
    ///
    /// A selected pair that is already retained keeps the credentials of the generation it was formed in, which the
    /// peer still checks its consent with.
    private void retainSelected(IceParameters local, Remote remote) {
        if (selected != null && selected != retained) {
            retained = selected;
            retainedLocal = local;
            retainedRemote = remote;
            routes.put(new PairKey(retained.local, retained.remoteAddress), retained);
            routesVersion.incrementAndGet();
        }
    }

    /// Starts the pacing task when checks are possible and it is not running; the caller holds [#lock].
    private void ensureTicking() {
        if (lite && !closed && liteToLite()) {
            selectLitePair();
            return;
        }
        if (ticking || closed || lite || !canCheck()) {
            return;
        }
        ticking = true;
        scheduler.schedule(0, this::tick);
    }

    /// {@return whether this agent and its peer are both lite}; the caller holds [#lock].
    private boolean liteToLite() {
        return lite && remoteParameters != null && remoteParameters.lite();
    }

    /// Selects, when both agents are lite, the pair of the highest-priority local and remote UDP candidates: the
    /// first UDP pair of the checklist, which is ordered by pair priority; the caller holds [#lock].
    ///
    /// No check confirms it, so it is marked succeeded and nominated as it is selected. A pair already selected in
    /// this generation is kept.
    private void selectLitePair() {
        if (selected != null && selected != retained && pairs.contains(selected)) {
            return;
        }
        for (var pair : pairs) {
            if (pair.local.protocol != IceProtocol.UDP || pair.state == IceCandidatePairState.FAILED) {
                continue;
            }
            setPairState(pair, IceCandidatePairState.SUCCEEDED);
            pair.nominated = true;
            pair.lastConsentNanos = clock.nanos();
            pair.unconfirmed = false;
            updateSelection();
            updateState();
            return;
        }
    }

    /// Sends the next check, every `Ta`: a triggered check first, else the highest-priority waiting pair, else the
    /// highest-priority frozen pair whose foundation is idle.
    private void tick() {
        lock.lock();
        try {
            // a failed generation checks no pair, not even one of a candidate that arrived after the failure
            if (closed || !canCheck() || state == IceTransportState.FAILED) {
                ticking = false;
                return;
            }
            var next = nextPairToCheck();
            if (next == null) {
                var delayedStart = nextDelayedStart();
                if (delayedStart != Long.MIN_VALUE) {
                    // a pair waits for its start delay: the pacing resumes when it runs out, and never within `Ta`
                    var paced = clock.nanos() + pacingNanos();
                    scheduler.scheduleAt(delayedStart - paced < 0 ? paced : delayedStart, this::tick);
                } else {
                    ticking = false;
                }
                updateState();
                return;
            }
            var sent = false;
            try {
                sendCheck(next, shouldNominate(next), false);
                sent = true;
            } finally {
                // a check that cannot be sent fails its pair instead of stopping the pacing of every other pair
                if (!sent) {
                    failUnsendable(next);
                }
                scheduler.schedule(pacingNanos(), this::tick);
            }
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// Fails a pair whose check threw before it was sent, forgetting the check if it was recorded, so the checklist
    /// can still run out and the agent fail; the caller holds [#lock].
    private void failUnsendable(CheckPair pair) {
        var check = pair.inFlight;
        if (check != null) {
            pair.inFlight = null;
            check.cancel();
            checks.remove(check.id);
        }
        if (pair.state == IceCandidatePairState.SUCCEEDED) {
            return;
        }
        setPairState(pair, IceCandidatePairState.FAILED);
        if (nominating == pair) {
            nominating = null;
            scheduleNomination();
        }
    }

    /// {@return `Ta` in nanoseconds: the agent's own pacing, raised to the peer's `a=ice-pacing` when that is
    /// larger}; the caller holds [#lock].
    private long pacingNanos() {
        var own = timers.pacing().toNanos();
        return remotePacing == null ? own : Math.max(own, remotePacing.toNanos());
    }

    /// {@return the pair the next ordinary or triggered check runs on, or `null`}; the caller holds [#lock].
    ///
    /// A triggered pair whose check is still in flight is skipped, its check standing for the triggered one, except
    /// the pair being nominated: its check in flight carries no `USE-CANDIDATE`, so it is cancelled (RFC 8445
    /// section 7.3.1.4) and the nominating check takes its place. Skipping it would lose the nomination for good
    /// whenever the round trip exceeds `Ta`, the time the nominating check waits in the queue.
    private CheckPair nextPairToCheck() {
        // one clock read per tick, and none without start delays
        var elapsed = startDelays.isEmpty() || !pacStarted ? -1L : Math.max(0, clock.nanos() - pacStartNanos);
        while (!triggered.isEmpty()) {
            var pair = triggered.poll();
            if (!pairs.contains(pair) || pair.state == IceCandidatePairState.FAILED || !checkable(pair)) {
                continue;
            }
            if (pair.inFlight == null) {
                return pair;
            }
            if (shouldNominate(pair) && !pair.inFlight.useCandidate) {
                cancelInFlight(pair);
                return pair;
            }
        }
        for (var pair : pairs) {
            if (pair.state == IceCandidatePairState.WAITING && checkable(pair) && started(pair, elapsed)) {
                return pair;
            }
        }
        // the foundations are collected only when a frozen pair could be checked, so a checklist with nothing frozen
        // allocates no set entry per tick
        var frozen = false;
        for (var pair : pairs) {
            if (pair.state == IceCandidatePairState.FROZEN && checkable(pair) && started(pair, elapsed)) {
                frozen = true;
                break;
            }
        }
        if (!frozen) {
            return null;
        }
        // one pass collects the foundations a check is running on, so the frozen pairs are tested in constant time
        // each instead of rescanning the checklist per pair; every pair that could be checked while waiting was
        // returned above, so a waiting pair here keeps no foundation busy
        var busy = busyFoundations;
        busy.clear();
        for (var pair : pairs) {
            if (pair.state == IceCandidatePairState.IN_PROGRESS) {
                busy.add(pair.foundation());
            }
        }
        try {
            for (var pair : pairs) {
                if (pair.state == IceCandidatePairState.FROZEN && !busy.contains(pair.foundation()) && checkable(pair)
                        && started(pair, elapsed)) {
                    setPairState(pair, IceCandidatePairState.WAITING);
                    return pair;
                }
            }
            return null;
        } finally {
            busy.clear();
        }
    }

    /// {@return whether a pair may be checked at all: the application's filter enables it and credentials to check it
    /// with are known}; the caller holds [#lock].
    private boolean checkable(CheckPair pair) {
        return !pair.disabled && credentialsOf(pair) != null;
    }

    /// {@return whether the start delay of a pair ran out, so its ordinary checks may start}
    ///
    /// The delay counts from the start of the remote generation's checks, the start of its
    /// patiently-awaiting-connectivity timer. Triggered checks, which answer the peer's own, never wait for it.
    ///
    /// @param elapsed the nanoseconds since the remote generation's checks started, or `-1` when they have not or no
    ///                start delay is configured
    private static boolean started(CheckPair pair, long elapsed) {
        var delay = pair.startDelayNanos;
        return delay == 0 || elapsed >= delay;
    }

    /// {@return the time on the agent's clock at which the first pair that only waits for its start delay may start,
    /// or [Long#MIN_VALUE] when no pair waits for one}; the caller holds [#lock].
    private long nextDelayedStart() {
        if (startDelays.isEmpty() || !pacStarted) {
            return Long.MIN_VALUE;
        }
        var elapsed = clock.nanos() - pacStartNanos;
        var soonest = -1L;
        for (var pair : pairs) {
            var delay = pair.startDelayNanos;
            if (delay > elapsed && (pair.state == IceCandidatePairState.WAITING
                    || pair.state == IceCandidatePairState.FROZEN) && checkable(pair)) {
                if (soonest < 0 || delay < soonest) {
                    soonest = delay;
                }
            }
        }
        return soonest < 0 ? Long.MIN_VALUE : pacStartNanos + soonest;
    }

    /// Runs the check scheduling of one `Ta` tick, sending what it picks, as the agent's timer does; for benchmarks.
    void tickForBenchmark() {
        tick();
    }

    /// {@return whether a pair is due for a check, the choice a `Ta` tick makes, without sending one}; for benchmarks.
    boolean pairDueForBenchmark() {
        lock.lock();
        try {
            return nextPairToCheck() != null;
        } finally {
            lock.unlock();
        }
    }

    /// Marks every pair of the checklist valid, answered now with a round-trip time that grows with its place in the
    /// checklist from 10 ms, as answered checks would; for benchmarks.
    void validateForBenchmark() {
        lock.lock();
        try {
            var now = clock.nanos();
            var index = 0;
            for (var pair : pairs) {
                var check = pair.inFlight;
                if (check != null) {
                    pair.inFlight = null;
                    check.cancel();
                    checks.remove(check.id);
                }
                setPairState(pair, IceCandidatePairState.SUCCEEDED);
                pair.lastConsentNanos = now;
                pair.currentRtt = Duration.ofMillis(10 + index++);
            }
        } finally {
            lock.unlock();
        }
    }

    /// {@return the pair the selection policy prefers now, the choice the agent makes at each answered check, or
    /// `null` when it prefers none}; for benchmarks.
    IceCandidatePair preferredForBenchmark() {
        lock.lock();
        try {
            var preferred = preferredPair();
            return preferred == null ? null : preferred.toPublic();
        } finally {
            lock.unlock();
        }
    }

    /// {@return whether a pair is nominated and valid, so the controlling agent nominates no other}; the caller holds
    /// [#lock].
    private boolean nominationDone() {
        for (var pair : pairs) {
            if (pair.nominated && pair.state == IceCandidatePairState.SUCCEEDED && !pair.disabled) {
                return true;
            }
        }
        return false;
    }

    /// {@return whether a check of `pair` should carry `USE-CANDIDATE`}; the caller holds [#lock].
    ///
    /// Under [Nomination#AGGRESSIVE] every check of the controlling agent does that the selection policy allows.
    private boolean shouldNominate(CheckPair pair) {
        return role == IceRole.CONTROLLING
                && (pair == nominating || aggressiveNomination && !pair.measuredOnly
                && (renomination == null || renomination != nominating) && mayNominate(pair));
    }

    /// {@return whether the selection policy lets `pair` be nominated now; `true` without a policy or when it
    /// throws}; the caller holds [#lock].
    private boolean mayNominate(CheckPair pair) {
        if (selectionPolicy == StandardPairSelectionPolicy.INSTANCE) {
            return true;
        }
        try {
            return selectionPolicy.mayNominate(pair.toPublic(), pair.statistics(pair == selected));
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the ICE pair selection policy failed; the nomination is allowed", exception);
            }
            return true;
        }
    }

    /// {@return the valid pair the selection policy prefers and lets be nominated, or `null` without a policy, when it
    /// prefers none, names a pair that is not valid, or throws}; the caller holds [#lock].
    ///
    /// The valid pairs it chooses from are those [#bestValid()] considers, the disabled ones left out, in checklist
    /// order, highest priority first.
    private CheckPair preferredPair() {
        if (selectionPolicy == StandardPairSelectionPolicy.INSTANCE || role != IceRole.CONTROLLING) {
            return null;
        }
        var now = clock.nanos();
        var valid = new ArrayList<CheckPair>();
        var statistics = new ArrayList<IceCandidatePairStatistics>();
        for (var pair : pairs) {
            if (usable(pair, now)) {
                valid.add(pair);
                statistics.add(pair.statistics(pair == selected));
            }
        }
        if (valid.isEmpty()) {
            return null;
        }
        Optional<IceCandidatePair> choice;
        try {
            choice = selectionPolicy.preferred(Collections.unmodifiableList(statistics));
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the ICE pair selection policy failed; no pair is preferred", exception);
            }
            return null;
        }
        if (choice == null || choice.isEmpty()) {
            return null;
        }
        var wanted = choice.get();
        for (var index = 0; index < valid.size(); index++) {
            if (statistics.get(index).pair().equals(wanted)) {
                var pair = valid.get(index);
                return mayNominate(pair) ? pair : null;
            }
        }
        return null;
    }

    /// {@return whether a pair can carry data now: valid, enabled, its consent not expired and answered within the
    /// consent expiry}; the caller holds [#lock].
    private boolean usable(CheckPair pair, long now) {
        return pair.state == IceCandidatePairState.SUCCEEDED && !pair.consentExpired && !pair.disabled
                && !pair.unconfirmed
                && (liteToLite() || now - pair.lastConsentNanos < timers.consentExpiry().toNanos());
    }

    /// Moves a controlling agent's nomination to the pair its selection policy prefers, when that is a valid pair
    /// other than the selected one and no nomination runs; the caller holds [#lock].
    ///
    /// Called when a check or a consent check is answered, the rate at which the statistics the policy reads change.
    private void followPreference() {
        if (selectionPolicy == StandardPairSelectionPolicy.INSTANCE || role != IceRole.CONTROLLING || lite
                || nominating != null || selected == null || selected == retained || closed
                || state == IceTransportState.FAILED) {
            return;
        }
        var preferred = preferredPair();
        if (preferred != null && preferred != selected) {
            startRenomination(preferred);
        }
    }

    /// Nominates `pair` in place of the nominated one: a nominating check is sent on it first, and the agent keeps
    /// sending on the selected pair until it succeeds, when every other pair stops being nominated and `pair` is
    /// selected; the caller holds [#lock].
    ///
    /// A nominating check that fails leaves the nomination and the selection as they were.
    private void startRenomination(CheckPair pair) {
        if (nominating == pair) {
            return;
        }
        nominating = pair;
        renomination = pair;
        // at most one entry per pair, however often an application moves back and forth
        triggered.remove(pair);
        triggered.addFirst(pair);
        ensureTicking();
    }

    /// {@return whether a consent check of `pair` should carry `USE-CANDIDATE`}: it does on the pair the controlling
    /// agent nominated and selected, so a controlled peer that sees the check arrive on a new path (a NAT rebinding of
    /// this agent, an ICE-TCP connection it reopened) nominates and selects that path, which a lite peer, selecting
    /// only the pair a nominating check arrives on, could not otherwise do; the caller holds [#lock].
    private boolean renominates(CheckPair pair) {
        return role == IceRole.CONTROLLING && pair == selected && pair.nominated;
    }

    /// Sends a connectivity or consent check on a pair and schedules its retransmission; the caller holds [#lock].
    private void sendCheck(CheckPair pair, boolean useCandidate, boolean consent) {
        var credentialsLocal = pair == retained && retainedLocal != null ? retainedLocal : localParameters;
        var credentialsRemote = credentialsOf(pair);
        if (credentialsRemote == null) {
            return;
        }
        if (pair.local.path instanceof TcpActivePath && pair.link == null) {
            if (!pair.connecting) {
                var connector = newThreadOrNull(ParleyThreadRole.SHORT_LIVED, () -> {
                    try {
                        connectTcp(pair);
                    } finally {
                        lock.lock();
                        try {
                            connectorThreads.remove(Thread.currentThread());
                        } finally {
                            lock.unlock();
                        }
                    }
                });
                if (connector == null) {
                    setPairState(pair, IceCandidatePairState.FAILED);
                    if (nominating == pair) {
                        nominating = null;
                        scheduleNomination();
                    }
                    return;
                }
                pair.connecting = true;
                setPairState(pair, IceCandidatePairState.IN_PROGRESS);
                connectorThreads.add(connector);
                connector.start();
            }
            return;
        }
        if ((pair.local.path instanceof TcpPassivePath) && pair.link == null) {
            setPairState(pair, IceCandidatePairState.FAILED);
            if (nominating == pair) {
                nominating = null;
                scheduleNomination();
            }
            return;
        }
        var check = newCheck(pair, credentialsLocal, credentialsRemote, useCandidate, consent, null);
        checks.put(check.id, check);
        if (!consent) {
            pair.inFlight = check;
            if (pair.state != IceCandidatePairState.SUCCEEDED) {
                setPairState(pair, IceCandidatePairState.IN_PROGRESS);
            }
        } else {
            pair.consentRequestsSent++;
        }
        // consent checks are counted in both, as responsesReceived counts their answers
        pair.requestsSent++;
        transmitCheck(check);
    }

    /// {@return a Binding request from `pair`'s local candidate to its remote one, encoded and signed with
    /// `remote`'s key, as a check not yet recorded}; the caller holds [#lock].
    ///
    /// @param measurement the measurement a probe answers, or `null` for a connectivity or consent check
    private Check newCheck(CheckPair pair, IceParameters local, IceCredentials remote, boolean useCandidate,
                           boolean consent, Measurement measurement) {
        var attributes = new ArrayList<StunAttribute>(5);
        attributes.add(new Username(remote.usernameFragment() + ":" + local.usernameFragment()));
        attributes.add(new Priority(peerReflexivePriority(pair.local)));
        attributes.add(role == IceRole.CONTROLLING ? new IceControlling(tieBreaker) : new IceControlled(tieBreaker));
        if (useCandidate) {
            attributes.add(new UseCandidate());
        }
        var request = StunMessage.request(StunMethod.BINDING, attributes).withDialect(stunDialect);
        var key = remote.integrityKey();
        var encoded = checkCustomizer == IceCheckCustomizer.NONE
                ? request.encode(key, StunIntegrity.HMAC_SHA1, true)
                : customizedCheck(request, pair, useCandidate, key);
        var reliable = pair.local.protocol == IceProtocol.TCP;
        return new Check(request.transactionId(), pair, encoded, useCandidate, consent, role, reliable, key,
                measurement);
    }

    /// Transmits a check once and schedules the next retransmission or its timeout; the caller holds [#lock].
    private void transmitCheck(Check check) {
        check.sentAt = clock.nanos();
        if (check.transmissions == 0) {
            check.firstSentAt = check.sentAt;
        }
        outgoing.add(new Outgoing(check.pair.local, check.pair.link, check.pair.remoteAddress, check.encoded.duplicate()));
        long wait;
        if (check.consent) {
            wait = timers.consentInterval().toNanos();
        } else if (check.reliable) {
            wait = timers.reliableCheckTimeout().toNanos();
        } else {
            var schedule = timers.checkRetransmission();
            var active = pairs.stream().filter(pair -> pair.state == IceCandidatePairState.WAITING
                    || pair.state == IceCandidatePairState.IN_PROGRESS).count();
            var rto = Math.max(schedule.initialRto().toNanos(), pacingNanos() * active);
            check.rto = rto;
            wait = check.transmissions >= schedule.maxTransmissions() - 1
                    ? rto * schedule.lastWaitMultiplier()
                    : rto << Math.min(check.transmissions, 30);
        }
        check.transmissions++;
        check.timer = scheduler.scheduleAt(check.sentAt + wait, () -> onCheckTimer(check));
    }

    /// Cancels the check in flight on a pair, as RFC 8445 section 7.3.1.4 defines cancellation: it is not
    /// retransmitted and its missing response fails nothing, but a response that arrives before the transaction
    /// would have timed out is still processed; the caller holds [#lock].
    private void cancelInFlight(CheckPair pair) {
        var check = pair.inFlight;
        pair.inFlight = null;
        check.cancel();
        check.cancelled = true;
        long due;
        if (check.reliable) {
            due = check.sentAt + timers.reliableCheckTimeout().toNanos();
        } else {
            var schedule = timers.checkRetransmission();
            var rto = check.rto;
            var total = rto * ((1L << Math.min(schedule.maxTransmissions() - 1, 30)) - 1) + rto * schedule.lastWaitMultiplier();
            due = check.firstSentAt + total;
        }
        check.timer = scheduler.scheduleAt(due, () -> onCheckTimer(check));
    }

    /// Retransmits a check or fails its pair when its schedule ends; a cancelled check is only forgotten.
    private void onCheckTimer(Check check) {
        lock.lock();
        try {
            if (closed || checks.get(check.id) != check) {
                return;
            }
            if (check.cancelled) {
                checks.remove(check.id);
                return;
            }
            var limit = check.reliable || check.consent ? 1 : timers.checkRetransmission().maxTransmissions();
            if (check.transmissions < limit) {
                transmitCheck(check);
                return;
            }
            checks.remove(check.id);
            if (check.consent) {
                return;
            }
            if (check.measurement != null) {
                check.measurement.unanswered(check);
                measured.signalAll();
                return;
            }
            if (check.pair.inFlight == check) {
                check.pair.inFlight = null;
                if (check.pair.state != IceCandidatePairState.SUCCEEDED) {
                    setPairState(check.pair, IceCandidatePairState.FAILED);
                }
                if (nominating == check.pair) {
                    nominating = null;
                    scheduleNomination();
                }
                ensureTicking();
                updateState();
            }
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// {@return the `PRIORITY` a check from `local` carries: the peer-reflexive priority of its base}
    private static long peerReflexivePriority(LocalCandidate local) {
        var typePreference = local.protocol == IceProtocol.TCP ? TCP_PRFLX_TYPE_PREFERENCE : IceCandidateType.PEER_REFLEXIVE.typePreference();
        return IceCandidate.computePriority(typePreference, (int) ((local.priority >>> 8) & 0xFFFF), COMPONENT);
    }

    /// {@return an ICE-TCP link over a connection, whose writer closes it once a frame's write makes no progress for
    /// the consent expiry, the time after which consent would have failed the pair anyway}
    private TcpLink newTcpLink(StreamConnection connection) {
        return new TcpLink(connection, runtime.asSingleFactory(ParleyThreadRole.WRITER), clock,
                timers.consentExpiry());
    }

    /// {@return a TCP connection to the pair's remote address that leaves from the address of its active local
    /// candidate, so the connection uses the interface the candidate was gathered on; a stack that cannot choose
    /// the local end of a connection lets the system pick the source}
    private StreamConnection connectTcpFrom(CheckPair pair) throws IOException {
        var address = ((TcpActivePath) pair.local.path).address();
        try {
            return stack.connectTcp(pair.remoteAddress, timers.gatherTimeout(), new InetSocketAddress(address, 0));
        } catch (UnsupportedOperationException unsupported) {
            return stack.connectTcp(pair.remoteAddress, timers.gatherTimeout());
        }
    }

    /// Opens the TCP connection of an active pair from the address of its local candidate, then checks it; a
    /// connection that fails, or whose threads the factory refuses, fails the pair and is closed.
    private void connectTcp(CheckPair pair) {
        try {
            var connection = connectTcpFrom(pair);
            boolean ended;
            lock.lock();
            try {
                ended = closed;
            } finally {
                lock.unlock();
            }
            if (ended) {
                closeResource(connection);
                return;
            }
            TcpLink link;
            try {
                link = newTcpLink(connection);
            } catch (RuntimeException refused) {
                closeResource(connection);
                throw new IOException("cannot start the writer of an ICE-TCP connection", refused);
            }
            var reader = newThreadOrNull(ParleyThreadRole.READER, () -> readTcp(pair.local, link));
            if (reader == null) {
                link.close();
                throw new IOException("cannot start the reader of an ICE-TCP connection");
            }
            if (!registerResource(link)) {
                return;
            }
            lock.lock();
            try {
                pair.connecting = false;
                if (closed || !pairs.contains(pair)) {
                    // an ICE restart dropped the pair while it connected
                    releaseResource(link);
                    return;
                }
                pair.link = link;
                if (pair.state != IceCandidatePairState.FAILED) {
                    triggered.addFirst(pair);
                    ensureTicking();
                }
            } finally {
                lock.unlock();
            }
            reader.start();
        } catch (IOException exception) {
            lock.lock();
            try {
                pair.connecting = false;
                if (closed) {
                    return;
                }
                setPairState(pair, IceCandidatePairState.FAILED);
                if (nominating == pair) {
                    nominating = null;
                    scheduleNomination();
                }
                updateState();
            } finally {
                lock.unlock();
            }
        }
    }

    /// Reads datagrams from a host UDP socket until the agent closes it.
    ///
    /// A failed receive on a socket the agent still holds (the endpoint could not rebind after an interrupt closed
    /// its channel, or the reader was interrupted) is retried after a pause that doubles from [#ACCEPT_RETRY_MIN] to
    /// [#ACCEPT_RETRY_MAX]; after [#MAX_READ_FAILURES] failures in a row the socket is taken as lost: its candidates
    /// are removed with their pairs, as when their address goes away, so the checklist stops counting on a socket
    /// that will never deliver a response.
    ///
    /// A share of an [IceUdpMux] lends the reader the copy its queue holds, which is read in place and given back once
    /// handled, so a datagram crossing a shared port is copied once, as one read from a socket of its own is.
    private void readUdp(LocalCandidate host, com.github.auties00.parley.net.DatagramEndpoint endpoint) {
        var share = endpoint instanceof IceUdpMux.Share muxShare ? muxShare : null;
        var buffer = share == null ? ByteBuffer.allocate(MAX_DATAGRAM) : null;
        var backoff = ACCEPT_RETRY_MIN;
        var failures = 0;
        while (true) {
            InetSocketAddress source;
            IceUdpMux.Slot lent = null;
            try {
                if (share != null) {
                    lent = share.lend();
                    source = lent.source();
                } else {
                    buffer.clear();
                    source = endpoint.receive(buffer);
                }
                failures = 0;
                backoff = ACCEPT_RETRY_MIN;
            } catch (java.net.PortUnreachableException exception) {
                // An ICMP error for an earlier check to a dead candidate; the socket is still usable.
                continue;
            } catch (IOException exception) {
                if (!holds(endpoint)) {
                    return;
                }
                if (++failures >= MAX_READ_FAILURES) {
                    loseUdpHost(host, endpoint, exception);
                    return;
                }
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "cannot read the UDP socket of a host candidate; retrying", exception);
                }
                // An interrupt from outside the agent is one more failure, not a reason to stop reading.
                Thread.interrupted();
                // A close stops the deliveries before it interrupts the readers, so a reader whose interrupt was just
                // cleared, or that a close is about to interrupt, ends here instead of pausing past the close
                if (deliveriesStopped) {
                    return;
                }
                try {
                    Thread.sleep(backoff);
                } catch (InterruptedException interrupted) {
                    Thread.interrupted();
                }
                backoff = backoff.multipliedBy(2).compareTo(ACCEPT_RETRY_MAX) > 0 ? ACCEPT_RETRY_MAX : backoff.multipliedBy(2);
                continue;
            }
            var arrival = clock.nanos();
            if (lent != null) {
                try {
                    onPacket(host, null, lent.packet(), source, arrival);
                } finally {
                    share.giveBack(lent);
                }
            } else {
                buffer.flip();
                onPacket(host, null, buffer, source, arrival);
            }
        }
    }

    /// {@return whether the agent is open and still holds `resource`, registered and not released}
    private boolean holds(AutoCloseable resource) {
        lock.lock();
        try {
            return !closed && resources.contains(resource);
        } finally {
            lock.unlock();
        }
    }

    /// Gives up a host UDP socket that can no longer be read: removes its candidates and their pairs and closes it.
    private void loseUdpHost(LocalCandidate host, com.github.auties00.parley.net.DatagramEndpoint endpoint,
                             IOException failure) {
        if (LOGGER.isLoggable(Level.WARNING)) {
            LOGGER.log(Level.WARNING, "the UDP socket of host candidate " + host.base
                    + " cannot be read; removing its candidates", failure);
        }
        var released = new ArrayList<AutoCloseable>();
        lock.lock();
        try {
            if (closed) {
                return;
            }
            removeLocals(java.util.Set.of(host.path), released);
            updateState();
        } finally {
            lock.unlock();
            drainOutgoing();
        }
        released.forEach(this::releaseResource);
        releaseResource(endpoint);
    }

    /// Accepts connections on a passive TCP candidate until the listener closes.
    ///
    /// A connection stays only while a valid check claims it: at most [#MAX_UNCLAIMED_TCP] wait to be claimed at
    /// once, at most [#MAX_UNCLAIMED_TCP_PER_ADDRESS] from one IP address, a new one beyond either limit closes the
    /// oldest waiting one, and one still unclaimed after [#UNCLAIMED_TCP_TIMEOUT] is closed. A failed accept (a
    /// connection the peer reset before it was configured, too many open files) is retried after a short pause for
    /// as long as the listener is open.
    private void acceptLoop(LocalCandidate passive, com.github.auties00.parley.net.StreamListener listener) {
        var backoff = ACCEPT_RETRY_MIN;
        while (true) {
            StreamConnection connection;
            try {
                connection = listener.accept();
                backoff = ACCEPT_RETRY_MIN;
            } catch (IOException exception) {
                lock.lock();
                try {
                    if (closed || !resources.contains(listener)) {
                        return;
                    }
                } finally {
                    lock.unlock();
                }
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "cannot accept an ICE-TCP connection; retrying", exception);
                }
                try {
                    Thread.sleep(backoff);
                } catch (InterruptedException interrupted) {
                    return;
                }
                backoff = backoff.multipliedBy(2).compareTo(ACCEPT_RETRY_MAX) > 0 ? ACCEPT_RETRY_MAX : backoff.multipliedBy(2);
                continue;
            }
            TcpLink link;
            try {
                link = newTcpLink(connection);
            } catch (RuntimeException refused) {
                // the writer's thread was refused: this connection is dropped, and the loop accepts the next one
                if (LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "cannot start the writer of an accepted ICE-TCP connection", refused);
                }
                closeResource(connection);
                continue;
            }
            var reader = newThreadOrNull(ParleyThreadRole.READER, () -> readTcp(passive, link));
            if (reader == null) {
                link.close();
                continue;
            }
            link.markUnclaimed();
            if (!registerResource(link)) {
                return;
            }
            var evicted = new ArrayList<TcpLink>(2);
            lock.lock();
            try {
                var source = link.remoteAddress().getAddress();
                var fromSource = 0;
                TcpLink oldestFromSource = null;
                for (var waiting : unclaimedTcp) {
                    if (waiting.remoteAddress().getAddress().equals(source)) {
                        if (oldestFromSource == null) {
                            oldestFromSource = waiting;
                        }
                        fromSource++;
                    }
                }
                if (fromSource >= MAX_UNCLAIMED_TCP_PER_ADDRESS) {
                    unclaimedTcp.remove(oldestFromSource);
                    evicted.add(oldestFromSource);
                }
                if (unclaimedTcp.size() >= MAX_UNCLAIMED_TCP) {
                    evicted.add(unclaimedTcp.poll());
                }
                unclaimedTcp.add(link);
            } finally {
                lock.unlock();
            }
            evicted.forEach(TcpLink::close);
            scheduler.schedule(UNCLAIMED_TCP_TIMEOUT.toNanos(), () -> {
                if (link.isUnclaimed()) {
                    link.close();
                }
            });
            reader.start();
        }
    }

    /// Counts an accepted connection as claimed by a valid check, or as gone.
    private void claim(TcpLink link) {
        if (link.claim()) {
            lock.lock();
            try {
                unclaimedTcp.remove(link);
            } finally {
                lock.unlock();
            }
        }
    }

    /// Closes ICE-TCP links whose output is ending from a thread of their own, each once its reader reads the peer's
    /// end of the stream or [TcpLink#CLOSE_LINGER] elapses, so the agent's close does not wait for the peer; a refused
    /// thread closes them at once.
    private void closeAfterLinger(List<TcpLink> links) {
        var deadline = System.nanoTime() + TcpLink.CLOSE_LINGER.toNanos();
        try {
            ContextThreads.start(logContext, runtime.threads(ParleyThreadRole.SHORT_LIVED), () -> {
                for (var link : links) {
                    link.awaitEnd(Duration.ofNanos(Math.max(0, deadline - System.nanoTime())));
                    link.close();
                }
            });
        } catch (IllegalStateException refused) {
            links.forEach(TcpLink::close);
        }
    }

    /// Reads frames from an ICE-TCP connection until it ends, then fails the pairs that used it and releases it.
    private void readTcp(LocalCandidate local, TcpLink link) {
        var remote = link.remoteAddress();
        try {
            link.readLoop(frame -> onPacket(local, link, frame, remote, clock.nanos()));
        } catch (IOException exception) {
            lock.lock();
            try {
                for (var pair : pairs) {
                    if (pair.link == link) {
                        pair.link = null;
                        if (pair.state != IceCandidatePairState.SUCCEEDED) {
                            setPairState(pair, IceCandidatePairState.FAILED);
                        }
                    }
                }
                updateState();
            } finally {
                lock.unlock();
            }
            claim(link);
            releaseResource(link);
        }
    }

    /// Handles one datagram that arrived on a local candidate: STUN goes to the agent, anything else from a known
    /// remote address to the receiver. A datagram is STUN when its first byte classifies as
    /// [PacketClassifier#STUN] and it parses as a STUN message of the agent's dialect; the STUN the agent does not
    /// handle goes to the STUN receiver, and a message the dialect fails to decode is dropped.
    private void onPacket(LocalCandidate local, TcpLink link, ByteBuffer packet, InetSocketAddress source, long arrival) {
        var stun = classifier.classify(packet) == PacketClassifier.STUN;
        if (stun && stunDialect != StunDialect.RFC8489 && link == null && gatherResponse(local, packet)) {
            return;
        }
        if (stun && StunMessage.isStun(packet, stunDialect)) {
            StunMessage message;
            try {
                message = StunMessage.decode(packet, stunDialect);
            } catch (StunFormatException exception) {
                return;
            } catch (RuntimeException exception) {
                // a codec of the dialect that breaks its contract on input any peer can send
                if (LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "a codec of the ICE agent's STUN dialect failed; the message is dropped",
                            exception);
                }
                return;
            }
            if (!StunMethod.BINDING.equals(message.method()) || message.messageClass() == StunClass.INDICATION) {
                deliverStun(local, link, message, source, arrival);
                return;
            }
            if (stunDialect == StunDialect.RFC8489 && link == null && local.path instanceof UdpPath
                    && gatherTransactions.complete(message)) {
                return;
            }
            var handled = true;
            switch (message.messageClass()) {
                case REQUEST -> handleRequest(local, link, message, source, arrival);
                case SUCCESS_RESPONSE, ERROR_RESPONSE -> handled = handleResponse(local, link, message, source, arrival);
                case INDICATION -> {
                }
            }
            drainOutgoing();
            if (!handled) {
                deliverStun(local, link, message, source, arrival);
            }
            return;
        }
        var pair = routeOf(local, link, source);
        if (pair == null) {
            return;
        }
        pair.packetsReceived.incrementAndGet();
        pair.bytesReceived.addAndGet(packet.remaining());
        pair.lastPacketReceivedNanos = arrival;
        // the delivery counts itself under the lock, so a reader waiting for the lock behind a receiver that closes the
        // agent is not counted and does not hold that close up, and it reads the stop flag only once it holds the lock;
        // one still waiting when the close starts gives its datagram up
        if (!acquireReceiveLock()) {
            return;
        }
        try {
            startingDeliveries.incrementAndGet();
            var deliveries = threadDeliveries.get();
            deliveries[0]++;
            try {
                var current = receiver;
                if (deliveriesStopped || current == null) {
                    return;
                }
                current.receive(packet, arrival);
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "the ICE packet receiver failed", exception);
                }
            } finally {
                deliveries[0]--;
                startingDeliveries.decrementAndGet();
                // every caller is a reader thread of the library, whose interrupt status here was left set by the
                // receiver, or set by a close, which stops the deliveries and closes the socket before it interrupts
                // the readers, so the reader ends at its next read either way; clearing it keeps a receiver's stray
                // interrupt from failing that read on a socket still open
                Thread.interrupted();
            }
        } finally {
            receiveLock.unlock();
        }
    }

    /// {@return the pair whose remote address `source` is on `local`, or that owns `link`, or `null` when none
    /// does}
    private CheckPair routeOf(LocalCandidate local, TcpLink link, InetSocketAddress source) {
        CheckPair pair;
        var version = routesVersion.get();
        var cached = lastRoute;
        if (cached != null && cached.version() == version && cached.local() == local
                && cached.remote().equals(source)) {
            pair = cached.pair();
        } else {
            pair = routes.get(new PairKey(local, source));
            if (pair != null) {
                lastRoute = new CachedRoute(local, source, pair, version);
            }
        }
        if (pair == null && link != null) {
            pair = findByLink(link);
        }
        return pair;
    }

    /// {@return whether a datagram on a host socket is a STUN server's response to a gathering request, which it then
    /// completes}
    ///
    /// Gathering speaks [StunDialect#RFC8489] whatever the agent's dialect, so while a request is in flight a response
    /// is read in that dialect before the agent's: the server's magic cookie may fail a dialect that requires another,
    /// and a codec of the dialect may replace the `XOR-MAPPED-ADDRESS` the candidate comes from.
    private boolean gatherResponse(LocalCandidate local, ByteBuffer packet) {
        // the low bit of the first byte is the C1 bit of the type, set in both response classes
        if (gatherRequests.get() == 0 || !(local.path instanceof UdpPath) || !StunMessage.isStun(packet)
                || (packet.get(packet.position()) & 0x01) == 0) {
            return false;
        }
        try {
            return gatherTransactions.complete(StunMessage.decode(packet));
        } catch (StunFormatException exception) {
            return false;
        }
    }

    /// Hands a STUN message the agent does not handle to the STUN receiver, when it came from the remote address of a
    /// candidate pair; any other is dropped. The call is serialized with the packet receiver's and counted like them,
    /// so [#close()] waits for it.
    private void deliverStun(LocalCandidate local, TcpLink link, StunMessage message, InetSocketAddress source,
                             long arrival) {
        if (stunReceiver == null || routeOf(local, link, source) == null) {
            return;
        }
        // counted and checked under the lock, as the packet receiver's calls are
        if (!acquireReceiveLock()) {
            return;
        }
        try {
            startingDeliveries.incrementAndGet();
            var deliveries = threadDeliveries.get();
            deliveries[0]++;
            try {
                if (deliveriesStopped) {
                    return;
                }
                stunReceiver.receive(message, source, arrival);
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "the ICE STUN receiver failed", exception);
                }
            } finally {
                deliveries[0]--;
                startingDeliveries.decrementAndGet();
                // as for the packet receiver: an interrupt status the receiver left set would fail the reader's next
                // read
                Thread.interrupted();
            }
        } finally {
            receiveLock.unlock();
        }
    }

    /// Takes [#receiveLock] for a delivery, giving up once [#deliveriesStopped] is set while the lock is held by
    /// another delivery: a receiver that closes the agent holds it until it returns, and its close may wait for this
    /// reader, a TURN client's close among them.
    ///
    /// @return whether the caller now holds the lock
    private boolean acquireReceiveLock() {
        if (receiveLock.tryLock()) {
            return true;
        }
        var interrupted = false;
        try {
            while (!deliveriesStopped) {
                try {
                    if (receiveLock.tryLock(RECEIVE_LOCK_POLL_NANOS, TimeUnit.NANOSECONDS)) {
                        return true;
                    }
                } catch (InterruptedException exception) {
                    // an interrupt is for the reader's loop to handle: the wait goes on, and the status is set again
                    // after it
                    interrupted = true;
                }
            }
            return false;
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }

    /// {@return the pair that owns a TCP link, or `null`}
    private CheckPair findByLink(TcpLink link) {
        lock.lock();
        try {
            for (var pair : pairs) {
                if (pair.link == link) {
                    return pair;
                }
            }
            return retained != null && retained.link == link ? retained : null;
        } finally {
            lock.unlock();
        }
    }

    /// Answers a Binding request from the peer and runs the triggered-check, peer-reflexive and nomination logic
    /// of RFC 8445 section 7.3.
    private void handleRequest(LocalCandidate local, TcpLink link, StunMessage request, InetSocketAddress source, long arrival) {
        lock.lock();
        try {
            if (closed) {
                return;
            }
            var username = request.attribute(Username.class).map(Username::value).orElse(null);
            if (request.integrity().isEmpty() || username == null) {
                respondError(local, link, source, request, ErrorCode.BAD_REQUEST, "Bad Request", null);
                return;
            }
            // a restart may keep the username fragment and change only the password, so a fragment that names both
            // generations is told apart by the key the request verifies under
            IceParameters matched = null;
            if (username.startsWith(localParameters.usernameFragment() + ":")
                    && request.verifyIntegrity(keyOf(localParameters))) {
                matched = localParameters;
            } else if (retainedLocal != null && username.startsWith(retainedLocal.usernameFragment() + ":")
                    && request.verifyIntegrity(keyOf(retainedLocal))) {
                matched = retainedLocal;
            }
            if (matched == null) {
                respondError(local, link, source, request, ErrorCode.UNAUTHENTICATED, "Unauthenticated", null);
                return;
            }
            if (checkCustomizer != IceCheckCustomizer.NONE && !acceptRequest(request, source)) {
                return;
            }
            var verdict = answeredRequests.classify(request.transactionId(), local, source, arrival);
            if (verdict == RequestReplayCache.Verdict.REPLAY) {
                replayedRequests++;
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "dropped a replayed Binding request from " + source);
                }
                return;
            }
            if (!confirmRoute(local, source)) {
                refuseMuxRoute(source);
                respondError(local, link, source, request, ErrorCode.FORBIDDEN, "Forbidden", matched);
                return;
            }
            // a failed generation answers no other check: the answer would give the peer consent and a path that
            // carries data while this agent reports the failure; the 403 above gives neither, and it is how the peer
            // of a mux route that stays with another agent fails at once instead of at the end of its timer
            if (state == IceTransportState.FAILED) {
                return;
            }
            var unknown = request.unknownComprehensionRequired();
            if (!unknown.isEmpty()) {
                respondError(local, link, source, request, ErrorCode.UNKNOWN_ATTRIBUTE, "Unknown Attribute",
                        matched, new StunAttribute.UnknownAttributes(unknown));
                return;
            }
            var peerControlling = request.attribute(IceControlling.class);
            var peerControlled = request.attribute(IceControlled.class);
            if (!lite) {
                if (role == IceRole.CONTROLLING && peerControlling.isPresent()) {
                    if (Long.compareUnsigned(tieBreaker, peerControlling.get().tieBreaker()) >= 0) {
                        respondError(local, link, source, request, ErrorCode.ROLE_CONFLICT, "Role Conflict", matched);
                        return;
                    }
                    changeRole(IceRole.CONTROLLED);
                } else if (role == IceRole.CONTROLLED && peerControlled.isPresent()) {
                    if (Long.compareUnsigned(tieBreaker, peerControlled.get().tieBreaker()) >= 0) {
                        changeRole(IceRole.CONTROLLING);
                    } else {
                        respondError(local, link, source, request, ErrorCode.ROLE_CONFLICT, "Role Conflict", matched);
                        return;
                    }
                }
            }
            outgoing.add(new Outgoing(local, link, source, successResponse(request, source, keyOf(matched))));
            if (matched != localParameters) {
                if (retained != null && retained.local == local && retained.remoteAddress.equals(source)) {
                    retained.requestsReceived++;
                    retained.responsesSent++;
                    retained.lastRequestReceivedNanos = arrival;
                    // A lite agent sends no checks of its own, so the peer's fresh checks on the retained pair are its
                    // only consent, as on a pair of the current generation
                    if (lite && verdict == RequestReplayCache.Verdict.FRESH) {
                        retained.lastConsentNanos = arrival;
                    }
                }
                return;
            }
            var remote = findRemote(source, local.protocol);
            if (remote == null) {
                var priority = request.attribute(Priority.class).map(Priority::priority).orElse(0L);
                var inherited = candidateCredentialsNamed(username.substring(username.indexOf(':') + 1));
                var prflx = new IceCandidate(randomFoundation(), COMPONENT, local.protocol, priority,
                        IceCandidate.hostString(source), source.getPort(), IceCandidateType.PEER_REFLEXIVE,
                        local.protocol == IceProtocol.TCP ? Optional.of(IceTcpType.ACTIVE) : Optional.empty(),
                        Optional.empty(), peerReflexiveUfrag(inherited), Optional.empty());
                remote = addRemote(prflx, source, inherited);
                if (remote == null) {
                    return;
                }
            }
            var pair = findPair(local, source);
            if (pair == null && local.path instanceof TcpPassivePath) {
                pair = new CheckPair(local, remote, generation, localParameters.usernameFragment());
                admit(pair);
                setPairState(pair, IceCandidatePairState.WAITING);
                pairs.add(pair);
                routes.put(new PairKey(local, source), pair);
                routesVersion.incrementAndGet();
                sortPairs();
            }
            if (pair == null) {
                // RFC 8445 section 7.3.1.4: the peer's request proves the path, so its pair joins the checklist
                // even when it is full
                pair = formPair(local, remote, true);
                sortPairs();
            }
            if (pair == null) {
                return;
            }
            if (link != null && pair.link == null) {
                pair.link = link;
            }
            if (link != null) {
                claim(link);
            }
            pair.requestsReceived++;
            pair.responsesSent++;
            pair.lastRequestReceivedNanos = arrival;
            var useCandidate = request.has(UseCandidate.class);
            if (lite) {
                if (pair.state != IceCandidatePairState.SUCCEEDED) {
                    setPairState(pair, IceCandidatePairState.SUCCEEDED);
                }
                // A retransmission is answered again but proves nothing new: only a fresh transaction is consent,
                // so a copy of an old request can never keep a pair alive the peer left (RFC 7675 section 5.1).
                // The peer's checks are a lite agent's only consent, so a fresh one gives consent back to a pair
                // that lost it, which the peer may nominate again.
                if (verdict == RequestReplayCache.Verdict.FRESH) {
                    pair.lastConsentNanos = arrival;
                    pair.consentExpired = false;
                    pair.unconfirmed = false;
                }
                if (useCandidate) {
                    nominate(pair);
                    updateSelection();
                }
                updateState();
                return;
            }
            if (useCandidate && role == IceRole.CONTROLLED) {
                pair.useCandidateReceived = true;
                if (pair.state == IceCandidatePairState.SUCCEEDED) {
                    nominate(pair);
                    updateSelection();
                    updateState();
                    return;
                }
            }
            if (pair.disabled || credentialsOf(pair) == null) {
                return;
            }
            switch (pair.state) {
                case SUCCEEDED -> {
                }
                case IN_PROGRESS -> {
                    // RFC 8445 section 7.3.1.4: the peer's request proved the path, so the check in flight stops
                    // retransmitting on its backed-off schedule and a triggered check takes its place
                    if (pair.inFlight != null) {
                        cancelInFlight(pair);
                        setPairState(pair, IceCandidatePairState.WAITING);
                    }
                    if (!triggered.contains(pair)) {
                        triggered.add(pair);
                    }
                }
                case WAITING, FROZEN, FAILED -> {
                    setPairState(pair, IceCandidatePairState.WAITING);
                    if (!triggered.contains(pair)) {
                        triggered.add(pair);
                    }
                }
            }
            if (state == IceTransportState.NEW) {
                setState(IceTransportState.CHECKING);
            }
            ensureTicking();
        } finally {
            lock.unlock();
        }
    }

    /// {@return the username fragment a peer-reflexive candidate carries: that of its inherited credentials, else the
    /// peer's, when a candidate's `ufrag` attribute can hold it, which a
    /// [lenient][IceCredentials#lenient(String,byte\[\])] one may not}; the caller holds [#lock].
    ///
    /// @param inherited the credentials the candidate inherited from a remote candidate, or `null`
    private Optional<String> peerReflexiveUfrag(IceCredentials inherited) {
        var ufrag = inherited != null ? inherited.usernameFragment()
                : remoteParameters != null ? remoteParameters.usernameFragment() : null;
        if (ufrag == null || !IceCandidate.isIceChars(ufrag)) {
            return Optional.empty();
        }
        return Optional.of(ufrag);
    }

    /// {@return the credentials of a remote candidate of the generation whose username fragment is `ufrag`, or `null`
    /// when `ufrag` is the peer's or no candidate carries credentials of its own with it}; the caller holds [#lock].
    ///
    /// A check names the sender's username fragment after the colon of its `USERNAME`, so a check from a server of a
    /// pool that arrives from an address the agent does not know names the credentials to check that address with.
    private IceCredentials candidateCredentialsNamed(String ufrag) {
        if (!candidateCredentials || remoteParameters != null && remoteParameters.usernameFragment().equals(ufrag)) {
            return null;
        }
        for (var remote : remotes) {
            var own = remote.credentials;
            if (own != null && own.usernameFragment().equals(ufrag)) {
                return own;
            }
        }
        return null;
    }

    /// {@return a check request encoded and signed with `key`, with the customizer's attributes after the agent's}
    ///
    /// A customizer that throws, or returns attributes the agent's dialect cannot encode (a custom attribute without
    /// a codec, a codec that fails), leaves the check without its attributes. The caller holds [#lock].
    private ByteBuffer customizedCheck(StunMessage request, CheckPair pair, boolean useCandidate, StunKey key) {
        try {
            var extra = checkCustomizer.requestAttributes(pair.toPublic(), useCandidate);
            if (!extra.isEmpty()) {
                var attributes = new ArrayList<StunAttribute>(request.attributes().size() + extra.size());
                attributes.addAll(request.attributes());
                attributes.addAll(extra);
                return StunMessage.request(StunMethod.BINDING, request.transactionId(), attributes)
                        .withDialect(stunDialect)
                        .encode(key, StunIntegrity.HMAC_SHA1, true);
            }
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the ICE check customizer failed, or returned attributes the agent's STUN "
                        + "dialect cannot encode; the check carries none of its attributes", exception);
            }
        }
        return request.encode(key, StunIntegrity.HMAC_SHA1, true);
    }

    /// {@return the customizer's verdict on an authentic request, `false` when it throws}; the caller holds [#lock]
    private boolean acceptRequest(StunMessage request, InetSocketAddress source) {
        try {
            return checkCustomizer.acceptRequest(request, source);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the ICE check customizer failed; the request is dropped", exception);
            }
            return false;
        }
    }

    /// {@return the success response to an authentic request, encoded and signed with `key`: `XOR-MAPPED-ADDRESS`,
    /// then the customizer's attributes}
    ///
    /// The response is signed with the mechanism the request used (RFC 8489 section 9.1.4), so a peer that signs
    /// with `MESSAGE-INTEGRITY-SHA256` alone gets a response it does not discard as a downgrade. A customizer that
    /// throws, or returns attributes the agent's dialect cannot encode, leaves the response without its attributes.
    /// The caller holds [#lock].
    private ByteBuffer successResponse(StunMessage request, InetSocketAddress source, StunKey key) {
        var integrity = request.integrity().orElseThrow();
        var mapped = new XorMappedAddress(source);
        if (checkCustomizer != IceCheckCustomizer.NONE) {
            try {
                var extra = checkCustomizer.responseAttributes(request, source);
                if (!extra.isEmpty()) {
                    var attributes = new ArrayList<StunAttribute>(1 + extra.size());
                    attributes.add(mapped);
                    attributes.addAll(extra);
                    return request.successResponse(attributes).encode(key, integrity, true);
                }
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(Level.WARNING)) {
                    LOGGER.log(Level.WARNING, "the ICE check customizer failed, or returned attributes the agent's "
                            + "STUN dialect cannot encode; the response carries none of its attributes", exception);
                }
            }
        }
        return request.successResponse(List.of(mapped)).encode(key, integrity, true);
    }

    /// Queues an error response to a request, signed when the request's credentials are known with the integrity
    /// mechanism the request used (RFC 8489 section 9.1.4); the caller holds [#lock].
    private void respondError(LocalCandidate local, TcpLink link, InetSocketAddress source, StunMessage request, int code,
                              String reason, IceParameters credentials, StunAttribute... extra) {
        var response = request.errorResponse(code, reason, List.of(extra));
        var encoded = credentials == null
                ? response.encode(true)
                : response.encode(keyOf(credentials), request.integrity().orElse(StunIntegrity.HMAC_SHA1), true);
        outgoing.add(new Outgoing(local, link, source, encoded));
    }

    /// Processes a response to one of this agent's checks (RFC 8445 section 7.2.5).
    ///
    /// A response counts only when its addresses are symmetric with the check's (RFC 8445 section 7.2.5.2.1): it
    /// comes from the address the check went to, and arrives on the socket, relay allocation or TCP connection the
    /// check left from. A response that is not fails the pair of a connectivity check and is ignored for a consent
    /// check.
    ///
    /// An authenticated response, success or error, that carries a comprehension-required attribute this agent does
    /// not understand ends its transaction as failed (RFC 8489 section 6.3.4): it fails the pair of a connectivity
    /// check and does not refresh consent.
    ///
    /// An authenticated, symmetric 403 (Forbidden) error answering a consent check is the peer revoking consent, which
    /// expires consent on the pair at once (RFC 7675 section 5.2); any other error answering a consent check is ignored.
    ///
    /// @param local the local candidate the response arrived on
    /// @param link  the TCP connection it arrived on, or `null` over UDP
    /// @return whether the response answers one of the agent's checks, so it is the agent's whatever it did with it
    private boolean handleResponse(LocalCandidate local, TcpLink link, StunMessage response, InetSocketAddress source,
                                   long arrival) {
        lock.lock();
        try {
            var check = checks.get(response.transactionId());
            if (check == null || closed) {
                return check != null;
            }
            var pair = check.pair;
            if (!response.verifyIntegrity(check.key)) {
                return true;
            }
            checks.remove(check.id);
            check.cancel();
            if (check.measurement != null) {
                completeProbe(check, response, local, link, source, arrival);
                return true;
            }
            if (!response.unknownComprehensionRequired().isEmpty()) {
                if (!check.consent && pair.inFlight == check) {
                    pair.inFlight = null;
                    setPairState(pair, IceCandidatePairState.FAILED);
                    if (nominating == pair) {
                        nominating = null;
                        scheduleNomination();
                    }
                    updateState();
                }
                return true;
            }
            pair.responsesReceived++;
            // timed from the first transmission: a retransmission shares the transaction id, so the response may
            // answer an earlier copy, and timing it from the last one would underestimate the round trip
            var rtt = Math.max(0, arrival - check.firstSentAt);
            pair.currentRtt = Duration.ofNanos(rtt);
            pair.totalRtt = pair.totalRtt.plusNanos(rtt);
            if (!source.equals(pair.remoteAddress) || !arrivedOn(pair, local, link)) {
                if (!check.consent && pair.inFlight == check) {
                    pair.inFlight = null;
                    setPairState(pair, IceCandidatePairState.FAILED);
                    if (nominating == pair) {
                        nominating = null;
                        scheduleNomination();
                    }
                    updateState();
                }
                return true;
            }
            if (!confirmRoute(local, source)) {
                refuseMuxRoute(source);
                if (!check.consent && pair.inFlight == check) {
                    pair.inFlight = null;
                    setPairState(pair, IceCandidatePairState.FAILED);
                    if (nominating == pair) {
                        nominating = null;
                        scheduleNomination();
                    }
                    updateState();
                }
                return true;
            }
            if (check.consent) {
                if (pair.consentExpired) {
                    return true;
                }
                if (response.messageClass() == StunClass.SUCCESS_RESPONSE) {
                    pair.lastConsentNanos = arrival;
                    pair.unconfirmed = false;
                    if (selected == null) {
                        // a fallback pair whose consent had lapsed could not be selected until now
                        updateSelection();
                        scheduleNomination();
                    }
                    followPreference();
                    updateState();
                } else if (response.errorCode().map(ErrorCode::code).orElse(0) == ErrorCode.FORBIDDEN) {
                    // an authenticated 403 revokes consent at once (RFC 7675 section 5.2)
                    expireConsent(pair);
                }
                return true;
            }
            if (pair.inFlight == check) {
                pair.inFlight = null;
            }
            if (response.messageClass() == StunClass.ERROR_RESPONSE) {
                var code = response.errorCode().map(ErrorCode::code).orElse(0);
                if (code == ErrorCode.ROLE_CONFLICT && ++pair.roleConflicts <= MAX_ROLE_CONFLICTS) {
                    if (check.role == role) {
                        changeRole(role.opposite());
                        // RFC 8445 section 7.2.5.1: the agent MUST change the tie-breaker value
                        tieBreaker = new SecureRandom().nextLong();
                    }
                    setPairState(pair, IceCandidatePairState.WAITING);
                    triggered.add(pair);
                    ensureTicking();
                    return true;
                }
                setPairState(pair, IceCandidatePairState.FAILED);
                if (nominating == pair) {
                    nominating = null;
                    scheduleNomination();
                }
                updateState();
                return true;
            }
            var mapped = response.attribute(XorMappedAddress.class).map(XorMappedAddress::address);
            if (mapped.isPresent() && !pair.local.base.equals(mapped.get()) && pair.local.protocol == IceProtocol.UDP
                    && pair.local.type == IceCandidateType.HOST) {
                var known = locals.stream().anyMatch(candidate -> candidate.base.equals(mapped.get()));
                if (!known) {
                    pair.learnedLocal = new IceCandidate(randomFoundation(), COMPONENT, IceProtocol.UDP,
                            peerReflexivePriority(pair.local), IceCandidate.hostString(mapped.get()), mapped.get().getPort(),
                            IceCandidateType.PEER_REFLEXIVE, Optional.empty(), Optional.empty(), Optional.empty(),
                            Optional.empty());
                }
            }
            var wasValid = pair.state == IceCandidatePairState.SUCCEEDED;
            setPairState(pair, IceCandidatePairState.SUCCEEDED);
            pair.lastConsentNanos = arrival;
            pair.unconfirmed = false;
            // Expiring consent cancelled the pair's checks, so this answers a check sent after it: a new successful
            // check, not a late consent response (RFC 7675 section 5.1), gives the pair consent back, so a pair the
            // peer moves back to can be selected and kept as a standby again.
            pair.consentExpired = false;
            if (!wasValid) {
                var foundation = pair.foundation();
                for (var other : pairs) {
                    if (other.state == IceCandidatePairState.FROZEN && other.foundation().equals(foundation)) {
                        setPairState(other, IceCandidatePairState.WAITING);
                    }
                }
                if (!firstValidSeen) {
                    firstValidSeen = true;
                    firstValidNanos = arrival;
                }
                probeRebinding(pair);
            }
            if (check.useCandidate && role == IceRole.CONTROLLING) {
                var renominating = renomination != null && renomination == nominating;
                if (!renominating) {
                    nominate(pair);
                    nominating = null;
                } else if (pair == nominating) {
                    // make-before-break: the pair the agent moves to is nominated, so the one it leaves stops being
                    // the nomination, and the selection follows
                    for (var other : pairs) {
                        if (other != pair) {
                            other.nominated = false;
                        }
                    }
                    nominate(pair);
                    nominating = null;
                    renomination = null;
                }
                // a nominating check of another pair answered while the agent moves to a new one stays unnominated:
                // the move stands
            } else if (pair.useCandidateReceived && role == IceRole.CONTROLLED) {
                nominate(pair);
            }
            if (role == IceRole.CONTROLLING && !nominationDone()) {
                scheduleNomination();
            }
            updateSelection();
            followPreference();
            updateState();
            ensureTicking();
            return true;
        } finally {
            lock.unlock();
        }
    }

    /// Binds `source` to the agent on the UDP mux `local` shares, once a message from it was authenticated, so the
    /// remote's other datagrams reach this agent; a candidate on a socket of its own needs no binding.
    ///
    /// @return `false` when the mux keeps `source` bound to another agent, so its DTLS and SRTP never reach this one
    private static boolean confirmRoute(LocalCandidate local, InetSocketAddress source) {
        return !(local.path instanceof UdpPath(var endpoint) && endpoint instanceof IceUdpMux.Share share)
                || share.confirm(source);
    }

    /// Records that a UDP mux keeps `source` bound to another agent, warning about the first such address of each
    /// remote generation; the caller holds [#lock].
    private void refuseMuxRoute(InetSocketAddress source) {
        if (muxRouteRefused) {
            return;
        }
        muxRouteRefused = true;
        if (LOGGER.isLoggable(Level.WARNING)) {
            LOGGER.log(Level.WARNING, "the ICE mux already routes " + source + " to another agent, and serves one"
                    + " agent for each remote address; failing the candidate pairs with it");
        }
    }

    /// {@return whether a datagram that arrived on `local` (and `link`, over TCP) arrived where the checks of `pair`
    /// leave from: the pair's TCP connection, or its local candidate's socket or relay allocation}
    private static boolean arrivedOn(CheckPair pair, LocalCandidate local, TcpLink link) {
        var pairLink = pair.link;
        if (link != null || pairLink != null) {
            return link == pairLink;
        }
        return local.path.equals(pair.local.path);
    }

    /// {@return the remote candidate with an address and protocol, or `null`}; the caller holds [#lock].
    private RemoteCandidate findRemote(InetSocketAddress address, IceProtocol protocol) {
        return remoteIndex.get(new RemoteKey(address, protocol));
    }

    /// {@return the pair of a local candidate and a remote address, or `null`}; the caller holds [#lock].
    private CheckPair findPair(LocalCandidate local, InetSocketAddress remote) {
        for (var pair : pairs) {
            if (pair.local == local && pair.remoteAddress.equals(remote)) {
                return pair;
            }
        }
        return null;
    }

    /// {@return a random foundation for a peer-reflexive candidate}
    private static String randomFoundation() {
        return Long.toString(ThreadLocalRandom.current().nextLong(1L << 32));
    }

    /// Evaluates nomination now or after the nomination delay; the caller holds [#lock].
    private void scheduleNomination() {
        if (role != IceRole.CONTROLLING || nominating != null || nominationDone() || closed) {
            return;
        }
        CheckPair best;
        if (selectionPolicy == StandardPairSelectionPolicy.INSTANCE) {
            best = bestValid();
        } else {
            var preferred = preferredPair();
            if (preferred != null) {
                // the policy chose: no pair of higher priority is waited for
                nominating = preferred;
                triggered.addFirst(preferred);
                ensureTicking();
                return;
            }
            best = bestNominable();
            if (best == null) {
                if (bestValid() != null) {
                    // the policy refused every valid pair for now: it is asked again after the nomination delay, as
                    // well as at the next answered check
                    retryNominationAt(clock.nanos() + timers.nominationDelay().toNanos());
                }
                return;
            }
        }
        if (best == null) {
            return;
        }
        var bestPriority = best.priority(role);
        var remotePeerLite = remoteParameters != null && remoteParameters.lite();
        var betterPending = pairs.stream().anyMatch(pair -> pair.priority(role) > bestPriority
                && pair.state != IceCandidatePairState.SUCCEEDED && pair.state != IceCandidatePairState.FAILED);
        var elapsed = clock.nanos() - firstValidNanos;
        if (!betterPending || remotePeerLite || !firstValidSeen || elapsed >= timers.nominationDelay().toNanos()) {
            nominating = best;
            triggered.addFirst(best);
            ensureTicking();
            return;
        }
        retryNominationAt(firstValidNanos + timers.nominationDelay().toNanos());
    }

    /// Schedules [#scheduleNomination()] to run again at `dueNanos` on the agent's clock, unless a run is already
    /// scheduled; the caller holds [#lock].
    private void retryNominationAt(long dueNanos) {
        if (!nominationScheduled) {
            nominationScheduled = true;
            scheduler.scheduleAt(dueNanos, () -> {
                lock.lock();
                try {
                    nominationScheduled = false;
                    scheduleNomination();
                } finally {
                    lock.unlock();
                    drainOutgoing();
                }
            });
        }
    }

    /// {@return the first pair [#bestValid()] would choose that the selection policy lets be nominated, or `null`};
    /// the caller holds [#lock].
    private CheckPair bestNominable() {
        var now = clock.nanos();
        CheckPair stale = null;
        for (var pair : pairs) {
            if (!usable(pair, now) || !mayNominate(pair)) {
                continue;
            }
            if (now - pair.lastConsentNanos < timers.disconnectedAfter().toNanos()) {
                return pair;
            }
            if (stale == null) {
                stale = pair;
            }
        }
        return stale;
    }

    /// Concludes the checklist once a nominated pair is selected: no pair is formed for a candidate that arrives later;
    /// the caller holds [#lock].
    ///
    /// Checks the peer triggers later still run, so a peer that nominates another pair is followed.
    ///
    /// The pairs already in the checklist are still checked, at the pace of `Ta`, where RFC 8445 section 8.1.2
    /// removes the waiting and frozen ones and stops the ones in progress. Each is checked
    /// once, and the valid ones become the standby pairs whose consent [#refreshStandby()] keeps fresh: without them
    /// a session whose selected path dies has no pair to fall back to, and fails although another path works.
    private void conclude() {
        concluded = true;
    }

    /// Reopens a concluded checklist once the selected pair is lost and no valid pair is left to fall back to, pairing
    /// the remote candidates that arrived after the conclusion; the caller holds [#lock].
    ///
    /// A peer that moved to another network trickles a candidate on its new address, which a concluded checklist
    /// stores without pairing; behind a port-restricted NAT only this agent's check to that address lets the peer's
    /// checks in, so without it the session fails although the new path works.
    private void reopen() {
        if (!concluded) {
            return;
        }
        concluded = false;
        for (var local : List.copyOf(locals)) {
            if (!local.isPairable()) {
                continue;
            }
            for (var remote : List.copyOf(remotes)) {
                formPair(local, remote, false);
            }
        }
        sortPairs();
        ensureTicking();
    }

    /// {@return the highest-priority valid pair whose consent did not expire and was answered within the consent
    /// expiry, preferring one that answered within the disconnection delay, or `null`}; the caller holds [#lock].
    ///
    /// A valid pair the peer stopped answering, such as one on an interface that went down with the selected pair's,
    /// is a worse fallback than a lower-priority pair that still answers. A pair not answered within the consent
    /// expiry, one outside the standby set, cannot carry data until a consent check answers it, which selects it then.
    private CheckPair bestValid() {
        var now = clock.nanos();
        CheckPair stale = null;
        for (var pair : pairs) {
            if (usable(pair, now)) {
                if (now - pair.lastConsentNanos < timers.disconnectedAfter().toNanos()) {
                    return pair;
                }
                if (stale == null) {
                    stale = pair;
                }
            }
        }
        return stale;
    }

    /// Marks a pair nominated, recording the order of its nomination; the caller holds [#lock].
    private void nominate(CheckPair pair) {
        if (!pair.nominated) {
            pair.nominated = true;
            pair.nominationOrder = ++nominations;
        }
    }

    /// Recomputes the selected pair and the standby pairs whose consent is kept fresh; the caller holds [#lock].
    ///
    /// The controlled agent selects the highest-priority nominated pair; the controlling agent its nominated pair,
    /// or before nominating the best valid pair. Once the checklist concluded, an agent left without a nominated pair
    /// (its consent expired) falls back to the best valid pair while the controlling agent renominates it. A pair
    /// retained across a restart stays selected, with its route and credentials, until the new generation has a
    /// nominated one: the peer keeps sending on it until then (RFC 8445 section 12.1).
    private void updateSelection() {
        select();
        refreshStandby();
    }

    /// Recomputes the selected pair, as [#updateSelection()] describes; the caller holds [#lock].
    private void select() {
        if (state == IceTransportState.FAILED) {
            return;
        }
        CheckPair candidate = null;
        for (var pair : pairs) {
            if (pair.state != IceCandidatePairState.SUCCEEDED || pair.consentExpired || !pair.nominated
                    || pair.disabled || pair.unconfirmed) {
                continue;
            }
            // the checklist is sorted by priority: among nominated pairs of the highest one, the latest nominated,
            // which is how a peer that moved to another interface tells which pair it uses now
            if (candidate == null) {
                candidate = pair;
            } else if (pair.priority(role) == candidate.priority(role)) {
                if (pair.nominationOrder > candidate.nominationOrder) {
                    candidate = pair;
                }
            } else {
                break;
            }
        }
        // the peer sends on the retained pair until a nominating check of the new generation reaches it, so a valid
        // pair the agent has not nominated yet must not take its place
        if (candidate == null && retained != null && !retained.consentExpired) {
            candidate = retained;
        }
        if (candidate == null && !lite && (role == IceRole.CONTROLLING || concluded)) {
            var preferred = preferredPair();
            candidate = preferred != null ? preferred : bestValid();
        }
        if (candidate != null && candidate != retained && retained != null) {
            routes.values().remove(retained);
            routesVersion.incrementAndGet();
            var released = retained.link;
            var superseded = retainedLocal;
            var supersededRemote = retainedRemote;
            var previousRetained = retained;
            retained = null;
            retainedLocal = null;
            retainedRemote = null;
            retire(previousRetained);
            forgetCredentials(superseded);
            forgetRemoteKeys(supersededRemote);
            releaseUnusedLink(released);
            releaseRetainedRelay(previousRetained);
        }
        // the retained pair keeps the nomination of the previous generation, which concludes nothing in this one: a
        // concluded checklist would make a controlled agent select a valid pair the peer never nominated
        if (candidate != null && candidate != retained && candidate.nominated && !concluded) {
            conclude();
        }
        if (candidate == selected) {
            return;
        }
        var previous = selected;
        selected = candidate;
        if (candidate == null) {
            return;
        }
        if (candidate.consentTimer == null) {
            startConsent(candidate);
        }
        if (previous != null && previous != candidate && previous.consentTimer != null && previous != retained) {
            previous.consentTimer.cancel();
            previous.consentTimer = null;
        }
        if (previous != null && previous.channelRetry != null) {
            previous.channelRetry.cancel();
            previous.channelRetry = null;
        }
        if (candidate.local.path instanceof RelayPath) {
            bindChannel(candidate, 0);
        }
        selectedChanges++;
        if (Diagnostics.iceSelectedPairEnabled()) {
            var pair = candidate.toPublic();
            Diagnostics.iceSelectedPair(logContext, describe(pair.local()), describe(pair.remote()),
                    candidate.nominated, candidate.currentRtt, selectedChanges);
        }
        emit(new IceEvent.SelectedPairChanged(candidate.toPublic()));
    }

    /// Binds a TURN channel to the remote address of a selected relayed pair on a thread of its own, so its media
    /// goes out as four-byte ChannelData instead of Send indications, retrying a failed binding after
    /// [#CHANNEL_RETRY_DELAYS] for as long as the pair stays selected; the caller holds [#lock].
    ///
    /// A ChannelBind fails after loss for the whole gathering timeout or a server restart, and the pair would
    /// otherwise pay a STUN encode and decode and a copy for every packet for the rest of the call.
    ///
    /// @param attempt the failed bindings before this one
    private void bindChannel(CheckPair pair, int attempt) {
        var relay = (RelayPath) pair.local.path;
        var remote = pair.remoteAddress;
        var binder = newThreadOrNull(ParleyThreadRole.SHORT_LIVED, () -> {
            try {
                relay.allocation().bindChannel(remote, timers.gatherTimeout());
                return;
            } catch (IOException exception) {
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, () -> "cannot bind a TURN channel to " + remote, exception);
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return;
            }
            lock.lock();
            try {
                if (closed || pair != selected || !relay.allocation().isActive()) {
                    return;
                }
                retryChannelLater(pair, attempt);
            } finally {
                lock.unlock();
            }
        });
        if (binder == null) {
            // a refused thread is one more failed binding, retried on the same schedule
            retryChannelLater(pair, attempt);
            return;
        }
        binder.start();
    }

    /// Counts a failed channel binding and schedules the next attempt after [#CHANNEL_RETRY_DELAYS]; the caller holds
    /// [#lock].
    private void retryChannelLater(CheckPair pair, int attempt) {
        pair.channelBindFailures++;
        var delay = CHANNEL_RETRY_DELAYS.get(Math.min(attempt, CHANNEL_RETRY_DELAYS.size() - 1));
        pair.channelRetry = scheduler.schedule(delay.toNanos(), () -> retryChannel(pair, attempt + 1));
    }

    /// Runs a scheduled retry of [#bindChannel(CheckPair, int)] when the pair is still selected.
    private void retryChannel(CheckPair pair, int attempt) {
        lock.lock();
        try {
            pair.channelRetry = null;
            if (!closed && pair == selected) {
                bindChannel(pair, attempt);
            }
        } finally {
            lock.unlock();
        }
    }

    /// Starts the consent checks of a pair that had none running; the caller holds [#lock].
    private void startConsent(CheckPair pair) {
        pair.consentStartNanos = clock.nanos();
        scheduleConsent(pair);
    }

    /// Moves the last consent of the selected or retained pair up to the application's liveness signal, when the
    /// agent sends no consent checks; the caller holds [#lock].
    ///
    /// The signal only ever moves consent to a time that has passed. [ConsentPolicy#NO_AUTHENTIC_PACKET] and any
    /// time ahead of the clock are ignored rather than taken as now: a sentinel or a faulty signal held at such a value
    /// would otherwise renew consent on every tick and keep it alive without one authenticated packet.
    private void refreshExternalLiveness(CheckPair pair) {
        if (externalLiveness == null || pair != selected && pair != retained) {
            return;
        }
        var last = externalLiveness.getAsLong();
        if (last == ConsentPolicy.NO_AUTHENTIC_PACKET || last - clock.nanos() > 0) {
            return;
        }
        if (last - pair.lastConsentNanos > 0) {
            pair.lastConsentNanos = last;
        }
    }

    /// {@return the timers with the consent interval and expiry of `consent`}
    ///
    /// Without consent checks the interval only paces the ticks that read the application's liveness signal, at
    /// least four of them in each expiry, and the disconnection delay never exceeds the expiry.
    private static IceTimers timersOf(IceTimers timers, ConsentPolicy consent) {
        return switch (consent) {
            case ConsentPolicy.Rfc7675 _ -> timers;
            case ConsentPolicy.Periodic(var interval, var expiry) -> new IceTimers(timers.pacing(),
                    timers.checkRetransmission(), timers.reliableCheckTimeout(), timers.nominationDelay(), interval,
                    min(timers.disconnectedAfter(), expiry), expiry, timers.gatherTimeout(), timers.resolveTimeout());
            case ConsentPolicy.External(var _, var expiry) -> new IceTimers(timers.pacing(),
                    timers.checkRetransmission(), timers.reliableCheckTimeout(), timers.nominationDelay(),
                    min(timers.consentInterval(), expiry.dividedBy(4)), min(timers.disconnectedAfter(), expiry),
                    expiry, timers.gatherTimeout(), timers.resolveTimeout());
        };
    }

    /// {@return the shorter of two durations}
    private static Duration min(Duration first, Duration second) {
        return first.compareTo(second) <= 0 ? first : second;
    }

    /// Schedules the next consent check of a pair, 0.8 to 1.2 times the consent interval from now, or at the pair's
    /// consent deadline when that comes first, so consent expires on time even when nothing is sent; the caller holds
    /// [#lock].
    ///
    /// The deadline is never earlier than the consent expiry after the checks started on the pair: a valid pair
    /// outside the standby set is not checked, and expiring it when it becomes a fallback without asking it would
    /// fail a session although that path works.
    private void scheduleConsent(CheckPair pair) {
        var interval = timers.consentInterval().toNanos();
        var jittered = (long) (interval * (0.8 + 0.4 * ThreadLocalRandom.current().nextDouble()));
        var expiresAt = Math.max(pair.lastConsentNanos, pair.consentStartNanos) + timers.consentExpiry().toNanos();
        var next = clock.nanos() + jittered;
        pair.consentTimer = scheduler.scheduleAt(expiresAt - next < 0 ? expiresAt : next, () -> consentTick(pair));
    }

    /// {@return whether consent on `pair` ran out at the deadline of RFC 7675 section 5.1, and has now been expired}
    ///
    /// Called by the senders without the lock: a sender that finds the deadline passed expires consent itself rather
    /// than wait for the next consent tick. The deadline is the one [#consentTick(CheckPair)] enforces, never earlier
    /// than the consent expiry after the checks started on the pair, so a fallback whose last response is old is asked
    /// before a send gives it up.
    private boolean consentDeadlinePassed(CheckPair pair, long now) {
        if (now - pair.lastConsentNanos < timers.consentExpiry().toNanos()) {
            return false;
        }
        lock.lock();
        try {
            if (pair.consentExpired) {
                return true;
            }
            refreshExternalLiveness(pair);
            var since = Math.max(pair.lastConsentNanos, pair.consentStartNanos);
            if (closed || liteToLite() || clock.nanos() - since < timers.consentExpiry().toNanos()) {
                return false;
            }
            expireConsent(pair);
            return true;
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// Sends a consent check on a selected, retained or standby pair and checks its consent deadlines, or, between two
    /// lite agents, a keepalive when the pair is idle.
    ///
    /// The selected pair is given up before its consent expires once it has been silent for the disconnection delay
    /// while a standby pair still answers: waiting the full 30 seconds would leave the media dead that long when a
    /// working path exists.
    private void consentTick(CheckPair pair) {
        lock.lock();
        try {
            pair.consentTimer = null;
            var standby = pair != selected && pair != retained;
            if (closed || standby && (pair.state != IceCandidatePairState.SUCCEEDED || pair.consentExpired || lite
                    || pair.disabled)) {
                return;
            }
            var now = clock.nanos();
            if (liteToLite()) {
                // Two lite agents exchange no checks, so there is no consent to lose.
                pair.lastConsentNanos = now;
                sendKeepalive(pair, now);
            }
            refreshExternalLiveness(pair);
            var silence = now - pair.lastConsentNanos;
            if (now - Math.max(pair.lastConsentNanos, pair.consentStartNanos) >= timers.consentExpiry().toNanos()
                    || pair == selected && silence >= timers.disconnectedAfter().toNanos() && answeringStandby(pair, now)) {
                expireConsent(pair);
                return;
            }
            if (lite || externalLiveness != null) {
                updateState();
                scheduleConsent(pair);
                return;
            }
            sendCheck(pair, renominates(pair), true);
            updateState();
            scheduleConsent(pair);
        } finally {
            lock.unlock();
            drainOutgoing();
        }
    }

    /// Sends a STUN Binding indication on a pair of two lite agents when neither an application packet nor an earlier
    /// keepalive went out on it for [#KEEPALIVE_INTERVAL]; the caller holds [#lock].
    ///
    /// Two lite agents send no checks, so nothing else refreshes the NAT and firewall bindings of an idle pair. The
    /// keepalive goes out on a consent tick, up to one consent interval after the pair fell idle.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
    private void sendKeepalive(CheckPair pair, long now) {
        var sent = pair.lastPacketSentNanos;
        var kept = pair.lastKeepaliveNanos;
        var last = sent == 0 || kept != 0 && kept - sent > 0 ? kept : sent;
        if (last != 0 && now - last < KEEPALIVE_INTERVAL.toNanos()) {
            return;
        }
        pair.lastKeepaliveNanos = now;
        var indication = StunMessage.indication(StunMethod.BINDING, List.of()).withDialect(stunDialect).encode(true);
        outgoing.add(new Outgoing(pair.local, pair.link, pair.remoteAddress, indication));
    }

    /// Probes the selected pair when `valid`, a pair that just became valid, reaches the peer at another address from
    /// the selected pair's own UDP candidate, as after a NAT rebinding or a network handover of the peer; the caller
    /// holds [#lock].
    ///
    /// The peer's old address may be gone then, and everything sent on the selected pair is lost until the pair is
    /// given up, which [#consentTick(CheckPair)] does only after the disconnection delay. The remote candidate may be
    /// peer-reflexive or signalled: a peer that moves and trickles its new candidate makes the pair valid with a
    /// signalled one when the candidate arrives before its first check. A pair found the same way while the selected
    /// one still works costs the [#REBINDING_PROBES] checks, the first of which is answered.
    private void probeRebinding(CheckPair valid) {
        var current = selected;
        if (lite || externalLiveness != null || current == null || current == valid || current == retained
                || !current.nominated
                || current.rebindingProbe != null || valid.local != current.local
                || current.local.protocol != IceProtocol.UDP
                || valid.remoteAddress.equals(current.remoteAddress)) {
            return;
        }
        probeSelected(current, current.lastConsentNanos, 1);
    }

    /// Sends a consent check on the selected pair and, when neither it nor an earlier one was answered after
    /// [#REBINDING_PROBE_INTERVAL], sends the next one or, after the last of the [#REBINDING_PROBES], gives the pair
    /// up for a pair that still answers; the caller holds [#lock].
    ///
    /// @param unanswered the value of the pair's last consent response when the probing started
    /// @param probe      the number of this check, from `1`
    private void probeSelected(CheckPair pair, long unanswered, int probe) {
        sendCheck(pair, renominates(pair), true);
        pair.rebindingProbe = scheduler.schedule(REBINDING_PROBE_INTERVAL.toNanos(), () -> {
            lock.lock();
            try {
                pair.rebindingProbe = null;
                if (closed || pair != selected || pair.consentExpired || pair.lastConsentNanos != unanswered) {
                    return;
                }
                if (probe < REBINDING_PROBES) {
                    probeSelected(pair, unanswered, probe + 1);
                } else if (answeringStandby(pair, clock.nanos())) {
                    expireConsent(pair);
                }
            } finally {
                lock.unlock();
                drainOutgoing();
            }
        });
    }

    /// Ends consent on a pair: it stops carrying data and the agent falls back to another valid pair or fails; the
    /// caller holds [#lock].
    private void expireConsent(CheckPair pair) {
        if (Diagnostics.iceConsentExpiredEnabled()) {
            var expired = pair.toPublic();
            Diagnostics.iceConsentExpired(logContext, describe(expired.local()), describe(expired.remote()),
                    clock.nanos() - pair.lastConsentNanos);
        }
        pair.consentExpired = true;
        setPairState(pair, IceCandidatePairState.FAILED);
        pair.nominated = false;
        for (var check : List.copyOf(checks.values())) {
            if (check.pair == pair) {
                check.cancel();
                checks.remove(check.id);
            }
        }
        if (pair == retained) {
            routes.values().remove(retained);
            routesVersion.incrementAndGet();
            var superseded = retainedLocal;
            var supersededRemote = retainedRemote;
            retained = null;
            retainedLocal = null;
            retainedRemote = null;
            retire(pair);
            forgetCredentials(superseded);
            forgetRemoteKeys(supersededRemote);
            releaseUnusedLink(pair.link);
            releaseRetainedRelay(pair);
        }
        // a nomination in progress on the pair ends with it, or no other pair is ever nominated
        var wasNominating = nominating == pair;
        if (wasNominating) {
            nominating = null;
        }
        if (selected == pair) {
            selected = null;
            updateSelection();
            if (selected == null) {
                reopen();
            }
            // the controlled agent follows the pair the controlling one nominates next
            scheduleNomination();
        } else {
            refreshStandby();
            if (wasNominating) {
                scheduleNomination();
            }
        }
        updateState();
    }

    /// Keeps consent checks running on the best [#MAX_STANDBY_PAIRS] valid pairs other than the selected and
    /// retained ones, and stops them on the others; the caller holds [#lock].
    ///
    /// Once the checklist concluded no ordinary check runs, so without them a fallback pair would carry the
    /// timestamp of its first check and expire at its first consent tick, and a session whose active path died
    /// would fail although another path works.
    ///
    /// Without consent checks ([ConsentPolicy#disabled(LongSupplier,Duration)]) no standby pair is kept fresh: the
    /// application's liveness signal speaks only for the selected pair.
    private void refreshStandby() {
        if (closed || lite) {
            return;
        }
        if (externalLiveness != null) {
            for (var pair : pairs) {
                if (pair != selected && pair != retained && pair.consentTimer != null) {
                    pair.consentTimer.cancel();
                    pair.consentTimer = null;
                }
            }
            return;
        }
        var kept = 0;
        for (var pair : pairs) {
            if (pair == selected || pair == retained) {
                continue;
            }
            if (kept < MAX_STANDBY_PAIRS && pair.state == IceCandidatePairState.SUCCEEDED && !pair.consentExpired
                    && !pair.disabled) {
                kept++;
                if (pair.consentTimer == null) {
                    startConsent(pair);
                }
            } else if (pair.consentTimer != null) {
                pair.consentTimer.cancel();
                pair.consentTimer = null;
            }
        }
    }

    /// {@return whether a valid pair other than `pair` answered a check within the disconnection delay}; the caller
    /// holds [#lock].
    ///
    /// A lite agent counts only nominated pairs: it selects nothing else, so giving the selected pair up for a pair
    /// the peer did not nominate would leave it without one.
    private boolean answeringStandby(CheckPair pair, long now) {
        for (var other : pairs) {
            if (other != pair && other.state == IceCandidatePairState.SUCCEEDED && !other.consentExpired
                    && !other.disabled && (!lite || other.nominated)
                    && now - other.lastConsentNanos < timers.disconnectedAfter().toNanos()) {
                return true;
            }
        }
        return false;
    }

    /// Starts the patiently-awaiting-connectivity timer of a new remote generation and schedules the state update its
    /// expiry needs, since nothing else may happen then; the caller holds [#lock].
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8863.html RFC 8863: Interactive Connectivity Establishment Patiently Awaiting Connectivity (ICE PAC)
    private void startPacTimer() {
        var start = clock.nanos();
        pacStarted = true;
        pacStartNanos = start;
        scheduler.scheduleAt(start + pacNanos(), () -> {
            lock.lock();
            try {
                if (pacStarted && pacStartNanos == start) {
                    updateState();
                }
            } finally {
                lock.unlock();
                drainOutgoing();
            }
        });
    }

    /// {@return the length of the patiently-awaiting-connectivity timer: the transaction timeout of a connectivity
    /// check, 39.5 seconds with the default timers}
    private long pacNanos() {
        return timers.checkRetransmission().totalTimeout().toNanos();
    }

    /// {@return whether the patiently-awaiting-connectivity timer of the current remote generation has run out}
    private boolean pacExpired() {
        return pacStarted && clock.nanos() - pacStartNanos >= pacNanos();
    }

    /// Recomputes the transport state from the checklist; the caller holds [#lock].
    ///
    /// A pair retained across an ICE restart reports [IceTransportState#CONNECTED], never
    /// [IceTransportState#COMPLETED]: the W3C `completed` state means the checks of the current generation found a
    /// connection, which only a pair of the new generation shows.
    ///
    /// [IceTransportState#FAILED] is terminal until a new remote generation arrives (an ICE restart), as the W3C
    /// `failed` state is; [#setRemoteParameters(IceParameters)] leaves it.
    private void updateState() {
        if (closed || state == IceTransportState.CLOSED || state == IceTransportState.FAILED) {
            return;
        }
        var current = selected;
        if (current != null) {
            var silence = clock.nanos() - current.lastConsentNanos;
            if (!liteToLite() && silence >= timers.disconnectedAfter().toNanos()) {
                setState(IceTransportState.DISCONNECTED);
                return;
            }
            // the checks a concluded checklist still runs only find standby pairs, so they do not hold COMPLETED back;
            // a pair retained across a restart belongs to the previous generation, whose checks the new one has not
            // replaced yet, so the transport is still checking while it carries the data
            var settled = current != retained && current.nominated && gatheringState == IceGatheringState.COMPLETE && remoteEndOfCandidates
                    && (concluded || pairs.stream().noneMatch(pair -> pair.state == IceCandidatePairState.WAITING
                    || pair.state == IceCandidatePairState.IN_PROGRESS));
            setState(settled ? IceTransportState.COMPLETED : IceTransportState.CONNECTED);
            return;
        }
        // a lite agent checks no pair of its own and expires no standby one, so only the peer's fresh checks keep it
        // alive
        // a disabled pair may be enabled again, and a pair the application left without credentials may get them, so
        // neither lets the generation fail
        var anyAlive = lite && !liteToLite() ? liteChecksAlive()
                : !deferred.isEmpty() || pairs.stream().anyMatch(pair -> pair.state != IceCandidatePairState.FAILED
                || pair.disabled);
        // RFC 8863 holds a failure back until the timer runs out, as a peer-reflexive candidate may still turn up,
        // and lets the timer stand in for an end-of-candidates indication the peer never sends
        var exhausted = !anyAlive && gatheringState == IceGatheringState.COMPLETE
                && (pacExpired() || muxRouteRefused && remoteEndOfCandidates);
        // a checklist the peer's candidates left empty (none could be paired) is exhausted too, so only an agent
        // without remote parameters, whose timer has not started, stays NEW
        if (exhausted && canCheck()) {
            setState(IceTransportState.FAILED);
        } else if (state == IceTransportState.CONNECTED || state == IceTransportState.COMPLETED) {
            setState(anyAlive ? IceTransportState.CHECKING : IceTransportState.DISCONNECTED);
        } else if (state == IceTransportState.NEW && canCheck() && !pairs.isEmpty()) {
            setState(IceTransportState.CHECKING);
        }
    }

    /// {@return whether a pair of a lite agent received a fresh check of the peer within the consent expiry}; the
    /// caller holds [#lock].
    ///
    /// While one did, a state update is scheduled for when the newest of them runs out, since a lite agent that has
    /// no selected pair runs no consent timer that would notice the peer going away.
    private boolean liteChecksAlive() {
        var now = clock.nanos();
        var expiry = timers.consentExpiry().toNanos();
        var deadline = Long.MIN_VALUE;
        for (var pair : pairs) {
            if (pair.state == IceCandidatePairState.SUCCEEDED && !pair.consentExpired
                    && now - pair.lastConsentNanos < expiry) {
                deadline = Math.max(deadline, pair.lastConsentNanos + expiry);
            }
        }
        if (deadline == Long.MIN_VALUE) {
            return false;
        }
        if (liteSilenceTimer == null) {
            liteSilenceTimer = scheduler.scheduleAt(deadline, () -> {
                lock.lock();
                try {
                    liteSilenceTimer = null;
                    updateState();
                } finally {
                    lock.unlock();
                    drainOutgoing();
                }
            });
        }
        return true;
    }

    /// Sets the state of a pair, recording a change; the caller holds [#lock].
    private void setPairState(CheckPair pair, IceCandidatePairState newState) {
        var previous = pair.state;
        if (previous == newState) {
            return;
        }
        pair.state = newState;
        if (newState == IceCandidatePairState.FAILED) {
            schedulePromotion();
        }
        if (Diagnostics.iceCandidatePairStateEnabled()) {
            Diagnostics.iceCandidatePairState(logContext, describe(pair.learnedLocal != null ? pair.learnedLocal
                    : pair.local.describe()), describe(pair.remote.candidate), previous, newState, pair.nominated);
        }
    }

    /// {@return a candidate as the diagnostics events describe it}
    private static String describe(IceCandidate candidate) {
        return Diagnostics.candidate(candidate.type().value(), candidate.protocol().value(), candidate.address(),
                candidate.port());
    }

    /// Sets the transport state, reporting a change; the caller holds [#lock].
    private void setState(IceTransportState newState) {
        if (state == newState || state == IceTransportState.CLOSED) {
            return;
        }
        Diagnostics.iceTransportState(logContext, state, newState);
        state = newState;
        stateChanged.signalAll();
        emit(new IceEvent.StateChanged(newState));
    }

    /// Sets the gathering state, reporting a change; the caller holds [#lock].
    private void setGatheringState(IceGatheringState newState) {
        if (gatheringState == newState) {
            return;
        }
        gatheringState = newState;
        gatheringChanged.signalAll();
        emit(new IceEvent.GatheringStateChanged(newState));
    }

    /// Changes the role and reorders the checklist; the caller holds [#lock].
    private void changeRole(IceRole newRole) {
        if (role == newRole) {
            return;
        }
        role = newRole;
        sortPairs();
        if (newRole == IceRole.CONTROLLED) {
            nominating = null;
        } else {
            scheduleNomination();
        }
    }

    /// Queues an event for the dispatcher, or holds it back while pooling; the caller holds [#lock].
    private void emit(IceEvent event) {
        if (pooling && (event instanceof IceEvent.CandidateGathered || event instanceof IceEvent.GatheringStateChanged)) {
            pooledEvents.add(event);
            return;
        }
        events.add(Optional.of(event));
    }

    /// Reports a server that failed to provide a candidate.
    ///
    /// The local address is reported only when host candidates are signalled with their addresses (the host policy
    /// is [HostCandidatePolicy#EXPOSE] and the transport policy [IceTransportPolicy#ALL]); otherwise the event would
    /// reveal what the policies keep out of the candidates, so it carries none, as the W3C `address` member is
    /// `null` for a local address no local candidate exposes.
    ///
    /// @param localAddress the local address the request was sent from, or `null` when it is not known
    private void emitError(URI server, InetSocketAddress localAddress, int code, String reason) {
        var exposed = hostPolicy == HostCandidatePolicy.EXPOSE && transportPolicy == IceTransportPolicy.ALL
                ? localAddress
                : null;
        lock.lock();
        try {
            if (!closed) {
                emit(new IceEvent.CandidateError(server, Optional.ofNullable(exposed), code, reason));
            }
        } finally {
            lock.unlock();
        }
    }

    /// Delivers events to the listener until the agent closes and the queue drains.
    private void dispatchLoop() {
        while (true) {
            Optional<IceEvent> next;
            try {
                next = events.take();
            } catch (InterruptedException exception) {
                return;
            }
            if (next.isEmpty()) {
                return;
            }
            deliver(listener, next.get());
            for (var added : eventListeners) {
                deliver(added, next.get());
            }
        }
    }

    /// Calls one listener with an event, logging a failure; on the dispatcher thread.
    private static void deliver(Consumer<? super IceEvent> target, IceEvent event) {
        try {
            target.accept(event);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the ICE event listener failed", exception);
            }
        }
        // the library never interrupts this thread, so an interrupt status is one the listener left set, which
        // would otherwise make the next take throw and end the loop before the events still to come
        Thread.interrupted();
    }

    /// Sends the datagrams queued under the lock; called after releasing it.
    private void drainOutgoing() {
        Outgoing next;
        while ((next = outgoing.poll()) != null) {
            try {
                transmit(next.local, next.link, next.remote, next.datagram);
            } catch (IOException exception) {
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "cannot send an ICE message to " + next.remote, exception);
                }
            }
        }
    }

    /// {@return whether datagrams sent from a path are queued to a stream connection, written later or dropped}
    private static boolean isStream(IcePath path) {
        return switch (path) {
            case UdpPath _ -> false;
            case RelayPath relay -> relay.client().server().transport() != TurnTransport.UDP;
            case TcpPassivePath _, TcpActivePath _ -> true;
        };
    }

    /// Queues an application datagram on a pair whose path [is a stream][#isStream(IcePath)], the writer reporting
    /// to the pair whether it was written or discarded.
    private static void transmitQueued(CheckPair pair, ByteBuffer datagram) throws IOException {
        switch (pair.local.path) {
            case RelayPath relay -> relay.allocation().send(datagram, pair.remoteAddress, pair);
            case TcpPassivePath _, TcpActivePath _ -> {
                var link = pair.link;
                if (link == null) {
                    throw new IOException("the ICE-TCP connection is not open");
                }
                link.send(datagram, pair);
            }
            case UdpPath _ -> throw new IllegalStateException("a UDP path is not a stream");
        }
    }

    /// Sends one datagram from a local candidate to a remote address.
    private static void transmit(LocalCandidate local, TcpLink link, InetSocketAddress remote, ByteBuffer datagram) throws IOException {
        switch (local.path) {
            case UdpPath udp -> udp.endpoint().send(datagram, remote);
            case RelayPath relay -> relay.allocation().send(datagram, remote);
            case TcpPassivePath _, TcpActivePath _ -> {
                if (link == null) {
                    throw new IOException("the ICE-TCP connection is not open");
                }
                link.send(datagram);
            }
        }
    }

    /// {@return whether two addresses share a family}
    private static boolean sameFamily(InetAddress first, InetAddress second) {
        return (first instanceof Inet4Address) == (second instanceof Inet4Address)
                && (first instanceof Inet6Address && first.isLinkLocalAddress()) == (second instanceof Inet6Address && second.isLinkLocalAddress());
    }

    /// Closes a resource, ignoring a failure.
    private static void closeQuietly(AutoCloseable resource) {
        if (resource == null) {
            return;
        }
        try {
            resource.close();
        } catch (Exception _) {
            // A failed close leaves nothing to release.
        }
    }

    /// A local candidate with the network resource behind it.
    private static final class LocalCandidate {
        /// The path datagrams leave through.
        private final IcePath path;

        /// The transport address: the bound address of a host candidate, the mapped address of a server-reflexive one,
        /// the relayed address of a relayed one.
        private final InetSocketAddress base;

        /// The type.
        private final IceCandidateType type;

        /// The protocol.
        private final IceProtocol protocol;

        /// The TCP direction.
        private final Optional<IceTcpType> tcpType;

        /// The priority.
        private final long priority;

        /// The foundation.
        private final String foundation;

        /// The candidate as signalled, or `null` when it is not signalled; written under the agent lock before the
        /// candidate is published.
        private IceCandidate signaled;

        /// The URL of the STUN or TURN server the candidate came from, empty for a host or peer-reflexive one; written
        /// before the candidate is published.
        private Optional<URI> server = Optional.empty();

        /// The address of the host candidate an announced server-reflexive candidate maps, or `null` for any other
        /// candidate; written before the candidate is published.
        private InetSocketAddress announcedFrom;

        /// Creates a local candidate.
        LocalCandidate(IcePath path, InetSocketAddress base, IceCandidateType type, IceProtocol protocol,
                       Optional<IceTcpType> tcpType, long priority, String foundation) {
            this.path = path;
            this.base = base;
            this.type = type;
            this.protocol = protocol;
            this.tcpType = tcpType;
            this.priority = priority;
            this.foundation = foundation;
        }

        /// {@return a copy of the candidate with another priority, unpublished like this one}
        LocalCandidate withPriority(long priority) {
            var copy = new LocalCandidate(path, base, type, protocol, tcpType, priority, foundation);
            copy.server = server;
            copy.announcedFrom = announcedFrom;
            return copy;
        }

        /// {@return whether the candidate forms pairs: every type but server-reflexive, whose base pairs instead}
        boolean isPairable() {
            return type != IceCandidateType.SERVER_REFLEXIVE;
        }

        /// {@return the candidate as pairs and statistics show it}
        IceCandidate describe() {
            if (signaled != null) {
                return signaled;
            }
            return new IceCandidate(foundation, COMPONENT, protocol, priority, IceCandidate.hostString(base), base.getPort(),
                    type, tcpType, Optional.empty(), Optional.empty(), Optional.empty());
        }
    }

    /// A remote candidate with its resolved address.
    ///
    /// @param candidate   the candidate as signalled (or learned)
    /// @param address     the resolved transport address
    /// @param credentials the credentials of the candidate's checks, or `null` for the peer's
    private record RemoteCandidate(IceCandidate candidate, InetSocketAddress address, IceCredentials credentials) {
    }

    /// The key of a remote candidate: its transport address and protocol.
    ///
    /// @param address  the transport address
    /// @param protocol the protocol
    private record RemoteKey(InetSocketAddress address, IceProtocol protocol) {
    }

    /// The key that routes received application data to a pair.
    ///
    /// @param local  the local candidate the data arrived on
    /// @param remote the source address
    private record PairKey(LocalCandidate local, InetSocketAddress remote) {
    }

    /// A route a datagram took, valid while [#routesVersion] still holds `version`.
    ///
    /// @param local   the local candidate the datagram arrived on
    /// @param remote  its source address
    /// @param pair    the pair it routed to
    /// @param version the version of the routes it was looked up in
    private record CachedRoute(LocalCandidate local, InetSocketAddress remote, CheckPair pair, int version) {
    }

    /// A datagram queued for sending once the lock is released.
    ///
    /// @param local    the local candidate to send from
    /// @param link     the TCP connection of an ICE-TCP pair, or `null`
    /// @param remote   the destination
    /// @param datagram the datagram
    private record Outgoing(LocalCandidate local, TcpLink link, InetSocketAddress remote, ByteBuffer datagram) {
    }

    /// The probes of one [IceAgent#measure(List, Duration)] call; guarded by the agent lock.
    private static final class Measurement {
        /// The probes not answered yet, each with the candidate it measures.
        private final Map<Check, IceCandidate> pending = new HashMap<>();

        /// The round-trip time of each candidate whose probe was answered.
        private final Map<IceCandidate, Duration> results = new HashMap<>();

        /// Whether the measurement ended before every probe was answered: its timeout ran out, its caller was
        /// interrupted, or the agent closed.
        private boolean abandoned;

        /// The timer that abandons the measurement at its timeout, or `null` when no probe was sent.
        private Scheduler.Scheduled deadline;

        /// Records the round-trip time a probe measured.
        void answered(Check probe, Duration roundTripTime) {
            var candidate = pending.remove(probe);
            if (candidate != null) {
                results.put(candidate, roundTripTime);
            }
        }

        /// Records that a probe was given up without an answer that measures its candidate.
        void unanswered(Check probe) {
            pending.remove(probe);
        }

        /// {@return whether no probe is pending any more}
        boolean done() {
            return abandoned || pending.isEmpty();
        }
    }

    /// A start delay of [Builder#pairStartDelay(Predicate, Duration)].
    ///
    /// @param pairs the pairs it applies to
    /// @param nanos the delay, in nanoseconds
    private record StartDelay(Predicate<? super IceCandidatePair> pairs, long nanos) {
    }

    /// One outstanding connectivity or consent check.
    private static final class Check {
        /// The transaction id.
        private final StunTransactionId id;

        /// The pair checked.
        private final CheckPair pair;

        /// The encoded request.
        private final ByteBuffer encoded;

        /// Whether the check carries `USE-CANDIDATE`.
        private final boolean useCandidate;

        /// Whether it is a consent check, sent once.
        private final boolean consent;

        /// The role the check was sent in.
        private final IceRole role;

        /// Whether it runs over TCP, without retransmission.
        private final boolean reliable;

        /// How many times it was sent.
        private int transmissions;

        /// When it was last sent.
        private long sentAt;

        /// When it was first sent.
        private long firstSentAt;

        /// The retransmission timeout of its last transmission, in nanoseconds; `0` for a reliable or consent check.
        private long rto;

        /// Whether a triggered check replaced it: it is no longer retransmitted and its timeout fails nothing.
        private boolean cancelled;

        /// The retransmission timer.
        private Scheduler.Scheduled timer;

        /// The key the check was signed with, which its response verifies under.
        private final StunKey key;

        /// The measurement a probe check of [IceAgent#measure(List, Duration)] answers, or `null` for any other check.
        private final Measurement measurement;

        /// Creates a check.
        Check(StunTransactionId id, CheckPair pair, ByteBuffer encoded, boolean useCandidate, boolean consent,
              IceRole role, boolean reliable, StunKey key, Measurement measurement) {
            this.id = id;
            this.pair = pair;
            this.encoded = encoded;
            this.useCandidate = useCandidate;
            this.consent = consent;
            this.role = role;
            this.reliable = reliable;
            this.key = key;
            this.measurement = measurement;
        }

        /// Cancels the retransmission timer.
        void cancel() {
            if (timer != null) {
                timer.cancel();
            }
        }
    }

    /// One candidate pair of the checklist with its state and counters; fields without a comment saying otherwise
    /// are guarded by the agent lock.
    private static final class CheckPair implements FrameWriter.Accounting {
        /// The local candidate.
        private final LocalCandidate local;

        /// The ICE generation the pair was formed in.
        private final long generation;

        /// The local username fragment of that generation.
        private final String usernameFragment;

        /// The remote candidate.
        private RemoteCandidate remote;

        /// The remote transport address.
        private final InetSocketAddress remoteAddress;

        /// The pair foundation, kept with [#remote] so the checklist's scans compare it without building it.
        private String foundation;

        /// The checklist state.
        private IceCandidatePairState state;

        /// Whether the pair is nominated.
        private boolean nominated;

        /// The order of the pair's nomination among the agent's, which breaks ties between nominated pairs of equal
        /// priority in favour of the latest.
        private long nominationOrder;

        /// Whether the peer sent `USE-CANDIDATE` on the pair before it was valid.
        private boolean useCandidateReceived;

        /// The connectivity check in flight.
        private Check inFlight;

        /// The TCP connection of an ICE-TCP pair; volatile for the senders.
        private volatile TcpLink link;

        /// Whether an active TCP connect runs.
        private boolean connecting;

        /// The 487 Role Conflict answers the pair's checks received.
        private int roleConflicts;

        /// The peer-reflexive local candidate a check revealed.
        private IceCandidate learnedLocal;

        /// The last consent response, or check of a lite agent; written under [#lock], volatile for the senders.
        private volatile long lastConsentNanos;

        /// Whether consent expired; volatile for the senders.
        private volatile boolean consentExpired;

        /// The consent timer.
        private Scheduler.Scheduled consentTimer;

        /// When the consent timer last started on the pair; a consent tick expires the pair no earlier than the
        /// consent expiry after it, so a pair whose consent lapsed while nothing checked it is asked before it is
        /// given up.
        private long consentStartNanos = Long.MIN_VALUE;

        /// The timer of the answer to a rebinding probe of the selected pair, or `null` while none is awaited.
        private Scheduler.Scheduled rebindingProbe;

        /// The timer of the next TURN channel binding attempt after a failed one, or `null` for none.
        private Scheduler.Scheduled channelRetry;

        /// The TURN channel bindings that failed while the pair was selected.
        private int channelBindFailures;

        /// The last round-trip time.
        private Duration currentRtt;

        /// The sum of round-trip times.
        private Duration totalRtt = Duration.ZERO;

        /// The counters of checks.
        private long requestsSent;

        /// The checks received.
        private long requestsReceived;

        /// The responses sent.
        private long responsesSent;

        /// The responses received.
        private long responsesReceived;

        /// The consent checks sent.
        private long consentRequestsSent;

        /// When the last check arrived.
        private long lastRequestReceivedNanos;

        /// The application packets sent, updated without the lock; over a stream, once written to the connection.
        private final AtomicLong packetsSent = new AtomicLong();

        /// Whether the agent added this pair's traffic to its retired totals; guarded by [#lock].
        private boolean retired;

        /// The application packets received, updated without the lock.
        private final AtomicLong packetsReceived = new AtomicLong();

        /// The application bytes sent, updated without the lock.
        private final AtomicLong bytesSent = new AtomicLong();

        /// The application bytes received, updated without the lock.
        private final AtomicLong bytesReceived = new AtomicLong();

        /// The application packets the socket refused or a stream's queue dropped, updated without the lock.
        private final AtomicLong packetsDiscardedOnSend = new AtomicLong();

        /// The application bytes the socket refused, updated without the lock.
        private final AtomicLong bytesDiscardedOnSend = new AtomicLong();

        /// When the last application packet was sent, `0` before one.
        private volatile long lastPacketSentNanos;

        /// When the last application packet arrived, `0` before one.
        private volatile long lastPacketReceivedNanos;

        /// When the last keepalive of two lite agents was sent, `0` before one.
        private long lastKeepaliveNanos;

        /// Whether the application's pair filter disables the pair: it is neither checked, nominated nor selected.
        private boolean disabled;

        /// Whether the pair filter enabled the pair again while it was valid, so it carries data, and is selected,
        /// only once a check answered after that, never on the consent it had before it was disabled.
        private boolean unconfirmed;

        /// Whether a measurement formed the pair, which its own ordinary checks then never nominate, under
        /// [Nomination#AGGRESSIVE] either: only a nomination the agent or the application chooses does.
        private boolean measuredOnly;

        /// How long after the remote generation's checks started the pair's ordinary checks may start, from the
        /// start delays of the builder; `0` for at once.
        private long startDelayNanos;

        /// Creates a pair.
        CheckPair(LocalCandidate local, RemoteCandidate remote, long generation, String usernameFragment) {
            this.local = local;
            this.remote = remote;
            this.generation = generation;
            this.usernameFragment = usernameFragment;
            this.remoteAddress = remote.address;
            this.foundation = local.foundation + ":" + remote.candidate.foundation();
        }

        /// Moves the pair to the signalled candidate that replaced its peer-reflexive one at the same address.
        void replaceRemote(RemoteCandidate replacement) {
            this.remote = replacement;
            this.foundation = local.foundation + ":" + replacement.candidate.foundation();
        }

        /// {@return the pair priority in `role`}
        long priority(IceRole role) {
            var localPriority = local.priority;
            var remotePriority = remote.candidate.priority();
            return role == IceRole.CONTROLLING
                    ? IceCandidatePair.priority(localPriority, remotePriority)
                    : IceCandidatePair.priority(remotePriority, localPriority);
        }

        /// {@return the pair foundation, the local and remote foundations joined}
        String foundation() {
            return foundation;
        }

        /// {@return the public view of the pair, its local candidate carrying the username fragment of the pair's
        /// generation as a gathered candidate does}
        IceCandidatePair toPublic() {
            var described = learnedLocal != null ? learnedLocal : local.describe();
            return new IceCandidatePair(described.withUsernameFragment(usernameFragment), remote.candidate);
        }

        @Override
        public void written(int bytes) {
            packetsSent.incrementAndGet();
            bytesSent.addAndGet(bytes);
        }

        @Override
        public void discarded(int bytes) {
            packetsDiscardedOnSend.incrementAndGet();
            bytesDiscardedOnSend.addAndGet(bytes);
        }

        /// {@return a snapshot of the counters}
        IceCandidatePairStatistics statistics(boolean selected) {
            return new IceCandidatePairStatistics(toPublic(), generation, state, nominated, selected,
                    packetsSent.get(), packetsReceived.get(), bytesSent.get(), bytesReceived.get(),
                    packetsDiscardedOnSend.get(), bytesDiscardedOnSend.get(), Optional.ofNullable(currentRtt),
                    totalRtt, requestsSent, requestsReceived, responsesSent, responsesReceived, consentRequestsSent,
                    lastPacketSentNanos == 0 ? OptionalLong.empty() : OptionalLong.of(lastPacketSentNanos),
                    lastPacketReceivedNanos == 0 ? OptionalLong.empty() : OptionalLong.of(lastPacketReceivedNanos),
                    channelBindFailures);
        }
    }

    /// Opens the multicast DNS responder and resolver of an agent; tests replace them.
    interface MdnsFactory {
        /// {@return a started responder}
        ///
        /// @throws IOException if it cannot be opened
        MdnsResponder openResponder() throws IOException;

        /// {@return a started resolver}
        ///
        /// @throws IOException if it cannot be opened
        MdnsResolver openResolver() throws IOException;

        /// {@return the factory of the real multicast responder and a resolver on `stack`, reading their sockets on
        /// the stack's readers of `runtime` and measuring time with its clock}
        static MdnsFactory multicast(NetworkStack stack, ParleyRuntime runtime) {
            return new MdnsFactory() {
                @Override
                public MdnsResponder openResponder() throws IOException {
                    return MdnsResponder.open(stack, runtime);
                }

                @Override
                public MdnsResolver openResolver() throws IOException {
                    return MdnsResolver.open(stack, runtime);
                }
            };
        }
    }

    /// Builds an [IceAgent].
    ///
    /// Every setting has a default: the JDK network stack with virtual threads, the system clock, no servers, the
    /// [IceTransportPolicy#ALL] and [HostCandidatePolicy#EXPOSE] policies, the controlling role, a full agent, no
    /// candidate pool, fresh local parameters, ICE-TCP candidates, and no event listener.
    public static final class Builder {
        /// The network stack, or `null` for the runtime's or the default.
        private NetworkStack stack;

        /// The clock, or `null` for the runtime's or the system clock.
        private MonotonicClock clock;

        /// The runtime, or `null` for none.
        private ParleyRuntime runtime;

        /// The servers.
        private List<IceServer> servers = List.of();

        /// The candidate policy.
        private IceTransportPolicy transportPolicy = IceTransportPolicy.ALL;

        /// The host candidate policy.
        private HostCandidatePolicy hostPolicy = HostCandidatePolicy.EXPOSE;

        /// The initial role.
        private IceRole role = IceRole.CONTROLLING;

        /// Whether the agent is lite.
        private boolean lite;

        /// The candidate pool size.
        private int candidatePoolSize;

        /// The local parameters, or `null` to generate them.
        private IceParameters localParameters;

        /// The event listener.
        private Consumer<? super IceEvent> listener = _ -> {
        };

        /// The receiver of application datagrams, or `null` for none.
        private PacketReceiver receiver;

        /// The classifier that decides which first bytes are tried as STUN.
        private PacketClassifier classifier = PacketClassifier.RFC7983;

        /// The dialect STUN is read and written in.
        private StunDialect stunDialect = StunDialect.RFC8489;

        /// The receiver of the STUN the agent does not handle, or `null` for none.
        private StunPacketReceiver stunReceiver;

        /// The check customizer.
        private IceCheckCustomizer checkCustomizer = IceCheckCustomizer.NONE;

        /// Whether TCP candidates are gathered.
        private boolean tcpCandidates = true;

        /// Whether loopback addresses are used when others exist.
        private boolean loopback;

        /// Whether link-local addresses are used.
        private boolean linkLocal;

        /// Whether virtual interfaces are used.
        private boolean virtualInterfaces = true;

        /// The filter of host addresses.
        private Predicate<? super NetworkInterfaceAddress> addressFilter = _ -> true;

        /// The filter of remote candidate addresses.
        private Predicate<? super InetSocketAddress> remoteAddressFilter = _ -> true;

        /// The scheduler, or `null` for the default; tests only.
        private IceScheduler scheduler;

        /// The timers; tests shorten them.
        private IceTimers timers = IceTimers.DEFAULT;

        /// The mDNS factory, or `null` for the default; tests only.
        private MdnsFactory mdnsFactory;

        /// The interval of network polls, or `null` for none.
        private Duration networkPollInterval;

        /// The most candidate pairs the checklist holds.
        private int maxCandidatePairs = DEFAULT_MAX_CANDIDATE_PAIRS;

        /// The shared UDP sockets host candidates are gathered on.
        private List<IceUdpMux> udpMuxes = List.of();

        /// The shared listening sockets passive TCP host candidates are gathered on.
        private List<IceTcpMux> tcpMuxes = List.of();

        /// The addresses a one-to-one NAT maps host addresses to.
        private Map<InetAddress, InetAddress> announcedAddresses = Map.of();

        /// How a controlling agent nominates.
        private Nomination nomination = Nomination.REGULAR;

        /// How consent is kept.
        private ConsentPolicy consent = ConsentPolicy.rfc7675();

        /// The peer's credentials known at build time, or `null`.
        private IceCredentials remoteCredentials;

        /// The policy a controlling agent chooses the nominated pair with.
        private PairSelectionPolicy selectionPolicy = PairSelectionPolicy.standard();

        /// The start delays, in the order they were given.
        private final List<StartDelay> startDelays = new ArrayList<>();

        /// Creates a builder with the defaults.
        private Builder() {
        }

        /// Sets the network stack every socket comes from, and, without a [runtime][#runtime(ParleyRuntime)], every
        /// thread; it wins over the runtime's stack.
        ///
        /// @param stack the stack
        /// @return this builder
        public Builder networkStack(NetworkStack stack) {
            this.stack = Objects.requireNonNull(stack, "stack cannot be null");
            return this;
        }

        /// Sets the clock of timers and timestamps; it wins over the runtime's clock.
        ///
        /// @param clock the clock
        /// @return this builder
        public Builder clock(MonotonicClock clock) {
            this.clock = Objects.requireNonNull(clock, "clock cannot be null");
            return this;
        }

        /// Sets the runtime the agent takes its clock, its threads and, when no stack is set, its network stack from.
        ///
        /// The agent starts its socket readers from the runtime's [ParleyThreadRole#READER] role over a system stack
        /// and from the stack's own factory over any other (see [ParleyRuntime#readerThreads(NetworkStack)]), its
        /// scheduler (unless the runtime has a [scheduler][ParleyRuntime#scheduler()], on which the agent then runs
        /// its checks, retransmissions, nomination, consent and keep-alives instead) and network poller from
        /// [ParleyThreadRole#TIMER], its event dispatcher from
        /// [ParleyThreadRole#DISPATCHER], the writers of its ICE-TCP links from [ParleyThreadRole#WRITER], and its
        /// gathering, resolution, connection and closing threads from [ParleyThreadRole#SHORT_LIVED]. Without a
        /// runtime every thread comes from the stack's [NetworkStack#threadFactory()]. A [#clock(MonotonicClock)] or
        /// [#networkStack(NetworkStack)] set on this builder wins over the runtime's.
        ///
        /// @param runtime the runtime
        /// @return this builder
        public Builder runtime(ParleyRuntime runtime) {
            this.runtime = Objects.requireNonNull(runtime, "runtime cannot be null");
            return this;
        }

        /// Sets the STUN and TURN servers candidates are gathered from.
        ///
        /// @param servers the servers, copied
        /// @return this builder
        public Builder iceServers(List<IceServer> servers) {
            this.servers = List.copyOf(servers);
            return this;
        }

        /// Sets which local candidates are used.
        ///
        /// @param policy the policy
        /// @return this builder
        public Builder transportPolicy(IceTransportPolicy policy) {
            this.transportPolicy = Objects.requireNonNull(policy, "policy cannot be null");
            return this;
        }

        /// Sets how host candidates are exposed.
        ///
        /// @param policy the policy
        /// @return this builder
        public Builder hostCandidatePolicy(HostCandidatePolicy policy) {
            this.hostPolicy = Objects.requireNonNull(policy, "policy cannot be null");
            return this;
        }

        /// Sets the initial role; ignored by a lite agent, which starts controlled and becomes controlling only through
        /// [IceAgent#setRole(IceRole)] against a lite peer.
        ///
        /// @param role the role
        /// @return this builder
        public Builder role(IceRole role) {
            this.role = Objects.requireNonNull(role, "role cannot be null");
            return this;
        }

        /// Makes the agent a lite agent (RFC 8445 section 2.5): host candidates only, no checks of its own, controlled
        /// unless its peer is lite too. Its local parameters carry the `lite` flag.
        ///
        /// @param lite whether the agent is lite
        /// @return this builder
        public Builder lite(boolean lite) {
            this.lite = lite;
            return this;
        }

        /// Sets the candidate pool size; a positive size starts gathering when the agent is built and holds the
        /// candidates back until [IceAgent#gather()], as the W3C `iceCandidatePoolSize` pre-gathers.
        ///
        /// @param size the pool size, `0` for none
        /// @return this builder
        /// @throws IllegalArgumentException if `size` is negative
        public Builder candidatePoolSize(int size) {
            if (size < 0) {
                throw new IllegalArgumentException("negative candidate pool size");
            }
            this.candidatePoolSize = size;
            return this;
        }

        /// Sets the local parameters instead of generating them; the `lite` flag follows [#lite(boolean)].
        ///
        /// @param parameters the parameters
        /// @return this builder
        public Builder localParameters(IceParameters parameters) {
            this.localParameters = Objects.requireNonNull(parameters, "parameters cannot be null");
            return this;
        }

        /// Sets the listener of events, called serially, in order, on one thread of the stack.
        ///
        /// The listener may block: the events after it wait for it, in an unbounded queue, and nothing else does;
        /// checks, consent and the packet paths run on threads of their own. [IceAgent#close()] waits at most one
        /// second for the call in progress and the events queued before the close; a listener still busy then takes
        /// the rest after the close returned. So a close must not be called while holding something the listener
        /// needs, such as a lock the listener takes, or it waits that whole second.
        ///
        /// @param listener the listener
        /// @return this builder
        public Builder eventListener(Consumer<? super IceEvent> listener) {
            this.listener = Objects.requireNonNull(listener, "listener cannot be null");
            return this;
        }

        /// Sets the receiver of the application datagrams that arrive on the selected pair, in place before the first
        /// one can arrive; [IceAgent#setReceiver(PacketReceiver)] replaces it later.
        ///
        /// @param receiver the receiver, called on the reading thread of the socket the datagram arrived on
        /// @return this builder
        public Builder receiver(PacketReceiver receiver) {
            this.receiver = Objects.requireNonNull(receiver, "receiver cannot be null");
            return this;
        }

        /// Sets the classifier that decides which datagrams the agent tries as STUN: one whose first byte classifies
        /// as [PacketClassifier#STUN] and that parses as a STUN message is the agent's, and every other datagram from
        /// the remote candidate of a pair goes to the receiver. [PacketClassifier#RFC7983] by default, which tries
        /// first bytes `0` to `3`; a path that carries another protocol in that range, unauthenticated, can leave it
        /// out so its datagrams always reach the receiver.
        ///
        /// @param classifier the classifier
        /// @return this builder
        /// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
        public Builder classifier(PacketClassifier classifier) {
            this.classifier = Objects.requireNonNull(classifier, "classifier cannot be null");
            return this;
        }

        /// Sets the dialect the agent reads the STUN on its candidates in and writes its checks in;
        /// [StunDialect#RFC8489] by default.
        ///
        /// A dialect that declares the attribute types a peer adds to its checks makes the agent answer them instead
        /// of refusing them with a 420 (Unknown Attribute) error, and accept the responses that carry them instead of
        /// failing the check; its codecs encode the custom attributes an [IceCheckCustomizer] adds, and decode the
        /// messages the [STUN receiver][#stunReceiver(StunPacketReceiver)] gets. A dialect that gives a type Parley
        /// models a codec of its own changes what the agent reads from that type, so the types ICE uses (`USERNAME`,
        /// `PRIORITY`, `USE-CANDIDATE`, `ICE-CONTROLLING`, `ICE-CONTROLLED`, `XOR-MAPPED-ADDRESS`) keep their
        /// standard meaning only in a dialect that leaves them alone. Checks and keepalives carry the dialect's
        /// cookie. Gathering from STUN and TURN servers always uses [StunDialect#RFC8489], the servers' responses
        /// included, whatever cookie the dialect requires. An [IceUdpMux] or [IceTcpMux] routes STUN by its first
        /// byte and header whatever its cookie, so an agent with such a dialect shares one with the others.
        ///
        /// @param dialect the dialect
        /// @return this builder
        public Builder stunDialect(StunDialect dialect) {
            this.stunDialect = Objects.requireNonNull(dialect, "dialect cannot be null");
            return this;
        }

        /// Sets the receiver of the STUN messages that arrive from the remote address of a candidate pair and that
        /// the agent does not handle itself: requests and indications of methods other than Binding, every
        /// indication, and responses whose transaction id names none of the agent's checks (a late answer to a check
        /// the agent no longer waits for is one). Without a receiver they are dropped, as are STUN messages from
        /// addresses no pair has. A method above `0x0FF` has a first byte outside the range
        /// [PacketClassifier#RFC7983] tries as STUN, so its messages reach the receiver only through a
        /// [classifier][#classifier(PacketClassifier)] that routes that byte to [PacketClassifier#STUN]: the methods
        /// `0x100..0x3FF` have first bytes `4..15`, which RFC 7983 leaves unassigned, while the methods from `0x400`
        /// have the first bytes RFC 7983 gives ZRTP and DTLS, so they cannot share the agent's paths with DTLS. On an
        /// [IceUdpMux], such a message reaches the agent only from an address bound to it.
        ///
        /// The receiver runs on the reading thread of the socket, TCP connection or relay allocation the message
        /// arrived on, without the agent's lock, so it may call the agent, for instance to answer through
        /// [IceAgent#send(ByteBuffer)]; it must not block, since the packets behind the message wait for it. Its calls
        /// and the [packet receiver's][IceAgent#setReceiver(PacketReceiver)] run one at a time, and none starts after
        /// [IceAgent#close()] returns. The message is decoded in the [agent's dialect][#stunDialect(StunDialect)].
        ///
        /// @param receiver the receiver
        /// @return this builder
        public Builder stunReceiver(StunPacketReceiver receiver) {
            this.stunReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
            return this;
        }

        /// Sets what the agent adds to the checks it sends and answers, and which authentic checks it answers;
        /// [IceCheckCustomizer#NONE] by default.
        ///
        /// @param customizer the customizer, called with the agent's lock held
        /// @return this builder
        public Builder checkCustomizer(IceCheckCustomizer customizer) {
            this.checkCustomizer = Objects.requireNonNull(customizer, "customizer cannot be null");
            return this;
        }

        /// Sets whether ICE-TCP host candidates (passive, and active for a full agent) are gathered and remote TCP
        /// candidates paired.
        ///
        /// @param enabled whether ICE-TCP is used
        /// @return this builder
        public Builder tcpCandidates(boolean enabled) {
            this.tcpCandidates = enabled;
            return this;
        }

        /// Sets whether loopback addresses are gathered when other addresses exist; they are always gathered when
        /// nothing else is.
        ///
        /// @param enabled whether loopback addresses are gathered
        /// @return this builder
        public Builder loopbackCandidates(boolean enabled) {
            this.loopback = enabled;
            return this;
        }

        /// Sets whether link-local addresses (`169.254.0.0/16`, `fe80::/10`) are gathered.
        ///
        /// @param enabled whether link-local addresses are gathered
        /// @return this builder
        public Builder linkLocalCandidates(boolean enabled) {
            this.linkLocal = enabled;
            return this;
        }

        /// Sets whether the addresses of virtual and tunnel interfaces (VPNs) are gathered; when they are, they rank
        /// below physical interfaces.
        ///
        /// @param enabled whether virtual interfaces are gathered
        /// @return this builder
        public Builder virtualInterfaceCandidates(boolean enabled) {
            this.virtualInterfaces = enabled;
            return this;
        }

        /// Sets a filter every host address must pass, such as one that keeps a single interface.
        ///
        /// @param filter the filter
        /// @return this builder
        public Builder addressFilter(Predicate<? super NetworkInterfaceAddress> filter) {
            this.addressFilter = Objects.requireNonNull(filter, "filter cannot be null");
            return this;
        }

        /// Sets a filter the address of every remote candidate must pass before the agent pairs and checks it:
        /// signaled, trickled and peer-reflexive candidates alike; every address passes by default.
        ///
        /// ICE checks whatever addresses the peer signals, so an agent that accepts descriptions from anyone, such as
        /// a server's, sends checks and opens TCP connections wherever its peers ask, the private networks it can
        /// reach included. [RemoteAddresses#publicOnly()] keeps it to public addresses.
        ///
        /// @param filter the filter, given the candidate's address and port
        /// @return this builder
        public Builder remoteAddressFilter(Predicate<? super InetSocketAddress> filter) {
            this.remoteAddressFilter = Objects.requireNonNull(filter, "filter cannot be null");
            return this;
        }

        /// Sets the scheduler; tests only.
        Builder scheduler(IceScheduler scheduler) {
            this.scheduler = scheduler;
            return this;
        }

        /// Sets the timers; tests only.
        Builder timers(IceTimers timers) {
            this.timers = timers;
            return this;
        }

        /// Follows changes of the host's network interfaces, by listing them every `pollInterval` once gathering
        /// started; off by default.
        ///
        /// When the addresses change, gathering turns [IceGatheringState#GATHERING] again: candidates of an address
        /// that is gone are removed with their pairs (a selected pair among them stops at once, as if consent had
        /// expired, and the agent falls back to another valid pair), and an address that appeared gets host and
        /// server-reflexive candidates, reported with [IceEvent.CandidateGathered] for the application to trickle,
        /// and checked against the peer's candidates in the current generation. A handover thus recovers without an
        /// ICE restart when the peer accepts trickled candidates; [IceAgent#restart(IceParameters)] lists the
        /// interfaces again too.
        ///
        /// @param pollInterval the interval between two listings, positive
        /// @return this builder
        /// @throws IllegalArgumentException if `pollInterval` is zero or negative
        public Builder networkPollInterval(Duration pollInterval) {
            Objects.requireNonNull(pollInterval, "pollInterval cannot be null");
            if (pollInterval.isNegative() || pollInterval.isZero()) {
                throw new IllegalArgumentException("pollInterval must be positive: " + pollInterval);
            }
            this.networkPollInterval = pollInterval;
            return this;
        }

        /// Sets the most candidate pairs the checklist holds, [IceAgent#DEFAULT_MAX_CANDIDATE_PAIRS] by default.
        ///
        /// A full checklist makes room by dropping failed pairs first, then pairs whose candidates and candidate types
        /// other pairs cover, so a pair that brings a new candidate or a new combination of types (a relay pair
        /// gathered after many host pairs) is still checked; past that, a pair takes the place of a covered one of
        /// lower priority, as RFC 8445 section 6.1.2.5 drops the lowest-priority pairs, and the others wait until
        /// failed pairs make room, so no pair is lost for good. A valid, nominated or selected pair is never dropped,
        /// and a pair a check from the peer reveals joins the checklist even past the limit.
        ///
        /// @param limit the limit, positive
        /// @return this builder
        /// @throws IllegalArgumentException if `limit` is not positive
        public Builder maxCandidatePairs(int limit) {
            if (limit < 1) {
                throw new IllegalArgumentException("maxCandidatePairs must be positive: " + limit);
            }
            this.maxCandidatePairs = limit;
            return this;
        }

        /// Gathers the UDP host candidates on shared sockets instead of sockets of their own, as a server that
        /// answers every peer on one port does; none by default.
        ///
        /// A mux covers its own address, every IPv4 address when it is bound to `0.0.0.0`, and every address when it
        /// is bound to `::`. The agent gathers one UDP candidate on each mux for each address family it covers, on the
        /// best ranked host address of that family that no earlier mux covers; an address no mux covers gets none, so
        /// every UDP host candidate uses a mux's port. The server-reflexive candidates of these hosts come through the
        /// mux too. Relayed candidates keep sockets of their own.
        ///
        /// A mux serves one agent for each remote transport address, so a peer must not reach it from one socket
        /// for two connections; the agent that comes second for an address fails its pairs with it (see the `Failure`
        /// section of the class documentation).
        ///
        /// @param muxes the muxes, which the application opens before the agent and closes after it
        /// @return this builder
        /// @see IceUdpMux
        public Builder udpMuxes(List<IceUdpMux> muxes) {
            this.udpMuxes = List.copyOf(muxes);
            return this;
        }

        /// Gathers the passive TCP host candidates on shared listening sockets instead of listeners of their own;
        /// none by default.
        ///
        /// A mux covers its own address, every IPv4 address when it listens on `0.0.0.0`, and every address when it
        /// listens on `::`. The agent gathers one passive candidate on each mux for each address family it covers, on
        /// the best ranked host address of that family that no earlier mux covers; an address no mux covers gets
        /// none. Active TCP candidates are unaffected.
        ///
        /// @param muxes the muxes, which the application opens before the agent and closes after it
        /// @return this builder
        /// @see IceTcpMux
        /// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
        public Builder tcpMuxes(List<IceTcpMux> muxes) {
            this.tcpMuxes = List.copyOf(muxes);
            return this;
        }

        /// Announces the public addresses a one-to-one NAT maps host addresses to, as a server on a cloud machine
        /// whose interface holds a private address does; none by default.
        ///
        /// Each UDP and passive TCP host candidate whose address is a key, or whose family's wildcard
        /// (`0.0.0.0` or `::`) is a key when its own address is not, gets a server-reflexive candidate at the mapped
        /// address and the host's port, signaled with no STUN server asked. The NAT must forward that port to the
        /// host unchanged.
        ///
        /// @param addresses the public address of each host address or wildcard, of the same family as its key
        /// @return this builder
        /// @throws IllegalArgumentException if a key and its address are of different families
        /// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
        public Builder announcedAddresses(Map<InetAddress, InetAddress> addresses) {
            var copy = Map.copyOf(addresses);
            copy.forEach((local, announced) -> {
                if ((local instanceof Inet4Address) != (announced instanceof Inet4Address)) {
                    throw new IllegalArgumentException(local + " and " + announced + " are of different families");
                }
            });
            this.announcedAddresses = copy;
            return this;
        }

        /// Sets the mDNS factory; tests only.
        Builder mdnsFactory(MdnsFactory factory) {
            this.mdnsFactory = factory;
            return this;
        }

        /// Sets how the agent nominates a pair while it is controlling; [Nomination#REGULAR] by default.
        ///
        /// @param nomination the nomination
        /// @return this builder
        public Builder nomination(Nomination nomination) {
            this.nomination = Objects.requireNonNull(nomination, "nomination cannot be null");
            return this;
        }

        /// Sets how the agent keeps consent to send on its selected pair; [ConsentPolicy#rfc7675()] by default.
        ///
        /// @param consent the policy
        /// @return this builder
        public Builder consent(ConsentPolicy consent) {
            this.consent = Objects.requireNonNull(consent, "consent cannot be null");
            return this;
        }

        /// Sets the credentials of a full peer known before the agent is built, as for a peer whose credentials do
        /// not come from SDP; [IceAgent#setRemoteCredentials(IceCredentials,boolean)] sets them later, or for a lite
        /// peer. None by default.
        ///
        /// @param credentials the peer's username fragment and integrity key
        /// @return this builder
        public Builder remoteCredentials(IceCredentials credentials) {
            this.remoteCredentials = Objects.requireNonNull(credentials, "credentials cannot be null");
            return this;
        }

        /// Sets the policy a controlling agent asks which valid pair to nominate and move to;
        /// [PairSelectionPolicy#standard()] by default, which nominates and selects by pair priority.
        ///
        /// @param policy the policy, called at check rate with the agent's lock held
        /// @return this builder
        /// @see PairSelectionPolicy
        public Builder pairSelectionPolicy(PairSelectionPolicy policy) {
            this.selectionPolicy = Objects.requireNonNull(policy, "policy cannot be null");
            return this;
        }

        /// Holds back the first checks of the pairs `pairs` accepts until `delay` after the agent started checking the
        /// remote generation, so the paths an application prefers get a head start: UDP pairs before TCP ones, a pool's
        /// nearest server before the others, direct paths before relayed ones (happy eyeballs).
        ///
        /// The delay counts from the moment the generation's checks may start, when the peer's credentials, or the
        /// first remote candidate with credentials of its own, arrive; a pair formed later than its delay, from a
        /// candidate trickled late, is checked at once. A pair several delays apply to waits for the longest. The
        /// delay holds back only the ordinary checks the agent schedules on its own: a check of the peer on a delayed
        /// pair is answered, and the triggered check it causes is sent, at once, since the peer has shown the path
        /// works. A delayed pair keeps the agent from failing until its checks have run. Each call adds a delay; the
        /// predicates run once per pair, when the pair is formed, never per check.
        ///
        /// {@snippet lang = java :
        /// var agent = IceAgent.builder()
        ///         .pairStartDelay(pair -> pair.local().protocol() == IceProtocol.TCP, Duration.ofSeconds(3))
        ///         .pairStartDelay(pair -> pair.local().type() == IceCandidateType.RELAY, Duration.ofSeconds(1))
        ///         .build();
        /// }
        ///
        /// @param pairs the pairs the delay applies to, as [IceAgent#statistics()] names them; one that throws is
        ///              logged and taken as not applying
        /// @param delay how long after the start of the generation's checks the pairs' first checks may start, zero
        ///              or positive
        /// @return this builder
        /// @throws IllegalArgumentException if `delay` is negative
        /// @see IceAgent#setPairFilter(Predicate)
        public Builder pairStartDelay(Predicate<? super IceCandidatePair> pairs, Duration delay) {
            Objects.requireNonNull(pairs, "pairs cannot be null");
            Objects.requireNonNull(delay, "delay cannot be null");
            if (delay.isNegative()) {
                throw new IllegalArgumentException("delay cannot be negative: " + delay);
            }
            startDelays.add(new StartDelay(pairs, Timeouts.nanos(delay)));
            return this;
        }

        /// {@return a new agent with these settings}
        ///
        /// The agent starts its timer and event dispatcher at once; with a candidate pool it also starts gathering.
        public IceAgent build() {
            var agent = new IceAgent(this);
            if (remoteCredentials != null) {
                agent.setRemoteCredentials(remoteCredentials, false);
            }
            return agent;
        }
    }
}
