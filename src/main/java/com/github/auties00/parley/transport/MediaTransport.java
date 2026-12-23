package com.github.auties00.parley.transport;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsException;
import com.github.auties00.parley.dtls.DtlsFingerprint;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.dtls.DtlsSrtpKeys;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.ice.HostCandidatePolicy;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceEvent;
import com.github.auties00.parley.ice.IceException;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.ice.IceTcpMux;
import com.github.auties00.parley.ice.IceTransport;
import com.github.auties00.parley.ice.CustomIceTransport;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.ice.IceUdpMux;
import com.github.auties00.parley.ice.RemoteAddresses;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.parley.timeout.Timeouts;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.Semaphore;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Predicate;

/// Carries the RTP media of one session over one datagram path, without the W3C object model: ICE (controlling or
/// controlled) or a fixed UDP address, DTLS-SRTP or SDES keying or no protection at all, RTP and RTCP multiplexed on
/// one port, and failure reporting.
///
/// A transport is built in one of three modes, then established once:
///
/// | Mode | Built with | Established with |
/// |---|---|---|
/// | ICE | [Builder#build()] | [#establishDtlsSrtp(IceParameters,List,DtlsRole,List,Duration)] (`UDP/TLS/RTP/SAVPF`), [#establishSdes(IceParameters,List,SdesCrypto,SdesCrypto,Duration)], [#establishPlain(IceParameters,List,Duration)] |
/// | UDP | [Builder#buildUdp(InetSocketAddress)] | [#establishDtlsSrtp(InetSocketAddress,DtlsRole,List,Duration)], [#establishSdes(InetSocketAddress,SdesCrypto,SdesCrypto)] (`RTP/SAVP`), [#establishPlain(InetSocketAddress)] (`RTP/AVP`) |
/// | Over a given path | [Builder#buildOver(DatagramTransport)] | [#establishDtlsSrtp(DtlsRole,List,Duration)], [#establishSdes(SdesCrypto,SdesCrypto,Duration)], [#establishKeyed(SrtpKeying,Duration)], [#establishPlain(Duration)] |
///
/// The third mode runs over any [DatagramTransport] the application opened: a [UdpPath] to a relay, a route of a
/// [com.github.auties00.parley.net.DatagramDemux], a
/// [SwitchableDatagramTransport][com.github.auties00.parley.net.SwitchableDatagramTransport] that
/// [PathMigration][com.github.auties00.parley.net.PathMigration] moves to another network path without the layers
/// above noticing, or an [IceTransport] it set up itself: an [IceAgent] it configured, such as one checking the
/// servers of a pool each with its own credentials, or a [CustomIceTransport] whose connectivity is established
/// elsewhere. Over an ICE transport the establishment first waits for it to connect and the transport fails when it
/// fails; any other path is ready at once.
///
/// The plain establishments carry RTP and RTCP unprotected, for peers that offer no SRTP, such as many SIP trunks;
/// nothing authenticates their packets, so every well-formed packet counts as media and none moves the remote
/// address.
///
/// {@snippet lang = java :
/// var transport = MediaTransport.builder()
///         .iceRole(IceRole.CONTROLLING)
///         .rtpReceiver((packet, arrival) -> handleRtp(packet))
///         .eventListener(event -> log(event))
///         .build();
/// var agent = transport.iceAgent().orElseThrow();
/// // a peer that does not trickle candidates (SIP, a WHIP server) needs them all before the offer or answer
/// agent.awaitGatheringComplete(Duration.ofSeconds(5));
/// // signal agent.localParameters(), agent.localCandidates() and transport.fingerprints()
/// var profile = transport.establishDtlsSrtp(remoteIce, remoteCandidates, DtlsRole.CLIENT, remoteFingerprints,
///         Duration.ofSeconds(10));
/// transport.sendRtp(rtpBuffer);
/// }
///
/// # Failure
///
/// After it is established the transport fails, closes itself and reports one [MediaTransportEvent.Failed] when ICE
/// moves to `failed` (consent expired), when no media packet arrives for [Builder#mediaTimeout(Duration)] (an
/// authenticated one, or on a plain transport any well-formed one), or when the DTLS association is closed by the peer
/// or fails. In UDP mode it also fails that way, established or not, when its socket can no longer be read; an
/// establishing method waiting on it then fails as it does after [#close()].
/// Packets that fail SRTP authentication are counted and dropped and never fail the transport on their own, and in
/// UDP mode they never move the remote address either: only an authenticated packet from a new source does.
/// [#close()] stops it without a report.
///
/// An establishing method checks its arguments before it claims the transport, so a call it rejects with
/// [IllegalArgumentException] or [NullPointerException] leaves the transport as it was. Once an establishment has
/// started, the ICE agent has been told the peer's candidates are complete and the keying layers exist, so a
/// failure from then on (ICE or the handshake failing or timing out, an interrupt) closes the transport, as
/// [#close()] does and without a report; a new transport is needed to try again.
///
/// # Threading
///
/// Events are delivered serially, in order, on one thread from the builder's thread factory, so the listener may
/// block: a blocked listener delays the events after it, which wait in an unbounded queue, and nothing else. Another
/// thread from the same factory watches the media timeout, which therefore fails the transport on time whatever the
/// listener does. Every other thread of the transport and its layers comes from the same factory, through the
/// network stack the builder makes from it. A transport built with a [ParleyRuntime] and no thread factory takes
/// each thread from the runtime's role for it instead (see [Builder#runtime(ParleyRuntime)]). Receivers are called on the path's reader thread. The establishing
/// methods block the calling thread; every other method may be called from any thread.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
/// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
/// @spec https://www.rfc-editor.org/rfc/rfc5761.html RFC 5761: Multiplexing RTP Data and Control Packets on a Single Port
/// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
/// @spec https://www.rfc-editor.org/rfc/rfc7675.html RFC 7675: Session Traversal Utilities for NAT (STUN) Usage for Consent Freshness
/// @spec https://www.rfc-editor.org/rfc/rfc4961.html RFC 4961: Symmetric RTP / RTP Control Protocol (RTCP)
/// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
public final class MediaTransport implements AutoCloseable {
    private static final System.Logger LOGGER = ContextLogger.of(MediaTransport.class);

    /// The diagnostic context of the transport, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("media");

    /// The default media timeout: how long an established transport may go without a media packet.
    public static final Duration DEFAULT_MEDIA_TIMEOUT = Duration.ofSeconds(30);

    /// The longest the media timeout watcher waits before checking again, so a clock that is not the system
    /// clock is still read regularly.
    private static final long MAX_WATCH_NANOS = TimeUnit.SECONDS.toNanos(1);

    /// The marker that stops the event thread.
    private static final Object STOP = new Object();

    /// The longest an establishment over a custom ICE transport waits before reading its state again.
    private static final long MAX_ICE_POLL_NANOS = TimeUnit.MILLISECONDS.toNanos(50);

    /// A receiver that drops everything.
    private static final PacketReceiver DISCARD = (packet, arrivalNanos) -> {
    };

    /// The settings, copied from the builder at build time so a builder changed or reused afterwards leaves this
    /// transport as it was built.
    private final Settings settings;

    /// The certificate.
    private final DtlsCertificate certificate;

    /// The ICE agent the builder made in ICE mode, which the establishments hand the peer's parameters and
    /// candidates to, or `null` in the other modes.
    private final IceAgent iceAgent;

    /// The ICE transport the media runs over: the agent in ICE mode, the given path when it is an ICE transport, or
    /// `null`.
    private final IceTransport ice;

    /// Guards nothing but [#iceChanged], which wakes an establishment waiting for a given ICE transport to connect.
    private final ReentrantLock iceLock = new ReentrantLock();

    /// Signalled when a given ICE transport reports a state change.
    private final Condition iceChanged = iceLock.newCondition();

    /// The UDP path in UDP mode, or `null`.
    private final UdpPath udpPath;

    /// The path given to [Builder#buildOver(DatagramTransport)], or `null` in the other modes.
    private final DatagramTransport givenPath;

    /// The path whose source an authenticated packet confirms: the UDP path, or a given path that is a [UdpPath];
    /// `null` otherwise.
    private final UdpPath latchingPath;

    /// The events waiting for the event thread.
    private final LinkedBlockingQueue<Object> events = new LinkedBlockingQueue<>();

    /// Wakes the media timeout watcher when the transport is established or stops; its permits carry no count.
    private final Semaphore watcherWakeups = new Semaphore(0);

    /// Whether an establishing method was called.
    private final AtomicBoolean establishing = new AtomicBoolean();

    /// Whether the transport is closed or failed.
    private final AtomicBoolean closed = new AtomicBoolean();

    /// The DTLS transport, `null` unless DTLS-SRTP keys the transport.
    private volatile DtlsTransport dtls;

    /// The RTP transport, SRTP or plain, `null` before establishment.
    private volatile RtpTransport rtp;

    /// Orders the publication of [#dtls] and [#rtp] and the established mark against [#close()], so a layer created
    /// while the transport closes is closed too.
    private final Object layerLock = new Object();

    /// Whether establishment completed.
    private volatile boolean established;

    /// The receiver of RTP.
    private final PacketReceiver rtpReceiver;

    /// The receiver of RTCP.
    private final PacketReceiver rtcpReceiver;

    /// The clock time of the last media packet, authenticated or on a plain transport well-formed, or
    /// `Long.MIN_VALUE` before any.
    private volatile long lastMediaNanos = Long.MIN_VALUE;

    /// The clock time establishment completed, the start of the first media timeout.
    private volatile long establishedNanos;

    /// Creates a transport; the path is already open.
    ///
    /// @param iceAgent  the agent the builder made in ICE mode, or `null`
    /// @param udpPath   the socket the builder bound in UDP mode, or `null`
    /// @param givenPath the path given to [Builder#buildOver(DatagramTransport)], or `null`
    private MediaTransport(Settings settings, DtlsCertificate certificate, IceAgent iceAgent, UdpPath udpPath,
                           DatagramTransport givenPath) {
        this.settings = settings;
        this.certificate = certificate;
        this.iceAgent = iceAgent;
        this.ice = iceAgent != null ? iceAgent : givenPath instanceof IceTransport given ? given : null;
        this.udpPath = udpPath;
        this.givenPath = givenPath;
        this.latchingPath = udpPath != null ? udpPath : givenPath instanceof UdpPath given ? given : null;
        this.rtpReceiver = settings.rtpReceiver();
        this.rtcpReceiver = settings.rtcpReceiver();
        var eventThread = settings.runtime().threads(ParleyThreadRole.DISPATCHER).newThread(logContext.bind(this::eventLoop));
        if (eventThread == null) {
            throw new IllegalStateException("the thread factory refused the media transport event thread");
        }
        var watcherThread = settings.runtime().threads(ParleyThreadRole.TIMER).newThread(logContext.bind(this::watchLoop));
        if (watcherThread == null) {
            throw new IllegalStateException("the thread factory refused the media transport timeout thread");
        }
        eventThread.start();
        watcherThread.start();
    }

    /// The settings a transport keeps from its builder, frozen at build time.
    ///
    /// @param runtime           the factories of the threads the transport and its layers start, by role
    /// @param clock             the clock of timers and arrival times
    /// @param dtlsVersions      the DTLS versions to negotiate
    /// @param srtpProfiles      the SRTP profiles a DTLS-SRTP handshake negotiates, in preference order
    /// @param srtpOptions       the SRTP options
    /// @param initialRetransmit the first DTLS retransmission timeout
    /// @param cookieExchange    whether a DTLS server demands a cookie
    /// @param mediaTimeout      how long an established transport may go without media
    /// @param eventListener     the listener of events
    /// @param rtpReceiver       the receiver of RTP
    /// @param rtcpReceiver      the receiver of RTCP
    private record Settings(ParleyRuntime runtime, MonotonicClock clock, Set<DtlsVersion> dtlsVersions,
                            List<SrtpProfile> srtpProfiles, SrtpOptions srtpOptions, Duration initialRetransmit,
                            boolean cookieExchange, Duration mediaTimeout,
                            Consumer<? super MediaTransportEvent> eventListener, PacketReceiver rtpReceiver,
                            PacketReceiver rtcpReceiver) {
    }

    /// {@return a builder with the defaults: the system network stack, virtual threads, the controlling ICE role, a
    /// fresh ECDSA certificate, both DTLS versions, every SRTP profile, no cryptex, a 30-second media timeout, and
    /// receivers and a listener that drop everything}
    public static Builder builder() {
        return new Builder();
    }

    /// {@return the ICE agent of an ICE-mode transport, for its local parameters and candidates and for trickling
    /// remote candidates, or the agent a transport was built over; empty otherwise}
    public Optional<IceAgent> iceAgent() {
        return ice instanceof IceAgent agent ? Optional.of(agent) : Optional.empty();
    }

    /// {@return the ICE transport the media runs over: the agent of an ICE-mode transport, or the transport given to
    /// [Builder#buildOver(DatagramTransport)] when it is one; empty otherwise}
    public Optional<IceTransport> iceTransport() {
        return Optional.ofNullable(ice);
    }

    /// {@return the local address of a UDP-mode transport, for the `c=` and `m=` lines; empty in ICE mode}
    public Optional<InetSocketAddress> localAddress() {
        return udpPath == null ? Optional.empty() : Optional.of(udpPath.localAddress());
    }

    /// {@return the remote media address of a UDP-mode transport, which follows the peer under symmetric RTP; empty
    /// before establishment and in ICE mode, where the agent's selected pair names it}
    public Optional<InetSocketAddress> remoteAddress() {
        return udpPath == null ? Optional.empty() : udpPath.remoteAddress();
    }

    /// {@return the DTLS certificate this side presents}
    public DtlsCertificate certificate() {
        return certificate;
    }

    /// {@return the fingerprints of [#certificate()], one `a=fingerprint` line each}
    public List<DtlsFingerprint> fingerprints() {
        return certificate.fingerprints();
    }

    /// {@return the DTLS transport, present once a DTLS-SRTP establishment started}
    public Optional<DtlsTransport> dtls() {
        return Optional.ofNullable(dtls);
    }

    /// {@return the RTP transport, present once an establishment started: a [PlainRtpTransport] after
    /// [#establishPlain(InetSocketAddress)] or [#establishPlain(IceParameters,List,Duration)], an [SrtpTransport]
    /// otherwise}
    ///
    /// Its receivers start as the builder's; [RtpTransport#setRtpReceiver(PacketReceiver)] and
    /// [RtpTransport#setRtcpReceiver(PacketReceiver)] replace them, as an `RtpSession` built over it does, and every
    /// authenticated packet still defers the media timeout and confirms a latching UDP path's source.
    public Optional<RtpTransport> rtp() {
        return Optional.ofNullable(rtp);
    }

    /// Establishes the media path with ICE and a DTLS-SRTP handshake; ICE mode only.
    ///
    /// Hands the peer's parameters and candidates to the agent and signals the end of its candidates, waits until ICE
    /// connects, then runs the DTLS handshake in `role` over the selected pair and keys SRTP. The DTLS transport is
    /// created before ICE connects, so a peer that starts its handshake first is not lost.
    ///
    /// @param remoteParameters   the peer's `a=ice-ufrag`, `a=ice-pwd` and `a=ice-lite`
    /// @param remoteCandidates   the peer's candidates, all of them
    /// @param role               the DTLS role, from `a=setup`
    /// @param remoteFingerprints the peer's `a=fingerprint` values
    /// @param timeout            the longest time ICE and the handshake may take together
    /// @return the negotiated SRTP profile
    /// @throws IceException          if ICE fails or does not connect in time; the transport is then closed
    /// @throws DtlsException         if the handshake fails or does not complete in time; the transport is then closed
    /// @throws InterruptedException  if the calling thread is interrupted; the transport is then closed
    /// @throws IllegalStateException if the transport is in UDP mode, closed, or already established or establishing
    /// @throws IllegalArgumentException if `remoteFingerprints` is empty, checked before anything else happens
    public SrtpProfile establishDtlsSrtp(IceParameters remoteParameters, List<IceCandidate> remoteCandidates,
                                        DtlsRole role, List<DtlsFingerprint> remoteFingerprints, Duration timeout)
            throws IceException, DtlsException, InterruptedException {
        Objects.requireNonNull(remoteParameters, "remoteParameters cannot be null");
        var candidates = List.copyOf(Objects.requireNonNull(remoteCandidates, "remoteCandidates cannot be null"));
        Objects.requireNonNull(role, "role cannot be null");
        var fingerprints = requireFingerprints(remoteFingerprints);
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var deadline = Timeouts.deadline(System.nanoTime(), timeout);
        startEstablishing(Mode.ICE);
        try {
            var dtlsTransport = createDtls(iceAgent);
            iceAgent.setRemoteParameters(remoteParameters);
            for (var candidate : candidates) {
                iceAgent.addRemoteCandidate(candidate);
            }
            iceAgent.endOfRemoteCandidates();
            awaitIce(remaining(deadline), timeout);
            var profile = profileOf(dtlsTransport.handshake(role, fingerprints, remaining(deadline)));
            markEstablished(new MediaTransportProtection.DtlsSrtp(profile));
            return profile;
        } catch (Throwable failure) {
            close();
            throw failure;
        }
    }

    /// Establishes the media path with a DTLS-SRTP handshake to a fixed address, without ICE; UDP mode only.
    ///
    /// Only datagrams from `remote` are accepted.
    ///
    /// @param remote             the peer's media address
    /// @param role               the DTLS role
    /// @param remoteFingerprints the peer's `a=fingerprint` values
    /// @param timeout            the longest time the handshake may take
    /// @return the negotiated SRTP profile
    /// @throws DtlsException         if the handshake fails or does not complete in time; the transport is then closed
    /// @throws InterruptedException  if the calling thread is interrupted; the transport is then closed
    /// @throws IllegalStateException if the transport is in ICE mode, closed, or already established or establishing
    /// @throws IllegalArgumentException if `remote` is unresolved or `remoteFingerprints` is empty, checked before
    ///                                  anything else happens
    public SrtpProfile establishDtlsSrtp(InetSocketAddress remote, DtlsRole role,
                                        List<DtlsFingerprint> remoteFingerprints, Duration timeout)
            throws DtlsException, InterruptedException {
        requireResolved(remote);
        Objects.requireNonNull(role, "role cannot be null");
        var fingerprints = requireFingerprints(remoteFingerprints);
        Objects.requireNonNull(timeout, "timeout cannot be null");
        startEstablishing(Mode.UDP);
        try {
            udpPath.connect(remote, false, true);
            var dtlsTransport = createDtls(udpPath);
            var profile = profileOf(dtlsTransport.handshake(role, fingerprints, timeout));
            markEstablished(new MediaTransportProtection.DtlsSrtp(profile));
            return profile;
        } catch (Throwable failure) {
            close();
            throw failure;
        }
    }

    /// Establishes the media path with SDES keys to a fixed address, without ICE or DTLS; UDP mode only; returns at
    /// once.
    ///
    /// Packets go to `remote`; when an authenticated packet arrives from another address, the transport sends to that
    /// address instead (symmetric RTP), which lets media cross a NAT. A packet that does not authenticate never moves
    /// it. Under `UNAUTHENTICATED_SRTP` no RTP packet authenticates, so only SRTCP moves the address and defers the
    /// media timeout: the peer must then send RTCP at least once every [Builder#mediaTimeout(Duration)].
    ///
    /// @param remote       the peer's media address, from its `c=` and `m=` lines
    /// @param local        this side's `a=crypto` line, whose key protects the media this side sends
    /// @param remoteCrypto the peer's `a=crypto` line, whose key protects the media the peer sends
    /// @throws IllegalArgumentException if `remote` is unresolved, or if the lines cannot key an SRTP transport
    ///                                  together, as
    ///                                  [SrtpTransport#sdes(DatagramTransport,SdesCrypto,SdesCrypto,SrtpOptions)]
    ///                                  defines it
    /// @throws IllegalStateException    if the transport is in ICE mode, closed, or already established
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    public void establishSdes(InetSocketAddress remote, SdesCrypto local, SdesCrypto remoteCrypto) {
        requireResolved(remote);
        Objects.requireNonNull(local, "local cannot be null");
        Objects.requireNonNull(remoteCrypto, "remoteCrypto cannot be null");
        SrtpTransport.checkSdes(local, remoteCrypto, settings.srtpOptions());
        startEstablishing(Mode.UDP);
        udpPath.connect(remote, true, false);
        installSrtp(SrtpTransport.sdes(udpPath, local, remoteCrypto, settings.srtpOptions()));
        markEstablished(MediaTransportProtection.Sdes.of(local));
    }

    /// Establishes an unprotected media path to a fixed address, without ICE or keys (`RTP/AVP`); UDP mode only;
    /// returns at once.
    ///
    /// RTP and RTCP cross the path as they are, through a [PlainRtpTransport]: nothing encrypts or authenticates
    /// them, so use this only for a peer that offers no SRTP, such as a SIP trunk carrying G.711, over a network the
    /// two sides trust. Only datagrams from `remote` are accepted, and the address never follows another source:
    /// with nothing to authenticate a packet, following one would let anyone who reaches the port take the media.
    /// A peer behind a NAT must therefore signal its public media address. Every well-formed RTP or RTCP packet from
    /// `remote` defers the media timeout.
    ///
    /// @param remote the peer's media address, from its `c=` and `m=` lines
    /// @throws IllegalArgumentException if `remote` is unresolved
    /// @throws IllegalStateException    if the transport is in ICE mode, closed, or already established
    /// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
    public void establishPlain(InetSocketAddress remote) {
        requireResolved(remote);
        startEstablishing(Mode.UDP);
        udpPath.connect(remote, false, true);
        installPlain(PlainRtpTransport.over(udpPath));
        markEstablished(new MediaTransportProtection.Plain());
    }

    /// Establishes an unprotected media path with ICE, without keys (`RTP/AVP` with ICE); ICE mode only.
    ///
    /// RTP and RTCP cross the selected pair as they are, through a [PlainRtpTransport]: nothing encrypts or
    /// authenticates them, so use this only for a peer that offers no SRTP. ICE still checks the path and keeps
    /// consent fresh, and every well-formed RTP or RTCP packet defers the media timeout.
    ///
    /// @param remoteParameters the peer's ICE parameters
    /// @param remoteCandidates the peer's candidates, all of them
    /// @param timeout          the longest time ICE may take
    /// @throws IceException          if ICE fails or does not connect in time; the transport is then closed
    /// @throws InterruptedException  if the calling thread is interrupted; the transport is then closed
    /// @throws IllegalStateException if the transport is in UDP mode, closed, or already established or establishing
    /// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
    public void establishPlain(IceParameters remoteParameters, List<IceCandidate> remoteCandidates, Duration timeout)
            throws IceException, InterruptedException {
        Objects.requireNonNull(remoteParameters, "remoteParameters cannot be null");
        var candidates = List.copyOf(Objects.requireNonNull(remoteCandidates, "remoteCandidates cannot be null"));
        Objects.requireNonNull(timeout, "timeout cannot be null");
        startEstablishing(Mode.ICE);
        try {
            installPlain(PlainRtpTransport.over(iceAgent));
            iceAgent.setRemoteParameters(remoteParameters);
            for (var candidate : candidates) {
                iceAgent.addRemoteCandidate(candidate);
            }
            iceAgent.endOfRemoteCandidates();
            awaitIce(timeout, timeout);
            markEstablished(new MediaTransportProtection.Plain());
        } catch (Throwable failure) {
            close();
            throw failure;
        }
    }

    /// Establishes the media path with ICE and SDES keys, without DTLS; ICE mode only.
    ///
    /// Under `UNAUTHENTICATED_SRTP` no RTP packet authenticates, so only SRTCP defers the media timeout.
    ///
    /// @param remoteParameters the peer's ICE parameters
    /// @param remoteCandidates the peer's candidates, all of them
    /// @param local            this side's `a=crypto` line, whose key protects the media this side sends
    /// @param remoteCrypto     the peer's `a=crypto` line, whose key protects the media the peer sends
    /// @param timeout          the longest time ICE may take
    /// @throws IceException             if ICE fails or does not connect in time; the transport is then closed
    /// @throws InterruptedException     if the calling thread is interrupted; the transport is then closed
    /// @throws IllegalArgumentException if the lines cannot key an SRTP transport together, as
    ///                                  [SrtpTransport#sdes(DatagramTransport,SdesCrypto,SdesCrypto,SrtpOptions)]
    ///                                  defines it
    /// @throws IllegalStateException    if the transport is in UDP mode, closed, or already established or
    ///                                  establishing
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    public void establishSdes(IceParameters remoteParameters, List<IceCandidate> remoteCandidates,
                              SdesCrypto local, SdesCrypto remoteCrypto, Duration timeout)
            throws IceException, InterruptedException {
        Objects.requireNonNull(remoteParameters, "remoteParameters cannot be null");
        var candidates = List.copyOf(Objects.requireNonNull(remoteCandidates, "remoteCandidates cannot be null"));
        Objects.requireNonNull(local, "local cannot be null");
        Objects.requireNonNull(remoteCrypto, "remoteCrypto cannot be null");
        SrtpTransport.checkSdes(local, remoteCrypto, settings.srtpOptions());
        Objects.requireNonNull(timeout, "timeout cannot be null");
        startEstablishing(Mode.ICE);
        try {
            installSrtp(SrtpTransport.sdes(iceAgent, local, remoteCrypto, settings.srtpOptions()));
            iceAgent.setRemoteParameters(remoteParameters);
            for (var candidate : candidates) {
                iceAgent.addRemoteCandidate(candidate);
            }
            iceAgent.endOfRemoteCandidates();
            awaitIce(timeout, timeout);
            markEstablished(MediaTransportProtection.Sdes.of(local));
        } catch (Throwable failure) {
            close();
            throw failure;
        }
    }

    /// Establishes the media path with a DTLS-SRTP handshake over the path the transport was built over; over a given
    /// path only.
    ///
    /// When the path is an [IceTransport], this method waits until it connects (its state is
    /// [IceTransportState#CONNECTED] or [IceTransportState#COMPLETED]) before the handshake; the DTLS transport is
    /// created before the wait, so a peer that starts its handshake first is not lost. The ICE transport's connectivity
    /// is the application's: this method neither gives it remote candidates nor tells it they are complete.
    ///
    /// @param role               the DTLS role
    /// @param remoteFingerprints the fingerprints of the peer's certificate
    /// @param timeout            the longest time the wait for ICE and the handshake may take together
    /// @return the negotiated SRTP profile
    /// @throws IceException             if the path is an ICE transport that fails, closes or does not connect in
    ///                                  time; the transport is then closed
    /// @throws DtlsException            if the handshake fails or does not complete in time; the transport is then
    ///                                  closed
    /// @throws InterruptedException     if the calling thread is interrupted; the transport is then closed
    /// @throws IllegalStateException    if the transport was not built over a given path, is closed, or is already
    ///                                  established or establishing
    /// @throws IllegalArgumentException if `remoteFingerprints` is empty, checked before anything else happens
    public SrtpProfile establishDtlsSrtp(DtlsRole role, List<DtlsFingerprint> remoteFingerprints, Duration timeout)
            throws IceException, DtlsException, InterruptedException {
        Objects.requireNonNull(role, "role cannot be null");
        var fingerprints = requireFingerprints(remoteFingerprints);
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var deadline = Timeouts.deadline(System.nanoTime(), timeout);
        startEstablishing(Mode.OVER);
        try {
            var dtlsTransport = createDtls(givenPath);
            awaitGivenIce(remaining(deadline), timeout);
            var profile = profileOf(dtlsTransport.handshake(role, fingerprints, remaining(deadline)));
            markEstablished(new MediaTransportProtection.DtlsSrtp(profile));
            return profile;
        } catch (Throwable failure) {
            close();
            throw failure;
        }
    }

    /// Establishes the media path with SDES keys over the path the transport was built over, without DTLS; over a
    /// given path only.
    ///
    /// SRTP is keyed at once; when the path is an [IceTransport], this method then waits until it connects, so media
    /// the peer sends as soon as it connects is not lost. When the path is a latching [UdpPath], an authenticated packet
    /// from another source moves its remote address, as in UDP mode. Under `UNAUTHENTICATED_SRTP` no RTP packet
    /// authenticates, so only SRTCP defers the media timeout.
    ///
    /// @param local        this side's `a=crypto` line, whose key protects the media this side sends
    /// @param remoteCrypto the peer's `a=crypto` line, whose key protects the media the peer sends
    /// @param timeout      the longest time the wait for an ICE transport to connect may take; unused over any other
    ///                     path
    /// @throws IceException             if the path is an ICE transport that fails, closes or does not connect in
    ///                                  time; the transport is then closed
    /// @throws InterruptedException     if the calling thread is interrupted; the transport is then closed
    /// @throws IllegalArgumentException if the lines cannot key an SRTP transport together, as
    ///                                  [SrtpTransport#sdes(DatagramTransport,SdesCrypto,SdesCrypto,SrtpOptions)]
    ///                                  defines it
    /// @throws IllegalStateException    if the transport was not built over a given path, is closed, or is already
    ///                                  established or establishing
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    public void establishSdes(SdesCrypto local, SdesCrypto remoteCrypto, Duration timeout)
            throws IceException, InterruptedException {
        Objects.requireNonNull(local, "local cannot be null");
        Objects.requireNonNull(remoteCrypto, "remoteCrypto cannot be null");
        SrtpTransport.checkSdes(local, remoteCrypto, settings.srtpOptions());
        Objects.requireNonNull(timeout, "timeout cannot be null");
        startEstablishing(Mode.OVER);
        try {
            installSrtp(SrtpTransport.sdes(givenPath, local, remoteCrypto, settings.srtpOptions()));
            awaitGivenIce(timeout, timeout);
            markEstablished(MediaTransportProtection.Sdes.of(local));
        } catch (Throwable failure) {
            close();
            throw failure;
        }
    }

    /// Establishes the media path with master keys the application brings, over the path the transport was built
    /// over; over a given path only.
    ///
    /// The keys are those of [SrtpTransport#keyed(DatagramTransport,SrtpKeying,SrtpOptions)], copied into the
    /// transport's contexts, so `keying` stays the caller's to wipe. SRTP is keyed at once; when the path is an
    /// [IceTransport], this method then waits until it connects. When the path is a latching [UdpPath], an
    /// authenticated packet from another source moves its remote address.
    ///
    /// @param keying  the master keys and how they are used
    /// @param timeout the longest time the wait for an ICE transport to connect may take; unused over any other path
    /// @throws IceException             if the path is an ICE transport that fails, closes or does not connect in
    ///                                  time; the transport is then closed
    /// @throws InterruptedException     if the calling thread is interrupted; the transport is then closed
    /// @throws IllegalArgumentException if the builder's SRTP options cannot run with `keying`, as
    ///                                  [SrtpTransport#keyed(DatagramTransport,SrtpKeying,SrtpOptions)] defines it;
    ///                                  the transport is then closed
    /// @throws IllegalStateException    if the transport was not built over a given path, is closed, or is already
    ///                                  established or establishing
    public void establishKeyed(SrtpKeying keying, Duration timeout) throws IceException, InterruptedException {
        Objects.requireNonNull(keying, "keying cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        startEstablishing(Mode.OVER);
        try {
            installSrtp(SrtpTransport.keyed(givenPath, keying, settings.srtpOptions()));
            awaitGivenIce(timeout, timeout);
            markEstablished(MediaTransportProtection.Keyed.of(keying));
        } catch (Throwable failure) {
            close();
            throw failure;
        }
    }

    /// Establishes an unprotected media path over the path the transport was built over, without keys (`RTP/AVP`);
    /// over a given path only.
    ///
    /// RTP and RTCP cross the path as they are, through a [PlainRtpTransport]: nothing encrypts or authenticates them,
    /// so use this only for a peer that offers no SRTP, or under a layer that protects the path itself. Every
    /// well-formed RTP or RTCP packet defers the media timeout and none moves the remote address of a latching path.
    /// When the path is an [IceTransport], this method waits until it connects.
    ///
    /// @param timeout the longest time the wait for an ICE transport to connect may take; unused over any other path
    /// @throws IceException          if the path is an ICE transport that fails, closes or does not connect in time;
    ///                               the transport is then closed
    /// @throws InterruptedException  if the calling thread is interrupted; the transport is then closed
    /// @throws IllegalStateException if the transport was not built over a given path, is closed, or is already
    ///                               established or establishing
    /// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
    public void establishPlain(Duration timeout) throws IceException, InterruptedException {
        Objects.requireNonNull(timeout, "timeout cannot be null");
        startEstablishing(Mode.OVER);
        try {
            installPlain(PlainRtpTransport.over(givenPath));
            awaitGivenIce(timeout, timeout);
            markEstablished(new MediaTransportProtection.Plain());
        } catch (Throwable failure) {
            close();
            throw failure;
        }
    }

    /// Protects, unless the transport is plain, and sends an RTP packet; see [RtpTransport#sendRtp(ByteBuffer)] for
    /// the buffer contract.
    ///
    /// @param plainRtp the packet
    /// @throws IllegalArgumentException if fewer than 12 bytes, an RTP fixed header, remain in `plainRtp`
    /// @throws ClosedChannelException   if the transport is not established or is closed
    /// @throws IOException              if protection or the path fails
    public void sendRtp(ByteBuffer plainRtp) throws IOException {
        requireRtp().sendRtp(plainRtp);
    }

    /// Protects, unless the transport is plain, and sends a compound RTCP packet; see
    /// [RtpTransport#sendRtcp(ByteBuffer)] for the buffer contract.
    ///
    /// @param plainCompoundRtcp the packet
    /// @throws IllegalArgumentException if fewer than 8 bytes, an RTCP header with its sender SSRC, remain in
    ///                                  `plainCompoundRtcp`
    /// @throws ClosedChannelException   if the transport is not established or is closed
    /// @throws IOException              if protection or the path fails
    public void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException {
        requireRtp().sendRtcp(plainCompoundRtcp);
    }

    /// {@return the bytes a buffer needs after its limit to be protected in place, or the largest possible value
    /// before establishment}
    public int protectionOverhead() {
        var current = rtp;
        return current == null ? 20 + settings.srtpOptions().packetHook().extraTailroom()
                : current.protectionOverhead();
    }

    /// {@return a snapshot of the counters}
    public MediaTransportStatistics statistics() {
        var currentRtp = rtp;
        var currentDtls = dtls;
        var last = lastMediaNanos;
        return new MediaTransportStatistics(
                Optional.ofNullable(currentRtp).map(RtpTransport::statistics),
                Optional.ofNullable(currentDtls).map(DtlsTransport::statistics),
                last == Long.MIN_VALUE ? OptionalLong.empty() : OptionalLong.of(last));
    }

    /// Stops the transport: closes the DTLS association with `close_notify` when there is one, the SRTP contexts and
    /// the path, which ends its threads. Calling this method again has no effect; a thread blocked in an establishing
    /// method fails, at the latest when its timeout elapses.
    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        shutDown();
        events.add(STOP);
        watcherWakeups.release();
    }

    /// Closes every layer.
    private void shutDown() {
        DtlsTransport currentDtls;
        RtpTransport currentRtp;
        synchronized (layerLock) {
            currentDtls = dtls;
            currentRtp = rtp;
        }
        if (currentDtls != null) {
            currentDtls.close();
        }
        if (currentRtp != null) {
            currentRtp.close();
        }
        if (iceAgent != null) {
            try {
                iceAgent.close();
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "closing the ICE agent failed", exception);
                }
            }
        }
        if (udpPath != null) {
            udpPath.close();
        }
        if (givenPath != null) {
            try {
                givenPath.close();
            } catch (RuntimeException exception) {
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "closing the media path failed", exception);
                }
            }
        }
    }

    /// The way a transport was built, which decides the establishing methods it takes.
    private enum Mode {
        /// [Builder#build()]: an agent of the transport's own, given the peer's parameters and candidates.
        ICE,
        /// [Builder#buildUdp(InetSocketAddress)]: a UDP socket to a fixed address.
        UDP,
        /// [Builder#buildOver(DatagramTransport)]: a path the application opened, possibly an ICE transport.
        OVER
    }

    /// {@return the mode the transport was built in}
    private Mode mode() {
        return iceAgent != null ? Mode.ICE : udpPath != null ? Mode.UDP : Mode.OVER;
    }

    /// Claims the one establishment, checking the mode.
    private void startEstablishing(Mode wanted) {
        var built = mode();
        if (wanted != built) {
            throw new IllegalStateException(switch (built) {
                case ICE -> "the transport was built in ICE mode";
                case UDP -> "the transport was built in UDP mode";
                case OVER -> "the transport was built over a given path";
            });
        }
        if (closed.get()) {
            throw new IllegalStateException("the transport is closed");
        }
        if (!establishing.compareAndSet(false, true)) {
            throw new IllegalStateException("the transport is already established or establishing");
        }
    }

    /// Creates the DTLS transport over a path and the SRTP transport over it.
    private DtlsTransport createDtls(DatagramTransport path) {
        var config = DtlsConfig.of(certificate)
                .withSrtpProfiles(settings.srtpProfiles())
                .withVersions(settings.dtlsVersions())
                .withInitialRetransmit(settings.initialRetransmit())
                .withClock(settings.clock())
                .withThreadFactory(settings.runtime().threads(ParleyThreadRole.TIMER))
                .withCookieExchange(settings.cookieExchange())
                .withClassifier(PacketClassifier.RFC7983)
                .withRuntime(settings.runtime());
        var transport = DtlsTransport.over(path, config);
        transport.setStateListener(state -> onDtlsState(transport, state));
        synchronized (layerLock) {
            if (closed.get()) {
                transport.close();
                throw new IllegalStateException("the transport is closed");
            }
            dtls = transport;
        }
        installSrtp(SrtpTransport.dtlsSrtp(transport, settings.srtpOptions()));
        return transport;
    }

    /// Wires the SRTP transport's receivers and publishes it, unless the transport closed meanwhile.
    ///
    /// @throws IllegalStateException if the transport is closed; `transport` is closed then
    private void installSrtp(SrtpTransport transport) {
        // the liveness and latching hook is not a receiver, so a session that installs its own receivers on rtp()
        // keeps the media timeout fed and the UDP path latched
        transport.setAuthenticatedObserver(this::onAuthenticated);
        transport.setRtpReceiver(rtpReceiver);
        transport.setRtcpReceiver(rtcpReceiver);
        synchronized (layerLock) {
            if (closed.get()) {
                transport.close();
                throw new IllegalStateException("the transport is closed");
            }
            rtp = transport;
        }
    }

    /// Wires the plain RTP transport's receivers and publishes it, unless the transport closed meanwhile.
    ///
    /// @throws IllegalStateException if the transport is closed; `transport` is closed then
    private void installPlain(PlainRtpTransport transport) {
        // nothing authenticates a plain packet, so every well-formed one counts as media; the path is strict and
        // never latches, so no source moves it
        transport.setPacketObserver(arrival -> lastMediaNanos = arrival);
        transport.setRtpReceiver(rtpReceiver);
        transport.setRtcpReceiver(rtcpReceiver);
        synchronized (layerLock) {
            if (closed.get()) {
                transport.close();
                throw new IllegalStateException("the transport is closed");
            }
            rtp = transport;
        }
    }

    /// {@return whether every layer the transport published is closed}
    boolean layersClosed() {
        synchronized (layerLock) {
            var closedRtp = switch (rtp) {
                case null -> true;
                case SrtpTransport srtp -> srtp.isClosed();
                case PlainRtpTransport plain -> plain.isClosed();
                case CustomRtpTransport _ -> throw new AssertionError("a media transport builds its own transports");
            };
            return closedRtp && (dtls == null || dtls.state() == DtlsState.CLOSED);
        }
    }

    /// Waits until ICE connects.
    ///
    /// @throws IceException if ICE fails, the agent closes, or the timeout elapses first
    ///
    /// @param wait       how long to wait, what is left of `configured`
    /// @param configured the timeout the caller passed, which the failure names
    private void awaitIce(Duration wait, Duration configured) throws IceException, InterruptedException {
        var connected = switch (ice) {
            case IceAgent agent -> agent.awaitConnected(wait);
            case CustomIceTransport custom -> awaitConnected(custom, wait);
        };
        if (!connected) {
            throw new IceException("no ICE candidate pair succeeded within the " + Timeouts.nanos(configured) / 1_000_000
                    + " ms timeout");
        }
    }

    /// Waits until the given path connects when it is an ICE transport; any other path is ready at once.
    ///
    /// @param wait       how long to wait
    /// @param configured the timeout the caller passed, which the failure names
    private void awaitGivenIce(Duration wait, Duration configured) throws IceException, InterruptedException {
        if (ice != null) {
            awaitIce(wait, configured);
        }
    }

    /// Waits until a custom ICE transport connects, woken by its state events and reading its state at least every
    /// [#MAX_ICE_POLL_NANOS], so a transport that misses an event is still followed.
    ///
    /// @return `true` once it is connected, `false` when `wait` elapsed first
    /// @throws IceException if it fails or closes first
    private boolean awaitConnected(CustomIceTransport custom, Duration wait) throws IceException, InterruptedException {
        var nanos = Timeouts.nanos(wait);
        iceLock.lock();
        try {
            while (true) {
                switch (custom.state()) {
                    case CONNECTED, COMPLETED -> {
                        return true;
                    }
                    case FAILED -> throw new IceException("the ICE transport failed");
                    case CLOSED -> throw new IceException("the ICE transport is closed");
                    default -> {
                    }
                }
                if (closed.get()) {
                    throw new IceException("the media transport is closed");
                }
                if (nanos <= 0) {
                    return false;
                }
                var slice = Math.min(nanos, MAX_ICE_POLL_NANOS);
                nanos -= slice - iceChanged.awaitNanos(slice);
            }
        } finally {
            iceLock.unlock();
        }
    }

    /// Checks the peer's fixed media address before a UDP-mode establishment claims the transport: no datagram can
    /// reach an unresolved address, such as a `c=` host name that did not resolve.
    ///
    /// @throws NullPointerException     if `remote` is `null`
    /// @throws IllegalArgumentException if `remote` is unresolved
    private static void requireResolved(InetSocketAddress remote) {
        Objects.requireNonNull(remote, "remote cannot be null");
        if (remote.isUnresolved()) {
            throw new IllegalArgumentException("remote is unresolved: " + remote);
        }
    }

    /// Checks the peer's fingerprints before an establishment claims the transport.
    ///
    /// @return an unmodifiable copy of the fingerprints
    /// @throws NullPointerException     if the list or one of its elements is `null`
    /// @throws IllegalArgumentException if there are none
    private static List<DtlsFingerprint> requireFingerprints(List<DtlsFingerprint> remoteFingerprints) {
        var fingerprints = List.copyOf(Objects.requireNonNull(remoteFingerprints, "remoteFingerprints cannot be null"));
        if (fingerprints.isEmpty()) {
            throw new IllegalArgumentException("remoteFingerprints cannot be empty");
        }
        return fingerprints;
    }

    /// Records an authenticated packet's arrival, which defers the media timeout, and confirms its source to a
    /// latching path; called on the delivering thread before the packet's receiver.
    private void onAuthenticated(long arrival) {
        lastMediaNanos = arrival;
        if (latchingPath != null) {
            latchingPath.confirmSource();
        }
    }

    /// Marks the transport established, starting the media timeout, and reports it.
    ///
    /// A DTLS association that ended between its handshake and this mark reported its state while the transport was
    /// not established yet, which [#onDtlsState(DtlsTransport, DtlsState)] ignores, so its state is read again once the
    /// mark is set: a state reported later fails the transport itself.
    ///
    /// @throws IllegalStateException if the transport closed meanwhile, so no event follows the stop
    private void markEstablished(MediaTransportProtection protection) {
        synchronized (layerLock) {
            if (closed.get()) {
                throw new IllegalStateException("the transport is closed");
            }
            establishedNanos = settings.clock().nanos();
            established = true;
            events.add(new MediaTransportEvent.Established(protection));
        }
        watcherWakeups.release();
        var association = dtls;
        if (association != null) {
            failOnEndedDtls(association, association.state());
        }
    }

    /// Forwards an ICE event and fails on ICE failure after establishment; over a given ICE transport, a close of
    /// that transport the media transport did not make fails it too.
    private void onIceEvent(IceEvent event) {
        events.add(new MediaTransportEvent.Ice(event));
        if (event instanceof IceEvent.StateChanged(var state)) {
            if (iceAgent == null) {
                iceLock.lock();
                try {
                    iceChanged.signalAll();
                } finally {
                    iceLock.unlock();
                }
            }
            if (state == IceTransportState.FAILED && established) {
                fail(new MediaTransportFailure.ConsentExpired());
            } else if (state == IceTransportState.CLOSED && established && iceAgent == null) {
                fail(new MediaTransportFailure.PathFailed(new IceException("the ICE transport closed")));
            }
        }
    }

    /// Forwards a DTLS state change and fails when the association ends after establishment.
    private void onDtlsState(DtlsTransport association, DtlsState state) {
        events.add(new MediaTransportEvent.DtlsStateChanged(state));
        if (established) {
            failOnEndedDtls(association, state);
        }
    }

    /// Fails an established transport whose DTLS association closed or failed, naming the alert `association` failed
    /// on when it holds one.
    private void failOnEndedDtls(DtlsTransport association, DtlsState state) {
        if (closed.get()) {
            return;
        }
        switch (state) {
            case CLOSED -> fail(new MediaTransportFailure.DtlsClosedByPeer());
            case FAILED -> fail(new MediaTransportFailure.DtlsFailed(
                    association.failure().flatMap(DtlsException::alert)));
            default -> {
            }
        }
    }

    /// Fails the transport once: closes it and reports the failure as the last event.
    private void fail(MediaTransportFailure failure) {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        if (LOGGER.isLoggable(Level.WARNING)) {
            LOGGER.log(Level.WARNING, "media transport failed: {0}", failure.message());
        }
        shutDown();
        events.add(new MediaTransportEvent.Failed(failure));
        events.add(STOP);
        watcherWakeups.release();
    }

    /// Fails the transport because its UDP path can no longer be read, whether it is established or not: the path
    /// will never deliver another packet, so a transport waiting on it would wait for nothing.
    private void failPath(IOException exception) {
        fail(new MediaTransportFailure.PathFailed(exception));
    }

    /// {@return the RTP transport}
    ///
    /// @throws ClosedChannelException if the transport is not established or is closed
    private RtpTransport requireRtp() throws ClosedChannelException {
        // an ICE-mode establishment publishes its RTP layer before ICE connects, so the layer alone does not mean the
        // transport is established
        if (!established || closed.get()) {
            throw new ClosedChannelException();
        }
        var current = rtp;
        if (current == null) {
            throw new ClosedChannelException();
        }
        return current;
    }

    /// Delivers events to the listener, serially, until the transport stops.
    private void eventLoop() {
        try {
            while (true) {
                var event = events.take();
                if (event == STOP) {
                    return;
                }
                try {
                    settings.eventListener().accept((MediaTransportEvent) event);
                } catch (RuntimeException exception) {
                    if (LOGGER.isLoggable(Level.WARNING)) {
                        LOGGER.log(Level.WARNING, "a media transport listener failed", exception);
                    }
                }
                // the library never interrupts this thread, so an interrupt status is one the listener left set, which
                // would otherwise make the next take throw and end the loop before the events still to come
                Thread.interrupted();
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }

    /// Fails the transport once it has gone a media timeout without a media packet, until it stops.
    ///
    /// Runs apart from the event thread, so a listener that blocks never holds the failure back.
    private void watchLoop() {
        try {
            while (!closed.get()) {
                var wait = checkMediaTimeout();
                if (watcherWakeups.tryAcquire(wait, TimeUnit.NANOSECONDS)) {
                    watcherWakeups.drainPermits();
                }
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        }
    }

    /// Fails the transport when it is established and its media timed out.
    ///
    /// @return how long the watcher may wait before checking again
    private long checkMediaTimeout() {
        if (!established || closed.get()) {
            return MAX_WATCH_NANOS;
        }
        var last = lastMediaNanos;
        var since = last == Long.MIN_VALUE || last - establishedNanos < 0 ? establishedNanos : last;
        var silence = settings.clock().nanos() - since;
        var timeout = Timeouts.nanos(settings.mediaTimeout());
        if (silence >= timeout) {
            fail(new MediaTransportFailure.MediaTimeout(Duration.ofNanos(silence),
                    rtp instanceof SrtpTransport srtp ? srtp.failuresSinceAuthenticated() : 0));
            return MAX_WATCH_NANOS;
        }
        return Math.max(1, Math.min(MAX_WATCH_NANOS, timeout - silence));
    }

    /// {@return the profile of the keys a handshake returned, which are wiped: the SRTP layer keys itself from its
    /// own copy}
    private static SrtpProfile profileOf(DtlsSrtpKeys keys) {
        try {
            return keys.profile();
        } finally {
            keys.wipe();
        }
    }

    /// {@return the time left before a deadline, at least one nanosecond}
    private static Duration remaining(long deadline) {
        return Duration.ofNanos(Math.max(1, deadline - System.nanoTime()));
    }

    /// Configures and builds a [MediaTransport].
    ///
    /// Every setting has a default; [#build()] opens an ICE-mode transport and starts gathering, [#buildUdp(InetSocketAddress)]
    /// binds a UDP-mode one.
    public static final class Builder {
        /// The thread factory of a transport given no factory and no runtime.
        private static final ThreadFactory DEFAULT_THREAD_FACTORY = Thread.ofVirtual().name("parley-media-", 0).factory();

        /// The thread factory, `null` for the runtime's roles or the default.
        private ThreadFactory threadFactory;

        /// The network stack, `null` for the runtime's or the system stack.
        private NetworkStack networkStack;

        /// The clock, `null` for the runtime's or the system clock.
        private MonotonicClock clock;

        /// The runtime, `null` for none.
        private ParleyRuntime runtime;

        /// The certificate, `null` for a generated one.
        private DtlsCertificate certificate;

        /// The DTLS versions.
        private Set<DtlsVersion> dtlsVersions = EnumSet.allOf(DtlsVersion.class);

        /// The SRTP profiles.
        private List<SrtpProfile> srtpProfiles = List.of(SrtpProfile.values());

        /// The SRTP options.
        private SrtpOptions srtpOptions = SrtpOptions.DEFAULT;

        /// The first DTLS retransmission timeout.
        private Duration initialRetransmit = DtlsConfig.DEFAULT_INITIAL_RETRANSMIT;

        /// Whether a DTLS server demands a cookie.
        private boolean cookieExchange = true;

        /// The ICE servers.
        private List<IceServer> iceServers = List.of();

        /// The ICE candidate policy.
        private IceTransportPolicy iceTransportPolicy = IceTransportPolicy.ALL;

        /// The host candidate policy.
        private HostCandidatePolicy hostCandidatePolicy = HostCandidatePolicy.EXPOSE;

        /// The ICE role.
        private IceRole iceRole = IceRole.CONTROLLING;

        /// Whether the agent is lite.
        private boolean iceLite;

        /// The local ICE parameters, `null` for generated ones.
        private IceParameters iceParameters;

        /// The builder of the ICE agent, which holds the gathering and pairing settings the transport does not use
        /// itself; [#build()] adds the rest.
        private final IceAgent.Builder iceAgent = IceAgent.builder();

        /// The media timeout.
        private Duration mediaTimeout = DEFAULT_MEDIA_TIMEOUT;

        /// The event listener.
        private Consumer<? super MediaTransportEvent> eventListener = _ -> {
        };

        /// The receiver of RTP.
        private PacketReceiver rtpReceiver = DISCARD;

        /// The receiver of RTCP.
        private PacketReceiver rtcpReceiver = DISCARD;

        /// Creates a builder with the defaults.
        private Builder() {
        }

        /// Sets the factory of every thread the transport and its layers start; it wins over the runtime's roles.
        ///
        /// @param threadFactory the factory
        /// @return this builder
        public Builder threadFactory(ThreadFactory threadFactory) {
            this.threadFactory = Objects.requireNonNull(threadFactory, "threadFactory cannot be null");
            return this;
        }

        /// Sets the runtime the transport and its layers take their clock, their threads and, when no stack is set,
        /// their network stack from.
        ///
        /// Without a [#threadFactory(ThreadFactory)], the transport delivers its events on a thread of the runtime's
        /// [ParleyThreadRole#DISPATCHER] role, watches the media timeout and runs DTLS retransmissions on
        /// [ParleyThreadRole#TIMER], reads a UDP-mode socket on the runtime's
        /// [reader factory][ParleyRuntime#readerThreads(NetworkStack)], and gives the runtime to its ICE agent (see
        /// [IceAgent.Builder#runtime(ParleyRuntime)]). A thread factory, a [#clock(MonotonicClock)] or a
        /// [#networkStack(NetworkStack)] set on this builder wins over the runtime's, whatever the order of the calls.
        ///
        /// @param runtime the runtime
        /// @return this builder
        public Builder runtime(ParleyRuntime runtime) {
            this.runtime = Objects.requireNonNull(runtime, "runtime cannot be null");
            return this;
        }

        /// Sets the network stack every socket is opened through; by default the runtime's or, without one, the system
        /// stack with the builder's thread factory.
        ///
        /// @param networkStack the stack
        /// @return this builder
        public Builder networkStack(NetworkStack networkStack) {
            this.networkStack = Objects.requireNonNull(networkStack, "networkStack cannot be null");
            return this;
        }

        /// Sets the clock of timers and arrival times.
        ///
        /// @param clock the clock
        /// @return this builder
        public Builder clock(MonotonicClock clock) {
            this.clock = Objects.requireNonNull(clock, "clock cannot be null");
            return this;
        }

        /// Sets the DTLS certificate; by default a fresh ECDSA one is generated at build time.
        ///
        /// @param certificate the certificate
        /// @return this builder
        public Builder certificate(DtlsCertificate certificate) {
            this.certificate = Objects.requireNonNull(certificate, "certificate cannot be null");
            return this;
        }

        /// Sets the DTLS versions to negotiate.
        ///
        /// @param versions the versions, not empty
        /// @return this builder
        public Builder dtlsVersions(Set<DtlsVersion> versions) {
            if (versions.isEmpty()) {
                throw new IllegalArgumentException("versions cannot be empty");
            }
            this.dtlsVersions = Set.copyOf(versions);
            return this;
        }

        /// Sets the SRTP profiles a DTLS-SRTP handshake negotiates, in preference order.
        ///
        /// @param profiles the profiles, not empty
        /// @return this builder
        public Builder srtpProfiles(List<SrtpProfile> profiles) {
            if (profiles.isEmpty()) {
                throw new IllegalArgumentException("profiles cannot be empty");
            }
            this.srtpProfiles = List.copyOf(profiles);
            return this;
        }

        /// Sets the SRTP options, cryptex among them.
        ///
        /// @param options the options
        /// @return this builder
        public Builder srtpOptions(SrtpOptions options) {
            this.srtpOptions = Objects.requireNonNull(options, "options cannot be null");
            return this;
        }

        /// Sets the first DTLS retransmission timeout.
        ///
        /// @param timeout the timeout, positive, at most one day
        /// @return this builder
        /// @throws IllegalArgumentException if `timeout` is not positive or longer than one day
        public Builder dtlsInitialRetransmit(Duration timeout) {
            if (timeout.isNegative() || timeout.isZero()) {
                throw new IllegalArgumentException("timeout must be positive");
            }
            this.initialRetransmit = Timeouts.checkSetting(timeout, "timeout");
            return this;
        }

        /// Sets whether a DTLS server demands a cookie exchange; ICE already proves the peer's address, so turning it
        /// off saves a round trip.
        ///
        /// @param cookieExchange whether to demand a cookie
        /// @return this builder
        public Builder dtlsCookieExchange(boolean cookieExchange) {
            this.cookieExchange = cookieExchange;
            return this;
        }

        /// Sets the STUN and TURN servers of the ICE agent.
        ///
        /// @param servers the servers
        /// @return this builder
        public Builder iceServers(List<IceServer> servers) {
            this.iceServers = List.copyOf(servers);
            return this;
        }

        /// Sets which candidates the ICE agent uses.
        ///
        /// @param policy the policy
        /// @return this builder
        public Builder iceTransportPolicy(IceTransportPolicy policy) {
            this.iceTransportPolicy = Objects.requireNonNull(policy, "policy cannot be null");
            return this;
        }

        /// Sets how host candidates are exposed.
        ///
        /// @param policy the policy
        /// @return this builder
        public Builder hostCandidatePolicy(HostCandidatePolicy policy) {
            this.hostCandidatePolicy = Objects.requireNonNull(policy, "policy cannot be null");
            return this;
        }

        /// Sets the ICE role; the offerer is usually controlling.
        ///
        /// @param role the role
        /// @return this builder
        public Builder iceRole(IceRole role) {
            this.iceRole = Objects.requireNonNull(role, "role cannot be null");
            return this;
        }

        /// Sets whether the ICE agent is a lite agent, which only answers checks.
        ///
        /// @param lite whether the agent is lite
        /// @return this builder
        public Builder iceLite(boolean lite) {
            this.iceLite = lite;
            return this;
        }

        /// Sets the local ICE parameters; by default fresh ones are generated.
        ///
        /// @param parameters the parameters
        /// @return this builder
        public Builder iceParameters(IceParameters parameters) {
            this.iceParameters = Objects.requireNonNull(parameters, "parameters cannot be null");
            return this;
        }

        /// Sets whether ICE gathers TCP host candidates (passive, and active for a full agent) besides UDP ones, and
        /// pairs the peer's TCP candidates; on by default.
        ///
        /// Each passive candidate is a listening socket of its own unless [#tcpMuxes(List)] shares one. A server whose
        /// peers reach it over UDP, such as a SIP trunk or a media server with a public address, turns them off to
        /// open no listener at all.
        ///
        /// @param enabled whether ICE-TCP is used
        /// @return this builder
        /// @see IceAgent.Builder#tcpCandidates(boolean)
        /// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
        public Builder tcpCandidates(boolean enabled) {
            iceAgent.tcpCandidates(enabled);
            return this;
        }

        /// Sets whether ICE gathers host candidates on loopback interfaces when other addresses exist; off by default,
        /// on for two transports in one host. They are gathered anyway when nothing else is.
        ///
        /// @param enabled whether loopback candidates are gathered
        /// @return this builder
        /// @see IceAgent.Builder#loopbackCandidates(boolean)
        public Builder loopbackCandidates(boolean enabled) {
            iceAgent.loopbackCandidates(enabled);
            return this;
        }

        /// Sets whether ICE gathers host candidates on link-local addresses (`169.254.0.0/16`, `fe80::/10`); off by
        /// default.
        ///
        /// @param enabled whether link-local candidates are gathered
        /// @return this builder
        /// @see IceAgent.Builder#linkLocalCandidates(boolean)
        public Builder linkLocalCandidates(boolean enabled) {
            iceAgent.linkLocalCandidates(enabled);
            return this;
        }

        /// Sets whether ICE gathers host candidates on virtual and tunnel interfaces (VPNs, container bridges),
        /// ranked below physical ones; on by default.
        ///
        /// @param enabled whether virtual interfaces are gathered on
        /// @return this builder
        /// @see IceAgent.Builder#virtualInterfaceCandidates(boolean)
        public Builder virtualInterfaceCandidates(boolean enabled) {
            iceAgent.virtualInterfaceCandidates(enabled);
            return this;
        }

        /// Sets a filter every host address must pass before ICE gathers on it, such as one that keeps a single
        /// interface; every address passes by default.
        ///
        /// @param filter the filter
        /// @return this builder
        /// @see IceAgent.Builder#addressFilter(Predicate)
        public Builder addressFilter(Predicate<? super NetworkInterfaceAddress> filter) {
            iceAgent.addressFilter(filter);
            return this;
        }

        /// Sets a filter the address of every remote candidate must pass before ICE pairs and checks it, signaled and
        /// peer-reflexive alike; every address passes by default.
        ///
        /// A server that accepts descriptions from anyone sets one, such as [RemoteAddresses#publicOnly()], so a peer
        /// cannot make it send checks, and open TCP connections, to the private networks it can reach.
        ///
        /// @param filter the filter, given the candidate's address and port
        /// @return this builder
        /// @see IceAgent.Builder#remoteAddressFilter(Predicate)
        public Builder remoteAddressFilter(Predicate<? super InetSocketAddress> filter) {
            iceAgent.remoteAddressFilter(filter);
            return this;
        }

        /// Sets the most candidate pairs the ICE checklist holds, [IceAgent#DEFAULT_MAX_CANDIDATE_PAIRS] by default.
        ///
        /// @param limit the limit, positive
        /// @return this builder
        /// @throws IllegalArgumentException if `limit` is not positive
        /// @see IceAgent.Builder#maxCandidatePairs(int)
        public Builder maxCandidatePairs(int limit) {
            iceAgent.maxCandidatePairs(limit);
            return this;
        }

        /// Has ICE follow changes of the host's interfaces by listing them every `pollInterval`, so a handover gathers
        /// candidates on new addresses and drops those of gone ones without an ICE restart; off by default.
        ///
        /// @param pollInterval the interval, positive
        /// @return this builder
        /// @throws IllegalArgumentException if `pollInterval` is zero or negative
        /// @see IceAgent.Builder#networkPollInterval(Duration)
        public Builder networkPollInterval(Duration pollInterval) {
            iceAgent.networkPollInterval(pollInterval);
            return this;
        }

        /// Signals the public address a one-to-one NAT maps each host address to, as a server on a cloud machine whose
        /// interface holds a private address needs; none by default.
        ///
        /// @param addresses the public address of each host address, or of the wildcard of a family (`0.0.0.0`, `::`)
        ///                  for every host address of it
        /// @return this builder
        /// @throws IllegalArgumentException if an address is of another family than its key
        /// @see IceAgent.Builder#announcedAddresses(Map)
        public Builder announcedAddresses(Map<InetAddress, InetAddress> addresses) {
            iceAgent.announcedAddresses(addresses);
            return this;
        }

        /// Gathers the UDP host candidates on shared sockets, so every transport answers on the muxes' ports; none by
        /// default.
        ///
        /// @param muxes the muxes, which the application opens before the transports and closes after them
        /// @return this builder
        /// @see IceAgent.Builder#udpMuxes(List)
        public Builder udpMuxes(List<IceUdpMux> muxes) {
            iceAgent.udpMuxes(muxes);
            return this;
        }

        /// Gathers the passive TCP host candidates on shared listening sockets; none by default.
        ///
        /// @param muxes the muxes, which the application opens before the transports and closes after them
        /// @return this builder
        /// @see IceAgent.Builder#tcpMuxes(List)
        /// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
        public Builder tcpMuxes(List<IceTcpMux> muxes) {
            iceAgent.tcpMuxes(muxes);
            return this;
        }

        /// Sets how long an established transport may go without an authenticated RTP or RTCP packet, or on a plain
        /// transport without a well-formed one, before it fails with [MediaTransportFailure.MediaTimeout];
        /// [#DEFAULT_MEDIA_TIMEOUT] by default. Under the SDES parameter `UNAUTHENTICATED_SRTP` no RTP packet
        /// authenticates, so only RTCP defers it.
        ///
        /// A timeout longer than [Timeouts#MAX_NANOS], such as `ChronoUnit.FOREVER.getDuration()`, never fires: it
        /// turns the media timeout off, as a leg a peer holds without sending RTP or RTCP needs.
        ///
        /// @param timeout the timeout, positive
        /// @return this builder
        /// @throws IllegalArgumentException if `timeout` is not positive
        public Builder mediaTimeout(Duration timeout) {
            Objects.requireNonNull(timeout, "timeout cannot be null");
            if (timeout.isNegative() || timeout.isZero()) {
                throw new IllegalArgumentException("timeout must be positive");
            }
            this.mediaTimeout = timeout;
            return this;
        }

        /// Sets the receiver of unprotected RTP packets, in place before the first one can arrive.
        ///
        /// @param receiver the receiver, called on the path's reader thread with a buffer valid only during the call
        /// @return this builder
        public Builder rtpReceiver(PacketReceiver receiver) {
            this.rtpReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
            return this;
        }

        /// Sets the receiver of unprotected compound RTCP packets, in place before the first one can arrive.
        ///
        /// @param receiver the receiver, called on the path's reader thread with a buffer valid only during the call
        /// @return this builder
        public Builder rtcpReceiver(PacketReceiver receiver) {
            this.rtcpReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
            return this;
        }

        /// Sets the listener of events, called serially, in order, on one thread of the transport's own.
        ///
        /// The listener may block: the events after it wait for it, and nothing else does, the media timeout
        /// included.
        ///
        /// @param listener the listener
        /// @return this builder
        public Builder eventListener(Consumer<? super MediaTransportEvent> listener) {
            this.eventListener = Objects.requireNonNull(listener, "listener cannot be null");
            return this;
        }

        /// Builds an ICE-mode transport and starts gathering candidates; they are reported as
        /// [MediaTransportEvent.Ice] events and listed by the agent.
        ///
        /// @return the transport
        public MediaTransport build() {
            var settings = settings();
            var stack = stack();
            var holder = new AtomicReference<MediaTransport>();
            if (threadFactory == null && runtime != null) {
                iceAgent.runtime(settings.runtime());
            }
            var agentBuilder = iceAgent
                    .networkStack(stack)
                    .clock(settings.clock())
                    .iceServers(iceServers)
                    .transportPolicy(iceTransportPolicy)
                    .hostCandidatePolicy(hostCandidatePolicy)
                    .role(iceRole)
                    .lite(iceLite)
                    .eventListener(event -> {
                        var transport = holder.get();
                        if (transport != null) {
                            transport.onIceEvent(event);
                        }
                    });
            if (iceParameters != null) {
                agentBuilder.localParameters(iceParameters);
            }
            var certificate = certificate();
            var agent = agentBuilder.build();
            MediaTransport transport;
            try {
                transport = new MediaTransport(settings, certificate, agent, null, null);
            } catch (Throwable failure) {
                agent.close();
                throw failure;
            }
            holder.set(transport);
            try {
                agent.gather();
            } catch (Throwable failure) {
                transport.close();
                throw failure;
            }
            return transport;
        }

        /// Binds a UDP-mode transport, with no ICE.
        ///
        /// @param bindAddress the local address to bind; port `0` for an ephemeral one
        /// @return the transport
        /// @throws IOException if the socket cannot be bound
        public MediaTransport buildUdp(InetSocketAddress bindAddress) throws IOException {
            Objects.requireNonNull(bindAddress, "bindAddress cannot be null");
            var settings = settings();
            var certificate = certificate();
            var stack = stack();
            var endpoint = stack.bindUdp(bindAddress);
            // the reader writes the path's volatile failure and then reads the holder, this thread writes the holder
            // and then reads the failure: with both volatile, at least one of them sees the other and fails the path
            var holder = new AtomicReference<MediaTransport>();
            UdpPath path;
            try {
                // a factory set on the builder starts the reader too, as it starts every thread of the transport
                var readers = threadFactory == null && runtime != null ? settings.runtime().readerThreads(stack)
                        : settings.runtime().threads(ParleyThreadRole.READER);
                path = new UdpPath(endpoint, settings.clock(), readers, exception -> {
                    var transport = holder.get();
                    if (transport != null) {
                        transport.failPath(exception);
                    }
                });
            } catch (Throwable failure) {
                endpoint.close();
                throw failure;
            }
            try {
                var transport = new MediaTransport(settings, certificate, null, path, null);
                holder.set(transport);
                path.failure().ifPresent(transport::failPath);
                return transport;
            } catch (Throwable failure) {
                path.close();
                throw failure;
            }
        }

        /// Builds a transport over `path`, a datagram path the application opened: a [UdpPath], a TURN allocation's
        /// channel, a [com.github.auties00.parley.net.DatagramDemux] route, a data channel's datagram view, a
        /// [SwitchableDatagramTransport][com.github.auties00.parley.net.SwitchableDatagramTransport] that
        /// [PathMigration][com.github.auties00.parley.net.PathMigration] moves, an [IceTransport] whose connectivity
        /// the application owns (an [IceAgent] it configured itself, or a [CustomIceTransport]), or a transport of its
        /// own.
        ///
        /// The transport takes the path over: it becomes the path's receiver once an establishment starts, keys it with
        /// [MediaTransport#establishDtlsSrtp(DtlsRole,List,Duration)],
        /// [MediaTransport#establishSdes(SdesCrypto,SdesCrypto,Duration)],
        /// [MediaTransport#establishKeyed(SrtpKeying,Duration)] or [MediaTransport#establishPlain(Duration)], and closes
        /// it when it closes or fails, so `path` belongs to the transport from now on. Only the settings of the keying,
        /// the media and the threads apply: the ICE and UDP settings of this builder are the path's business and are
        /// ignored.
        ///
        /// A [UdpPath] whose socket can no longer be read fails the transport with [MediaTransportFailure.PathFailed],
        /// as in UDP mode: the transport adds a failure listener of its own to the path, beside those of other layers
        /// that follow it, such as a [TransportAssembly] that opened it. The transport adds its own listener to an
        /// [IceTransport]; once the transport is established, the ICE transport turning [IceTransportState#FAILED], or
        /// closing without the transport closing it, fails it as ICE failure does in ICE mode.
        ///
        /// @param path the path, not closed
        /// @return the transport
        /// @throws IllegalStateException if `path` is an ICE transport that is closed; it is left as it was
        public MediaTransport buildOver(DatagramTransport path) {
            Objects.requireNonNull(path, "path cannot be null");
            var transport = new MediaTransport(settings(), certificate(), null, null, path);
            try {
                switch (path) {
                    case IceTransport ice -> ice.addEventListener(transport::onIceEvent);
                    // a socket that can no longer be read fails the transport, as in UDP mode
                    case UdpPath udp -> udp.addFailureListener(transport::failPath);
                    default -> {
                    }
                }
            } catch (Throwable failure) {
                // the transport never took the path: it stops its own threads and leaves the path to its owner
                transport.closed.set(true);
                transport.events.add(STOP);
                transport.watcherWakeups.release();
                throw failure;
            }
            return transport;
        }

        /// {@return a snapshot of the settings a transport keeps}
        private Settings settings() {
            var resolvedClock = clock != null ? clock : runtime != null ? runtime.clock() : MonotonicClock.system();
            ParleyRuntime threads;
            if (threadFactory != null) {
                threads = ParleyRuntime.builder().threads(threadFactory).clock(resolvedClock).build();
            } else if (runtime != null) {
                threads = runtime.clock() == resolvedClock ? runtime : runtime.toBuilder().clock(resolvedClock).build();
            } else {
                threads = ParleyRuntime.builder().threads(DEFAULT_THREAD_FACTORY).clock(resolvedClock).build();
            }
            return new Settings(threads, resolvedClock, dtlsVersions, srtpProfiles, srtpOptions, initialRetransmit,
                    cookieExchange, mediaTimeout, eventListener, rtpReceiver, rtcpReceiver);
        }

        /// {@return the configured stack, the runtime's, or a system one}
        private NetworkStack stack() {
            if (networkStack != null) {
                return networkStack;
            }
            if (threadFactory != null) {
                return NetworkStack.system(threadFactory);
            }
            if (runtime != null) {
                return runtime.networkStackOrSystem();
            }
            return NetworkStack.system(DEFAULT_THREAD_FACTORY);
        }

        /// {@return the configured certificate or a fresh one}
        private DtlsCertificate certificate() {
            return certificate != null ? certificate : DtlsCertificate.generateEcdsa();
        }
    }
}
