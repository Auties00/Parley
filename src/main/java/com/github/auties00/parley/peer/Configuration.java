package com.github.auties00.parley.peer;

import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.cc.CongestionControllerFactory;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.ice.HostCandidatePolicy;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceServer;
import com.github.auties00.parley.ice.IceTcpMux;
import com.github.auties00.parley.ice.IceTransportPolicy;
import com.github.auties00.parley.ice.IceUdpMux;
import com.github.auties00.parley.ice.RemoteAddresses;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.NetworkInterfaceAddress;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.PortRange;
import com.github.auties00.parley.payload.PayloadFormatRegistry;
import com.github.auties00.parley.transport.RtpTransportFactory;
import com.github.auties00.parley.transport.SrtpTransport;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ThreadFactory;
import java.util.function.Consumer;
import java.util.function.Predicate;
import java.util.function.UnaryOperator;

/// The configuration of a [PeerConnection], the W3C `RTCConfiguration` with Parley's own settings.
///
/// [PeerConnection#create(Configuration)] takes it, [PeerConnection#getConfiguration()] returns it and
/// [PeerConnection#setConfiguration(Configuration)] changes the ICE servers, the ICE transport and host candidate
/// policies, the bitrates, the handshake timeout and, before the first local description, the candidate pool size;
/// every other setting is fixed at construction. Build one with [#builder()], or copy one with changes through
/// [#toBuilder()]. Two configurations built with the same settings are equal: the default thread factory and clock
/// are shared instances, a [NetworkStack#system(ThreadFactory)] stack equals another of the same thread factory, and
/// codecs compare their media types without regard to case, so a configuration built afresh, as the W3C
/// `setConfiguration` takes a new dictionary, passes the fixed-setting check as long as it sets no other factory or
/// clock. A thread factory, a clock, an address filter and the muxes compare by identity, a custom network stack by
/// its own `equals`.
///
/// # Server deployments
///
/// A media server or SFU behind a firewall, or on a cloud machine whose interface holds a private address, sets where
/// ICE gathers: [Builder#portRange(PortRange)] keeps every socket in the ports the firewall opens,
/// [Builder#announcedAddresses(Map)] signals the public address a one-to-one NAT maps the host to,
/// [Builder#udpMuxes(List)] and [Builder#tcpMuxes(List)] answer every connection on one shared port, and
/// [Builder#addressFilter(Predicate)] leaves out interfaces such as a container bridge or a VPN.
///
/// {@snippet lang = java :
/// var stack = NetworkStack.system(Thread.ofVirtual().factory());
/// var mux = IceUdpMux.open(stack, new InetSocketAddress(InetAddress.ofLiteral("0.0.0.0"), 3478));
/// var configuration = Configuration.builder()
///         .networkStack(stack)
///         .udpMuxes(List.of(mux))
///         .announcedAddresses(Map.of(InetAddress.ofLiteral("0.0.0.0"), InetAddress.ofLiteral("203.0.113.7")))
///         .tcpCandidates(false)
///         .build();
/// }
///
/// {@snippet lang = java :
/// var configuration = Configuration.builder()
///         .iceServers(IceServer.of("stun:stun.example.org"))
///         .bundlePolicy(BundlePolicy.MAX_BUNDLE)
///         .build();
/// var pc = PeerConnection.create(configuration);
/// }
///
/// @param iceServers           the STUN and TURN servers
/// @param iceTransportPolicy   which candidates ICE may use
/// @param bundlePolicy         how media sections share transports
/// @param rtcpMuxPolicy        the RTCP multiplexing policy
/// @param certificates         the DTLS certificates; empty to generate one ECDSA P-256 certificate per connection
/// @param iceCandidatePoolSize the candidates to gather before the first local description, `0..255`
/// @param hostCandidatePolicy  whether host candidates expose local addresses, hide them behind mDNS names, or are
///                             left out
/// @param networkStack         the sockets ICE, STUN and TURN use, or an empty optional for the JDK's
/// @param threadFactory        the factory of every thread the connection starts, those of its remote tracks' and
///                             DTMF senders' listeners and tone players included; a local track belongs to no
///                             connection, so its listeners' threads come from
///                             [LocalTrack#addListener(java.util.function.Consumer, ThreadFactory)] instead
/// @param clock                the clock timers, DTMF timing and statistics read
/// @param iceLite              whether the connection is an ICE-lite agent (for a server with a public address); a
///                             lite agent signals host candidates only, so it ignores `iceServers` and cannot be
///                             combined with [IceTransportPolicy#RELAY] or [HostCandidatePolicy#NONE]
/// @param dtlsVersions         the DTLS versions offered
/// @param srtpProfiles         the SRTP protection profiles offered, in preference order, each once: the DTLS
///                             `use_srtp` extension lists each profile once (RFC 5764 section 4.1.1)
/// @param codecs               the codecs the application produces and consumes, audio and video, in preference
///                             order, no two equal: a media section lists each format once with one `a=rtpmap`
/// @param headerExtensions     the RTP header extensions offered, each URI once: a media section names an
///                             extension by one id (RFC 8285 section 6), so one URI cannot be offered twice
/// @param remoteTrackMode      how remote tracks deliver media, unless a transceiver chooses its own
/// @param bitrates             the range congestion control keeps the total send bitrate in
/// @param handshakeTimeout     the longest time ICE connectivity plus the DTLS handshake of a transport may take
///                             together, counted from the negotiation that starts them; the SCTP association of the
///                             data channels, which starts once DTLS is connected, is given this long again
/// @param tcpCandidates        whether ICE gathers TCP host candidates (RFC 6544) besides UDP ones
/// @param loopbackCandidates   whether ICE gathers host candidates on loopback interfaces, for peers on one host
/// @param dataChannels         the SCTP association the data channels run on: its port (announced in
///                             `a=sctp-port`), the largest message it accepts (announced in `a=max-message-size`),
///                             its send and receive buffers, the bound on each channel's buffered amount, message
///                             interleaving and a channel event listener; its thread factory is replaced by
///                             `threadFactory` and its clock by `clock`. The connection calls the channel event
///                             listener in order on a thread of its own from `threadFactory`, as it calls its other
///                             listeners, so unlike on a bare
///                             [com.github.auties00.parley.datachannel.SctpTransport] it may block and call back into
///                             the channel; it holds at most [com.github.auties00.parley.event.EventSource#DEFAULT_CAPACITY]
///                             undelivered events, dropping the oldest
/// @param addressFilter        the filter every host address passes before ICE gathers on it
/// @param remoteAddressFilter  the filter the address of every remote candidate passes before ICE checks it
/// @param linkLocalCandidates  whether ICE gathers host candidates on link-local addresses
/// @param virtualInterfaceCandidates whether ICE gathers host candidates on virtual and tunnel interfaces, ranked
///                             below physical ones
/// @param maxCandidatePairs    the most candidate pairs an ICE agent's checklist holds, positive
/// @param networkPollInterval  how often ICE lists the interfaces to follow network changes, or an empty optional
///                             not to follow them
/// @param portRange            the ports every socket and listener ICE and TURN open is bound in, or an empty
///                             optional for ephemeral ports
/// @param announcedAddresses   the public address a one-to-one NAT maps each host address, or a family's wildcard,
///                             to, signaled as a server-reflexive candidate
/// @param udpMuxes             the shared UDP sockets UDP host candidates are gathered on, or empty for sockets of
///                             their own
/// @param tcpMuxes             the shared listening sockets passive TCP host candidates are gathered on, or empty for
///                             listeners of their own
/// @param congestionControllerFactory the factory of the congestion controller of each transport's RTP session,
///                             called with the configuration's bitrates, clock and thread factory and the listeners
///                             the connection allocates its senders' bitrates and handles a pacer failure with
/// @param iceAgentCustomizer   called with the builder of every ICE agent the connection creates, after the
///                             configuration's settings and before the connection's own (its credentials, candidate
///                             pool and event listener), which it cannot change; it sets what the configuration
///                             does not carry, such as timers, nomination, consent or a STUN dialect
/// @param dtlsConfigCustomizer applied to the configuration of every DTLS transport the connection creates, after the
///                             configuration's settings; the connection then puts its certificates back, since they
///                             are the fingerprints its descriptions signal
/// @param rtpTransportFactory  creates the RTP transport of each transport once its DTLS handshake negotiated an SRTP
///                             profile; [RtpTransportFactory#dtlsSrtp()] by default
/// @param packetClassifier     how the ICE agent and the DTLS transport of each transport tell the protocols sharing
///                             their path apart by the first byte; [PacketClassifier#RFC7983] by default
/// @param payloadFormats       the payload formats that take precedence over the built-in ones for the codecs of every
///                             sender, receiver and forwarded stream; empty by default
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
public record Configuration(List<IceServer> iceServers, IceTransportPolicy iceTransportPolicy,
                            BundlePolicy bundlePolicy, RtcpMuxPolicy rtcpMuxPolicy,
                            List<DtlsCertificate> certificates, int iceCandidatePoolSize,
                            HostCandidatePolicy hostCandidatePolicy, Optional<NetworkStack> networkStack,
                            ThreadFactory threadFactory, MonotonicClock clock, boolean iceLite,
                            Set<DtlsVersion> dtlsVersions, List<SrtpProfile> srtpProfiles, List<Codec> codecs,
                            List<RtpHeaderExtensionCapability> headerExtensions, RemoteTrackMode remoteTrackMode,
                            Bitrates bitrates, Duration handshakeTimeout, boolean tcpCandidates,
                            boolean loopbackCandidates, SctpConfig dataChannels,
                            Predicate<? super NetworkInterfaceAddress> addressFilter,
                            Predicate<? super InetSocketAddress> remoteAddressFilter, boolean linkLocalCandidates,
                            boolean virtualInterfaceCandidates, int maxCandidatePairs,
                            Optional<Duration> networkPollInterval, Optional<PortRange> portRange,
                            Map<InetAddress, InetAddress> announcedAddresses, List<IceUdpMux> udpMuxes,
                            List<IceTcpMux> tcpMuxes, CongestionControllerFactory congestionControllerFactory,
                            Consumer<? super IceAgent.Builder> iceAgentCustomizer,
                            UnaryOperator<DtlsConfig> dtlsConfigCustomizer, RtpTransportFactory rtpTransportFactory,
                            PacketClassifier packetClassifier, PayloadFormatRegistry payloadFormats) {
    /// Creates a configuration, copying its collections.
    ///
    /// A certificate that has expired is accepted here: [PeerConnection#create(Configuration)] refuses it, as W3C
    /// `RTCPeerConnection` construction does, while [PeerConnection#setConfiguration(Configuration)] takes the
    /// connection's own certificates after they expired, since the running DTLS sessions keep them.
    ///
    /// @throws IllegalArgumentException if `iceCandidatePoolSize` is outside `0..255`, `dtlsVersions`,
    ///                                  `srtpProfiles` or `codecs` is empty, an `audio/opus` codec states other
    ///                                  than the two channels RFC 7587 section 7 requires, `handshakeTimeout`,
    ///                                  `maxCandidatePairs` or `networkPollInterval` is not positive, an
    ///                                  announced address is of another family than its key, or `iceLite` is
    ///                                  combined with [IceTransportPolicy#RELAY] or [HostCandidatePolicy#NONE],
    ///                                  under which a lite agent would signal no candidate at all,
    ///                                  `headerExtensions` names one URI more than once, `srtpProfiles` names one
    ///                                  profile more than once, or `codecs` holds two equal codecs
    /// @spec https://www.rfc-editor.org/rfc/rfc7587.html RFC 7587: RTP Payload Format for the Opus Speech and Audio Codec
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    /// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
    public Configuration {
        iceServers = List.copyOf(iceServers);
        Objects.requireNonNull(iceTransportPolicy, "iceTransportPolicy cannot be null");
        Objects.requireNonNull(bundlePolicy, "bundlePolicy cannot be null");
        Objects.requireNonNull(rtcpMuxPolicy, "rtcpMuxPolicy cannot be null");
        certificates = List.copyOf(certificates);
        Objects.requireNonNull(hostCandidatePolicy, "hostCandidatePolicy cannot be null");
        Objects.requireNonNull(networkStack, "networkStack cannot be null");
        Objects.requireNonNull(threadFactory, "threadFactory cannot be null");
        Objects.requireNonNull(clock, "clock cannot be null");
        dtlsVersions = Set.copyOf(dtlsVersions);
        srtpProfiles = List.copyOf(srtpProfiles);
        if (Set.copyOf(srtpProfiles).size() != srtpProfiles.size()) {
            throw new IllegalArgumentException("srtpProfiles names a profile more than once: " + srtpProfiles);
        }
        codecs = List.copyOf(codecs);
        if (Set.copyOf(codecs).size() != codecs.size()) {
            throw new IllegalArgumentException("codecs holds two equal codecs: " + codecs);
        }
        headerExtensions = List.copyOf(headerExtensions);
        if (headerExtensions.stream().map(RtpHeaderExtensionCapability::uri).distinct().count()
                != headerExtensions.size()) {
            throw new IllegalArgumentException("headerExtensions names a URI more than once: " + headerExtensions);
        }
        Objects.requireNonNull(remoteTrackMode, "remoteTrackMode cannot be null");
        Objects.requireNonNull(bitrates, "bitrates cannot be null");
        Objects.requireNonNull(handshakeTimeout, "handshakeTimeout cannot be null");
        Objects.requireNonNull(dataChannels, "dataChannels cannot be null");
        Objects.requireNonNull(addressFilter, "addressFilter cannot be null");
        Objects.requireNonNull(remoteAddressFilter, "remoteAddressFilter cannot be null");
        Objects.requireNonNull(networkPollInterval, "networkPollInterval cannot be null");
        Objects.requireNonNull(portRange, "portRange cannot be null");
        announcedAddresses = Map.copyOf(announcedAddresses);
        udpMuxes = List.copyOf(udpMuxes);
        tcpMuxes = List.copyOf(tcpMuxes);
        Objects.requireNonNull(congestionControllerFactory, "congestionControllerFactory cannot be null");
        Objects.requireNonNull(iceAgentCustomizer, "iceAgentCustomizer cannot be null");
        Objects.requireNonNull(dtlsConfigCustomizer, "dtlsConfigCustomizer cannot be null");
        Objects.requireNonNull(rtpTransportFactory, "rtpTransportFactory cannot be null");
        Objects.requireNonNull(packetClassifier, "packetClassifier cannot be null");
        Objects.requireNonNull(payloadFormats, "payloadFormats cannot be null");
        if (maxCandidatePairs < 1) {
            throw new IllegalArgumentException("maxCandidatePairs must be positive");
        }
        if (networkPollInterval.isPresent()
                && (networkPollInterval.get().isNegative() || networkPollInterval.get().isZero())) {
            throw new IllegalArgumentException("networkPollInterval must be positive");
        }
        announcedAddresses.forEach((local, announced) -> {
            if ((local instanceof Inet4Address) != (announced instanceof Inet4Address)) {
                throw new IllegalArgumentException(local + " and " + announced + " are of different families");
            }
        });
        if (iceCandidatePoolSize < 0 || iceCandidatePoolSize > 255) {
            throw new IllegalArgumentException("iceCandidatePoolSize must be within 0..255");
        }
        if (dtlsVersions.isEmpty() || srtpProfiles.isEmpty() || codecs.isEmpty()) {
            throw new IllegalArgumentException("dtlsVersions, srtpProfiles and codecs cannot be empty");
        }
        for (var codec : codecs) {
            if (codec.kind() == MediaKind.AUDIO && codec.name().equalsIgnoreCase("opus") && codec.channelCount() != 2) {
                throw new IllegalArgumentException("an Opus a=rtpmap must state 2 channels (RFC 7587 section 7), "
                        + "whatever the stream carries, as Codec.opus() does: "
                        + codec);
            }
        }
        if (handshakeTimeout.isNegative() || handshakeTimeout.isZero()) {
            throw new IllegalArgumentException("handshakeTimeout must be positive");
        }
        if (iceLite && iceTransportPolicy == IceTransportPolicy.RELAY) {
            throw new IllegalArgumentException("an ICE-lite agent gathers no relayed candidates, so the RELAY policy "
                    + "would leave it nothing to signal");
        }
        if (iceLite && hostCandidatePolicy == HostCandidatePolicy.NONE) {
            throw new IllegalArgumentException("an ICE-lite agent signals host candidates only, so the NONE host "
                    + "candidate policy would leave it nothing to signal");
        }
    }

    /// {@return a builder with the default configuration}
    ///
    /// The defaults are those of the W3C `RTCConfiguration` (no ICE servers, every candidate, `balanced` bundling,
    /// one generated certificate, no candidate pool) plus host candidates with their real addresses, virtual threads,
    /// DTLS 1.2 and 1.3, every SRTP profile with AES-GCM first, every codec Parley packetizes, jitter-buffered
    /// remote tracks, [Bitrates#DEFAULT], a 30-second handshake timeout and TCP candidates, gathered on every
    /// non-link-local address of every interface, virtual ones included, on ephemeral ports, with
    /// [IceAgent#DEFAULT_MAX_CANDIDATE_PAIRS] pairs, no polling of the interfaces, and Google Congestion Control
    /// ([CongestionControllerFactory#gcc()]).
    public static Builder builder() {
        return new Builder();
    }

    /// {@return a builder initialised with this configuration}
    ///
    /// The optional settings it copies go back to their defaults through [Builder#clearNetworkStack()],
    /// [Builder#clearNetworkPollInterval()] and [Builder#clearPortRange()].
    public Builder toBuilder() {
        var builder = new Builder();
        builder.iceServers = iceServers;
        builder.iceTransportPolicy = iceTransportPolicy;
        builder.bundlePolicy = bundlePolicy;
        builder.rtcpMuxPolicy = rtcpMuxPolicy;
        builder.certificates = certificates;
        builder.iceCandidatePoolSize = iceCandidatePoolSize;
        builder.hostCandidatePolicy = hostCandidatePolicy;
        builder.networkStack = networkStack;
        builder.threadFactory = threadFactory;
        builder.clock = clock;
        builder.iceLite = iceLite;
        builder.dtlsVersions = dtlsVersions;
        builder.srtpProfiles = srtpProfiles;
        builder.codecs = codecs;
        builder.headerExtensions = headerExtensions;
        builder.remoteTrackMode = remoteTrackMode;
        builder.bitrates = bitrates;
        builder.handshakeTimeout = handshakeTimeout;
        builder.tcpCandidates = tcpCandidates;
        builder.loopbackCandidates = loopbackCandidates;
        builder.dataChannels = dataChannels;
        builder.addressFilter = addressFilter;
        builder.remoteAddressFilter = remoteAddressFilter;
        builder.linkLocalCandidates = linkLocalCandidates;
        builder.virtualInterfaceCandidates = virtualInterfaceCandidates;
        builder.maxCandidatePairs = maxCandidatePairs;
        builder.networkPollInterval = networkPollInterval;
        builder.portRange = portRange;
        builder.announcedAddresses = announcedAddresses;
        builder.udpMuxes = udpMuxes;
        builder.tcpMuxes = tcpMuxes;
        builder.congestionControllerFactory = congestionControllerFactory;
        builder.iceAgentCustomizer = iceAgentCustomizer;
        builder.dtlsConfigCustomizer = dtlsConfigCustomizer;
        builder.rtpTransportFactory = rtpTransportFactory;
        builder.packetClassifier = packetClassifier;
        builder.payloadFormats = payloadFormats;
        return builder;
    }

    /// Builds [Configuration]s; every setter returns the builder.
    ///
    /// A builder is not safe for concurrent use: one thread sets it up and builds, and the [Configuration] it builds
    /// is immutable, safe to share.
    public static final class Builder {
        /// The ICE servers.
        private List<IceServer> iceServers = List.of();
        /// The ICE transport policy.
        private IceTransportPolicy iceTransportPolicy = IceTransportPolicy.ALL;
        /// The bundle policy.
        private BundlePolicy bundlePolicy = BundlePolicy.BALANCED;
        /// The RTCP multiplexing policy.
        private RtcpMuxPolicy rtcpMuxPolicy = RtcpMuxPolicy.REQUIRE;
        /// The certificates.
        private List<DtlsCertificate> certificates = List.of();
        /// The candidate pool size.
        private int iceCandidatePoolSize;
        /// The host candidate policy.
        private HostCandidatePolicy hostCandidatePolicy = HostCandidatePolicy.EXPOSE;
        /// The network stack, or an empty optional for the JDK's.
        private Optional<NetworkStack> networkStack = Optional.empty();
        /// The thread factory.
        private ThreadFactory threadFactory = DEFAULT_THREAD_FACTORY;
        /// The clock.
        private MonotonicClock clock = MonotonicClock.system();
        /// Whether the connection is ICE-lite.
        private boolean iceLite;
        /// The DTLS versions.
        private Set<DtlsVersion> dtlsVersions = Set.of(DtlsVersion.DTLS_1_2, DtlsVersion.DTLS_1_3);
        /// The SRTP profiles.
        private List<SrtpProfile> srtpProfiles = List.of(SrtpProfile.AEAD_AES_128_GCM, SrtpProfile.AEAD_AES_256_GCM,
                SrtpProfile.AES128_CM_HMAC_SHA1_80, SrtpProfile.AES128_CM_HMAC_SHA1_32);
        /// The codecs.
        private List<Codec> codecs = CodecCatalog.defaultCodecs();
        /// The header extensions.
        private List<RtpHeaderExtensionCapability> headerExtensions = CodecCatalog.defaultHeaderExtensions();
        /// The remote track mode.
        private RemoteTrackMode remoteTrackMode = RemoteTrackMode.JITTER_BUFFERED;
        /// The bitrate range.
        private Bitrates bitrates = Bitrates.DEFAULT;
        /// The handshake timeout.
        private Duration handshakeTimeout = Duration.ofSeconds(30);
        /// Whether ICE gathers TCP candidates.
        private boolean tcpCandidates = true;
        /// Whether ICE gathers loopback candidates.
        private boolean loopbackCandidates;
        /// The data channels' SCTP configuration.
        private SctpConfig dataChannels = DEFAULT_DATA_CHANNELS;
        /// The filter of host addresses.
        private Predicate<? super NetworkInterfaceAddress> addressFilter = EVERY_ADDRESS;
        /// The filter of remote candidate addresses.
        private Predicate<? super InetSocketAddress> remoteAddressFilter = EVERY_REMOTE_ADDRESS;
        /// Whether ICE gathers link-local candidates.
        private boolean linkLocalCandidates;
        /// Whether ICE gathers candidates on virtual interfaces.
        private boolean virtualInterfaceCandidates = true;
        /// The most candidate pairs a checklist holds.
        private int maxCandidatePairs = IceAgent.DEFAULT_MAX_CANDIDATE_PAIRS;
        /// How often the interfaces are listed, or an empty optional.
        private Optional<Duration> networkPollInterval = Optional.empty();
        /// The ports sockets are bound in, or an empty optional.
        private Optional<PortRange> portRange = Optional.empty();
        /// The announced public addresses.
        private Map<InetAddress, InetAddress> announcedAddresses = Map.of();
        /// The shared UDP sockets.
        private List<IceUdpMux> udpMuxes = List.of();
        /// The shared listening sockets.
        private List<IceTcpMux> tcpMuxes = List.of();
        /// The factory of each transport's congestion controller.
        private CongestionControllerFactory congestionControllerFactory = CongestionControllerFactory.gcc();
        /// The customizer of each ICE agent's builder.
        private Consumer<? super IceAgent.Builder> iceAgentCustomizer = NO_ICE_CUSTOMIZATION;
        /// The customizer of each DTLS transport's configuration.
        private UnaryOperator<DtlsConfig> dtlsConfigCustomizer = NO_DTLS_CUSTOMIZATION;
        /// The factory of each transport's RTP transport.
        private RtpTransportFactory rtpTransportFactory = RtpTransportFactory.dtlsSrtp();
        /// The classifier of each transport's path.
        private PacketClassifier packetClassifier = PacketClassifier.RFC7983;
        /// The payload formats that take precedence over the built-in ones.
        private PayloadFormatRegistry payloadFormats = PayloadFormatRegistry.empty();

        /// The ICE customizer every builder starts with, one instance so configurations built apart compare equal.
        private static final Consumer<IceAgent.Builder> NO_ICE_CUSTOMIZATION = _ -> {
        };

        /// The DTLS customizer every builder starts with, one instance so configurations built apart compare equal.
        private static final UnaryOperator<DtlsConfig> NO_DTLS_CUSTOMIZATION = UnaryOperator.identity();

        /// The address filter every builder starts with, one instance so configurations built apart compare equal.
        private static final Predicate<NetworkInterfaceAddress> EVERY_ADDRESS = _ -> true;

        /// The remote address filter every builder starts with, one instance so configurations built apart compare
        /// equal.
        private static final Predicate<InetSocketAddress> EVERY_REMOTE_ADDRESS = _ -> true;

        /// The thread factory every builder starts with: virtual threads named `parley-<n>`, one numbering shared by
        /// every connection; one instance, so configurations built apart compare equal.
        private static final ThreadFactory DEFAULT_THREAD_FACTORY = Thread.ofVirtual().name("parley-", 0).factory();
        /// The data channel configuration every builder starts with, one instance for the same reason.
        private static final SctpConfig DEFAULT_DATA_CHANNELS = SctpConfig.defaults();

        /// Creates a builder with the defaults.
        private Builder() {
        }

        /// Sets the STUN and TURN servers.
        ///
        /// @param servers the servers
        /// @return this builder
        public Builder iceServers(IceServer... servers) {
            return iceServers(List.of(servers));
        }

        /// Sets the STUN and TURN servers.
        ///
        /// @param servers the servers
        /// @return this builder
        public Builder iceServers(List<IceServer> servers) {
            iceServers = List.copyOf(servers);
            return this;
        }

        /// Sets which candidates ICE may use.
        ///
        /// @param policy the policy; `RELAY` uses TURN candidates only
        /// @return this builder
        public Builder iceTransportPolicy(IceTransportPolicy policy) {
            iceTransportPolicy = Objects.requireNonNull(policy, "policy cannot be null");
            return this;
        }

        /// Sets how media sections share transports.
        ///
        /// @param policy the policy
        /// @return this builder
        public Builder bundlePolicy(BundlePolicy policy) {
            bundlePolicy = Objects.requireNonNull(policy, "policy cannot be null");
            return this;
        }

        /// Sets the RTCP multiplexing policy.
        ///
        /// @param policy the policy
        /// @return this builder
        public Builder rtcpMuxPolicy(RtcpMuxPolicy policy) {
            rtcpMuxPolicy = Objects.requireNonNull(policy, "policy cannot be null");
            return this;
        }

        /// Sets the DTLS certificates, which the connection presents and fingerprints in its descriptions.
        ///
        /// @param newCertificates the certificates; empty to generate one
        /// @return this builder
        public Builder certificates(List<DtlsCertificate> newCertificates) {
            certificates = List.copyOf(newCertificates);
            return this;
        }

        /// Sets how many candidates to gather before the first local description.
        ///
        /// @param size the pool size, `0..255`
        /// @return this builder
        public Builder iceCandidatePoolSize(int size) {
            iceCandidatePoolSize = size;
            return this;
        }

        /// Sets whether host candidates expose local addresses.
        ///
        /// @param policy the policy
        /// @return this builder
        public Builder hostCandidatePolicy(HostCandidatePolicy policy) {
            hostCandidatePolicy = Objects.requireNonNull(policy, "policy cannot be null");
            return this;
        }

        /// Sets the network stack every socket of the connection goes through, to route it through a proxy or pick
        /// interfaces.
        ///
        /// @param stack the network stack
        /// @return this builder
        public Builder networkStack(NetworkStack stack) {
            networkStack = Optional.of(Objects.requireNonNull(stack, "stack cannot be null"));
            return this;
        }

        /// Restores the default network stack, the JDK's sockets, undoing [#networkStack(NetworkStack)] or the stack
        /// a builder of [Configuration#toBuilder()] copied.
        ///
        /// @return this builder
        public Builder clearNetworkStack() {
            networkStack = Optional.empty();
            return this;
        }

        /// Sets the factory of every thread the connection starts, those of its remote tracks' and DTMF senders'
        /// listeners and tone players included.
        ///
        /// A local track belongs to no connection, so its listeners' threads come from
        /// [LocalTrack#addListener(java.util.function.Consumer, ThreadFactory)] instead. On Windows the writer thread
        /// of each ICE-TCP and TURN TCP or TLS connection is a platform thread when the factory makes virtual ones,
        /// named as the factory named it, since two virtual threads parked on one socket can lose a wakeup there and
        /// stall the connection for good.
        ///
        /// @param factory the factory
        /// @return this builder
        public Builder threadFactory(ThreadFactory factory) {
            threadFactory = Objects.requireNonNull(factory, "factory cannot be null");
            return this;
        }

        /// Sets the clock timers, DTMF timing and statistics read.
        ///
        /// @param newClock the clock
        /// @return this builder
        public Builder clock(MonotonicClock newClock) {
            clock = Objects.requireNonNull(newClock, "newClock cannot be null");
            return this;
        }

        /// Makes the connection an ICE-lite agent, which answers connectivity checks but sends none and gathers
        /// host candidates only; for a server with a public address, such as an SFU.
        ///
        /// A lite agent contacts none of the [ICE servers][#iceServers(List)], and [#build()] refuses it together
        /// with [IceTransportPolicy#RELAY] or [HostCandidatePolicy#NONE], which would leave it no candidate to
        /// signal.
        ///
        /// @param lite whether the connection is ICE-lite
        /// @return this builder
        public Builder iceLite(boolean lite) {
            iceLite = lite;
            return this;
        }

        /// Sets the DTLS versions offered.
        ///
        /// @param versions the versions, at least one
        /// @return this builder
        public Builder dtlsVersions(Set<DtlsVersion> versions) {
            dtlsVersions = Set.copyOf(versions);
            return this;
        }

        /// Sets the SRTP protection profiles offered, in preference order; [#build()] refuses a list that names one
        /// profile more than once, as the DTLS `use_srtp` extension lists each once (RFC 5764 section 4.1.1).
        ///
        /// @param profiles the profiles, at least one
        /// @return this builder
        /// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
        public Builder srtpProfiles(List<SrtpProfile> profiles) {
            srtpProfiles = List.copyOf(profiles);
            return this;
        }

        /// Sets the codecs the application produces and consumes, in preference order; [#build()] refuses a list
        /// holding two equal codecs (by [Codec#equals(Object)]), as a media section lists each format once with one
        /// `a=rtpmap`.
        ///
        /// Each must be a format Parley packetizes; retransmission (`video/rtx`), redundancy (`audio/red`,
        /// `video/red`) and FEC (`video/ulpfec`, and FlexFEC as `video/flexfec-03` or the RFC 8627 `video/flexfec`)
        /// are enabled by listing them. A video section that negotiates RED and ULPFEC protects with ULPFEC; one
        /// that negotiates FlexFEC and no ULPFEC protects with FlexFEC, which a simulcast sender does not send.
        ///
        /// @param newCodecs the codecs, at least one
        /// @return this builder
        /// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
        public Builder codecs(List<Codec> newCodecs) {
            codecs = List.copyOf(newCodecs);
            return this;
        }

        /// Sets the RTP header extensions offered; [#build()] refuses a list that names one URI more than once, as a
        /// media section gives each extension one id (RFC 8285 section 6).
        ///
        /// @param extensions the extensions
        /// @return this builder
        public Builder headerExtensions(List<RtpHeaderExtensionCapability> extensions) {
            headerExtensions = List.copyOf(extensions);
            return this;
        }

        /// Sets how remote tracks deliver media, unless a transceiver chooses its own.
        ///
        /// @param mode the mode
        /// @return this builder
        public Builder remoteTrackMode(RemoteTrackMode mode) {
            remoteTrackMode = Objects.requireNonNull(mode, "mode cannot be null");
            return this;
        }

        /// Sets the range congestion control keeps the total send bitrate in, and where it starts.
        ///
        /// @param newBitrates the range
        /// @return this builder
        public Builder bitrates(Bitrates newBitrates) {
            bitrates = Objects.requireNonNull(newBitrates, "newBitrates cannot be null");
            return this;
        }

        /// Sets whether ICE gathers TCP host candidates (passive and active, RFC 6544) besides UDP ones; on by
        /// default.
        ///
        /// @param enabled whether TCP candidates are gathered
        /// @return this builder
        /// @spec https://www.rfc-editor.org/rfc/rfc6544.html RFC 6544: TCP Candidates with Interactive Connectivity Establishment (ICE)
        public Builder tcpCandidates(boolean enabled) {
            tcpCandidates = enabled;
            return this;
        }

        /// Sets whether ICE gathers host candidates on loopback interfaces; off by default, on for two peers in one
        /// host or one test.
        ///
        /// @param enabled whether loopback candidates are gathered
        /// @return this builder
        public Builder loopbackCandidates(boolean enabled) {
            loopbackCandidates = enabled;
            return this;
        }

        /// Sets a filter every host address must pass before ICE gathers on it, such as one that leaves out a
        /// container bridge or a VPN interface; every address passes by default.
        ///
        /// @param filter the filter
        /// @return this builder
        public Builder addressFilter(Predicate<? super NetworkInterfaceAddress> filter) {
            addressFilter = Objects.requireNonNull(filter, "filter cannot be null");
            return this;
        }

        /// Sets a filter the address of every remote candidate must pass before ICE pairs and checks it, signaled,
        /// trickled and peer-reflexive alike; every address passes by default.
        ///
        /// A server that accepts offers from anyone sets one, such as [RemoteAddresses#publicOnly()], so a peer
        /// cannot make it send checks, and open TCP connections, to the private networks it can reach.
        ///
        /// @param filter the filter, given the candidate's address and port
        /// @return this builder
        /// @see IceAgent.Builder#remoteAddressFilter(Predicate)
        public Builder remoteAddressFilter(Predicate<? super InetSocketAddress> filter) {
            remoteAddressFilter = Objects.requireNonNull(filter, "filter cannot be null");
            return this;
        }

        /// Sets whether ICE gathers host candidates on link-local addresses (`169.254.0.0/16`, `fe80::/10`); off by
        /// default.
        ///
        /// @param enabled whether link-local candidates are gathered
        /// @return this builder
        public Builder linkLocalCandidates(boolean enabled) {
            linkLocalCandidates = enabled;
            return this;
        }

        /// Sets whether ICE gathers host candidates on virtual and tunnel interfaces (VPNs, container bridges),
        /// ranked below physical ones; on by default.
        ///
        /// @param enabled whether virtual interfaces are gathered on
        /// @return this builder
        public Builder virtualInterfaceCandidates(boolean enabled) {
            virtualInterfaceCandidates = enabled;
            return this;
        }

        /// Sets the most candidate pairs an ICE agent's checklist holds, [IceAgent#DEFAULT_MAX_CANDIDATE_PAIRS] by
        /// default.
        ///
        /// @param limit the limit, positive
        /// @return this builder
        /// @throws IllegalArgumentException if `limit` is not positive
        /// @see IceAgent.Builder#maxCandidatePairs(int)
        public Builder maxCandidatePairs(int limit) {
            if (limit < 1) {
                throw new IllegalArgumentException("maxCandidatePairs must be positive: " + limit);
            }
            maxCandidatePairs = limit;
            return this;
        }

        /// Has ICE follow changes of the host's interfaces by listing them every `pollInterval`, so a handover
        /// trickles candidates of new addresses and drops those of gone ones without an ICE restart; off by default.
        ///
        /// @param pollInterval the interval, positive
        /// @return this builder
        /// @throws IllegalArgumentException if `pollInterval` is zero or negative
        /// @see IceAgent.Builder#networkPollInterval(Duration)
        public Builder networkPollInterval(Duration pollInterval) {
            Objects.requireNonNull(pollInterval, "pollInterval cannot be null");
            if (pollInterval.isNegative() || pollInterval.isZero()) {
                throw new IllegalArgumentException("pollInterval must be positive: " + pollInterval);
            }
            networkPollInterval = Optional.of(pollInterval);
            return this;
        }

        /// Stops ICE from following changes of the host's interfaces, the default, undoing
        /// [#networkPollInterval(Duration)] or the interval a builder of [Configuration#toBuilder()] copied.
        ///
        /// @return this builder
        public Builder clearNetworkPollInterval() {
            networkPollInterval = Optional.empty();
            return this;
        }

        /// Binds every UDP socket and TCP listener ICE and TURN open in `range` instead of on an ephemeral port, as a
        /// server behind a firewall that opens only those ports needs; ephemeral ports by default.
        ///
        /// @param range the ports
        /// @return this builder
        /// @see NetworkStack#withPortRange(PortRange)
        public Builder portRange(PortRange range) {
            portRange = Optional.of(Objects.requireNonNull(range, "range cannot be null"));
            return this;
        }

        /// Restores ephemeral ports, the default, undoing [#portRange(PortRange)] or the range a builder of
        /// [Configuration#toBuilder()] copied.
        ///
        /// @return this builder
        public Builder clearPortRange() {
            portRange = Optional.empty();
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
            var copy = Map.copyOf(addresses);
            copy.forEach((local, announced) -> {
                if ((local instanceof Inet4Address) != (announced instanceof Inet4Address)) {
                    throw new IllegalArgumentException(local + " and " + announced + " are of different families");
                }
            });
            announcedAddresses = copy;
            return this;
        }

        /// Gathers the UDP host candidates on shared sockets, so every connection answers on the muxes' ports; none
        /// by default.
        ///
        /// A mux serves one connection for each remote transport address: a peer must not reach it from one socket
        /// for two connections, as a peer that also puts its connections on one mux does. The second connection
        /// from an address fails instead of connecting.
        ///
        /// @param muxes the muxes, which the application opens before the connections and closes after them
        /// @return this builder
        /// @see IceAgent.Builder#udpMuxes(List)
        public Builder udpMuxes(List<IceUdpMux> muxes) {
            udpMuxes = List.copyOf(muxes);
            return this;
        }

        /// Gathers the passive TCP host candidates on shared listening sockets; none by default.
        ///
        /// @param muxes the muxes, which the application opens before the connections and closes after them
        /// @return this builder
        /// @see IceAgent.Builder#tcpMuxes(List)
        public Builder tcpMuxes(List<IceTcpMux> muxes) {
            tcpMuxes = List.copyOf(muxes);
            return this;
        }

        /// Sets the longest time ICE connectivity plus the DTLS handshake of a transport may take together, counted
        /// from the negotiation that starts them, `30` seconds unless set.
        ///
        /// The SCTP association of the data channels starts once DTLS is connected, possibly after a later
        /// negotiation, and is given this long again to come up.
        ///
        /// @param timeout the timeout, positive
        /// @return this builder
        public Builder handshakeTimeout(Duration timeout) {
            handshakeTimeout = Objects.requireNonNull(timeout, "timeout cannot be null");
            return this;
        }

        /// Sets the SCTP association the data channels run on, [SctpConfig#defaults()] unless set: a server bounds
        /// the memory each connection's channels may hold here, and an application that sends large messages raises
        /// the size it announces.
        ///
        /// @param config the association's configuration; its thread factory and clock are replaced by the connection's
        /// @return this builder
        public Builder dataChannels(SctpConfig config) {
            dataChannels = Objects.requireNonNull(config, "config cannot be null");
            return this;
        }

        /// Sets the factory of the congestion controller of each transport's RTP session;
        /// [CongestionControllerFactory#gcc()] unless set.
        ///
        /// The connection calls it each time it wires a transport's RTP session, with a configuration that carries
        /// the [#bitrates(Bitrates)], the [#clock(MonotonicClock)], the [#threadFactory(ThreadFactory)] and the
        /// listeners through which the connection splits each new target among its senders and fails the transport
        /// when the pacer stops; a controller of the application's own honours them as
        /// [CongestionControllerFactory#create(CongestionConfig)] requires. The connection closes the controller with
        /// the transport, and takes its target, its pacer and its bytes in flight for the senders' encodings and the
        /// statistics.
        ///
        /// @param factory the factory
        /// @return this builder
        public Builder congestionControllerFactory(CongestionControllerFactory factory) {
            congestionControllerFactory = Objects.requireNonNull(factory, "factory cannot be null");
            return this;
        }

        /// Sets what every ICE agent the connection creates is customized with, beyond what this configuration
        /// carries; nothing unless set.
        ///
        /// The connection calls `customizer` with each agent's builder after it applied this configuration's settings
        /// and before it sets the agent's credentials, candidate pool size and event listener, which stay the
        /// connection's. It runs on the thread that creates the transport, under the connection's operation, so it
        /// must not block.
        ///
        /// {@snippet lang = java :
        /// var configuration = Configuration.builder()
        ///         .iceAgentCustomizer(agent -> agent
        ///                 .nomination(Nomination.AGGRESSIVE)
        ///                 .consent(ConsentPolicy.every(Duration.ofSeconds(2), Duration.ofSeconds(10))))
        ///         .build();
        /// }
        ///
        /// @param customizer the customizer
        /// @return this builder
        public Builder iceAgentCustomizer(Consumer<? super IceAgent.Builder> customizer) {
            iceAgentCustomizer = Objects.requireNonNull(customizer, "customizer cannot be null");
            return this;
        }

        /// Sets what the configuration of every DTLS transport the connection creates is customized with, beyond
        /// what this configuration carries; nothing unless set.
        ///
        /// The connection applies `customizer` to each transport's configuration after this configuration's
        /// certificates, SRTP profiles, versions, clock, thread factory and [classifier][#packetClassifier(PacketClassifier)],
        /// and then puts the certificates back, since its descriptions signal their fingerprints. The result may
        /// change anything else, such as the cipher suites, groups, signature schemes, exporter labels, hello
        /// extensions or retransmission timer.
        ///
        /// @param customizer the customizer, which must not return `null`
        /// @return this builder
        public Builder dtlsConfigCustomizer(UnaryOperator<DtlsConfig> customizer) {
            dtlsConfigCustomizer = Objects.requireNonNull(customizer, "customizer cannot be null");
            return this;
        }

        /// Sets the factory of the RTP transport of each transport, called once its DTLS handshake negotiated an
        /// SRTP profile; [RtpTransportFactory#dtlsSrtp()] unless set.
        ///
        /// @param factory the factory
        /// @return this builder
        public Builder rtpTransportFactory(RtpTransportFactory factory) {
            rtpTransportFactory = Objects.requireNonNull(factory, "factory cannot be null");
            return this;
        }

        /// Sets how the ICE agent and the DTLS transport of each transport tell the protocols sharing their path
        /// apart by the first byte; [PacketClassifier#RFC7983] unless set.
        ///
        /// A classifier that routes a first byte to a custom class sends those datagrams past DTLS to the RTP
        /// transport's [other receiver][SrtpTransport#setOtherReceiver(com.github.auties00.parley.net.PacketReceiver)],
        /// which an [RTP transport factory][#rtpTransportFactory(RtpTransportFactory)] sets.
        ///
        /// @param classifier the classifier
        /// @return this builder
        public Builder packetClassifier(PacketClassifier classifier) {
            packetClassifier = Objects.requireNonNull(classifier, "classifier cannot be null");
            return this;
        }

        /// Sets the payload formats that take precedence over the built-in ones, by media type, for the codecs of
        /// every sender, receiver and forwarded stream; none unless set.
        ///
        /// A codec whose media type the registry names is packetized, depacketized and assembled through the
        /// registry's format, which is resolved once when a stream is built.
        ///
        /// @param registry the registry
        /// @return this builder
        public Builder payloadFormats(PayloadFormatRegistry registry) {
            payloadFormats = Objects.requireNonNull(registry, "registry cannot be null");
            return this;
        }

        /// {@return the configuration}
        ///
        /// An expired certificate is accepted here; [PeerConnection#create(Configuration)] refuses it.
        ///
        /// @throws IllegalArgumentException as the record constructor does
        public Configuration build() {
            return new Configuration(iceServers, iceTransportPolicy, bundlePolicy, rtcpMuxPolicy, certificates,
                    iceCandidatePoolSize, hostCandidatePolicy, networkStack, threadFactory, clock, iceLite,
                    dtlsVersions, srtpProfiles, codecs, headerExtensions, remoteTrackMode, bitrates, handshakeTimeout,
                    tcpCandidates, loopbackCandidates, dataChannels, addressFilter, remoteAddressFilter,
                    linkLocalCandidates,
                    virtualInterfaceCandidates, maxCandidatePairs, networkPollInterval, portRange, announcedAddresses,
                    udpMuxes, tcpMuxes, congestionControllerFactory, iceAgentCustomizer, dtlsConfigCustomizer,
                    rtpTransportFactory, packetClassifier, payloadFormats);
        }
    }
}
