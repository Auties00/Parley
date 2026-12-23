package com.github.auties00.parley.peer;

import com.github.auties00.parley.net.OwnedPacketReceiver;
import com.github.auties00.parley.net.PacketArrivalSink;
import com.github.auties00.parley.cc.AllocationKey;
import com.github.auties00.parley.cc.BitrateAllocator;
import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.cc.CongestionControlFeedbackGenerator;
import com.github.auties00.parley.cc.CongestionController;
import com.github.auties00.parley.cc.EncodingDemand;
import com.github.auties00.parley.cc.RembGenerator;
import com.github.auties00.parley.cc.TargetBitrate;
import com.github.auties00.parley.cc.TransportFeedbackGenerator;
import com.github.auties00.parley.datachannel.DataChannel;
import com.github.auties00.parley.datachannel.DataChannelEvent;
import com.github.auties00.parley.datachannel.DataChannelInit;
import com.github.auties00.parley.datachannel.DataChannelState;
import com.github.auties00.parley.datachannel.DataChannelStatistics;
import com.github.auties00.parley.datachannel.SctpConfig;
import com.github.auties00.parley.datachannel.SctpTransport;
import com.github.auties00.parley.datachannel.SctpTransportException;
import com.github.auties00.parley.datachannel.SctpTransportState;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsFingerprint;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.ice.IceAgent;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceCandidatePair;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceEvent;
import com.github.auties00.parley.ice.IceException;
import com.github.auties00.parley.ice.IceParameters;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.jitter.FeedbackSink;
import com.github.auties00.parley.jitter.SyncGroup;
import com.github.auties00.parley.jitter.VideoAssemblerConfig;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.AudioFrameMetadata;
import com.github.auties00.parley.media.Av1FrameMetadata;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.CustomFrameMetadata;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.FrameMetadata;
import com.github.auties00.parley.media.GenericFrameMetadata;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.H265FrameMetadata;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Priority;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.NetworkStack;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.payload.DepacketizerConfig;
import com.github.auties00.parley.payload.DtmfToneSequence;
import com.github.auties00.parley.payload.OpusParameters;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.payload.PayloadFormat;
import com.github.auties00.parley.payload.PayloadFormatException;
import com.github.auties00.parley.payload.TelephoneEvent;
import com.github.auties00.parley.payload.TelephoneEventFormat;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.SequenceNumbers;
import com.github.auties00.parley.rtp.extension.ColorSpace;
import com.github.auties00.parley.rtp.extension.HeaderExtension;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.VideoContentType;
import com.github.auties00.parley.rtp.extension.VideoLayersAllocation;
import com.github.auties00.parley.rtp.extension.VideoOrientation;
import com.github.auties00.parley.rtp.rtcp.Bye;
import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.FecConfig;
import com.github.auties00.parley.rtp.session.FeedbackMechanism;
import com.github.auties00.parley.rtp.session.FrameTransform;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;
import com.github.auties00.parley.rtp.session.PacketArrival;
import com.github.auties00.parley.rtp.session.ReceiveStreamConfig;
import com.github.auties00.parley.rtp.session.RedConfig;
import com.github.auties00.parley.rtp.session.RtcpConfig;
import com.github.auties00.parley.rtp.session.RtpReceiveStream;
import com.github.auties00.parley.rtp.session.RtpRoutingTable;
import com.github.auties00.parley.rtp.session.RtpSendStream;
import com.github.auties00.parley.rtp.session.RtpSession;
import com.github.auties00.parley.rtp.session.SendStreamConfig;
import com.github.auties00.parley.rtp.session.SendStreamStatistics;
import com.github.auties00.parley.rtp.session.SentPacket;
import com.github.auties00.parley.rtp.session.SsrcChange;
import com.github.auties00.parley.rtp.session.TransportFeedbackObserver;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.stats.RtcStats;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.Timeouts;
import com.github.auties00.parley.transport.RtpTransport;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.SrtpTransport;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.BiConsumer;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.IntConsumer;
import java.util.stream.Collectors;

/// The production [PeerBackend]: one ICE agent, DTLS transport, SRTP transport, RTP session and congestion
/// controller per negotiated transport, one SCTP association for the data channels, and the wiring from senders and
/// receivers to RTP streams through the payload formats and jitter buffers.
///
/// @implNote This implementation creates the ICE agent and the DTLS and SRTP layers of a transport when a local
/// description first names it, so candidates trickle while the answer is on its way. One connector thread per
/// transport, from the configured factory, waits for ICE and runs the DTLS handshake; the SCTP association starts
/// separately, on its own thread, as soon as both a data section is negotiated on a connected transport and it has
/// not started, whichever comes last, so a data channel added to a media-only connection by a later negotiation
/// opens, and a later negotiation restarts an association the peer closed. The association exists from the first
/// data channel on, over a datagram path attached to the DTLS transport the negotiation picks, so channels can be
/// created before the first offer as the W3C API allows.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
/// @spec https://www.rfc-editor.org/rfc/rfc8834.html RFC 8834: Media Transport and Use of RTP in WebRTC
/// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc8261.html RFC 8261: Datagram Transport Layer Security (DTLS) Encapsulation of SCTP Packets
/// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
/// @spec https://www.rfc-editor.org/rfc/rfc7667.html RFC 7667: RTP Topologies
final class TransportBackend implements PeerBackend {
    private static final System.Logger LOGGER = ContextLogger.of(TransportBackend.class);
    /// The session bandwidth per unit of RTCP bandwidth: RFC 3550 section 6.2 gives RTCP 5% of the session.
    private static final long RTCP_SHARE_INVERSE = 20;
    /// How long the SCTP loop waits before it asks again whether the connection takes a data channel the peer opened.
    private static final Duration ACCEPT_PAUSE = Duration.ofMillis(50);
    /// The longest round-trip time a video assembler takes, the one day its setting allows; the RTP session measures
    /// round trips from report timestamps it sent, so a longer one only follows a peer's bogus delay.
    private static final long MAX_ASSEMBLER_RTT_NANOS = Duration.ofDays(1).toNanos();
    /// The shortest wait of a video assembler for a missing packet, the one of [VideoAssemblerConfig#defaults()].
    private static final Duration MIN_ASSEMBLER_WAIT = Duration.ofMillis(20);
    /// The longest wait of a video assembler for a missing packet, which bounds its three measured round trips: 3 s,
    /// the longest libwebrtc waits for a decodable frame before it asks for a key frame, so NACK and RTX still repair
    /// a loss on a path whose round trip is up to a second; a shorter bound gives up every packet a retransmission
    /// would repair once the round trip exceeds it.
    private static final Duration MAX_ASSEMBLER_WAIT = Duration.ofSeconds(3);
    /// The diagnostic context of the connection, captured when the backend is created; each transport narrows it.
    private final LogContext logContext = LogContext.current();
    /// The lowest bitrate given to an audio encoding whose cap is not lower.
    private static final long MIN_AUDIO_BITRATE = 6_000;
    /// The channel event listener of a configuration that names none, which the backend never starts a thread for.
    private static final BiConsumer<? super DataChannel, ? super DataChannelEvent> NO_CHANNEL_EVENTS =
            SctpConfig.defaults().channelEventListener();
    /// The lowest bitrate given to a video encoding whose cap is not lower.
    private static final long MIN_VIDEO_BITRATE = 30_000;
    /// The highest Opus bitrate, 510 kbit/s (RFC 7587 section 3.1.1), at which an Opus encoding's target is capped
    /// when the peer's format names no `maxaveragebitrate` (section 6.1) and the encoding sets a `maxBitrate`.
    static final long OPUS_MAX_BITRATE = 510_000;
    /// The target of each channel of an Opus encoding without a `maxBitrate` whose peer names no
    /// `maxaveragebitrate`: 32 kbit/s, libwebrtc's default. Left at [#OPUS_MAX_BITRATE], a microphone would take as
    /// large a share of the estimate as a camera of the same priority.
    static final long OPUS_DEFAULT_CHANNEL_BITRATE = 32_000;
    /// The RTP header and extension bytes a media packet is assumed to carry before a stream measured its own: the
    /// 12-byte fixed header and a one-byte extension block of the identifiers, sequence numbers and levels Parley
    /// writes.
    static final int ASSUMED_RTP_OVERHEAD_BYTES = 32;
    /// The media payload a video packet is assumed to carry before its stream measured its own, near the packetizers'
    /// MTU-bound payload size.
    static final int ASSUMED_VIDEO_PAYLOAD_BYTES = 1_100;
    /// The audio packet duration assumed for the payload share before a stream measured its own: 20 ms, Opus's
    /// default frame.
    static final double ASSUMED_AUDIO_PACKET_SECONDS = 0.020;
    /// The sent bytes a stream must add before a new payload share is measured from them.
    static final long PAYLOAD_SHARE_SAMPLE_BYTES = 8_000;
    /// The weight of the previous payload share against a new measurement.
    static final double PAYLOAD_SHARE_SMOOTHING = 0.7;
    /// The lowest payload share an encoder is told, so a burst of retransmissions cannot starve it.
    static final double MIN_PAYLOAD_SHARE = 0.3;
    /// The shortest interval between two refreshes of the encoder targets that no target change triggered: 1 s.
    static final long ENCODER_TARGET_REFRESH_NANOS = 1_000_000_000L;
    /// The orientation a layer signals for a frame that sets none once it signaled one: no rotation or flip.
    private static final VideoOrientation NO_ROTATION = new VideoOrientation(false, false, 0);
    /// The content type a layer signals for a frame that sets none once it signaled one.
    private static final VideoContentType UNSPECIFIED_CONTENT = new VideoContentType(VideoContentType.UNSPECIFIED);
    /// The interval between the RFC 4733 packets of a tone, and between the copies of its end packet: 20 ms, the
    /// audio packet time of a WebRTC call. The end copies keep the tone's call running two intervals past its
    /// duration, time the inter-tone gap that follows absorbs: W3C `insertDTMF` lets the user agent lengthen the gap
    /// by at most one audio packet, so even the shortest gap, 30 ms, ends at most 10 ms late.
    private static final Duration DTMF_PACKET_INTERVAL = Duration.ofMillis(20);
    /// The most closed data channels whose final statistics are kept.
    static final int MAX_CLOSED_CHANNELS = 1024;

    /// The configuration of the connection; replaced by [#updateConfiguration(Configuration)].
    private volatile Configuration configuration;
    /// Where transport events go.
    private final Listener listener;
    /// The certificates the transports present.
    private final List<DtlsCertificate> certificates;
    /// The network stack every socket goes through.
    private final NetworkStack networkStack;
    /// The running transports by id.
    private final Map<String, TransportRuntime> transports = new ConcurrentHashMap<>();
    /// The payload share of each send stream's sending rate, measured from its [RtpSendStream#sentVolume()].
    private final Map<RtpSendStream, PayloadShare> payloadShares = java.util.Collections.synchronizedMap(
            new java.util.WeakHashMap<>());
    /// The views of the transports that ran when the backend closed, by id, which keep reporting their `CLOSED`
    /// state, as webrtc-pc keeps a closed connection's transports.
    private final Map<String, PeerDtlsTransportView> closedViews = new ConcurrentHashMap<>();
    /// The final statistics of the closed transports, their transports, candidates, pairs and certificates, by
    /// transport id: those of a negotiated transport a later answer dropped, kept from its retirement, and those of
    /// the transports that ran when the backend closed, kept from [#close()]. Every later report holds them, as a
    /// transport object has no stated lifetime in webrtc-stats and the RTP streams of a held section keep naming its
    /// transport; a new transport of the same id replaces them.
    private final Map<String, List<RtcStats>> closedTransportStats = new ConcurrentHashMap<>();
    /// The ids the statistics gave the codecs, so a payload type a renegotiation maps to another codec names it
    /// under a new id.
    private final StatsMapper.CodecIds codecIds = new StatsMapper.CodecIds();
    /// The RFC 8888 feedback state of the closed transports that had negotiated that feedback, by id, kept with
    /// their final statistics, which the statistics of the RTP streams still naming them read.
    private final Map<String, ClosedFeedback> closedFeedback = new ConcurrentHashMap<>();
    /// The view of the SCTP transport, one object for as long as the data section stays on one transport, as the
    /// W3C `sctp` attribute returns the same object; guarded by [#dataLock] for writes.
    private volatile PeerSctpTransportView sctpView;
    /// The send streams of each sender, by RTP stream id (`""` without simulcast).
    private final Map<RtpSender, SenderBinding> senders = new ConcurrentHashMap<>();
    /// The receive bindings, by section and layer.
    private final Map<String, ReceiverBinding> receivers = new ConcurrentHashMap<>();
    /// The send bindings of the senders that stopped sending, because the negotiated direction no longer sends, the
    /// transceiver is stopping or a DTLS restart detached them, whose streams the statistics keep reporting with
    /// frozen counters: webrtc-stats deletes an RTP stream object only once its transceiver is stopped. A binding
    /// leaves when its sender sends again or a negotiation stops its transceiver ([#dropStoppedBindings()]).
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    private final Map<RtpSender, SenderBinding> heldSenders = new ConcurrentHashMap<>();
    /// The receive bindings of the sections a stopping transceiver stopped, by section and layer, which the statistics
    /// report until the transceiver is stopped, as for [#heldSenders].
    private final Map<String, ReceiverBinding> heldReceivers = new ConcurrentHashMap<>();
    /// The ICE agents gathering ahead of the first local description, the W3C ICE candidate pool, in the order
    /// transports take them; guarded by [#poolLock].
    private final ArrayDeque<PooledAgent> pool = new ArrayDeque<>();
    /// Guards [#pool] and [#poolDiscarded].
    private final Object poolLock = new Object();
    /// Whether the pool was discarded, once the first local description created its transports or the backend
    /// closed; guarded by [#poolLock].
    private boolean poolDiscarded;
    /// The threads closing the ICE agents the pool released or an answer dropped, which [#close()] waits for.
    private final Set<Thread> closers = ConcurrentHashMap.newKeySet();
    /// Guards the SCTP association's creation, start and replacement.
    private final ReentrantLock dataLock = new ReentrantLock();
    /// The datagram path of the current SCTP association, attached to a DTLS transport after its handshake; each
    /// association gets a path of its own, so one replaced while it still connects keeps sending over the DTLS
    /// association it was started on and never reaches its successor's; guarded by [#dataLock] for writes.
    private volatile DeferredDatagramTransport dataPath;
    /// The data channels, opened locally or by the peer and not closed, with the number their statistics id carries.
    private final Map<DataChannel, Long> channels = new ConcurrentHashMap<>();
    /// The final counters of the closed channels, by the number their statistics id carries, in the order they
    /// closed: reported by every statistics call, without keeping the channels themselves; guarded by
    /// [#closedChannelsLock].
    ///
    /// @implNote This implementation keeps the last [#MAX_CLOSED_CHANNELS] closed channels, so a connection that
    /// opens and closes a channel per request keeps a bounded amount of memory, while the webrtc-stats default keeps a
    /// closed channel's statistics for as long as the connection.
    private final Map<Long, DataChannelStatistics> closedChannels = new LinkedHashMap<>() {
        @Override
        protected boolean removeEldestEntry(Map.Entry<Long, DataChannelStatistics> eldest) {
            return size() > MAX_CLOSED_CHANNELS;
        }
    };
    /// Guards [#closedChannels]; taken after a channel's own lock, never before it.
    private final Object closedChannelsLock = new Object();
    /// The STUN or TURN server each server-reflexive or relayed local candidate came from, by its statistics id,
    /// for each transport id. A transport keeps the candidates of its current ICE generation, of the one a restart
    /// replaces and of its selected pair, the ones its statistics can still report, and none once it is retired.
    private final Map<String, Map<String, URI>> candidateServers = new ConcurrentHashMap<>();
    /// The source of the numbers in the statistics ids of the data channels, unique for the connection's lifetime.
    private final AtomicLong channelSequence = new AtomicLong();
    /// The data channels counted as opened and not yet as closed.
    private final Set<DataChannel> openChannels = ConcurrentHashMap.newKeySet();
    /// The A/V synchronization groups of the received streams, by remote `a=msid` stream id.
    private final Map<String, SyncGroup> syncGroups = new ConcurrentHashMap<>();
    /// The state changes of every SCTP association the backend creates, in order, which the
    /// [PeerSctpTransport#events()] of the connection carry across a restart of the association.
    private final EventSource<SctpTransportState> sctpStates = new EventSource<>();
    /// Guards [#lastSctpState] and orders the changes raised on [#sctpStates] with its end.
    private final Object sctpStateLock = new Object();
    /// The last state [#sctpStates] raised, or `null` before the first; guarded by [#sctpStateLock], so
    /// [#close()] raises the final `CLOSED` once.
    private SctpTransportState lastSctpState;
    /// The transport an applied offer proposes for its data section, or `null` when none does.
    private volatile String proposedDataTransport;
    /// Whether a local offer with a data section was applied and its final answer was not: the peer may apply its
    /// answer, moving the data section onto another transport and retiring the one the association runs on, before
    /// this side does, so the association's writes over that closed DTLS association are dropped meanwhile, as lost
    /// packets, instead of aborting it.
    private volatile boolean dataMayMove;
    /// Whether [#dataMayMove] holds and the pending local offer may also move the data section onto another
    /// transport of the peer: a peer that applies the answer first then aborts the association over the DTLS
    /// association it leaves, so an ABORT read meanwhile is held until the final answer or a rollback.
    private volatile boolean dataMayMoveAway;
    /// The events of every data channel, in order, for the application's channel event listener of
    /// [Configuration#dataChannels()], which runs on a thread of its own so it may block and call back into the
    /// channel; created with the first association; guarded by [#dataLock] for writes.
    private volatile EventSource<ChannelEventDelivery> channelEvents;
    /// The SCTP association, or `null` before the first data channel or data section.
    private volatile SctpTransport sctp;
    /// The association whose start was issued; guarded by [#dataLock].
    private SctpTransport startedAssociation;
    /// The thread starting the association and accepting its channels, or `null`.
    private volatile Thread sctpThread;
    /// The transport the data section runs on, or `null`.
    private volatile String dataTransportId;
    /// The last negotiation applied.
    private volatile Negotiated negotiated;
    /// Whether the backend is closed.
    private volatile boolean closed;
    /// Runs, given the transport's id, before the streams of a keyed transport are wired; a no-op, which a test of
    /// this package replaces with one that throws to drive a wiring failure.
    volatile Consumer<String> wiringFault = transportId -> {
    };

    /// The objects of one transport.
    private static final class TransportRuntime {
        /// The transport id.
        final String id;
        /// The diagnostic context of the transport, bound on its threads and around the creation of its components.
        final LogContext context;
        /// The ICE agent.
        final IceAgent ice;
        /// The DTLS transport over the agent; replaced when the peer restarts DTLS.
        volatile DtlsTransport dtls;
        /// The association a DTLS restart is replacing, from just before it closes until it is replaced, whose
        /// states are no longer the transport's; `null` otherwise.
        volatile DtlsTransport retiredDtls;
        /// The SRTP transport over the DTLS transport, created once the handshake keyed it with the negotiated
        /// options; `null` before.
        volatile RtpTransport srtp;
        /// The application's view of the DTLS and ICE transports.
        final PeerDtlsTransportView view;
        /// The remote parameters the current DTLS handshake was started with, or `null` before the first one;
        /// guarded by [#wiring].
        HandshakeParameters handshake;
        /// The DSCP value applied to the agent's sockets, or `-1` before the first.
        volatile int trafficClass = -1;
        /// The ICE role the last applied negotiation gave the agent, or `null` before the first; a negotiation that
        /// gives the same role leaves the agent in the role its tie-breaker settled a conflict with (RFC 8445
        /// section 7.3.1.1), so a renegotiation never starts the conflict again.
        ///
        /// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
        IceRole negotiatedRole;
        /// The remote candidates handed to the agent in its current remote generation, cleared whenever the agent
        /// drops the generation's candidates (an ICE restart, a rollback of one, new remote credentials), so the
        /// same candidate line reaches the next generation.
        final Set<String> remoteCandidates = ConcurrentHashMap.newKeySet();
        /// Serializes the creation of the RTP session with the wiring of streams to it, and with [#closed].
        final ReentrantLock wiring = new ReentrantLock();
        /// The allocator that splits the transport's target bitrate across its encodings; one per transport, as its
        /// enable hysteresis remembers the layers this transport's last allocation enabled.
        final BitrateAllocator allocator = new BitrateAllocator();
        /// Serializes the transport's allocations, so the last one the encoders hear is of the latest target.
        final ReentrantLock allocation = new ReentrantLock();
        /// The RTP session, once media is negotiated.
        volatile RtpSession session;
        /// The congestion controller of the session.
        volatile CongestionController congestion;
        /// When [TransportBackend#refreshEncoderTargets(TransportRuntime)] last split the target, on the configured
        /// clock.
        volatile long encoderTargetsRefreshed = Long.MIN_VALUE / 2;
        /// The network route of the selected pair, by [TransportBackend#routeOf(IceCandidatePair)], or `null` before
        /// the first.
        volatile String route;
        /// The transport-wide feedback generator of the session, when transport-cc is negotiated.
        volatile TransportFeedbackGenerator feedback;
        /// The REMB generator of the session, when goog-remb is negotiated without transport-cc.
        volatile RembGenerator remb;
        /// The RFC 8888 feedback generator of the session, when `ack ccfb` is negotiated.
        ///
        /// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
        volatile CongestionControlFeedbackGenerator ccfb;
        /// The RFC 8888 feedback messages sent on the transport, kept across a DTLS restart.
        final AtomicLong ccfbMessagesSent = new AtomicLong();
        /// The RFC 8888 feedback messages received on the transport, kept across a DTLS restart.
        final AtomicLong ccfbMessagesReceived = new AtomicLong();
        /// The losses the peer's RFC 8888 feedback reported for each SSRC this side sends, kept across a DTLS restart
        /// as the send streams are.
        final ReportedLossCounter reportedLoss = new ReportedLossCounter();
        /// The extension map of the session.
        volatile HeaderExtensionMap extensions = HeaderExtensionMap.empty();
        /// The send streams a DTLS restart detached, by media SSRC, which the next wiring continues so their
        /// statistics keep growing under the same id; written under [#wiring].
        final Map<Long, RtpSendStream> detachedSendStreams = new HashMap<>();
        /// The send streams of each sender whose negotiated direction stopped sending, by media SSRC, which a later
        /// negotiation that resumes sending on the same SSRC continues so their statistics keep growing under the
        /// same id; written under [#wiring].
        final Map<RtpSender, Map<Long, RtpSendStream>> pausedSendStreams = new HashMap<>();
        /// The thread connecting ICE and DTLS, or `null`; written under [#wiring].
        volatile Thread connector;
        /// Whether the last connector gave up before its DTLS handshake, because ICE failed or did not connect in
        /// time, so the next one retries on a later negotiation; written under [#wiring].
        boolean connectAbandoned;
        /// The DTLS handshake keyed SRTP, so the RTP session may send.
        volatile boolean keyed;
        /// The DTLS handshake completed.
        volatile boolean dtlsConnected;
        /// The DTLS association whose senders and receivers are wired, so its `CONNECTED` state is reported; guarded
        /// by [#dtlsStates].
        DtlsTransport wiredDtls;
        /// The DTLS association whose media path could not be wired, which reported `FAILED` for it, so none of its
        /// later states is reported; guarded by [#dtlsStates].
        DtlsTransport unwiredDtls;
        /// The failed DTLS association whose failure already closed the SCTP association it was to carry, so a second
        /// report of the same failure leaves an association created since alone; guarded by [#dtlsStates].
        DtlsTransport dataFailedDtls;
        /// Serializes the reports of DTLS states with the end of wiring, so `CONNECTED` reaches the connection only
        /// once the media path is ready and never after a later state.
        final Object dtlsStates = new Object();
        /// Whether the transport was closed; written under [#wiring].
        volatile boolean closed;

        TransportRuntime(String id, LogContext context, IceAgent ice, DtlsTransport dtls,
                         PeerDtlsTransportView view) {
            this.id = id;
            this.context = context;
            this.ice = ice;
            this.dtls = dtls;
            this.view = view;
        }
    }

    /// What decides whether a negotiation restarts a transport's DTLS association: the peer's `a=tls-id`, its
    /// fingerprints, the DTLS role, and the peer's ICE credentials and the section carrying the transport, whose
    /// change a peer without `a=tls-id` signals a new association with.
    ///
    /// @param remoteTlsId        the remote `a=tls-id`, if any
    /// @param remoteFingerprints the remote fingerprints
    /// @param role               this side's DTLS role
    /// @param remoteIce          the remote ICE credentials
    /// @param remoteCarrier      the identification tag of the remote section carrying the transport
    private record HandshakeParameters(Optional<String> remoteTlsId, List<SdpAttribute.Fingerprint> remoteFingerprints,
                                       DtlsRole role, Negotiated.IceCredentials remoteIce, String remoteCarrier) {
        /// {@return the parameters a negotiated transport names}
        static HandshakeParameters of(Negotiated.Transport transport) {
            return new HandshakeParameters(transport.remoteTlsId(), transport.remoteFingerprints(),
                    transport.dtlsRole(), transport.remote(), transport.remoteCarrier());
        }
    }

    /// A data channel event on its way to the application's channel event listener.
    private record ChannelEventDelivery(DataChannel channel, DataChannelEvent event) {
    }

    /// The send streams of a sender.
    ///
    /// @param mid         the section
    /// @param transportId the transport
    /// @param kind        the media kind
    /// @param configs     the configuration each stream was built from, by RTP stream id, which a renegotiation
    ///                    compares to tell whether a stream must be rebuilt
    /// @param streams     the streams by RTP stream id (`""` without simulcast)
    /// @param layers      the negotiated layers
    /// @param timelines   the timestamp timeline of each stream, by RTP stream id, kept while the stream continues
    /// @param telephoneEvents the negotiated telephone-event formats the sender's DTMF plays with, which a
    ///                    renegotiation also compares, since the stream configurations do not name them
    /// @param codecs      the negotiated media codecs the sender announces to its track, which a renegotiation also
    ///                    compares, since the stream configurations do not name their format parameters
    /// @param pipeline    the pipeline that feeds the streams, whose per-layer state a stream that continues takes over
    record SenderBinding(String mid, String transportId, MediaKind kind, Map<String, SendStreamConfig> configs,
                         Map<String, RtpSendStream> streams, List<Negotiated.SendLayer> layers,
                         Map<String, RtpTimeline> timelines, List<Negotiated.CodecEntry> telephoneEvents,
                         List<Negotiated.CodecEntry> codecs, SendPipeline pipeline) {
    }

    /// Forwards the key frame requests of one send stream to the sender's track; a record, so two configurations
    /// of the same layer compare equal.
    ///
    /// @param sender the sender
    /// @param rid    the layer
    private record KeyFrameForwarder(RtpSender sender, Optional<String> rid)
            implements java.util.function.Consumer<com.github.auties00.parley.rtp.session.KeyFrameRequest> {
        @Override
        public void accept(com.github.auties00.parley.rtp.session.KeyFrameRequest request) {
            sender.track().ifPresent(track -> track.requestKeyFrameFromNetwork(rid));
        }
    }

    /// One receive stream with its jitter buffer.
    ///
    /// @param mid         the section
    /// @param transportId the transport
    /// @param kind        the media kind
    /// @param rid         the layer
    /// @param stream      the receive stream
    /// @param receiver    the receiver it feeds
    /// @param playout     the audio playout buffers, or `null`
    /// @param assembler   the video frame assemblers, one per video codec the peer sends, or `null`
    /// @param payloadType the payload type of the last media packet received, the first negotiated one before any
    /// @param feedback    the RTCP feedback the peer accepts for the stream's codec
    /// @param syncGroup   the remote `a=msid` stream id whose [SyncGroup] the jitter buffer joined, if any
    /// @param codecs      the negotiated codecs the stream was built for, by payload type, which a renegotiation
    ///                    compares, with the stream's configuration, to tell whether the stream must be rebuilt
    /// @param depacketizer the header extensions the jitter buffers read, which a renegotiation that keeps them
    ///                    unchanged lets the next binding of the source keep the buffers
    /// @param handle      the stream the jitter buffers ask for key frames and retransmissions, which a binding
    ///                    that continues the source points at its own stream
    /// @param source      the media SSRC the packets delivered came from, with the playout counters at its last
    ///                    change
    record ReceiverBinding(String mid, String transportId, MediaKind kind, Optional<String> rid, RtpReceiveStream stream,
                           RtpReceiver receiver, AudioPlayouts playout, VideoAssemblers assembler,
                           java.util.concurrent.atomic.AtomicInteger payloadType, Set<FeedbackMechanism> feedback,
                           Optional<String> syncGroup, Map<Integer, Codec> codecs, DepacketizerConfig depacketizer,
                           java.util.concurrent.atomic.AtomicReference<RtpReceiveStream> handle,
                           SourceTracker source) {
    }

    /// Follows the media SSRC of the packets a receive stream delivers, and keeps the counters of its playout path
    /// at each change, which the inbound statistics of the new SSRC leave out.
    ///
    /// The stream delivers its packets one at a time, in turn, so only one thread observes at a time.
    static final class SourceTracker {
        /// The media SSRC of the last packet delivered, or `-1` before any.
        private volatile long ssrc = -1;
        /// The counters at the last change, or `null` before any.
        private volatile StatsMapper.InboundBaseline baseline;

        /// Notes the SSRC of a delivered packet; the first packet of another SSRC than the last takes `snapshot`
        /// of the counters, before the packet reaches the jitter buffer.
        void observe(long packetSsrc, java.util.function.LongFunction<StatsMapper.InboundBaseline> snapshot) {
            var current = ssrc;
            if (packetSsrc != current) {
                if (current != -1) {
                    baseline = snapshot.apply(packetSsrc);
                }
                ssrc = packetSsrc;
            }
        }

        /// {@return the counters at the last change of SSRC, or an empty optional before any}
        Optional<StatsMapper.InboundBaseline> baseline() {
            return Optional.ofNullable(baseline);
        }
    }

    /// Creates the backend of a connection and starts its candidate pool; when an agent of the pool cannot start,
    /// the agents started before it are closed and the failure propagates.
    TransportBackend(Configuration configuration, Listener listener) {
        this.configuration = configuration;
        this.listener = listener;
        this.certificates = configuration.certificates().isEmpty()
                ? List.of(DtlsCertificate.generateEcdsa()) : configuration.certificates();
        var stack = configuration.networkStack().orElseGet(() -> NetworkStack.system(configuration.threadFactory()));
        this.networkStack = configuration.portRange().map(stack::withPortRange).orElse(stack);
        try {
            fillPool();
        } catch (RuntimeException | Error failure) {
            closePoolAfterFailedStart(failure);
            throw failure;
        }
    }

    /// Closes, on the calling thread, the pooled agents started before the construction of the backend failed: no
    /// object holds such a backend, so nothing else would end their threads and sockets. A failure to close one is
    /// added to `failure`.
    private void closePoolAfterFailedStart(Throwable failure) {
        List<PooledAgent> started;
        synchronized (poolLock) {
            started = List.copyOf(pool);
            pool.clear();
            poolDiscarded = true;
        }
        for (var pooled : started) {
            try {
                pooled.agent().close();
            } catch (RuntimeException exception) {
                failure.addSuppressed(exception);
            }
        }
    }

    /// An ICE agent of the candidate pool, gathering before any transport exists, with the listener that forwards
    /// its events once a transport takes it.
    ///
    /// @param agent    the agent, built with a candidate pool so it holds its candidates back until `gather()`
    /// @param listener the agent's listener
    private record PooledAgent(IceAgent agent, PooledListener listener) {
    }

    /// The listener of a pooled agent: holds the events the agent raises before a transport takes it (the
    /// candidate errors of the pool's gathering, since the agent holds its candidates back itself), then forwards
    /// them, and every later one, to the transport's listener.
    private static final class PooledListener implements Consumer<IceEvent> {
        /// Guards [#held] and [#target].
        private final Object lock = new Object();
        /// The events raised before a transport took the agent.
        private final List<IceEvent> held = new ArrayList<>();
        /// The transport's listener, or `null` while the agent is pooled.
        private Consumer<IceEvent> target;

        @Override
        public void accept(IceEvent event) {
            Consumer<IceEvent> current;
            synchronized (lock) {
                current = target;
                if (current == null) {
                    held.add(event);
                    return;
                }
            }
            current.accept(event);
        }

        /// Forwards the held events to `newTarget`, then every later one.
        void bind(Consumer<IceEvent> newTarget) {
            synchronized (lock) {
                held.forEach(newTarget);
                held.clear();
                target = newTarget;
            }
        }
    }

    /// The arrival observer of a transport's RTP session: hands every received packet to the receive-side feedback
    /// generator the transport negotiated (transport-wide, RFC 8888 or REMB), as primitive values, so the per-packet
    /// receive path allocates nothing for it.
    private static final class ArrivalFeedback implements Consumer<PacketArrival>, PacketArrivalSink {
        private final TransportRuntime runtime;

        ArrivalFeedback(TransportRuntime runtime) {
            this.runtime = runtime;
        }

        @Override
        public void onArrival(long ssrc, int payloadType, int sequence, int sizeBytes, int transportSequence,
                              int absSendTime, long rtpTimestamp, ByteBuffer buffer, long element, long arrivalNanos) {
            var feedback = runtime.feedback;
            if (feedback != null && transportSequence != ABSENT) {
                feedback.onPacketReceived(ssrc, transportSequence, sizeBytes, arrivalNanos);
            }
            var congestionFeedback = runtime.ccfb;
            if (congestionFeedback != null) {
                congestionFeedback.onPacketReceived(ssrc, sequence, arrivalNanos);
            }
            var generator = runtime.remb;
            if (generator != null && absSendTime != ABSENT) {
                generator.onPacketReceived(ssrc, absSendTime, sizeBytes, arrivalNanos);
            }
        }

        /// Takes an arrival as the record a session hands an observer that is not a [PacketArrivalSink]; the session
        /// calls [#onArrival] instead.
        @Override
        public void accept(PacketArrival arrival) {
            onArrival(arrival.ssrc(), arrival.payloadType(), arrival.sequence(), arrival.sizeBytes(),
                    arrival.transportSequence().orElse(ABSENT), arrival.absSendTime().orElse(ABSENT),
                    arrival.rtpTimestamp(), null, 0, arrival.arrivalNanos());
        }
    }

    /// Starts the pooled agents the configuration asks for, unless the pool was discarded or the backend closed.
    private void fillPool() {
        synchronized (poolLock) {
            if (poolDiscarded || closed) {
                return;
            }
            while (pool.size() < configuration.iceCandidatePoolSize()) {
                var pooledListener = new PooledListener();
                var agent = logContext.call(() -> iceAgent(IceParameters.generate(configuration.iceLite()),
                        configuration.iceCandidatePoolSize(), pooledListener));
                pool.add(new PooledAgent(agent, pooledListener));
            }
        }
    }

    /// Takes every pooled agent out of the pool and closes them in the background.
    ///
    /// An agent with a TURN allocation in flight waits for it, and for the deallocation, up to a second each before
    /// its close returns, and the callers run with the connection's lock held (from `setLocalDescription` and
    /// `setConfiguration`), so the agents close on threads of their own, in parallel: the lock is never held while a
    /// slow or unreachable TURN server answers. [#close()] waits for them.
    private void drainPool() {
        List<PooledAgent> drained;
        synchronized (poolLock) {
            drained = List.copyOf(pool);
            pool.clear();
        }
        for (var pooled : drained) {
            var agent = pooled.agent();
            Runnable task = () -> {
                try {
                    agent.close();
                } catch (RuntimeException exception) {
                    LOGGER.log(Level.DEBUG, () -> "a pooled ICE agent failed to close: " + exception);
                } finally {
                    closers.remove(Thread.currentThread());
                }
            };
            var closer = configuration.threadFactory().newThread(logContext.bind(task));
            if (closer == null) {
                task.run();
                continue;
            }
            closers.add(closer);
            closer.start();
        }
    }

    /// Runs each of `tasks` on a thread of its own and waits for all of them; a task the thread factory refuses a
    /// thread runs on the caller's. An interrupt stops the wait, not the tasks, and stays set.
    private void runInParallel(List<Runnable> tasks) {
        var started = new ArrayList<Thread>();
        for (var task : tasks) {
            var thread = configuration.threadFactory().newThread(logContext.bind(task));
            if (thread == null) {
                task.run();
            } else {
                thread.start();
                started.add(thread);
            }
        }
        joinAll(started);
    }

    /// Waits for every one of `threads` to end; an interrupt stops the wait and stays set.
    private static void joinAll(Collection<Thread> threads) {
        for (var thread : threads) {
            try {
                thread.join();
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    @Override
    public void discardCandidatePool() {
        synchronized (poolLock) {
            if (poolDiscarded) {
                return;
            }
            poolDiscarded = true;
        }
        drainPool();
    }

    /// {@inheritDoc}
    ///
    /// @implNote This implementation lists the certificates in reverse configuration order, so the first configured
    /// certificate, which the handshake presents whenever it suits the peer, writes the last `a=fingerprint` lines:
    /// Chrome keeps only the last fingerprint of a section and rejects a certificate any other line names, while
    /// RFC 8122 lets a peer that checks every fingerprint read them in any order.
    /// @spec https://www.rfc-editor.org/rfc/rfc8122.html RFC 8122: Connection-Oriented Media Transport over the Transport Layer Security (TLS) Protocol in the Session Description Protocol (SDP)
    @Override
    public List<SdpAttribute.Fingerprint> fingerprints() {
        var result = new ArrayList<SdpAttribute.Fingerprint>();
        for (var certificate : certificates.reversed()) {
            for (var fingerprint : certificate.fingerprints()) {
                result.add(fingerprint.toSdpAttribute());
            }
        }
        return result;
    }

    @Override
    public boolean startGathering(String transportId, Negotiated.IceCredentials credentials) {
        if (closed) {
            return false;
        }
        var parameters = new IceParameters(credentials.usernameFragment(), credentials.password(),
                configuration.iceLite());
        var existing = transports.get(transportId);
        if (existing != null) {
            var current = existing.ice.localParameters();
            if (!current.usernameFragment().equals(parameters.usernameFragment())
                    || !current.password().equals(parameters.password())) {
                forgetCandidateServers(existing, current.usernameFragment(), parameters.usernameFragment());
                existing.ice.restart(parameters);
                existing.remoteCandidates.clear();
                return true;
            }
            return false;
        }
        closedTransportStats.remove(transportId);
        closedFeedback.remove(transportId);
        var context = logContext.withTransport(transportId);
        var runtime = context.call(() -> createRuntime(transportId, context, parameters));
        listenTo(runtime, runtime.dtls);
        transports.put(transportId, runtime);
        runtime.ice.gather();
        return true;
    }

    /// Forgets the servers of the local candidates of the ICE generations a restart of `runtime` leaves behind:
    /// every one but the generation it replaces, the new one, which a cancelled restart returns to, and that of
    /// the selected pair, which keeps carrying data until a pair of the new generation is selected.
    private void forgetCandidateServers(TransportRuntime runtime, String current, String next) {
        var servers = candidateServers.get(runtime.id);
        if (servers == null) {
            return;
        }
        var currentPrefix = StatsMapper.localCandidateIdPrefix(runtime.id, current);
        var nextPrefix = StatsMapper.localCandidateIdPrefix(runtime.id, next);
        var selectedPrefix = runtime.ice.selectedPair().flatMap(pair -> pair.local().usernameFragment())
                .map(ufrag -> StatsMapper.localCandidateIdPrefix(runtime.id, ufrag)).orElse(currentPrefix);
        servers.keySet().removeIf(id -> !id.startsWith(currentPrefix) && !id.startsWith(nextPrefix)
                && !id.startsWith(selectedPrefix));
    }

    @Override
    public void discardTransport(String transportId) {
        if (closed) {
            return;
        }
        retire(transports.remove(transportId));
    }

    @Override
    public void cancelIceRestart(String transportId, Negotiated.IceCredentials credentials) {
        if (closed || !transports.containsKey(transportId) || !startGathering(transportId, credentials)) {
            return;
        }
        var runtime = transports.get(transportId);
        var outcome = negotiated;
        if (outcome == null) {
            return;
        }
        for (var transport : outcome.transports()) {
            if (transport.id().equals(transportId) && transport.local().equals(credentials)) {
                setRemoteParameters(runtime, new IceParameters(transport.remote().usernameFragment(),
                        transport.remote().password(), transport.remoteLite()), false);
                for (var candidate : transport.remoteCandidates()) {
                    addRemoteCandidate(transportId, candidate);
                }
                if (transport.remoteComplete()) {
                    runtime.ice.endOfRemoteCandidates();
                }
            }
        }
    }

    /// {@return an ICE agent of the current configuration with `parameters`, which gathers from construction and
    /// holds its candidates back until `gather()` when `poolSize` is positive}
    private IceAgent iceAgent(IceParameters parameters, int poolSize, Consumer<IceEvent> eventListener) {
        var builder = IceAgent.builder();
        configuration.networkPollInterval().ifPresent(builder::networkPollInterval);
        builder
                .networkStack(networkStack)
                .clock(configuration.clock())
                .iceServers(configuration.iceServers())
                .transportPolicy(configuration.iceTransportPolicy())
                .hostCandidatePolicy(configuration.hostCandidatePolicy())
                .lite(configuration.iceLite())
                .candidatePoolSize(poolSize)
                .tcpCandidates(configuration.tcpCandidates())
                .loopbackCandidates(configuration.loopbackCandidates())
                .linkLocalCandidates(configuration.linkLocalCandidates())
                .virtualInterfaceCandidates(configuration.virtualInterfaceCandidates())
                .addressFilter(configuration.addressFilter())
                .remoteAddressFilter(configuration.remoteAddressFilter())
                .maxCandidatePairs(configuration.maxCandidatePairs())
                .announcedAddresses(configuration.announcedAddresses())
                .udpMuxes(configuration.udpMuxes())
                .tcpMuxes(configuration.tcpMuxes())
                .classifier(configuration.packetClassifier());
        configuration.iceAgentCustomizer().accept(builder);
        return builder
                .candidatePoolSize(poolSize)
                .localParameters(parameters)
                .eventListener(eventListener)
                .build();
    }

    /// Creates the ICE agent and the DTLS transport of a transport, taking a pooled agent when one is left; the
    /// caller binds the transport's context, which the components capture.
    ///
    /// A pooled agent takes the transport's credentials before `gather()` reports what it gathered, so its
    /// candidates carry the username fragment the local description signals.
    private TransportRuntime createRuntime(String transportId, LogContext context, IceParameters parameters) {
        var iceView = new PeerIceTransportView[1];
        var created = new TransportRuntime[1];
        // a transport an answer dropped closes its agent in the background, which reports nothing more
        Consumer<IceEvent> eventListener = event -> {
            var runtime = created[0];
            if (runtime == null || !runtime.closed) {
                onIceEvent(transportId, iceView[0], event);
            }
        };
        PooledAgent pooled;
        synchronized (poolLock) {
            pooled = pool.poll();
        }
        IceAgent agent;
        if (pooled != null) {
            agent = pooled.agent();
            agent.restart(parameters);
        } else {
            agent = iceAgent(parameters, 0, eventListener);
        }
        var dtlsConfig = Objects.requireNonNull(configuration.dtlsConfigCustomizer().apply(
                DtlsConfig.of(certificates.getFirst())
                        .withCertificates(certificates)
                        .withSrtpProfiles(configuration.srtpProfiles())
                        .withVersions(configuration.dtlsVersions())
                        .withClock(configuration.clock())
                        .withThreadFactory(configuration.threadFactory())
                        .withClassifier(configuration.packetClassifier())),
                "the DTLS configuration customizer returned null");
        var dtls = DtlsTransport.over(agent, dtlsConfig.withCertificates(certificates));
        iceView[0] = new PeerIceTransportView(agent, configuration.threadFactory());
        if (pooled != null) {
            pooled.listener().bind(eventListener);
        }
        var view = new PeerDtlsTransportView(dtls, iceView[0], configuration.threadFactory());
        created[0] = new TransportRuntime(transportId, context, agent, dtls, view);
        return created[0];
    }

    /// Reports the state changes of a transport's DTLS association while it is the transport's current one, so the
    /// closing of an association a restart replaced is not mistaken for the transport's.
    ///
    /// `CONNECTED` is held back until [#connect(TransportRuntime)] has keyed SRTP and wired the senders and
    /// receivers, so a connection that reports itself connected sends the first frame written after that.
    private void listenTo(TransportRuntime runtime, DtlsTransport dtls) {
        dtls.setStateListener(state -> {
            synchronized (runtime.dtlsStates) {
                if (runtime.dtls != dtls || runtime.retiredDtls == dtls || runtime.unwiredDtls == dtls
                        || (state == DtlsState.CONNECTED && runtime.wiredDtls != dtls)) {
                    return;
                }
                runtime.view.publish(state);
                listener.onDtlsState(runtime.id, state);
            }
            if (state == DtlsState.FAILED) {
                failData(runtime, dtls, null);
            }
        });
    }

    /// Closes the SCTP association with every data channel when `runtime` carries the data section and its DTLS
    /// association `dtls` failed: a failed association never carries SCTP again (only a DTLS restart, which starts a
    /// new one, does), so channels left connecting over it would never open. A later negotiation that accepts a data
    /// section creates a new SCTP association; never throws.
    ///
    /// @param cause the failure of the DTLS association, or `null` when only its state reports it
    private void failData(TransportRuntime runtime, DtlsTransport dtls, Throwable cause) {
        synchronized (runtime.dtlsStates) {
            if (closed || runtime.dtls != dtls || runtime.dataFailedDtls == dtls) {
                return;
            }
            var outcome = negotiated;
            var carries = runtime.id.equals(dataTransportId) || (outcome != null
                    && outcome.data().filter(section -> section.transportId().equals(runtime.id)).isPresent());
            if (!carries) {
                return;
            }
            runtime.dataFailedDtls = dtls;
        }
        closeSctp(new SctpTransportException("the DTLS transport failed", cause));
    }

    /// Reports the `CONNECTED` state of a DTLS association [#listenTo(TransportRuntime, DtlsTransport)] held back,
    /// once its media path is wired, unless it left that state meanwhile.
    private void reportWired(TransportRuntime runtime, DtlsTransport dtls) {
        synchronized (runtime.dtlsStates) {
            if (runtime.dtls != dtls || runtime.wiredDtls == dtls || runtime.unwiredDtls == dtls) {
                return;
            }
            runtime.wiredDtls = dtls;
            if (dtls.state() == DtlsState.CONNECTED) {
                runtime.view.publish(DtlsState.CONNECTED);
                listener.onDtlsState(runtime.id, DtlsState.CONNECTED);
            }
        }
    }

    /// Reports a connected transport whose media path could not be wired as `FAILED`: its streams, routes or SCTP
    /// association are missing, so the connection must not read `CONNECTED` while nothing it sends or receives
    /// arrives. No later state of that DTLS association is reported; a DTLS restart starts a new one. The SCTP
    /// association the transport was to carry closes with every data channel.
    private void failWiring(TransportRuntime runtime, DtlsTransport dtls, RuntimeException exception) {
        LOGGER.log(Level.WARNING, () -> "transport " + runtime.id + " could not be wired", exception);
        synchronized (runtime.dtlsStates) {
            if (runtime.dtls != dtls || runtime.unwiredDtls == dtls) {
                return;
            }
            runtime.unwiredDtls = dtls;
            runtime.view.publish(DtlsState.FAILED);
            listener.onDtlsState(runtime.id, DtlsState.FAILED);
        }
        failData(runtime, dtls, exception);
    }

    /// Forwards an ICE event to the connection and to the transport's view.
    private void onIceEvent(String transportId, PeerIceTransportView view, IceEvent event) {
        switch (event) {
            case IceEvent.CandidateGathered(var candidate, var server) -> {
                server.ifPresent(uri -> candidateServers
                        .computeIfAbsent(transportId, ignored -> new ConcurrentHashMap<>())
                        .put(StatsMapper.candidateId(transportId, candidate, false), uri));
                listener.onLocalCandidate(transportId, stripPrefix(candidate.toSdp()), server,
                        candidate.relayProtocol());
            }
            case IceEvent.GatheringStateChanged(var state) -> {
                if (view != null) {
                    view.publish(new PeerIceTransportEvent.GatheringStateChanged(state));
                }
                listener.onGatheringState(transportId, state);
            }
            case IceEvent.CandidateError(var server, var localAddress, var code, var reason) ->
                    listener.onCandidateError(transportId,
                            localAddress.map(address -> address.getAddress().getHostAddress()),
                            localAddress.map(address -> OptionalInt.of(address.getPort())).orElseGet(OptionalInt::empty),
                            server, code, reason);
            case IceEvent.StateChanged(var state) -> {
                if (view != null) {
                    view.publish(new PeerIceTransportEvent.StateChanged(state));
                }
                listener.onIceState(transportId, state);
            }
            case IceEvent.SelectedPairChanged(var pair) -> {
                onRouteChange(transportId, pair);
                if (view != null) {
                    view.publish(new PeerIceTransportEvent.SelectedPairChanged(pair));
                }
            }
        }
    }

    /// Starts the congestion estimate over when a transport's selected pair moves to another network route, so a
    /// path slower than the old one is not sent at the old path's rate until feedback brings it down, and a faster
    /// one is probed instead of climbed to by additive increase; the first selection keeps the start estimate.
    ///
    /// @implNote This implementation resets on a change of either side's relay use, the local network address the
    /// pair sends from, the transport protocol or the address family, as libwebrtc does when its network route
    /// changes; a pair that moves within one route, as from a host to a server-reflexive remote candidate on the
    /// same interfaces, keeps the estimate.
    private void onRouteChange(String transportId, IceCandidatePair pair) {
        var runtime = transports.get(transportId);
        if (runtime == null) {
            return;
        }
        var route = routeOf(pair);
        var previous = runtime.route;
        runtime.route = route;
        var congestion = runtime.congestion;
        if (previous != null && !previous.equals(route) && congestion != null) {
            congestion.onRouteChanged();
        }
    }

    /// {@return the network route a pair runs on: the local base address and relay use, the remote address family
    /// and relay use, and the transport protocol}
    static String routeOf(IceCandidatePair pair) {
        var local = pair.local();
        var base = switch (local.type()) {
            case SERVER_REFLEXIVE, PEER_REFLEXIVE -> local.relatedAddress()
                    .map(address -> address.getAddress().getHostAddress()).orElse(local.address());
            case HOST, RELAY -> local.address();
        };
        var remote = pair.remote();
        return local.protocol() + "|" + (local.type() == IceCandidateType.RELAY) + "|" + base + "|"
                + (remote.type() == IceCandidateType.RELAY) + "|" + (remote.address().indexOf(':') >= 0);
    }

    /// {@return a candidate attribute value without its `candidate:` prefix}
    private static String stripPrefix(String candidate) {
        return candidate.startsWith("candidate:") ? candidate.substring("candidate:".length()) : candidate;
    }

    @Override
    public void updateConfiguration(Configuration newConfiguration) {
        var previous = configuration;
        configuration = newConfiguration;
        if (previous.iceCandidatePoolSize() != newConfiguration.iceCandidatePoolSize()
                || !previous.iceServers().equals(newConfiguration.iceServers())
                || previous.iceTransportPolicy() != newConfiguration.iceTransportPolicy()
                || previous.hostCandidatePolicy() != newConfiguration.hostCandidatePolicy()) {
            synchronized (poolLock) {
                if (!poolDiscarded) {
                    drainPool();
                    fillPool();
                }
            }
        }
        for (var runtime : transports.values()) {
            runtime.ice.setServers(newConfiguration.iceServers(), newConfiguration.iceTransportPolicy(),
                    newConfiguration.hostCandidatePolicy());
            var congestion = runtime.congestion;
            if (congestion != null && previous.bitrates().maxBps() != newConfiguration.bitrates().maxBps()) {
                congestion.setMaxBitrate(newConfiguration.bitrates().maxBps());
            }
        }
    }

    @Override
    public void apply(Negotiated outcome, boolean finalAnswer) {
        if (closed) {
            return;
        }
        negotiated = outcome;
        for (var transport : outcome.transports()) {
            startGathering(transport.id(), transport.local());
            var runtime = transports.get(transport.id());
            if (runtime == null) {
                continue;
            }
            if (runtime.negotiatedRole != transport.iceRole()) {
                runtime.negotiatedRole = transport.iceRole();
                runtime.ice.setRole(transport.iceRole());
            }
            setRemoteParameters(runtime, new IceParameters(transport.remote().usernameFragment(),
                    transport.remote().password(), transport.remoteLite()), transport.remoteMoved());
            transport.remoteIcePacing().ifPresentOrElse(runtime.ice::setRemotePacing, runtime.ice::clearRemotePacing);
            for (var candidate : transport.remoteCandidates()) {
                addRemoteCandidate(transport.id(), candidate);
            }
            if (transport.remoteComplete()) {
                runtime.ice.endOfRemoteCandidates();
            }
            if (transport.dtlsRestart()) {
                restartDtls(runtime, transport);
            }
            prepare(runtime, outcome);
        }
        if (finalAnswer) {
            moveData(outcome);
            dataMayMove = false;
            dataMayMoveAway = false;
            var path = dataPath;
            if (path != null) {
                path.releaseHeldAbort();
            }
            var keep = outcome.transports().stream().map(Negotiated.Transport::id).toList();
            for (var id : List.copyOf(transports.keySet())) {
                if (!keep.contains(id)) {
                    retire(transports.remove(id));
                }
            }
            for (var mid : outcome.closedMids()) {
                stopSection(mid);
            }
            if (outcome.dataRejected()) {
                closeSctp(new SctpTransportException("the answer rejected the data channel section"));
            }
        }
        for (var runtime : transports.values()) {
            var dtls = runtime.dtls;
            try {
                wire(runtime);
            } catch (RuntimeException exception) {
                failWiring(runtime, dtls, exception);
            }
            applyTrafficClass(runtime);
        }
        dropStoppedBindings();
    }

    /// Drops the held bindings of the transceivers that are stopped, so their streams, with the packet history and
    /// jitter buffers they keep, are released when the negotiation stops the transceiver and not only when the
    /// statistics are next read. The bindings of the transceivers the connection's close stopped are kept, as the
    /// bound ones are, so a closed connection reports every stream it had.
    private void dropStoppedBindings() {
        heldSenders.keySet().removeIf(sender -> sender.transceiver.stopped && !sender.transceiver.closed);
        heldReceivers.values().removeIf(binding -> binding.receiver().transceiver.stopped
                && !binding.receiver().transceiver.closed);
    }

    /// Replaces a transport's DTLS association with a new one, as RFC 8842 requires when the peer's `a=tls-id`,
    /// fingerprints or the DTLS role change, or a peer without `a=tls-id` moves the transport: the media streams of
    /// the transport are torn down, and a new connector handshakes again over the same ICE agent, keying a new SRTP
    /// transport. A running SCTP association of the transport carries on over the new DTLS association once its
    /// handshake completes, as RFC 8841 has it, when the peer's certificate fingerprints are unchanged; when they
    /// changed, the peer is another endpoint (a forked answer), so the association closes and a new one starts. Does
    /// nothing when the handshake already running or done used the same parameters.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
    /// @spec https://www.rfc-editor.org/rfc/rfc8842.html RFC 8842: Session Description Protocol (SDP) Offer/Answer Considerations for Datagram Transport Layer Security (DTLS) and Transport Layer Security (TLS)
    private void restartDtls(TransportRuntime runtime, Negotiated.Transport transport) {
        DtlsTransport replacement;
        Thread connector;
        boolean samePeer;
        runtime.wiring.lock();
        try {
            if (runtime.closed || closed || runtime.handshake == null
                    || runtime.handshake.equals(HandshakeParameters.of(transport))) {
                return;
            }
            samePeer = Set.copyOf(runtime.handshake.remoteFingerprints())
                    .equals(Set.copyOf(transport.remoteFingerprints()));
            runtime.handshake = null;
            runtime.keyed = false;
            runtime.dtlsConnected = false;
            detachMedia(runtime);
            // Retired before it closes: its CLOSED, raised on this thread by restart(), is not the transport's
            var previous = runtime.dtls;
            runtime.retiredDtls = previous;
            replacement = previous.restart();
            runtime.dtls = replacement;
            runtime.retiredDtls = null;
            runtime.view.replace(replacement);
            listenTo(runtime, replacement);
            connector = runtime.connector;
            runtime.connector = null;
        } finally {
            runtime.wiring.unlock();
        }
        if (connector != null) {
            connector.interrupt();
        }
        restartSctp(runtime, samePeer);
        runtime.view.publish(replacement.state());
        listener.onDtlsState(runtime.id, replacement.state());
    }

    /// Removes the send and receive streams of a transport and closes its RTP session, feedback generators,
    /// congestion controller and SRTP transport, so the next wiring builds them anew; the caller holds the
    /// transport's wiring lock.
    private void detachMedia(TransportRuntime runtime) {
        for (var entry : List.copyOf(senders.entrySet())) {
            if (entry.getValue().transportId().equals(runtime.id)) {
                senders.remove(entry.getKey());
                heldSenders.put(entry.getKey(), entry.getValue());
                entry.getKey().stopSending();
                entry.getValue().streams().values()
                        .forEach(stream -> runtime.detachedSendStreams.put(stream.config().ssrc(), stream));
            }
        }
        for (var entry : List.copyOf(receivers.entrySet())) {
            if (entry.getValue().transportId().equals(runtime.id)) {
                receivers.remove(entry.getKey());
                closeJitter(entry.getValue());
            }
        }
        closeQuietly(runtime.feedback, runtime.remb, runtime.ccfb, runtime.session, runtime.congestion,
                runtime.srtp);
        runtime.feedback = null;
        runtime.remb = null;
        runtime.ccfb = null;
        runtime.session = null;
        runtime.congestion = null;
        runtime.srtp = null;
        runtime.extensions = HeaderExtensionMap.empty();
    }

    /// Moves the running SCTP association onto the transport `outcome` puts the data section on, when that is not the
    /// transport it runs over (a renegotiation bundled the data section), before the transport it leaves is retired:
    /// RFC 8841 manages the SCTP association independently of the DTLS association under it, so the association and
    /// its channels carry on over the new transport's DTLS association. The path is attached at once when that
    /// handshake is done, and by [#startSctpIfReady(TransportRuntime)] once it is; until then the association's
    /// packets are dropped, and SCTP retransmits them.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8841.html RFC 8841: Session Description Protocol (SDP) Offer/Answer Procedures for Stream Control Transmission Protocol (SCTP) over Datagram Transport Layer Security (DTLS) Transport
    private void moveData(Negotiated outcome) {
        var target = outcome.data().map(Negotiated.Data::transportId).orElse(null);
        var runtime = target == null ? null : transports.get(target);
        if (runtime == null) {
            return;
        }
        dataLock.lock();
        try {
            var path = dataPath;
            if (startedAssociation == null || startedAssociation != sctp || dataTransportId == null
                    || dataTransportId.equals(target) || path == null) {
                return;
            }
            dataTransportId = target;
            path.detach();
            if (runtime.dtlsConnected && !runtime.closed) {
                path.attach(runtime.dtls.applicationData());
            }
        } finally {
            dataLock.unlock();
        }
    }

    /// Handles a DTLS restart of `runtime` for the SCTP association running over it. When `keep` holds and the
    /// association has not ended, its path is detached, dropping its packets, which SCTP retransmits, until
    /// [#startSctpIfReady(TransportRuntime)] attaches it to the new DTLS association once its handshake completes: the
    /// association and its channels carry on. Otherwise the association closes, aborted if it is still connecting,
    /// and a new one takes its place over a path of its own, which the new DTLS association starts once its handshake
    /// completes; an association created since the started one closed, which never started, is that new one.
    ///
    /// @param keep whether the peer's certificate fingerprints are unchanged, so the peer is the same endpoint and
    ///             keeps its own association
    private void restartSctp(TransportRuntime runtime, boolean keep) {
        SctpTransport previous;
        DeferredDatagramTransport previousPath;
        Thread previousStarter;
        dataLock.lock();
        try {
            if (!runtime.id.equals(dataTransportId) || startedAssociation == null) {
                return;
            }
            var path = dataPath;
            if (keep && startedAssociation == sctp && path != null
                    && startedAssociation.state() != SctpTransportState.CLOSED) {
                path.detach();
                return;
            }
            previous = startedAssociation;
            var waiting = sctp != null && sctp != previous ? sctp : null;
            previousPath = waiting == null ? dataPath : null;
            previousStarter = sctpThread;
            startedAssociation = null;
            sctpThread = null;
            dataTransportId = null;
            sctp = closed ? null : waiting != null ? waiting : newAssociationLocked();
        } finally {
            dataLock.unlock();
        }
        try {
            previous.close();
        } catch (RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> "the SCTP association failed to close: " + exception);
        }
        if (previousStarter != null) {
            previousStarter.interrupt();
        }
        if (previousPath != null) {
            previousPath.close();
        }
    }

    /// Closes the SCTP association, started or not, failing every data channel with `cause` before it closes, and
    /// forgets it, so a later negotiation that accepts a data section creates a new one; never throws.
    private void closeSctp(IOException cause) {
        List<SctpTransport> associations;
        DeferredDatagramTransport path;
        Thread starter;
        dataLock.lock();
        try {
            associations = distinctAssociationsLocked();
            path = dataPath;
            starter = sctpThread;
            sctp = null;
            startedAssociation = null;
            sctpThread = null;
            dataTransportId = null;
            dataPath = null;
        } finally {
            dataLock.unlock();
        }
        for (var association : associations) {
            try {
                association.fail(cause);
            } catch (RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "the SCTP association failed to close: " + exception);
            }
        }
        if (starter != null) {
            starter.interrupt();
        }
        if (path != null) {
            path.close();
        }
    }

    /// {@return the current association and the started one when they differ, each once}; the caller holds
    /// [#dataLock]
    private List<SctpTransport> distinctAssociationsLocked() {
        var result = new ArrayList<SctpTransport>(2);
        if (sctp != null) {
            result.add(sctp);
        }
        if (startedAssociation != null && startedAssociation != sctp) {
            result.add(startedAssociation);
        }
        return result;
    }

    /// Closes each of `closeables` on its own, skipping `null`s; never throws.
    private static void closeQuietly(AutoCloseable... closeables) {
        for (var closeable : closeables) {
            if (closeable == null) {
                continue;
            }
            try {
                closeable.close();
            } catch (Exception exception) {
                LOGGER.log(Level.DEBUG, () -> "a transport layer failed to close: " + exception);
            }
        }
    }

    /// Marks the sockets of a transport with the RFC 8837 DSCP value of its highest-priority flow, when it changed.
    ///
    /// @implNote This implementation marks every packet of a transport alike: the transport sends through one socket
    /// per candidate, shared by every flow BUNDLE puts on it, so the flow with the highest `networkPriority` decides
    /// (audio before video at equal priority, data channels last).
    /// @spec https://www.rfc-editor.org/rfc/rfc8837.html RFC 8837: Differentiated Services Code Point (DSCP) Packet Markings for WebRTC QoS
    private void applyTrafficClass(TransportRuntime runtime) {
        var outcome = negotiated;
        if (outcome == null || closed || runtime.closed) {
            return;
        }
        var best = -1;
        var dscp = 0;
        for (var media : outcome.media()) {
            if (!media.transportId().equals(runtime.id) || !media.direction().sends()) {
                continue;
            }
            var layers = media.transceiver().sender().currentLayers();
            for (var layer : layers.isEmpty() ? media.sendLayers() : layers) {
                var priority = layer.encoding().networkPriority();
                var rank = priority.ordinal() * 3 + (media.kind() == MediaKind.AUDIO ? 2 : 1);
                if (rank > best) {
                    best = rank;
                    dscp = dscpOf(Optional.of(media.kind()), priority);
                }
            }
        }
        if (best < 0 && outcome.data().filter(data -> data.transportId().equals(runtime.id)).isPresent()) {
            dscp = dscpOf(Optional.empty(), Priority.LOW);
        }
        if (runtime.trafficClass == dscp) {
            return;
        }
        runtime.trafficClass = dscp;
        if (!runtime.ice.setTrafficClass(dscp) && dscp != 0) {
            LOGGER.log(Level.DEBUG, "the platform did not mark transport {0} with DSCP {1}", runtime.id, dscp);
        }
    }

    /// {@return the RFC 8837 DSCP value of a flow of `kind`, or of data channels when `kind` is empty}
    private static int dscpOf(Optional<MediaKind> kind, Priority priority) {
        var audio = kind.filter(MediaKind.AUDIO::equals).isPresent();
        var video = kind.filter(MediaKind.VIDEO::equals).isPresent();
        return switch (priority) {
            case VERY_LOW -> 1;
            case LOW -> 0;
            case MEDIUM -> audio ? 46 : video ? 36 : 10;
            case HIGH -> audio ? 46 : video ? 34 : 18;
        };
    }

    /// Creates the SCTP association a data section needs, starts the transport's connector once, and starts SCTP
    /// when the transport is already connected.
    private void prepare(TransportRuntime runtime, Negotiated outcome) {
        negotiateData(runtime, outcome);
        Thread thread = null;
        var retrying = false;
        runtime.wiring.lock();
        try {
            if (runtime.connector == null && !runtime.closed && !closed) {
                thread = ContextThreads.newThread(runtime.context, configuration.threadFactory(),
                        () -> connect(runtime));
                runtime.connector = thread;
                retrying = runtime.connectAbandoned;
                runtime.connectAbandoned = false;
            }
        } finally {
            runtime.wiring.unlock();
        }
        if (thread != null) {
            if (retrying) {
                listener.onTransportRetrying(runtime.id);
            }
            thread.start();
        }
        startSctpIfReady(runtime);
    }

    /// Hands the current SCTP association, created when there is none, the DTLS role and the peer's maximum message
    /// size when the negotiation put the data section on `runtime`.
    private void negotiateData(TransportRuntime runtime, Negotiated outcome) {
        var data = outcome.data().filter(section -> section.transportId().equals(runtime.id));
        if (data.isPresent()) {
            var association = sctp();
            var role = currentTransport(runtime.id).map(Negotiated.Transport::dtlsRole);
            if (association != null && role.isPresent()) {
                var remoteMax = data.get().remoteMaxMessageSize();
                if (remoteMax.isPresent()) {
                    association.negotiate(role.get(), remoteMax.getAsLong());
                } else {
                    association.negotiate(role.get());
                }
            }
        }
    }

    /// Builds the RTP session of a keyed transport when it has none, then wires the streams of the last negotiation
    /// to it; does nothing before the DTLS handshake keys SRTP, or once the transport closed.
    private void wire(TransportRuntime runtime) {
        if (!runtime.keyed || closed) {
            return;
        }
        runtime.wiring.lock();
        try {
            // Read under the lock: apply() publishes a negotiation before it stops the sections that negotiation
            // rejects under this lock, so a section is never wired from an outcome older than the one stopping it
            var outcome = negotiated;
            if (outcome == null || runtime.closed || closed) {
                return;
            }
            var media = outcome.media().stream().filter(section -> section.transportId().equals(runtime.id))
                    .toList();
            if (media.isEmpty()) {
                return;
            }
            wiringFault.accept(runtime.id);
            var extensions = new HashMap<Integer, URI>();
            media.forEach(section -> extensions.putAll(section.extensions()));
            // One map for the transport's RTP session: its streams may mix the extension forms only when every
            // section on it negotiated a=extmap-allow-mixed
            var extensionMap = HeaderExtensionMap.of(extensions)
                    .withAllowMixed(media.stream().allMatch(Negotiated.Media::extmapAllowMixed));
            if (runtime.session == null) {
                runtime.extensions = extensionMap;
                runtime.context.run(() -> buildSession(runtime, media));
            } else {
                runtime.extensions = extensionMap;
            }
            for (var section : media) {
                runtime.context.withMid(section.mid()).run(() -> {
                    wireSending(runtime, section);
                    wireReceiving(runtime, section);
                });
            }
            // A detached stream no section continued belongs to a source the new negotiation no longer sends
            runtime.detachedSendStreams.clear();
            updateRoutes(runtime);
        } finally {
            runtime.wiring.unlock();
        }
    }

    /// {@return the RTCP configuration of the RTP session that carries `media`: WebRTC's, with reduced size when every
    /// section negotiated it, the longest `trr-int` a section asks for, and the session bandwidth of the largest
    /// RTCP bandwidth a section's `b=RS` and `b=RR` give}
    ///
    /// RFC 4585 section 4.2 bounds the regular reports of the RTP session by `trr-int`, and BUNDLE makes one session
    /// of every section; RFC 3550 section 6.2 gives RTCP 5% of the session bandwidth, so the RTCP bandwidth stands for
    /// twenty times its value.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
    /// @spec https://www.rfc-editor.org/rfc/rfc3556.html RFC 3556: Session Description Protocol (SDP) Bandwidth Modifiers for RTP Control Protocol (RTCP) Bandwidth
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    static RtcpConfig rtcpConfig(List<Negotiated.Media> media) {
        var webrtc = RtcpConfig.webrtc();
        var reducedSize = media.stream().allMatch(Negotiated.Media::reducedSizeRtcp);
        var trrInterval = media.stream().map(Negotiated.Media::trrInterval).max(Duration::compareTo)
                .orElse(webrtc.trrInterval());
        var rtcpBandwidth = media.stream().map(Negotiated.Media::rtcpBandwidth).filter(OptionalLong::isPresent)
                .mapToLong(OptionalLong::getAsLong).max();
        var sessionBandwidth = rtcpBandwidth.isEmpty() ? webrtc.sessionBandwidthBps()
                : rtcpBandwidth.getAsLong() > Long.MAX_VALUE / RTCP_SHARE_INVERSE ? Long.MAX_VALUE
                : rtcpBandwidth.getAsLong() * RTCP_SHARE_INVERSE;
        return new RtcpConfig(webrtc.avpf(), reducedSize, webrtc.extendedReports(), webrtc.minimumInterval(),
                trrInterval, sessionBandwidth);
    }

    /// Creates the congestion controller, the RTP session and its feedback generators of a keyed transport, with the
    /// extension map the caller set; the caller holds the transport's wiring lock.
    private void buildSession(TransportRuntime runtime, List<Negotiated.Media> media) {
        var bitrates = configuration.bitrates();
        var congestion = Objects.requireNonNull(configuration.congestionControllerFactory().create(
                CongestionConfig.defaults()
                        .withBitrates(bitrates.minBps(), bitrates.startBps(), bitrates.maxBps())
                        .withClock(configuration.clock())
                        .withThreadFactory(configuration.threadFactory())
                        .withTargetListener(target -> allocate(runtime, target))
                        .withFailureListener(cause -> onPacerFailed(runtime, cause))),
                "the congestion controller factory returned null");
        runtime.congestion = congestion;
        var rtcp = rtcpConfig(media);
        var holder = new RtpSession[1];
        var ccfb = media.stream().anyMatch(Negotiated.Media::congestionControlFeedback);
        var transportCc = !ccfb && media.stream().anyMatch(section -> hasFeedback(section, "transport-cc"));
        var remb = !ccfb && !transportCc && media.stream().anyMatch(section -> hasFeedback(section, "goog-remb"));
        var session = RtpSession.builder(runtime.srtp)
                .clock(configuration.clock())
                .scheduler(congestion.pacer())
                .feedbackObserver(new TransportFeedbackObserver() {
                    @Override
                    public void onPacketSent(SentPacket packet) {
                        congestion.onPacketSent(packet);
                    }

                    @Override
                    public void onTransportFeedback(TransportFeedback feedback, long arrivalNanos) {
                        congestion.onTransportFeedback(feedback, arrivalNanos);
                        refreshEncoderTargets(runtime);
                    }

                    @Override
                    public void onCongestionControlFeedback(CongestionControlFeedback feedback, long arrivalNanos) {
                        runtime.ccfbMessagesReceived.incrementAndGet();
                        runtime.reportedLoss.onFeedback(feedback, ssrc -> sends(runtime, ssrc));
                        congestion.onCongestionControlFeedback(feedback, arrivalNanos);
                        refreshEncoderTargets(runtime);
                    }

                    @Override
                    public void onRemb(Remb remb, long arrivalNanos) {
                        congestion.onRemb(remb, arrivalNanos);
                        refreshEncoderTargets(runtime);
                    }

                    @Override
                    public void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos) {
                        congestion.onReceptionReports(reports, rttNanos, arrivalNanos);
                        refreshEncoderTargets(runtime);
                    }

                    @Override
                    public void onRoundTripTime(long rttNanos, long arrivalNanos) {
                        onMeasuredRtt(runtime, rttNanos);
                    }
                })
                .arrivalObserver(new ArrivalFeedback(runtime))
                .rtcpListener(packet -> onRtcp(runtime, packet))
                .ssrcChangedListener(change -> onSsrcChanged(runtime, change))
                .rtcp(rtcp)
                .cname(media.getFirst().cname())
                .extensions(runtime.extensions)
                .threadFactory(configuration.threadFactory())
                .build();
        holder[0] = session;
        runtime.session = session;
        if (ccfb) {
            var generator = CongestionControlFeedbackGenerator.create(session.localSsrc(), configuration.clock(),
                    session.wallClock(), packet -> {
                        if (sendRtcp(holder[0], packet)) {
                            runtime.ccfbMessagesSent.incrementAndGet();
                        }
                    }, CongestionControlFeedbackGenerator.DEFAULT_INTERVAL);
            generator.start(configuration.threadFactory());
            runtime.ccfb = generator;
        } else if (transportCc) {
            var generator = TransportFeedbackGenerator.create(session.localSsrc(), configuration.clock(),
                    packet -> sendRtcp(holder[0], packet));
            generator.start(configuration.threadFactory());
            runtime.feedback = generator;
        } else if (remb) {
            var generator = RembGenerator.create(session.localSsrc(), configuration.clock(),
                    packet -> sendRtcp(holder[0], packet));
            generator.start(configuration.threadFactory());
            runtime.remb = generator;
        }
    }

    /// Mutes the remote tracks whose sources the peer said goodbye to, and hands each sender report's clock mapping
    /// to the jitter buffer of its stream, which dates captured media by it.
    private void onRtcp(TransportRuntime runtime, RtcpPacket packet) {
        switch (packet) {
            case Bye bye -> {
                for (var binding : receivers.values()) {
                    if (!binding.transportId().equals(runtime.id)) {
                        continue;
                    }
                    var ssrc = binding.stream().statistics().ssrc();
                    if (ssrc.isPresent() && bye.ssrcs().contains(ssrc.getAsLong())) {
                        binding.receiver().track().mute();
                    }
                }
            }
            case SenderReport report -> {
                for (var binding : receivers.values()) {
                    if (!binding.transportId().equals(runtime.id)) {
                        continue;
                    }
                    var ssrc = binding.stream().statistics().ssrc();
                    if (ssrc.isEmpty() || ssrc.getAsLong() != report.ssrc()) {
                        continue;
                    }
                    binding.stream().senderClock().ifPresent(mapping -> {
                        if (binding.playout() != null) {
                            binding.playout().setSenderClock(mapping);
                        }
                        if (binding.assembler() != null) {
                            binding.assembler().setSenderClock(mapping);
                        }
                    });
                }
            }
            default -> {
            }
        }
    }

    /// Gives the video assemblers of a transport's receive streams the round-trip time its RTP session measured, which
    /// the wait for a missing packet follows: a retransmission the receive stream NACKs comes back a round trip after
    /// the loss, so a wait shorter than that gives up every packet the retransmission would have repaired.
    private void onMeasuredRtt(TransportRuntime runtime, long rttNanos) {
        var rtt = assemblerRtt(rttNanos);
        for (var binding : receivers.values()) {
            if (binding.assembler() != null && binding.transportId().equals(runtime.id)) {
                binding.assembler().updateRtt(rtt);
            }
        }
    }

    /// {@return a measured round-trip time as a video assembler takes it: positive and at most one day}
    private static Duration assemblerRtt(long rttNanos) {
        return Duration.ofNanos(Math.clamp(rttNanos, 1, MAX_ASSEMBLER_RTT_NANOS));
    }

    /// Moves a sender's layer to the SSRC the RTP session picked after an RFC 3550 collision, so the next offer
    /// announces it, and asks for that offer with `negotiationneeded`.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-8.2 RFC 3550 section 8.2: Collision Resolution and Loop Detection
    private void onSsrcChanged(TransportRuntime runtime, SsrcChange change) {
        for (var entry : senders.entrySet()) {
            var binding = entry.getValue();
            if (!binding.transportId().equals(runtime.id)) {
                continue;
            }
            var updated = binding.layers().stream().map(layer -> layer.withReplacedSsrc(change.oldSsrc(),
                    change.newSsrc())).toList();
            if (updated.equals(binding.layers())) {
                continue;
            }
            // the session moved the colliding stream's configuration to the new SSRC, so the binding takes it too,
            // and the next wiring finds the stream unchanged instead of replacing it
            var configs = new HashMap<String, SendStreamConfig>();
            binding.configs().forEach((rid, config) -> {
                var stream = binding.streams().get(rid);
                configs.put(rid, stream != null && usesSsrc(config, change.oldSsrc()) ? stream.config() : config);
            });
            senders.replace(entry.getKey(), binding, new SenderBinding(binding.mid(), binding.transportId(),
                    binding.kind(), Map.copyOf(configs), binding.streams(), updated, binding.timelines(),
                    binding.telephoneEvents(), binding.codecs(), binding.pipeline()));
            var sender = entry.getKey();
            notifyListener(runtime, () -> listener.onSsrcChanged(sender, change.oldSsrc(), change.newSsrc()));
        }
    }

    /// {@return whether a send stream configuration sends on `ssrc`, as its media, retransmission or FlexFEC source}
    private static boolean usesSsrc(SendStreamConfig config, long ssrc) {
        return config.ssrc() == ssrc || config.rtxSsrc().equals(OptionalLong.of(ssrc))
                || config.fec().filter(fec -> fec instanceof FecConfig.Flexfec flexfec && flexfec.ssrc() == ssrc)
                .isPresent();
    }

    /// {@return the send stream of a sender's encoding, `rid` empty without simulcast}
    Optional<RtpSendStream> sendStream(RtpSender sender, String rid) {
        return Optional.ofNullable(senders.get(sender)).map(binding -> binding.streams().get(rid));
    }

    /// Fails the connection when a transport's pacer stopped, since none of its media can leave any more.
    private void onPacerFailed(TransportRuntime runtime, Throwable cause) {
        if (closed || runtime.closed) {
            return;
        }
        LOGGER.log(Level.WARNING, () -> "the pacer of transport " + runtime.id + " failed", cause);
        notifyListener(runtime, () -> listener.onTransportFailed(runtime.id));
    }

    /// Tells the listener of an event on a thread of the configured factory, so the caller, a transport's thread,
    /// never runs the connection's handling; on the caller's thread when the factory refuses one, since the event
    /// must not be lost.
    private void notifyListener(TransportRuntime runtime, Runnable notification) {
        try {
            ContextThreads.start(runtime.context, configuration.threadFactory(), notification);
        } catch (IllegalStateException refused) {
            runtime.context.run(notification);
        }
    }

    /// {@return whether a section negotiated a feedback mechanism on its first codec}
    private static boolean hasFeedback(Negotiated.Media media, String type) {
        return !media.codecs().isEmpty() && media.codecs().getFirst().feedback().stream()
                .anyMatch(feedback -> feedback.type().equals(type));
    }

    /// Sends an RTCP packet a feedback generator produced.
    private static boolean sendRtcp(RtpSession session, RtcpPacket packet) {
        if (session == null) {
            return false;
        }
        try {
            session.sendRtcp(packet);
            return true;
        } catch (IOException | RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> "feedback could not be sent: " + exception);
            return false;
        }
    }

    /// Waits for ICE, then runs the DTLS handshake with the transport's current negotiation, wires the media and
    /// starts SCTP if a data section is negotiated.
    ///
    /// A restart replaces the transport's DTLS association while this runs: the connector of the replaced one then
    /// ends quietly, and the restart's own connector handshakes over the new one.
    private void connect(TransportRuntime runtime) {
        var dtls = runtime.dtls;
        var deadline = Timeouts.deadline(System.nanoTime(), configuration.handshakeTimeout());
        try {
            boolean iceConnected;
            try {
                iceConnected = runtime.ice.awaitConnected(remaining(deadline));
            } catch (IceException exception) {
                abandonConnect(runtime, dtls, false, exception);
                return;
            }
            if (!iceConnected) {
                abandonConnect(runtime, dtls, true, new IceException("ICE did not connect within "
                        + configuration.handshakeTimeout()));
                return;
            }
            var transport = currentTransport(runtime.id).orElseThrow(() -> new ClosedChannelException());
            var fingerprints = transport.remoteFingerprints().stream()
                    .flatMap(fingerprint -> DtlsFingerprint.tryOf(fingerprint).stream())
                    .toList();
            var outcome = negotiated;
            var media = outcome == null ? List.<Negotiated.Media>of() : outcome.media().stream()
                    .filter(section -> section.transportId().equals(runtime.id)).toList();
            runtime.wiring.lock();
            try {
                if (runtime.dtls != dtls || runtime.closed) {
                    return;
                }
                runtime.handshake = HandshakeParameters.of(transport);
            } finally {
                runtime.wiring.unlock();
            }
            if (!media.isEmpty()) {
                // The SRTP layer reads its own copy through srtpKeys(), so the returned one is wiped unused
                dtls.handshake(transport.dtlsRole(), fingerprints, remaining(deadline)).wipe();
            } else {
                dtls.handshakeWithoutSrtp(transport.dtlsRole(), fingerprints, remaining(deadline));
            }
            runtime.wiring.lock();
            try {
                if (runtime.dtls != dtls || runtime.closed) {
                    return;
                }
                if (dtls.state() == com.github.auties00.parley.dtls.DtlsState.CONNECTED
                        && dtls.srtpProfile().isPresent()) {
                    var cryptex = !media.isEmpty() && media.stream().allMatch(Negotiated.Media::cryptex);
                    runtime.srtp = Objects.requireNonNull(configuration.rtpTransportFactory().create(dtls,
                            SrtpOptions.DEFAULT.withCryptex(cryptex)), "the RTP transport factory returned null");
                    runtime.keyed = true;
                }
                runtime.dtlsConnected = true;
            } finally {
                runtime.wiring.unlock();
            }
            wire(runtime);
            reportWired(runtime, dtls);
            startSctpIfReady(runtime);
        } catch (InterruptedException exception) {
            if (runtime.dtls == dtls) {
                Thread.currentThread().interrupt();
            }
        } catch (IOException | RuntimeException exception) {
            if (closed || runtime.closed || runtime.dtls != dtls) {
                LOGGER.log(Level.DEBUG, () -> "transport " + runtime.id + " ended while connecting: " + exception);
            } else if (dtls.state() != DtlsState.CONNECTED) {
                LOGGER.log(Level.DEBUG, () -> "transport " + runtime.id + " failed: " + exception);
                runtime.view.publish(DtlsState.FAILED);
                listener.onDtlsState(runtime.id, DtlsState.FAILED);
                failData(runtime, dtls, exception);
            } else if (exception instanceof RuntimeException failure) {
                failWiring(runtime, dtls, failure);
            } else {
                LOGGER.log(Level.WARNING, () -> "transport " + runtime.id + " could not be wired", exception);
                reportWired(runtime, dtls);
            }
        }
    }

    /// {@return the time left until `deadline`, a reading of [System#nanoTime()]; zero once it passed}
    private static Duration remaining(long deadline) {
        return Duration.ofNanos(Math.max(0, deadline - System.nanoTime()));
    }

    /// Ends a connector whose ICE failed or did not connect in time, before any DTLS handshake: the DTLS transport is
    /// still `NEW`, so this is reported as the ICE failure it is (the agent's own `FAILED` state, or a failed
    /// transport for a timeout) and not as a DTLS one, and the connector is cleared so the next negotiation, such as
    /// the one an ICE restart runs, starts another.
    private void abandonConnect(TransportRuntime runtime, DtlsTransport dtls, boolean timedOut, IceException cause) {
        runtime.wiring.lock();
        try {
            if (runtime.connector == Thread.currentThread()) {
                runtime.connector = null;
                runtime.connectAbandoned = true;
            }
            if (closed || runtime.closed || runtime.dtls != dtls) {
                return;
            }
        } finally {
            runtime.wiring.unlock();
        }
        LOGGER.log(Level.DEBUG, () -> "transport " + runtime.id + " did not connect: " + cause);
        if (timedOut) {
            listener.onTransportFailed(runtime.id);
        }
    }

    /// {@return the transport `transportId` of the last negotiation}
    private Optional<Negotiated.Transport> currentTransport(String transportId) {
        var outcome = negotiated;
        if (outcome == null) {
            return Optional.empty();
        }
        return outcome.transports().stream().filter(transport -> transport.id().equals(transportId)).findFirst();
    }

    /// Starts the SCTP association on a transport when the last negotiation put the data section on it, its DTLS
    /// handshake completed, and the current association has not started; a closed association is replaced first. A
    /// started association [#moveData(Negotiated)] moved onto the transport is attached to its DTLS association.
    private void startSctpIfReady(TransportRuntime runtime) {
        var outcome = negotiated;
        if (outcome == null || closed || runtime.closed || !runtime.dtlsConnected) {
            return;
        }
        var data = outcome.data().filter(section -> section.transportId().equals(runtime.id));
        if (data.isEmpty()) {
            return;
        }
        var role = runtime.dtls.role().orElse(currentTransport(runtime.id).map(Negotiated.Transport::dtlsRole)
                .orElse(DtlsRole.CLIENT));
        SctpTransport association;
        dataLock.lock();
        try {
            association = sctpLocked();
            if (association == null) {
                return;
            }
            if (startedAssociation == association) {
                var moved = dataPath;
                if (runtime.id.equals(dataTransportId) && moved != null && moved.moving) {
                    moved.attach(runtime.dtls.applicationData());
                }
                return;
            }
            var path = dataPath;
            // Created before anything is recorded, so a refused thread leaves the association to a later attempt
            var thread = ContextThreads.newThread(runtime.context, configuration.threadFactory(),
                    () -> runSctp(runtime, association, data.get(), role));
            // Attached under the lock, so a DTLS restart detaching the path afterwards is never undone
            path.attach(runtime.dtls.applicationData());
            startedAssociation = association;
            dataTransportId = runtime.id;
            sctpThread = thread;
            thread.start();
        } finally {
            dataLock.unlock();
        }
    }

    /// Starts an association over a transport, whose path is attached to the transport's DTLS association, then
    /// accepts the channels the peer opens until it ends.
    private void runSctp(TransportRuntime runtime, SctpTransport association, Negotiated.Data data, DtlsRole role) {
        try {
            var remoteMax = data.remoteMaxMessageSize();
            if (remoteMax.isPresent()) {
                association.start(role, data.remotePort(), remoteMax.getAsLong(), configuration.handshakeTimeout());
            } else {
                association.start(role, data.remotePort(), configuration.handshakeTimeout());
            }
            while (!closed) {
                // while no reader takes the channel events, the channels stay with the association, which refuses
                // those the peer opens past its bound
                while (!closed && !listener.acceptsDataChannel()) {
                    Thread.sleep(ACCEPT_PAUSE.toMillis());
                }
                var channel = association.acceptDataChannel();
                track(channel);
                listener.onDataChannel(channel);
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        } catch (IOException | RuntimeException exception) {
            if (closed || runtime.closed || association.state() == SctpTransportState.CLOSED) {
                LOGGER.log(Level.DEBUG, () -> "the SCTP association ended: " + exception);
            } else {
                LOGGER.log(Level.WARNING, () -> "the SCTP association failed: " + exception);
            }
        }
    }

    /// {@return the SCTP association, created over the deferred datagram path on first use}
    private SctpTransport sctp() {
        dataLock.lock();
        try {
            return sctpLocked();
        } finally {
            dataLock.unlock();
        }
    }

    /// {@return the current SCTP association, created when there is none and replacing one that was started and has
    /// closed since (the peer closed it), or `null` once the backend is closed}; the caller holds [#dataLock]
    private SctpTransport sctpLocked() {
        if (closed) {
            return sctp;
        }
        var current = sctp;
        if (current == null || (current == startedAssociation && current.state() == SctpTransportState.CLOSED)) {
            current = newAssociationLocked();
            sctp = current;
        }
        return current;
    }

    /// {@return a new SCTP association over a new datagram path, which becomes [#dataPath]}; the caller holds
    /// [#dataLock] and stores the association in [#sctp]
    private SctpTransport newAssociationLocked() {
        var previousPath = dataPath;
        var path = new DeferredDatagramTransport(() -> dataMayMove, () -> dataMayMoveAway);
        dataPath = path;
        if (previousPath != null) {
            previousPath.close();
        }
        var configured = configuration.dataChannels();
        var deliveries = applicationChannelEventsLocked(configured.channelEventListener());
        var association = logContext.call(() -> SctpTransport.overDatagrams(path, configured
                .withThreadFactory(configuration.threadFactory())
                .withClock(configuration.clock())
                .withChannelEventListener((DataChannel channel, DataChannelEvent event) -> {
                    onChannelEvent(channel, event);
                    deliveries.ifPresent(source -> source.publish(new ChannelEventDelivery(channel, event)));
                })));
        association.addListener(this::publishSctpState);
        return association;
    }

    /// Raises a state change of an association on [#sctpStates].
    private void publishSctpState(SctpTransportState state) {
        synchronized (sctpStateLock) {
            lastSctpState = state;
            sctpStates.publish(state);
        }
    }

    /// {@return the source that hands every channel event to `applicationListener` on a thread of its own, created
    /// with its listener on the first call; empty for a configuration that names no listener}; the caller holds
    /// [#dataLock]
    ///
    /// The SCTP layer calls a channel event listener with the channel's lock held, where it may neither block nor
    /// call back into the channel; the connection's other listeners may do both, so this one runs as they do.
    private Optional<EventSource<ChannelEventDelivery>> applicationChannelEventsLocked(
            BiConsumer<? super DataChannel, ? super DataChannelEvent> applicationListener) {
        if (applicationListener == NO_CHANNEL_EVENTS) {
            return Optional.empty();
        }
        var source = channelEvents;
        if (source == null) {
            source = new EventSource<>();
            source.addListener(delivery -> applicationListener.accept(delivery.channel(), delivery.event()),
                    configuration.threadFactory());
            channelEvents = source;
        }
        return Optional.of(source);
    }

    /// Counts a data channel that opened, or one that left the open state, for the connection's statistics.
    ///
    /// Runs with the channel's lock held, on whichever thread changed its state, so it only counts and, for a close,
    /// keeps the channel's final counters.
    private void onChannelEvent(DataChannel channel, DataChannelEvent event) {
        switch (event) {
            case DataChannelEvent.Opened _ -> {
                if (openChannels.add(channel)) {
                    listener.onDataChannelOpened();
                }
            }
            case DataChannelEvent.Closing _ -> countLeftOpen(channel);
            case DataChannelEvent.Closed _ -> {
                countLeftOpen(channel);
                var number = channels.remove(channel);
                if (number != null) {
                    recordClosed(channel, number);
                }
            }
            default -> {
            }
        }
    }

    /// Counts a channel that left the open state, once: `dataChannelsClosed` counts the channels that left
    /// [DataChannelState#OPEN], which a channel does when it starts closing, not when its stream reset completes.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/#dom-rtcpeerconnectionstats-datachannelsclosed Identifiers for WebRTC's Statistics API, dataChannelsClosed
    private void countLeftOpen(DataChannel channel) {
        if (openChannels.remove(channel)) {
            listener.onDataChannelClosed();
        }
    }

    /// {@return whether a transceiver is stopping or stopped, which [RtpTransceiver#stop()] publishes before it has
    /// the backend stop its section under the wiring lock the caller holds, so a section is never wired after that}
    private static boolean isStopping(RtpTransceiver transceiver) {
        return transceiver.stopping || transceiver.stopped;
    }

    /// Creates the send streams of a section and wires its sender to them; the caller holds the wiring lock.
    private void wireSending(TransportRuntime runtime, Negotiated.Media media) {
        var sender = media.transceiver().sender();
        var session = runtime.session;
        if (isStopping(media.transceiver())) {
            // A stopped transceiver sends nothing, though the negotiation that rejects its section is still to come
            var previous = senders.remove(sender);
            if (previous != null) {
                heldSenders.put(sender, previous);
                removeSendStreams(sessionOf(previous.transportId()), previous.streams().values());
            }
            runtime.pausedSendStreams.remove(sender);
            return;
        }
        if (!media.direction().sends() || media.codecs().isEmpty()) {
            var previous = senders.remove(sender);
            if (previous != null) {
                heldSenders.put(sender, previous);
                sender.stopSending();
                // RFC 3550 section 6.6: a source that stops sending says goodbye, and a later resume starts a stream
                // again on the same SSRC, which the session lets continue the old sequence numbers
                removeSendStreams(sessionOf(previous.transportId()), previous.streams().values());
                var paused = runtime.pausedSendStreams.computeIfAbsent(sender, _ -> new HashMap<>());
                previous.streams().values().forEach(stream -> paused.put(stream.config().ssrc(), stream));
            }
            return;
        }
        var codec = media.codecs().getFirst();
        var previous = senders.get(sender);
        // The binding whose streams a detached or paused stream of this wiring continues: the one the section had on
        // another transport, or the one a pause or a DTLS restart held
        var resumed = previous == null ? heldSenders.get(sender) : null;
        // A held binding belongs to a sender that stopped sending, so the packets its forwarders got meanwhile never
        // came to them; a binding moved from another transport went on sending
        var stoppedSending = resumed != null;
        if (previous != null && !previous.transportId().equals(runtime.id)) {
            // The section moved to this transport, as when a later offer bundles it: its sources leave the other
            // transport's session and continue their SSRCs, their timelines and their layers' packetizers on this one
            removeSendStreams(sessionOf(previous.transportId()), previous.streams().values());
            for (var stream : previous.streams().values()) {
                runtime.detachedSendStreams.put(stream.config().ssrc(), stream);
            }
            resumed = previous;
            previous = null;
        }
        var configs = new HashMap<String, SendStreamConfig>();
        for (var layer : media.sendLayers()) {
            configs.put(layer.rid().orElse(""), sendConfig(runtime, media, codec, sender, layer));
        }
        if (previous != null && previous.configs().equals(configs) && previous.layers().equals(media.sendLayers())
                && previous.telephoneEvents().equals(media.telephoneEvents())
                && previous.codecs().equals(media.codecs())) {
            return;
        }
        var streams = new HashMap<String, RtpSendStream>();
        var timelines = new HashMap<String, RtpTimeline>();
        var continued = new HashSet<String>();
        for (var layer : media.sendLayers()) {
            var rid = layer.rid().orElse("");
            var config = configs.get(rid);
            var existing = previous == null ? null : previous.streams().get(rid);
            RtpSendStream stream;
            if (existing != null && existing.config().ssrc() == config.ssrc()) {
                // The same source with other parameters: one stream to the peer, continued without a BYE, and on
                // the same timeline
                if (previous.configs().get(rid).equals(config)) {
                    stream = existing;
                } else {
                    stream = session.replaceSendStream(existing, config);
                    StatsMapper.continueLimitation(existing, stream);
                }
                timelines.put(rid, previous.timelines().get(rid));
                continued.add(rid);
            } else {
                if (existing != null) {
                    removeSendStreams(session, List.of(existing));
                }
                var detached = runtime.detachedSendStreams.remove(config.ssrc());
                var paused = runtime.pausedSendStreams.get(sender);
                if (detached == null && paused != null) {
                    detached = paused.remove(config.ssrc());
                }
                if (detached != null) {
                    // RFC 3550 section 8: the source keeps its SSRC across the restart or the pause, so it continues
                    // one stream
                    stream = session.createSendStream(config, detached);
                    StatsMapper.continueLimitation(detached, stream);
                    // RFC 3550 section 5.1 and RFC 7741 section 4.2: the continued stream keeps its timeline and, in
                    // the same layer, its pipeline state, so its timestamps and picture ids go on from where it stopped
                    String resumedLayer = null;
                    if (resumed != null) {
                        for (var entry : resumed.streams().entrySet()) {
                            if (entry.getValue() == detached) {
                                resumedLayer = entry.getKey();
                            }
                        }
                    }
                    if (resumedLayer != null) {
                        timelines.put(rid, resumed.timelines().get(resumedLayer));
                        if (resumedLayer.equals(rid)) {
                            continued.add(rid);
                        }
                    }
                } else {
                    stream = session.createSendStream(config);
                }
            }
            streams.put(rid, stream);
            timelines.putIfAbsent(rid, new RtpTimeline());
        }
        if (previous != null) {
            removeSendStreams(session, previous.streams().entrySet().stream()
                    .filter(entry -> !streams.containsKey(entry.getKey())).map(Map.Entry::getValue).toList());
        }
        // A continued stream keeps its layer's packetizers, forwarder and signaling state, so its VP8 and VP9
        // picture ids go on by one per picture and an SFU subscriber is not held back for a key frame
        var pipeline = new SendPipeline(sender, media, sectionExtensions(media), Map.copyOf(streams),
                Map.copyOf(timelines), previous != null ? previous.pipeline()
                : resumed == null ? null : resumed.pipeline(), continued, stoppedSending);
        senders.put(sender, new SenderBinding(media.mid(), media.transportId(), media.kind(), Map.copyOf(configs),
                Map.copyOf(streams), media.sendLayers(), Map.copyOf(timelines), List.copyOf(media.telephoneEvents()),
                List.copyOf(media.codecs()), pipeline));
        heldSenders.remove(sender);
        sender.setPipeline(pipeline, media.sendLayers(),
                media.codecs().stream().map(Negotiated.CodecEntry::codec).toList());
        var dtmf = sender.dtmf();
        if (dtmf.isPresent()) {
            if (!media.telephoneEvents().isEmpty()) {
                dtmf.get().setSink(pipeline::playTone);
            } else {
                dtmf.get().withdraw();
            }
        }
    }

    /// {@return the configuration of the send stream of one layer: the first negotiated codec as the media payload type,
    /// the other negotiated codecs as alternatives an encoding may select, each with its own RTX payload type}
    private static SendStreamConfig sendConfig(TransportRuntime runtime, Negotiated.Media media,
                                               Negotiated.CodecEntry codec, RtpSender sender,
                                               Negotiated.SendLayer layer) {
        var builder = SendStreamConfig.builder(media.mid(), layer.ssrc(), codec.payloadType(),
                codec.codec().clockRate())
                .extensions(sectionExtensions(media))
                .feedback(feedbackOf(codec))
                .keyFrameRequestListener(new KeyFrameForwarder(sender, layer.rid()));
        layer.rid().ifPresent(builder::rid);
        var ulpfec = media.kind() == MediaKind.VIDEO && media.redPayloadType().isPresent()
                && media.ulpfecPayloadType().isPresent() && sendsUlpfec(codec);
        // With ULPFEC every packet is sent wrapped in RED, so a retransmission takes the RTX format whose apt is
        // RED (RFC 4588), whose receiver unwraps the RED header after restoring the packet; without one the
        // stream has no RTX, and a NACK is answered by resending the RED packet itself
        var rtxPayloadType = ulpfec ? media.redRtxPayloadType() : codec.rtxPayloadType();
        if (rtxPayloadType.isPresent() && layer.rtxSsrc().isPresent()) {
            builder.rtx(layer.rtxSsrc().getAsLong(), rtxPayloadType.getAsInt());
        }
        if (media.sendsRed()) {
            builder.red(new RedConfig(media.redPayloadType().getAsInt(), 1));
        } else if (ulpfec) {
            builder.fec(new FecConfig.Ulpfec(media.redPayloadType().getAsInt(),
                    media.ulpfecPayloadType().getAsInt(), 10));
        } else {
            flexfecOf(media, layer.rid().isEmpty() ? layer.fecSsrc() : OptionalLong.empty()).ifPresent(builder::fec);
        }
        for (var other : media.codecs()) {
            if (other.payloadType() != codec.payloadType()) {
                var rtx = ulpfec ? OptionalInt.empty() : other.rtxPayloadType();
                if (rtx.isPresent()) {
                    builder.alternative(other.payloadType(), other.codec().clockRate(), rtx.getAsInt());
                } else {
                    builder.alternative(other.payloadType(), other.codec().clockRate());
                }
            }
        }
        return builder.build();
    }

    /// {@return the FlexFEC configuration of a video section on the FlexFEC source `fecSsrc`, when the section
    /// negotiated FlexFEC and the source is known}
    ///
    /// Both sides choose the same FEC from the same answer: ULPFEC wrapped in RED when RED and ULPFEC are both
    /// negotiated, else FlexFEC, which travels on the source a sender without simulcast signals in its
    /// `a=ssrc-group:FEC-FR`. A simulcast sender has no `a=ssrc` lines, so it sends no FlexFEC.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
    private static Optional<FecConfig> flexfecOf(Negotiated.Media media, OptionalLong fecSsrc) {
        if (media.kind() != MediaKind.VIDEO || media.flexfec().isEmpty() || fecSsrc.isEmpty()) {
            return Optional.empty();
        }
        var flexfec = media.flexfec().get();
        return Optional.of(new FecConfig.Flexfec(flexfec.payloadType(), fecSsrc.getAsLong(), flexfec.draft03(), 10));
    }

    /// {@return the RTP session of a transport, or `null` when the transport was retired or has no session}
    private RtpSession sessionOf(String transportId) {
        var runtime = transports.get(transportId);
        return runtime == null ? null : runtime.session;
    }

    /// Removes send streams from a session, each with its RTCP BYE; never throws.
    private static void removeSendStreams(RtpSession session, java.util.Collection<RtpSendStream> streams) {
        if (session == null) {
            return;
        }
        for (var stream : streams) {
            try {
                session.removeSendStream(stream);
            } catch (IOException | RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "a send stream could not be removed: " + exception);
            }
        }
    }

    /// The pipeline of a negotiated sender: packetizes written frames, or forwards packets, onto its send streams.
    ///
    /// Each layer sends the codec its encoding's `codec` member names, or the first negotiated codec without one. A
    /// frame of another codec, which an encoder writes before it follows the switch to a new one, is not taken: sent
    /// under the new codec's payload type, it would reach the peer's decoder as a corrupt frame of that codec.
    private final class SendPipeline implements FrameSink {
        /// The sender, whose current encodings decide which layers are active and which codec each sends.
        private final RtpSender sender;
        /// The negotiated section.
        private final Negotiated.Media media;
        /// The send streams by RTP stream id.
        private final Map<String, RtpSendStream> streams;
        /// The packetizers of the layers.
        private final LayerPacketizers packetizers;
        /// The forwarders by RTP stream id, created on the first forwarded packet.
        private final Map<String, Forwarder> forwarders = new ConcurrentHashMap<>();
        /// The scheduling priority of the section's packets.
        private final OutgoingPacketScheduler.Priority priority;
        /// The RTP stream id of the first layer (`""` without simulcast).
        private final String first;
        /// Whether the dependency descriptor extension is negotiated, which AV1 packetizers then write.
        private final boolean dependencyDescriptor;
        /// The timestamp timelines of the streams, by RTP stream id.
        private final Map<String, RtpTimeline> timelines;
        /// The payload type each layer last sent a frame under, by RTP stream id, which tells when a layer's codec
        /// changed.
        private final Map<String, Integer> sentPayloadTypes = new ConcurrentHashMap<>();
        /// The color space each layer last signaled, by RTP stream id, so a layer writes it again only on a key frame
        /// or a change.
        private final Map<String, ColorSpace> sentColorSpaces = new ConcurrentHashMap<>();
        /// The layers, by RTP stream id, that sent a frame with a presentation, which keep signaling one.
        private final Set<String> signaledLayers = ConcurrentHashMap.newKeySet();
        /// Whether the video layers allocation extension is negotiated, which every layer then writes.
        private final boolean layersAllocation;
        /// The layers each RTP stream last declared, without their resolutions, by RTP stream id, so a stream
        /// declares them again only when a key frame starts or they change.
        private final Map<String, VideoLayersAllocation> declaredLayers = new ConcurrentHashMap<>();
        /// The picture size of the last frame of each layer that named one, by RTP stream id.
        private final Map<String, Resolution> layerResolutions = new ConcurrentHashMap<>();

        /// Creates the pipeline of `streams`; the layers in `continued` continue a stream of `previous`.
        ///
        /// A layer that continues one RTP stream takes over the state of the previous pipeline's layer: the
        /// packetizers of the payload types that still name the same codec, configured alike (the VP8 picture id and
        /// `TL0PICIDX` go on within a stream), the forwarder, rebound to the new stream, the payload type it last
        /// sent and what it last signaled in its header extensions.
        ///
        /// @param previous  the pipeline the sender had, or `null` for none
        /// @param continued the RTP stream ids of the layers whose stream continues one of `previous`
        /// @param resumed   whether the sender stopped sending between `previous` and this pipeline, so each carried
        ///                  forwarder holds its source back until the next switch point
        /// @spec https://www.rfc-editor.org/rfc/rfc7741.html RFC 7741: RTP Payload Format for VP8 Video
        SendPipeline(RtpSender sender, Negotiated.Media media, HeaderExtensionMap extensions,
                     Map<String, RtpSendStream> streams, Map<String, RtpTimeline> timelines, SendPipeline previous,
                     Set<String> continued, boolean resumed) {
            this.sender = sender;
            this.media = media;
            this.streams = streams;
            this.timelines = timelines;
            this.priority = media.kind() == MediaKind.AUDIO ? OutgoingPacketScheduler.Priority.AUDIO
                    : OutgoingPacketScheduler.Priority.VIDEO;
            this.first = media.sendLayers().getFirst().rid().orElse("");
            this.dependencyDescriptor = media.extensions().containsValue(CodecCatalog.DEPENDENCY_DESCRIPTOR)
                    && extensions.idOf(CodecCatalog.DEPENDENCY_DESCRIPTOR).isPresent();
            this.layersAllocation = media.kind() == MediaKind.VIDEO
                    && media.extensions().containsValue(CodecCatalog.VIDEO_LAYERS_ALLOCATION)
                    && extensions.idOf(CodecCatalog.VIDEO_LAYERS_ALLOCATION).isPresent();
            var carried = new HashMap<String, Map<Integer, Packetizer>>();
            if (previous != null) {
                for (var rid : continued) {
                    var kept = new HashMap<Integer, Packetizer>();
                    previous.packetizers.layer(rid).forEach((payloadType, packetizer) -> {
                        var before = codecAt(previous.media, payloadType);
                        var after = codecAt(media, payloadType);
                        if (before != null && before.equals(after)
                                && (previous.dependencyDescriptor == dependencyDescriptor
                                || !after.name().equalsIgnoreCase("AV1"))) {
                            kept.put(payloadType, packetizer);
                        }
                    });
                    carried.put(rid, kept);
                    var forwarder = previous.forwarders.get(rid);
                    if (forwarder != null) {
                        forwarder.rebind(streams.get(rid), media, resumed);
                        forwarders.put(rid, forwarder);
                    }
                    copyLayer(previous.sentPayloadTypes, sentPayloadTypes, rid);
                    copyLayer(previous.sentColorSpaces, sentColorSpaces, rid);
                    copyLayer(previous.declaredLayers, declaredLayers, rid);
                    copyLayer(previous.layerResolutions, layerResolutions, rid);
                    if (previous.signaledLayers.contains(rid)) {
                        signaledLayers.add(rid);
                    }
                }
            }
            this.packetizers = new LayerPacketizers(streams.keySet(), this::newPacketizer, carried);
        }

        /// {@return the media codec a section negotiated as `payloadType`, or `null` for none}
        private static Codec codecAt(Negotiated.Media media, int payloadType) {
            for (var entry : media.codecs()) {
                if (entry.payloadType() == payloadType) {
                    return entry.codec();
                }
            }
            return null;
        }

        /// Copies the value of the layer `rid` from `from` to `to`, if there is one.
        private static <V> void copyLayer(Map<String, V> from, Map<String, V> to, String rid) {
            var value = from.get(rid);
            if (value != null) {
                to.put(rid, value);
            }
        }

        @Override
        public boolean accept(EncodedFrame frame, Optional<String> rid) {
            return accept(frame, rid, sender.trackGeneration());
        }

        @Override
        public boolean accept(EncodedFrame frame, Optional<String> rid, long generation) {
            var key = layerOf(rid);
            var stream = streams.get(key);
            if (stream == null || !sender.isLayerActive(key)) {
                return false;
            }
            var codec = codecOf(key);
            if (!encodedWith(frame, codec.codec())) {
                return false;
            }
            var previous = sentPayloadTypes.put(key, codec.payloadType());
            if (previous != null && previous != codec.payloadType() && !frame.keyFrame()) {
                // The peer's decoder of the new codec starts from nothing, so the switch needs a key frame
                sender.track().ifPresent(track -> track.requestKeyFrame(key.isEmpty()
                        ? Optional.empty() : Optional.of(key)));
            }
            var frameTransform = sender.frameTransform();
            if (frame.kind() == MediaKind.AUDIO) {
                // An audio frame is one payload, so the stream transforms it in its own buffer as it writes it
                if (stream.packetTransform() != frameTransform) {
                    stream.setPacketTransform(frameTransform);
                }
            } else {
                if (stream.frameTransform() != frameTransform) {
                    stream.setFrameTransform(frameTransform);
                }
                if (frameTransform != FrameTransform.NONE) {
                    var transformed = stream.transformFrame(frame);
                    if (transformed.isEmpty()) {
                        return true;
                    }
                    frame = transformed.get();
                }
            }
            List<PacketizedPayload> payloads;
            try {
                var packetizer = packetizers.packetizerOf(key, codec.payloadType(), codec.codec());
                synchronized (packetizer) {
                    payloads = packetizer.packetize(frame);
                }
            } catch (IllegalArgumentException exception) {
                // A frame the payload format cannot carry is not taken, so the track counts it as dropped
                LOGGER.log(Level.WARNING, () -> "a frame could not be packetized: " + exception);
                return false;
            }
            try {
                if (!payloads.isEmpty() && (!frame.presentation().isEmpty() || signaledLayers.contains(key))) {
                    payloads = withPresentation(payloads, frame, key);
                }
                var info = frameInfo(frame, key, layerResolutions);
                if (!payloads.isEmpty() && layersAllocation) {
                    payloads = withLayersAllocation(payloads, frame.keyFrame(), key);
                }
                if (!payloads.isEmpty()) {
                    var timestamp = timelines.get(key).map(frame.rtpTimestamp(), generation,
                            codec.codec().clockRate(), configuration.clock().nanos(), stream);
                    stream.send(payloads, timestamp, priority, info, codec.payloadType());
                }
                return true;
            } catch (IOException | RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "a frame could not be sent: " + exception);
                return true;
            }
        }

        /// {@return `payloads` with the frame's presentation in the header extensions of the last one, as 3GPP TS
        /// 26.114 places the orientation: the orientation and the content type on every frame that has them, the
        /// color space on key frames and whenever it changes, as libwebrtc sends it}
        ///
        /// A receiver keeps each value for the frames that carry none, so once a layer signaled an orientation or a
        /// content type, a frame without one signals the default (no rotation, unspecified content) instead of
        /// leaving the old value in force. A value whose extension the peer did not negotiate is left out by the send
        /// stream.
        ///
        /// @spec https://www.3gpp.org/ftp/Specs/archive/26_series/26.114/ 3GPP TS 26.114: IP Multimedia Subsystem (IMS); Multimedia telephony; Media handling and interaction
        /// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/color-space/README.md WebRTC: Color Space
        private List<PacketizedPayload> withPresentation(List<PacketizedPayload> payloads, EncodedFrame frame,
                                                         String key) {
            signaledLayers.add(key);
            var presentation = frame.presentation();
            var last = payloads.getLast();
            var extensions = new HashMap<URI, ByteBuffer>(last.extensions());
            extensions.put(CodecCatalog.VIDEO_ORIENTATION, encoded(presentation.orientation().orElse(NO_ROTATION)));
            extensions.put(CodecCatalog.VIDEO_CONTENT_TYPE, encoded(presentation.contentType()
                    .orElse(UNSPECIFIED_CONTENT)));
            presentation.colorSpace().ifPresent(value -> {
                var previous = sentColorSpaces.put(key, value);
                if (frame.keyFrame() || !value.equals(previous)) {
                    extensions.put(CodecCatalog.COLOR_SPACE, encoded(value));
                }
            });
            var result = new ArrayList<>(payloads);
            result.set(result.size() - 1, new PacketizedPayload(last.header(), last.body(), last.marker(),
                    extensions));
            return result;
        }

        /// {@return `payloads` with the layers the sender has active declared in the first one, when a key frame
        /// starts or the layers changed since the stream last declared them, as libwebrtc sends the video layers
        /// allocation; unchanged before every active layer has a target bitrate, or with more simulcast streams than
        /// the extension describes}
        ///
        /// Each active encoding is one RTP stream of one spatial and one temporal layer, its target bitrate the one
        /// the congestion controller allocated to it. A key frame also declares the picture size and the measured
        /// frame rate of every layer, once each layer has sent a frame that names its size.
        ///
        /// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/video-layers-allocation00/README.md WebRTC: Video Layers Allocation
        private List<PacketizedPayload> withLayersAllocation(List<PacketizedPayload> payloads, boolean keyFrame,
                                                             String key) {
            var layers = media.sendLayers();
            var track = sender.track();
            if (layers.size() > VideoLayersAllocation.MAX_LAYERS || track.isEmpty()) {
                return payloads;
            }
            var streamIndex = -1;
            var bare = new ArrayList<VideoLayersAllocation.SpatialLayer>();
            var sized = keyFrame ? new ArrayList<VideoLayersAllocation.SpatialLayer>() : null;
            for (var index = 0; index < layers.size(); index++) {
                var rid = layers.get(index).rid().orElse("");
                if (rid.equals(key)) {
                    streamIndex = index;
                }
                var stream = streams.get(rid);
                if (stream == null || !sender.isLayerActive(rid)) {
                    continue;
                }
                var target = track.get().targetBitrate(rid);
                if (target.isEmpty()) {
                    return payloads;
                }
                if (target.getAsLong() <= 0) {
                    // The allocator paused the layer: its encoder sends nothing until it gets bitrate again
                    continue;
                }
                var kbps = List.of(Math.min((target.getAsLong() + 500) / 1000,
                        VideoLayersAllocation.MAX_BITRATE_KBPS));
                bare.add(new VideoLayersAllocation.SpatialLayer(index, 0, kbps, Optional.empty()));
                var size = layerResolutions.get(rid);
                if (sized != null && size != null) {
                    var fps = (int) Math.min(255, Math.round(stream.statistics().framesPerSecond().orElse(0)));
                    sized.add(new VideoLayersAllocation.SpatialLayer(index, 0, kbps, Optional.of(
                            new VideoLayersAllocation.Resolution(size.width(), size.height(), fps))));
                } else {
                    sized = null;
                }
            }
            if (streamIndex < 0 || bare.isEmpty() || streamIndex > bare.getLast().rtpStreamIndex()) {
                return payloads;
            }
            var declared = new VideoLayersAllocation(streamIndex, bare);
            var previous = declaredLayers.put(key, declared);
            if (!keyFrame && declared.equals(previous)) {
                return payloads;
            }
            var value = sized == null ? declared : new VideoLayersAllocation(streamIndex, sized);
            var first = payloads.getFirst();
            var extensions = new HashMap<URI, ByteBuffer>(first.extensions());
            extensions.put(CodecCatalog.VIDEO_LAYERS_ALLOCATION, encoded(value));
            var result = new ArrayList<>(payloads);
            result.set(0, new PacketizedPayload(first.header(), first.body(), first.marker(), extensions));
            return result;
        }

        /// {@return the value of a header extension element}
        private static ByteBuffer encoded(HeaderExtension extension) {
            var value = ByteBuffer.allocate(extension.encodedLength());
            extension.writeTo(value);
            return value.flip();
        }

        /// {@return whether a frame may be sent as `sent`: it names the same codec by [Codec#matches(Codec)], so a
        /// frame of another VP9 or H.264 profile is not sent under the payload type of this one, or names none and
        /// carries the metadata of that codec's payload format or of no particular format}
        private static boolean encodedWith(EncodedFrame frame, Codec sent) {
            if (frame.codec().isPresent()) {
                var named = frame.codec().get();
                // Equality first: the frame usually names the negotiated codec itself, and matching parses H.264 parameters
                return named.equals(sent) || CodecCatalog.matches(named, sent);
            }
            return switch (frame.metadata()) {
                case Vp8FrameMetadata _ -> sent.name().equalsIgnoreCase("VP8");
                case Vp9FrameMetadata _ -> sent.name().equalsIgnoreCase("VP9");
                case H264FrameMetadata _ -> sent.name().equalsIgnoreCase("H264");
                case H265FrameMetadata _ -> sent.name().equalsIgnoreCase("H265");
                case Av1FrameMetadata _ -> sent.name().equalsIgnoreCase("AV1");
                case AudioFrameMetadata _, GenericFrameMetadata _, CustomFrameMetadata _ -> true;
            };
        }

        /// {@return the layer a frame written for `rid` goes to: its own, or the sole layer for the RTP stream id of
        /// the encoding that went on alone when the peer refused simulcast}
        private String layerOf(Optional<String> rid) {
            if (rid.isEmpty()) {
                return first;
            }
            var key = rid.get();
            return !streams.containsKey(key) && sender.soleRid().filter(key::equals).isPresent() ? first : key;
        }

        /// {@return the negotiated codec the layer named `key` sends: the one its encoding's `codec` member names,
        /// or the first negotiated codec}
        private Negotiated.CodecEntry codecOf(String key) {
            for (var layer : sender.currentLayers()) {
                if (layer.rid().orElse("").equals(key)) {
                    return media.codecFor(layer.encoding().codec());
                }
            }
            return media.codecs().getFirst();
        }

        /// Sends the RFC 4733 packets of one tone on the first layer's stream, paced by the configured clock every
        /// [TransportBackend#DTMF_PACKET_INTERVAL], and returns after the last end packet.
        ///
        /// The event takes the telephone-event format whose clock rate is that of the codec the layer sends, as RFC
        /// 4733 section 2.1 asks; a peer that negotiated only another rate (Firefox offers telephone-event/8000
        /// beside Opus at 48 kHz) gets the first negotiated one, its durations in that rate and its timestamps on
        /// the audio timeline, as libwebrtc sends them. The event starts where the layer's timeline has reached
        /// ([RtpTimeline#startEvent(int, long, RtpSendStream)]), so each tone has a timestamp of its own after the
        /// end of the previous one and in step with the audio around it.
        ///
        /// A tone whose event the peer's `a=fmtp` event list leaves out is not sent, as RFC 4733 section 2.5.1.1
        /// requires: the call waits for the tone's duration instead, so the tones around it keep their timing.
        ///
        /// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
        void playTone(char tone, Duration duration) throws InterruptedException {
            var audioRate = codecOf(first).codec().clockRate();
            var event = media.telephoneEventFor(audioRate).or(() -> media.telephoneEvents().stream().findFirst());
            if (event.isEmpty()) {
                return;
            }
            var code = TelephoneEvent.eventOf(tone);
            if (code.isEmpty() || !new TelephoneEventFormat(event.get().codec()).events().get(code.getAsInt())) {
                DtmfSender.sleep(configuration.clock(), duration);
                return;
            }
            var eventRate = event.get().codec().clockRate();
            var stream = streams.get(first);
            var timeline = timelines.get(first);
            var payloadType = event.get().payloadType();
            var sequence = new DtmfToneSequence(String.valueOf(tone), duration,
                    DtmfToneSequence.DEFAULT_INTER_TONE_GAP);
            var clock = configuration.clock();
            var start = clock.nanos();
            var base = timeline.startEvent(audioRate, start, stream);
            var end = base;
            for (var packet : sequence.packets(eventRate, DTMF_PACKET_INTERVAL,
                    DtmfToneSequence.DEFAULT_VOLUME)) {
                var elapsed = clock.nanos() - start;
                var wait = packet.sendTime().toNanos() - elapsed;
                if (wait > 0) {
                    DtmfSender.sleep(clock, Duration.ofNanos(wait));
                }
                var offset = packet.timestampOffset() * audioRate / eventRate;
                end = Math.max(end, base + offset + (long) packet.event().duration() * audioRate / eventRate);
                try {
                    stream.sendWithPayloadType(payloadType, List.of(PacketizedPayload.of(packet.event().toBuffer(),
                            packet.marker())), (base + offset) & 0xFFFF_FFFFL, OutgoingPacketScheduler.Priority.AUDIO);
                } catch (IOException | RuntimeException exception) {
                    LOGGER.log(Level.DEBUG, () -> "a DTMF packet could not be sent: " + exception);
                }
            }
            timeline.endEvent(end & 0xFFFF_FFFFL, clock.nanos());
        }

        /// {@return a packetizer for `codec`, writing the AV1 dependency descriptor when it is negotiated}
        ///
        /// An audio codec takes the larger [PacketizerConfig#AUDIO_PAYLOAD_SIZE], since its frames are never split:
        /// the video fragment size would refuse legal high-bitrate Opus frames.
        ///
        /// The negotiated codec carries the remote side's `a=fmtp`, whose `sprop-` parameters describe the stream the
        /// remote side sends (RFC 7798 section 7.1, RFC 6184 section 8.1), so the packetizer is built without them:
        /// the remote side's decoding order numbers would refuse every frame, and its parameter sets would be
        /// inserted into Parley's own stream.
        ///
        /// @throws IllegalArgumentException if the payload format cannot send `codec`
        /// @spec https://www.rfc-editor.org/rfc/rfc6184.html#section-8.1 RFC 6184 section 8.1: Media Type Registration
        /// @spec https://www.rfc-editor.org/rfc/rfc7798.html#section-7.1 RFC 7798 section 7.1: Media Type Registration
        private Packetizer newPacketizer(Codec codec) {
            var config = PacketizerConfig.defaults(codec.kind());
            if (dependencyDescriptor && codec.name().equalsIgnoreCase("AV1")) {
                config = config.withDependencyDescriptor(true);
            }
            return PayloadFormat.of(withoutSenderProperties(codec), configuration.payloadFormats()).packetizer(config);
        }

        /// {@return `codec` without its `sprop-` format parameters, or `codec` itself when it has none}
        private static Codec withoutSenderProperties(Codec codec) {
            var parameters = new HashMap<String, String>();
            codec.formatParameters().forEach((name, value) -> {
                if (!name.startsWith("sprop-")) {
                    parameters.put(name, value);
                }
            });
            return parameters.size() == codec.formatParameters().size() ? codec
                    : codec.withFormatParameters(parameters);
        }

        @Override
        public boolean forward(Forwarded packet) {
            var key = packet.rid().filter(streams::containsKey).orElse(first);
            var stream = streams.get(key);
            if (stream == null) {
                return false;
            }
            if (!sender.isLayerActive(key)) {
                var forwarder = forwarders.get(key);
                if (forwarder != null) {
                    forwarder.pause(packet);
                }
                return false;
            }
            var forwarder = forwarders.computeIfAbsent(key, ignored -> new Forwarder(sender, key, stream, media));
            if (!forwarder.forward(packet)) {
                return false;
            }
            // The forwarded packets move the stream's timestamps, which the next frame or event continues from
            timelines.get(key).forwarded();
            return true;
        }

        @Override
        public boolean drop(Forwarded packet) {
            var key = packet.rid().filter(streams::containsKey).orElse(first);
            var forwarder = forwarders.get(key);
            return forwarder != null && forwarder.drop(packet);
        }

        @Override
        public void pause(Forwarded packet) {
            var key = packet.rid().filter(streams::containsKey).orElse(first);
            var forwarder = forwarders.get(key);
            if (forwarder != null) {
                forwarder.pause(packet);
            }
        }

        @Override
        public boolean isSending() {
            return true;
        }

        @Override
        public void trackEnded() {
            var runtime = transports.get(media.transportId());
            var congestion = runtime == null ? null : runtime.congestion;
            if (congestion != null && !closed) {
                reallocate(runtime, congestion);
            }
        }

        @Override
        public void trackEnabledChanged() {
            trackEnded();
        }

        @Override
        public OptionalInt clockRate() {
            return media.codecs().isEmpty() ? OptionalInt.empty()
                    : OptionalInt.of(codecOf(first).codec().clockRate());
        }
    }

    /// {@return what the send stream records of a frame: whether it is a key frame, the picture size its metadata
    /// names and the time it was captured}
    ///
    /// A picture size is also kept in `resolutions` as the last one of layer `key`, which the video layers allocation
    /// of the layer's next packets declares. This runs for every frame a sender takes, one per packet for audio, so it
    /// allocates only the frame information it returns, and no lambda for the metadata's `Optional`.
    ///
    /// @param key        the RTP stream id of the frame's layer, `""` without simulcast
    /// @param resolutions the last picture size of each layer, by RTP stream id
    static RtpSendStream.FrameInfo frameInfo(EncodedFrame frame, String key, Map<String, Resolution> resolutions) {
        var resolution = resolutionOf(frame.metadata());
        var info = RtpSendStream.FrameInfo.of(frame.keyFrame());
        if (resolution.isPresent()) {
            var size = resolution.get();
            resolutions.put(key, size);
            info = info.withSize(size.width(), size.height());
        }
        if (frame.captureTime().isPresent()) {
            info = info.withCaptureTime(frame.captureTime().get());
        }
        return info;
    }

    /// {@return the picture size a frame's metadata carries, if any}
    private static Optional<Resolution> resolutionOf(FrameMetadata metadata) {
        return switch (metadata) {
            case Vp8FrameMetadata vp8 -> vp8.resolution();
            case Vp9FrameMetadata vp9 -> vp9.resolution();
            case H264FrameMetadata h264 -> h264.resolution();
            case H265FrameMetadata h265 -> h265.resolution();
            case Av1FrameMetadata av1 -> av1.resolution();
            case GenericFrameMetadata generic -> generic.resolution();
            case CustomFrameMetadata custom -> custom.resolution();
            case AudioFrameMetadata ignored -> Optional.empty();
        };
    }

    /// Forwards packets of any source onto one send stream through [RtpSendStream#forward], which continues the
    /// stream's own sequence and timestamp spaces across sources.
    ///
    /// This class maps the payload type by codec and the header extensions by URI, renumbers the VP8 and VP9 picture
    /// ids and the dependency descriptor's frame numbers and template ids so they continue across sources (see
    /// [DependencyDescriptorRewriter]), and holds back a new source, or the same source once the sender's track was
    /// replaced, until a packet a decoder can start on, asking the track for a key frame meanwhile.
    private final class Forwarder {
        /// The sender whose track is asked for key frames.
        private final RtpSender sender;
        /// The layer the forwarder feeds.
        private final String rid;
        /// The send stream; guarded by this forwarder's lock.
        private RtpSendStream stream;
        /// Resolves the codec entry, switch points and extension values of each forwarded packet; guarded by this
        /// forwarder's lock.
        private ForwardedPacketResolver resolver;
        /// The source currently forwarded, or `-1`.
        private long source = -1;
        /// The picture id rewriter of the VP8 and VP9 packets.
        private final ForwardedPayloadRewriter pictures = new ForwardedPayloadRewriter();
        /// The dependency descriptor rewriter, created on the first packet that carries a descriptor.
        private DependencyDescriptorRewriter descriptors;
        /// Whether packets of the source were left out while the layer was inactive or the track disabled, so the next
        /// one sent must be a switch point: the subscriber never got the pictures it would reference.
        private boolean resync;
        /// The generation of the sender's track the forwarder last saw a packet of.
        private long generation;
        /// Whether the sender's track changed, or the sender stopped sending and sends again, since the source was
        /// last forwarded, so the source starts again at its next switch point, as a new one would: the packets
        /// written to it while it was detached or held never came here, nor did the pictures they carried.
        private boolean rejoin;
        /// How far behind the newest packet sent before a hold, in seconds of the media clock, a packet of the
        /// source may be and still be taken for a repeat of one sent before the hold.
        private static final int MAX_REPEAT_AGE_SECONDS = 10;
        /// The newest RTP timestamp of the source the forwarder sent or left out, or `-1` before the first.
        private long newest = -1;
        /// The newest RTP timestamp of the source seen before the sender stopped sending, while the source waits for
        /// its next switch point after a resume, or `-1`: a packet not newer than it was sent before the hold, and
        /// repeated, so it is no point the subscriber can start the source again at. Timestamps, unlike sequence
        /// numbers, do not wrap within a realistic hold: half their space is hours of any media clock.
        private long resumedAfter = -1;

        Forwarder(RtpSender sender, String rid, RtpSendStream stream, Negotiated.Media media) {
            this.sender = sender;
            this.generation = sender.trackGeneration();
            this.rid = rid;
            this.stream = stream;
            this.resolver = new ForwardedPacketResolver(media.codecs(), media.telephoneEvents(), media.kind(),
                    media.extensions(), configuration.payloadFormats());
        }

        /// Moves the forwarder onto the stream that continues its own under a renegotiated section, keeping the source
        /// it forwards and its picture id and descriptor state, so the subscriber sees one continuous stream.
        ///
        /// @param resumed whether the sender stopped sending before this stream, as a hold or a DTLS restart makes it:
        ///                the packets written meanwhile never came here, so the source starts again at its next switch
        ///                point, as after a replaced track
        synchronized void rebind(RtpSendStream stream, Negotiated.Media media, boolean resumed) {
            this.stream = stream;
            if (resumed) {
                rejoin = source != -1;
                resumedAfter = rejoin ? newest : -1;
            }
            this.resolver = new ForwardedPacketResolver(media.codecs(), media.telephoneEvents(), media.kind(),
                    media.extensions(), configuration.payloadFormats());
        }

        /// Asks the track for a key frame of the layer; every packet held back for a switch point asks, and the
        /// track raises one request per interval of them.
        private void requestKeyFrame() {
            sender.track().ifPresent(track -> track.requestKeyFrameFromNetwork(rid.isEmpty() ? Optional.empty()
                    : Optional.of(rid)));
        }

        /// Leaves out a packet of the source being forwarded, closing its sequence number and VP8 picture id so the
        /// subscriber sees no gap; a packet of another source was not going to be sent and needs nothing.
        ///
        /// @return whether its number was closed
        synchronized boolean drop(FrameSink.Forwarded forwarded) {
            var packet = forwarded.packet();
            if (packet.ssrc() != source) {
                return false;
            }
            see(packet.timestamp());
            if (packet.payloadLength() == 0) {
                // a header-only packet (a number spent on FEC or padding) carries no picture id to close
                return closeGap(packet);
            }
            var codec = resolver.entryOf(forwarded.payloadType(), packet.payloadType());
            if (codec.isPresent()) {
                try {
                    pictures.drop(codec.get().codec(), packet);
                } catch (PayloadFormatException | RuntimeException exception) {
                    LOGGER.log(Level.DEBUG, () -> "a dropped forwarded payload is malformed: " + exception);
                }
            }
            return closeGap(packet);
        }

        /// Leaves out a packet written while the layer is inactive or the track disabled, closing its sequence number
        /// and VP8 picture id as [#drop(FrameSink.Forwarded)] does, and holds the source back until a switch point
        /// once the packets are sent again.
        synchronized void pause(FrameSink.Forwarded forwarded) {
            resync = true;
            drop(forwarded);
        }

        /// Records an RTP timestamp of the source being forwarded as seen, when it is the newest.
        private void see(long timestamp) {
            if (newest == -1 || SequenceNumbers.isNewerTimestamp(timestamp, newest)) {
                newest = timestamp;
            }
        }

        /// Makes the send stream start the source again at the switch point being forwarded.
        private void restartSource() {
            try {
                stream.restartSource();
            } catch (RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "a forwarded source could not be restarted: " + exception);
            }
        }

        /// {@return whether the sequence number of a packet the forwarder does not send was closed}
        private boolean closeGap(RtpPacket packet) {
            try {
                return stream.drop(packet);
            } catch (RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "the gap of a forwarded packet could not be closed: " + exception);
                return false;
            }
        }

        /// {@return whether the packet was sent, or held back for a switch point}
        synchronized boolean forward(FrameSink.Forwarded forwarded) {
            var packet = forwarded.packet();
            var codec = resolver.entryOf(forwarded.payloadType(), packet.payloadType());
            if (codec.isEmpty()) {
                // RFC 3550 section 5.1: a receiver ignores a payload type it does not understand, so the packet is
                // left out like a dropped one, without a gap the subscriber would NACK
                if (packet.ssrc() == source) {
                    closeGap(packet);
                }
                return false;
            }
            var entry = codec.get();
            var switchPoint = resolver.isSwitchPoint(entry, packet);
            var current = sender.trackGeneration();
            if (current != generation) {
                generation = current;
                rejoin = source != -1;
                resumedAfter = -1;
            }
            if (packet.ssrc() != source || rejoin) {
                if (packet.ssrc() == source && resumedAfter != -1) {
                    // A packet from before the hold, repeated upstream: the subscriber has its pictures but not the
                    // ones written during the hold, so the source cannot start again there. One further behind than
                    // a repeat may plausibly trail is taken for a new one, so a hold that lands the timestamps in
                    // that band after a wrap, or a source whose timestamps jump back, holds the source back for at
                    // most that long, asking for a key frame meanwhile
                    var behind = SequenceNumbers.timestampDifference(packet.timestamp(), resumedAfter);
                    if (behind <= 0 && behind >= -(long) entry.codec().clockRate() * MAX_REPEAT_AGE_SECONDS) {
                        requestKeyFrame();
                        return false;
                    }
                }
                if (!switchPoint) {
                    requestKeyFrame();
                    return false;
                }
                if (source != -1) {
                    pictures.switchSource();
                }
                if (packet.ssrc() == source) {
                    restartSource();
                }
                if (packet.ssrc() != source) {
                    newest = -1;
                }
                rejoin = false;
                resumedAfter = -1;
                source = packet.ssrc();
            } else if (resync && !switchPoint) {
                requestKeyFrame();
                drop(forwarded);
                return false;
            }
            resync = false;
            see(packet.timestamp());
            RtpPacket output;
            try {
                output = pictures.rewrite(entry.codec(), packet);
            } catch (PayloadFormatException | RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "a malformed forwarded payload was dropped: " + exception);
                closeGap(packet);
                return true;
            }
            var extensions = resolver.extensionsOf(packet, forwarded.extensions());
            var descriptor = extensions.get(CodecCatalog.DEPENDENCY_DESCRIPTOR);
            if (descriptor != null) {
                if (descriptors == null) {
                    descriptors = new DependencyDescriptorRewriter();
                }
                switch (descriptors.rewrite(packet.ssrc(), descriptor, forwarded.descriptor())) {
                    case DependencyDescriptorRewriter.Outcome.Send(var value) ->
                            extensions.put(CodecCatalog.DEPENDENCY_DESCRIPTOR, value);
                    case DependencyDescriptorRewriter.Outcome.Drop(var requestKeyFrame) -> {
                        if (requestKeyFrame) {
                            requestKeyFrame();
                        }
                        closeGap(packet);
                        return true;
                    }
                }
            }
            try {
                stream.forward(output, entry.payloadType(), extensions, switchPoint,
                        configuration.clock().nanos());
            } catch (IOException | RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "a forwarded packet could not be sent: " + exception);
            }
            return true;
        }
    }

    /// Creates the receive streams of a section and feeds its receiver from them; the caller holds the wiring lock.
    ///
    /// A stream already bound to a layer is kept while a renegotiation leaves its configuration and codecs as they
    /// are. When it changes them (a codec, a repair format, telephone events, feedback or the header extension ids),
    /// as RFC 3264 lets either side add or change codecs mid-call, and keeps the source's SSRC, the stream is replaced
    /// by one that continues it: the RTP state and counters carry over, as webrtc-stats ties an RTP stream's
    /// statistics to its SSRC, and the jitter buffers of the codecs still negotiated keep playing, unless the header
    /// extensions they read were renumbered. A section that moves to this transport, as when a later offer bundles
    /// it, continues its source's stream the same way. A new SSRC is a new stream.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    /// @spec https://www.rfc-editor.org/rfc/rfc3264.html RFC 3264: An Offer/Answer Model with the Session Description Protocol (SDP)
    private void wireReceiving(TransportRuntime runtime, Negotiated.Media media) {
        if (!media.direction().receives() || media.codecs().isEmpty() || isStopping(media.transceiver())) {
            return;
        }
        var receiver = media.transceiver().receiver();
        var first = media.codecs().getFirst();
        var codecs = new HashMap<Integer, Codec>();
        media.codecs().forEach(entry -> codecs.put(entry.payloadType(), entry.codec()));
        media.telephoneEvents().forEach(event -> codecs.put(event.payloadType(), event.codec()));
        for (var layer : media.receiveLayers()) {
            var key = media.mid() + "/" + layer.rid().orElse("");
            var config = receiveConfig(runtime, media, layer, first);
            var existing = receivers.get(key);
            StreamOpener opener;
            ReceiverBinding reused = null;
            if (existing != null && existing.transportId().equals(runtime.id) && existing.stream().config().equals(config)
                    && existing.codecs().equals(codecs)) {
                continue;
            }
            var replaced = existing != null && continuesSource(runtime, existing, config);
            var moved = existing != null && !replaced && !existing.transportId().equals(runtime.id)
                    && followsSource(existing, config);
            if (replaced) {
                var previous = existing.stream();
                opener = (packets, empty) -> runtime.session.replaceReceiveStream(previous, config, packets, empty);
                if (keepsJitter(existing, media, receiver)) {
                    reused = existing;
                }
            } else if (moved) {
                // The section moved to this transport, as when a later offer bundles it: its stream leaves the other
                // transport's session and continues its source, with its counters, on this one
                var previous = existing.stream();
                var previousSession = sessionOf(existing.transportId());
                if (previousSession != null) {
                    previousSession.removeReceiveStream(previous);
                }
                opener = (packets, empty) -> runtime.session.createReceiveStream(config, previous, packets, empty);
                if (keepsJitter(existing, media, receiver)) {
                    reused = existing;
                }
            } else {
                if (existing != null) {
                    receivers.remove(key);
                    // A section that moved to this transport leaves its stream in the other transport's session
                    var previousSession = sessionOf(existing.transportId());
                    if (previousSession != null) {
                        previousSession.removeReceiveStream(existing.stream());
                    }
                    closeJitter(existing);
                }
                opener = (packets, empty) -> runtime.session.createReceiveStream(config, packets, empty);
            }
            var binding = startReceiving(runtime, media, layer, opener, receiver, first, Map.copyOf(codecs), reused,
                    existing == null ? OptionalInt.empty() : OptionalInt.of(existing.payloadType().get()));
            // The replaced stream fed the old jitter buffers until the new one was routed with its receivers
            if ((replaced || moved) && reused == null) {
                closeJitter(existing);
            }
            receivers.put(key, binding);
            // A jitterBufferTarget set while the binding was built found no binding to update; reading it again once
            // the binding is published leaves the binding with the latest value whichever way the two raced
            applyJitterBufferTarget(binding, receiver.jitterBufferTarget());
        }
    }

    /// {@return whether a new configuration of a layer continues the source its binding receives: the same session,
    /// and no signaled SSRC other than the one the stream follows}
    private static boolean continuesSource(TransportRuntime runtime, ReceiverBinding existing,
                                           ReceiveStreamConfig config) {
        return existing.transportId().equals(runtime.id) && followsSource(existing, config);
    }

    /// {@return whether a new configuration of a layer signals no media SSRC other than the one its binding's stream
    /// follows}
    private static boolean followsSource(ReceiverBinding existing, ReceiveStreamConfig config) {
        var followed = existing.stream().statistics().ssrc();
        return followed.isEmpty() || config.ssrc().isEmpty() || followed.getAsLong() == config.ssrc().getAsLong();
    }

    /// {@return whether a binding's jitter buffers can play the next binding of its source: the same receiver and
    /// track mode, the same synchronization group and the same header extensions read by the depacketizers}
    private static boolean keepsJitter(ReceiverBinding existing, Negotiated.Media media, RtpReceiver receiver) {
        return existing.receiver() == receiver && existing.kind() == media.kind()
                && (existing.playout() != null || existing.assembler() != null)
                && receiver.track().mode() != RemoteTrackMode.RAW_PACKETS
                && existing.syncGroup().equals(syncGroupOf(media))
                && existing.depacketizer().equals(depacketizerConfig(sectionExtensions(media)));
    }

    /// {@return the remote `a=msid` stream id a section's jitter buffers synchronize with, if any}
    private static Optional<String> syncGroupOf(Negotiated.Media media) {
        return media.remoteStreams().stream().filter(id -> !id.equals("-")).findFirst();
    }

    /// {@return the header extension map of one section's streams: the ids the section negotiated, in the mixed
    /// one-byte and two-byte forms only when the section negotiated `a=extmap-allow-mixed`}
    ///
    /// Each stream takes its own section's map rather than the union of every section on the transport, which only
    /// routing reads: a renegotiation that adds a section with extensions the others lack leaves the configuration of
    /// those others unchanged, so their streams, jitter buffers and statistics are kept.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    private static HeaderExtensionMap sectionExtensions(Negotiated.Media media) {
        return HeaderExtensionMap.of(media.extensions()).withAllowMixed(media.extmapAllowMixed());
    }

    /// {@return the configuration of the receive stream of one layer, every negotiated payload type with its RTX,
    /// RED, FEC and telephone event}
    private static ReceiveStreamConfig receiveConfig(TransportRuntime runtime, Negotiated.Media media,
                                                     Negotiated.ReceiveLayer layer, Negotiated.CodecEntry first) {
        var builder = ReceiveStreamConfig.builder(first.payloadType(), first.codec().clockRate())
                .mid(media.mid())
                .extensions(sectionExtensions(media))
                .feedback(feedbackOf(first));
        layer.rid().ifPresent(builder::rid);
        layer.ssrc().ifPresent(builder::ssrc);
        layer.rtxSsrc().ifPresent(builder::rtxSsrc);
        for (var codec : media.codecs()) {
            builder.payloadType(codec.payloadType(), codec.codec().clockRate());
            codec.rtxPayloadType().ifPresent(rtx -> builder.rtxPayloadType(rtx, codec.payloadType()));
        }
        media.redPayloadType().ifPresent(red -> media.redRtxPayloadType()
                .ifPresent(rtx -> builder.rtxPayloadType(rtx, red)));
        if (media.kind() == MediaKind.AUDIO) {
            media.redPayloadType().ifPresent(builder::redPayloadType);
        } else if (media.redPayloadType().isPresent() && media.ulpfecPayloadType().isPresent()) {
            builder.fec(new FecConfig.Ulpfec(media.redPayloadType().getAsInt(),
                    media.ulpfecPayloadType().getAsInt(), 10));
        } else if (layer.ssrc().isPresent()) {
            flexfecOf(media, layer.fecSsrc()).ifPresent(builder::fec);
        }
        media.telephoneEvents().forEach(event -> builder.payloadType(event.payloadType(),
                event.codec().clockRate()));
        return builder.build();
    }

    /// Feeds a receive stream into the receiver's track: raw packets, or frames through a jitter buffer.
    ///
    /// @param opener      creates or replaces the stream with the receivers built for it, so the first packet routed
    ///                    to it reaches them
    /// @param codecs      the negotiated codecs by payload type, telephone events included
    /// @param reused      the binding of the same source whose jitter buffers the stream feeds from now on, as
    ///                    [#keepsJitter] allows, or `null` to create them
    /// @param lastPayload the payload type the binding of the same source last received, which the statistics keep
    ///                    naming while it is still negotiated
    private ReceiverBinding startReceiving(TransportRuntime runtime, Negotiated.Media media,
                                           Negotiated.ReceiveLayer layer, StreamOpener opener,
                                           RtpReceiver receiver, Negotiated.CodecEntry codec,
                                           Map<Integer, Codec> codecs, ReceiverBinding reused,
                                           OptionalInt lastPayload) {
        var track = receiver.track();
        var clock = configuration.clock();
        var sectionExtensions = sectionExtensions(media);
        var audioLevelId = sectionExtensions.idOf(CodecCatalog.AUDIO_LEVEL).orElse(-1);
        var csrcLevelId = sectionExtensions.idOf(CodecCatalog.CSRC_AUDIO_LEVEL).orElse(-1);
        var layersAllocationId = media.kind() == MediaKind.VIDEO
                ? sectionExtensions.idOf(CodecCatalog.VIDEO_LAYERS_ALLOCATION).orElse(-1) : -1;
        var feedback = feedbackOf(codec);
        var payloadType = new java.util.concurrent.atomic.AtomicInteger(lastPayload.isPresent()
                && codecs.containsKey(lastPayload.getAsInt()) ? lastPayload.getAsInt() : codec.payloadType());
        var depacketizer = depacketizerConfig(sectionExtensions);
        var handle = reused != null ? reused.handle() : new java.util.concurrent.atomic.AtomicReference<RtpReceiveStream>();
        var source = reused != null ? reused.source() : new SourceTracker();
        if (track.mode() == RemoteTrackMode.RAW_PACKETS) {
            var delivery = new RawPacketDelivery(receiver, layer.rid(), codecs, media.extensions(), audioLevelId,
                    csrcLevelId, layersAllocationId, payloadType, source, clock, layer.ssrc(), codec.payloadType());
            var stream = open(opener, handle, delivery::packet, delivery::emptySequence);
            return new ReceiverBinding(media.mid(), media.transportId(), media.kind(), layer.rid(), stream, receiver,
                    null, null, payloadType, feedback, Optional.empty(), codecs, depacketizer, handle, source);
        }
        var layerContext = layer.ssrc().isPresent()
                ? runtime.context.withMid(media.mid()).withSsrc(layer.ssrc().getAsLong())
                : runtime.context.withMid(media.mid());
        var syncGroup = syncGroupOf(media);
        var jitterTarget = receiver.jitterBufferTarget();
        if (media.kind() == MediaKind.AUDIO) {
            var playoutConfig = AudioPlayoutConfig.defaults().withClock(clock).withDepacketizer(depacketizer);
            var audioCodecs = new HashMap<Integer, Codec>();
            for (var entry : media.codecs()) {
                if (isMediaCodec(entry.codec(), MediaKind.AUDIO)) {
                    audioCodecs.put(entry.payloadType(), entry.codec());
                }
            }
            audioCodecs.put(codec.payloadType(), codec.codec());
            var eventRates = media.telephoneEvents().stream()
                    .collect(Collectors.toMap(Negotiated.CodecEntry::payloadType,
                            event -> event.codec().clockRate(), (first, second) -> first));
            var playouts = reused == null ? null : retargetPlayouts(reused, audioCodecs, codec.payloadType(),
                    eventRates);
            if (playouts == null) {
                playouts = new AudioPlayouts(audioCodecs, codec.payloadType(), jitterTarget,
                        audioCodec -> layerContext.call(() -> AudioPlayoutBuffer.create(PayloadFormat.of(audioCodec, configuration.payloadFormats()),
                                playoutConfig)),
                        loop -> ContextThreads.start(layerContext, configuration.threadFactory(), loop),
                        buffer -> syncGroup.ifPresent(id -> joinSyncGroup(syncGroups, id, group -> group.add(buffer))),
                        receiver::deliverPlayout, () -> !closed && !track.isEnded(), eventRates, track::deliverTone,
                        clock);
            }
            playouts.setFrameTransform(receiver.frameTransform());
            var audio = playouts;
            var played = Map.copyOf(audioCodecs);
            java.util.function.LongFunction<StatsMapper.InboundBaseline> audioSnapshot =
                    ssrc -> new StatsMapper.InboundBaseline(ssrc, Optional.of(audio.statistics()),
                            Optional.empty(), track.decoderStatistics(), audio.packetsDiscarded());
            var stream = open(opener, handle, packet -> {
                source.observe(packet.ssrc(), audioSnapshot);
                receiver.stagePacket(packet, audioLevelId, csrcLevelId);
                if (played.containsKey(packet.payloadType())) {
                    payloadType.setOpaque(packet.payloadType());
                }
                track.received();
                audio.insert(packet, clock.nanos());
            }, sequence -> {
            });
            return new ReceiverBinding(media.mid(), media.transportId(), media.kind(), layer.rid(), stream, receiver,
                    audio, null, payloadType, feedback, syncGroup, codecs, depacketizer, handle, source);
        }
        var depacketizerConfig = depacketizer;
        var videoCodecs = new HashMap<Integer, Codec>();
        for (var entry : media.codecs()) {
            if (isMediaCodec(entry.codec(), MediaKind.VIDEO)) {
                videoCodecs.put(entry.payloadType(), entry.codec());
            }
        }
        videoCodecs.put(codec.payloadType(), codec.codec());
        var retargeted = reused == null ? null : retargetAssemblers(reused, videoCodecs, codec.payloadType());
        var assemblers = retargeted != null ? retargeted : new VideoAssemblers(videoCodecs, codec.payloadType(), videoCodec -> {
            var assembler = layerContext.call(() -> VideoFrameAssembler.create(PayloadFormat.of(videoCodec, configuration.payloadFormats()),
                    VideoAssemblerConfig.defaults()
                            .withClock(clock)
                            .withRetransmissions(false)
                            .withWaitRange(MIN_ASSEMBLER_WAIT, MAX_ASSEMBLER_WAIT)
                            .withDepacketizer(depacketizerConfig), new FeedbackSink() {
                @Override
                public void requestKeyFrame() {
                    try {
                        handle.get().requestKeyFrame();
                    } catch (IOException | RuntimeException exception) {
                        LOGGER.log(Level.DEBUG, () -> "a key frame request could not be sent: " + exception);
                    }
                }

                @Override
                public void requestRetransmission(List<Integer> sequences) {
                    try {
                        handle.get().requestRetransmission(sequences);
                    } catch (IOException | RuntimeException exception) {
                        LOGGER.log(Level.DEBUG, () -> "a NACK could not be sent: " + exception);
                    }
                }

                @Override
                public void keyFrameReceived(int firstSequence) {
                    // A packet routed before open returns finds no stream named yet
                    var stream = handle.get();
                    if (stream != null) {
                        stream.keyFrameReceived(firstSequence);
                    }
                }
            }));
            return assembler;
        }, loop -> ContextThreads.start(layerContext, configuration.threadFactory(), loop),
                assembler -> syncGroup.ifPresent(id -> joinSyncGroup(syncGroups, id, group -> group.add(assembler))),
                receiver::deliverFrame, () -> !closed && !track.isEnded());
        jitterTarget.ifPresent(target -> assemblers.setJitterBufferTarget(Optional.of(target)));
        assemblers.setFrameTransform(receiver.frameTransform());
        var session = runtime.session;
        if (session != null) {
            session.roundTripTime().ifPresent(rtt -> assemblers.updateRtt(assemblerRtt(rtt.toNanos())));
        }
        var assembled = Map.copyOf(videoCodecs);
        java.util.function.LongFunction<StatsMapper.InboundBaseline> videoSnapshot =
                ssrc -> new StatsMapper.InboundBaseline(ssrc, Optional.empty(),
                        Optional.of(assemblers.statistics()), track.decoderStatistics(),
                        assemblers.packetsDiscarded());
        var stream = open(opener, handle, packet -> {
            source.observe(packet.ssrc(), videoSnapshot);
            receiver.stagePacket(packet, audioLevelId, csrcLevelId);
            receiver.recordLayersAllocation(packet, layersAllocationId);
            if (assembled.containsKey(packet.payloadType())) {
                payloadType.setOpaque(packet.payloadType());
            }
            track.received();
            assemblers.insert(packet, clock.nanos());
        }, assemblers::insertEmpty);
        return new ReceiverBinding(media.mid(), media.transportId(), media.kind(), layer.rid(), stream, receiver, null,
                assemblers, payloadType, feedback, syncGroup, codecs, depacketizer, handle, source);
    }

    /// Creates or replaces a receive stream of a layer with the receivers built for it.
    @FunctionalInterface
    private interface StreamOpener {
        /// {@return the stream, routed with its receivers}
        RtpReceiveStream open(Consumer<? super RtpPacket> packets, IntConsumer emptyPackets);
    }

    /// {@return the stream `opener` routes with `packets` and `emptyPackets`, which `handle` names from then on}
    private static RtpReceiveStream open(StreamOpener opener,
                                         java.util.concurrent.atomic.AtomicReference<RtpReceiveStream> handle,
                                         Consumer<? super RtpPacket> packets, IntConsumer emptyPackets) {
        var stream = opener.open(packets, emptyPackets);
        handle.set(stream);
        return stream;
    }

    /// {@return the playouts of `reused` retargeted to the renegotiated codecs, or `null` after closing them when no
    /// thread can play the new first codec}
    private AudioPlayouts retargetPlayouts(ReceiverBinding reused, Map<Integer, Codec> codecs, int primaryPayloadType,
                                           Map<Integer, Integer> telephoneEvents) {
        try {
            var removed = reused.playout().retarget(codecs, primaryPayloadType, telephoneEvents);
            reused.syncGroup().ifPresent(id -> leaveSyncGroup(syncGroups, id, group -> removed.forEach(group::remove)));
            return reused.playout();
        } catch (RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> "the audio playout could not follow the renegotiation: " + exception);
            closeJitter(reused);
            return null;
        }
    }

    /// {@return the assemblers of `reused` retargeted to the renegotiated codecs, or `null` after closing them when
    /// no thread can assemble the new first codec}
    private VideoAssemblers retargetAssemblers(ReceiverBinding reused, Map<Integer, Codec> codecs,
                                               int primaryPayloadType) {
        try {
            var removed = reused.assembler().retarget(codecs, primaryPayloadType);
            reused.syncGroup().ifPresent(id -> leaveSyncGroup(syncGroups, id, group -> removed.forEach(group::remove)));
            return reused.assembler();
        } catch (RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> "the video assembly could not follow the renegotiation: " + exception);
            closeJitter(reused);
            return null;
        }
    }

    /// {@return whether a video stream of `codec` sends the ULPFEC its section negotiated: not when the codec's frames
    /// carry no picture id (H.264, H.265, AV1, the passthrough) and NACK is negotiated, as libwebrtc decides}
    ///
    /// A receiver tells a lost frame from a gap an FEC packet left only by the frame's picture id, so without one a
    /// frame after an FEC packet that did not arrive waits for its retransmission like a lost media packet; with NACK
    /// the FEC then costs bandwidth without sparing a round trip. FlexFEC, on a separate SSRC, opens no gap.
    private static boolean sendsUlpfec(Negotiated.CodecEntry codec) {
        var name = codec.codec().name();
        return name.equalsIgnoreCase("VP8") || name.equalsIgnoreCase("VP9")
                || !feedbackOf(codec).contains(FeedbackMechanism.NACK);
    }

    /// {@return whether a codec carries frames of `kind`: not a repair, redundancy or event format}
    private static boolean isMediaCodec(Codec codec, MediaKind kind) {
        try {
            return PayloadFormat.of(codec).kind() == kind;
        } catch (IllegalArgumentException exception) {
            return false;
        }
    }

    /// {@return the depacketizer settings for the negotiated extension ids}
    private static DepacketizerConfig depacketizerConfig(HeaderExtensionMap extensions) {
        var config = DepacketizerConfig.none();
        var audioLevel = extensions.idOf(CodecCatalog.AUDIO_LEVEL);
        if (audioLevel.isPresent()) {
            config = config.withAudioLevelExtensionId(audioLevel.getAsInt());
        }
        var dependencyDescriptor = extensions.idOf(CodecCatalog.DEPENDENCY_DESCRIPTOR);
        if (dependencyDescriptor.isPresent()) {
            config = config.withDependencyDescriptorExtensionId(dependencyDescriptor.getAsInt());
        }
        var absCaptureTime = extensions.idOf(CodecCatalog.ABS_CAPTURE_TIME);
        if (absCaptureTime.isPresent()) {
            config = config.withAbsCaptureTimeExtensionId(absCaptureTime.getAsInt());
        }
        var playoutDelay = extensions.idOf(CodecCatalog.PLAYOUT_DELAY);
        if (playoutDelay.isPresent()) {
            config = config.withPlayoutDelayExtensionId(playoutDelay.getAsInt());
        }
        var orientation = extensions.idOf(CodecCatalog.VIDEO_ORIENTATION);
        if (orientation.isPresent()) {
            config = config.withVideoOrientationExtensionId(orientation.getAsInt());
        }
        var colorSpace = extensions.idOf(CodecCatalog.COLOR_SPACE);
        if (colorSpace.isPresent()) {
            config = config.withColorSpaceExtensionId(colorSpace.getAsInt());
        }
        var contentType = extensions.idOf(CodecCatalog.VIDEO_CONTENT_TYPE);
        if (contentType.isPresent()) {
            config = config.withVideoContentTypeExtensionId(contentType.getAsInt());
        }
        return config;
    }

    /// {@return the RTCP feedback mechanisms negotiated for a codec}
    static Set<FeedbackMechanism> feedbackOf(Negotiated.CodecEntry codec) {
        var result = EnumSet.noneOf(FeedbackMechanism.class);
        for (var fb : codec.feedback()) {
            switch (fb.type()) {
                // RFC 4585 section 4.2: only a bare nack is Generic NACK; sli, rpsi and app are other mechanisms
                case "nack" -> {
                    if (fb.parameter().isEmpty()) {
                        result.add(FeedbackMechanism.NACK);
                    } else if (fb.parameter().get().equals("pli")) {
                        result.add(FeedbackMechanism.PLI);
                    }
                }
                case "ccm" -> {
                    if (fb.parameter().filter("fir"::equals).isPresent()) {
                        result.add(FeedbackMechanism.FIR);
                    }
                }
                case "goog-remb" -> result.add(FeedbackMechanism.REMB);
                case "transport-cc" -> result.add(FeedbackMechanism.TRANSPORT_CC);
                default -> {
                }
            }
        }
        return result;
    }

    /// Routes the RTP of a transport to its receive streams.
    private void updateRoutes(TransportRuntime runtime) {
        var session = runtime.session;
        if (session == null) {
            return;
        }
        var streams = receivers.values().stream().filter(binding -> binding.transportId().equals(runtime.id))
                .map(ReceiverBinding::stream).toList();
        session.updateRoutes(RtpRoutingTable.of(runtime.extensions, streams));
    }

    @Override
    public void stopMedia(String mid) {
        if (!closed) {
            stopSection(mid);
            // The share of the stopped section goes to the encodings still sending now, not at the next feedback
            for (var runtime : transports.values()) {
                var congestion = runtime.congestion;
                if (congestion != null) {
                    reallocate(runtime, congestion);
                }
            }
        }
    }

    /// Stops the streams of a rejected or stopped section, its send streams leaving with an RTCP BYE, and ends its
    /// jitter buffers; takes the wiring lock of each transport the section's streams run on, so a wiring that read
    /// an older negotiation cannot bind the section again after it.
    private void stopSection(String mid) {
        for (var runtime : transports.values()) {
            runtime.wiring.lock();
            try {
                stopSection(mid, runtime.id::equals);
            } finally {
                runtime.wiring.unlock();
            }
        }
        stopSection(mid, transportId -> !transports.containsKey(transportId));
        dropStoppedBindings();
    }

    /// Stops the streams of a section that run on the transports `transport` accepts; the caller holds the wiring
    /// lock of those that run.
    private void stopSection(String mid, java.util.function.Predicate<String> transport) {
        for (var entry : List.copyOf(receivers.entrySet())) {
            var binding = entry.getValue();
            if (!binding.mid().equals(mid) || !transport.test(binding.transportId())) {
                continue;
            }
            receivers.remove(entry.getKey());
            heldReceivers.put(entry.getKey(), binding);
            var runtime = transports.get(binding.transportId());
            if (runtime != null && runtime.session != null) {
                runtime.session.removeReceiveStream(binding.stream());
            }
            closeJitter(binding);
        }
        for (var entry : List.copyOf(senders.entrySet())) {
            var binding = entry.getValue();
            if (!binding.mid().equals(mid) || !transport.test(binding.transportId())) {
                continue;
            }
            senders.remove(entry.getKey());
            heldSenders.put(entry.getKey(), binding);
            entry.getKey().stopSending();
            var runtime = transports.get(binding.transportId());
            if (runtime != null) {
                removeSendStreams(runtime.session, binding.streams().values());
            }
        }
    }

    /// Closes the jitter buffer of a receive binding and takes it out of its synchronization group.
    private void closeJitter(ReceiverBinding binding) {
        // read before the map's atomic step: the playouts lock their buffers while they create one, which joins
        // the group inside that step, so taking their lock inside it would invert the order
        var buffers = binding.playout() == null ? List.<AudioPlayoutBuffer>of() : binding.playout().all();
        var assemblers = binding.assembler() == null ? List.<VideoFrameAssembler>of() : binding.assembler().all();
        binding.syncGroup().ifPresent(id -> leaveSyncGroup(syncGroups, id, group -> {
            buffers.forEach(group::remove);
            assemblers.forEach(group::remove);
        }));
        if (binding.playout() != null) {
            binding.playout().close();
        }
        if (binding.assembler() != null) {
            binding.assembler().close();
        }
    }

    /// Adds members to the synchronization group `id`, creating it when it is absent, in one atomic step of
    /// `groups`: a concurrent [#leaveSyncGroup(Map, String, Consumer)] that empties the group either runs before, and
    /// the members join a new group, or after, and finds them, so a member never joins a group no longer in the map.
    static void joinSyncGroup(Map<String, SyncGroup> groups, String id, Consumer<SyncGroup> join) {
        groups.compute(id, (ignored, group) -> {
            var target = group == null ? SyncGroup.create() : group;
            join.accept(target);
            return target;
        });
    }

    /// Takes members out of the synchronization group `id` and drops the group once it is empty, in one atomic
    /// step of `groups`.
    static void leaveSyncGroup(Map<String, SyncGroup> groups, String id, Consumer<SyncGroup> leave) {
        groups.computeIfPresent(id, (ignored, group) -> {
            leave.accept(group);
            return group.size() == 0 ? null : group;
        });
    }

    /// Splits a new target bitrate across the active encodings of a transport and tells their tracks.
    ///
    /// Runs on the congestion controller's thread and takes no connection lock: it reads the sender's track and
    /// encodings from their lock-free snapshots. The transport's allocations run one at a time.
    private void allocate(TransportRuntime runtime, TargetBitrate target) {
        runtime.allocation.lock();
        try {
            allocateLocked(runtime, target);
        } finally {
            runtime.allocation.unlock();
        }
    }

    /// {@return the bitrate allocator of each transport, by transport id}
    Map<String, BitrateAllocator> allocators() {
        var result = new HashMap<String, BitrateAllocator>();
        transports.forEach((id, runtime) -> result.put(id, runtime.allocator));
        return result;
    }

    /// Splits the controller's current target again, as when encodings change; the target is read under the
    /// allocation lock, so a target the controller publishes meanwhile is allocated after this one, never before.
    private void reallocate(TransportRuntime runtime, CongestionController congestion) {
        runtime.allocation.lock();
        try {
            allocateLocked(runtime, congestion.currentTarget());
        } finally {
            runtime.allocation.unlock();
        }
    }

    /// Splits a target bitrate across the active encodings of a transport; the caller holds its allocation lock.
    private void allocateLocked(TransportRuntime runtime, TargetBitrate target) {
        var outcome = negotiated;
        if (outcome == null) {
            return;
        }
        var demands = new ArrayList<EncodingDemand>();
        var tracks = new HashMap<AllocationKey, Map.Entry<RtpSender, LocalTrack>>();
        var ceilings = new HashMap<String, Long>();
        var videoStreams = new HashMap<AllocationKey, Map.Entry<RtpSendStream, Long>>();
        var streams = new HashMap<AllocationKey, RtpSendStream>();
        var kinds = new HashMap<AllocationKey, MediaKind>();
        var codecCaps = new HashMap<AllocationKey, Long>();
        var sendingKeys = new HashSet<AllocationKey>();
        for (var media : outcome.media()) {
            // A stopped transceiver sends nothing, though the negotiation that rejects its section is still to come
            if (!media.transportId().equals(runtime.id) || !media.direction().sends()
                    || isStopping(media.transceiver())) {
                continue;
            }
            var sender = media.transceiver().sender();
            var track = sender.track();
            var current = sender.currentLayers();
            media.maxBitrate().ifPresent(ceiling -> ceilings.put(media.mid(), ceiling));
            for (var layer : media.sendLayers()) {
                var encoding = current.stream().filter(candidate -> candidate.rid().equals(layer.rid()))
                        .map(Negotiated.SendLayer::encoding).findFirst().orElse(layer.encoding());
                var key = new AllocationKey(media.mid(), layer.rid());
                var min = media.kind() == MediaKind.AUDIO ? MIN_AUDIO_BITRATE : MIN_VIDEO_BITRATE;
                var binding = senders.get(sender);
                var stream = binding == null ? null : binding.streams().get(layer.rid().orElse(""));
                var max = encoding.maxBitrate().orElseGet(() -> defaultMaxBitrate(media, encoding));
                var codecCap = codecCap(media, encoding);
                if (codecCap != Long.MAX_VALUE) {
                    codecCaps.put(key, codecCap);
                    max = Math.min(max, allocationFor(stream, media.kind(), codecCap));
                }
                min = Math.min(min, max);
                // An ended or disabled track sends nothing, so its share of the estimate goes to the tracks still sending
                var sending = encoding.sendsMedia() && track.isPresent() && track.get().isEnabled()
                        && !track.get().isEnded();
                demands.add(new EncodingDemand(key, sending, min, max,
                        encoding.priority().weight(), encoding.scaleResolutionDownBy().orElse(1)));
                if (sending) {
                    sendingKeys.add(key);
                }
                track.ifPresent(value -> tracks.put(key, Map.entry(sender, value)));
                kinds.put(key, media.kind());
                if (stream != null) {
                    streams.put(key, stream);
                }
                if (media.kind() == MediaKind.VIDEO && stream != null) {
                    videoStreams.put(key, Map.entry(stream, ceiling(Optional.of(media), encoding)));
                }
            }
        }
        if (demands.isEmpty()) {
            return;
        }
        var nowNanos = configuration.clock().nanos();
        for (var entry : runtime.allocator.allocate(target.bitsPerSecond(), demands, ceilings).entrySet()) {
            var encoderTarget = Math.min(encoderTarget(streams.get(entry.getKey()), kinds.get(entry.getKey()),
                    entry.getValue()), codecCaps.getOrDefault(entry.getKey(), Long.MAX_VALUE));
            var track = tracks.get(entry.getKey());
            if (track != null) {
                track.getKey().updateTarget(track.getValue(), entry.getKey().rid(), encoderTarget);
            }
            var video = videoStreams.get(entry.getKey());
            if (video != null) {
                StatsMapper.noteTarget(video.getKey(), sendingKeys.contains(entry.getKey()), entry.getValue(),
                        video.getValue(), encoderTarget, nowNanos);
            }
        }
    }

    /// Splits the current target again at most once per [#ENCODER_TARGET_REFRESH_NANOS], so the encoder targets
    /// follow the measured payload share of their streams also while the controller's target holds still; called
    /// after each piece of congestion feedback or receiver report the controller takes, which a peer sends at least
    /// every few seconds.
    private void refreshEncoderTargets(TransportRuntime runtime) {
        var congestion = runtime.congestion;
        if (congestion == null) {
            return;
        }
        var now = configuration.clock().nanos();
        var last = runtime.encoderTargetsRefreshed;
        if (now - last < ENCODER_TARGET_REFRESH_NANOS) {
            return;
        }
        runtime.encoderTargetsRefreshed = now;
        reallocate(runtime, congestion);
    }

    /// The payload share of one send stream, measured between allocations; guarded by its own monitor.
    private static final class PayloadShare {
        /// The media payload bytes of the stream's volume at the last measurement.
        private long payloadBytes;
        /// The sent bytes of the stream's volume at the last measurement.
        private long sentBytes;
        /// The smoothed share, or a negative value before the first measurement.
        private double share = -1;
    }

    /// {@return the part of an encoding's allocation its encoder may spend on media: the allocation scaled by the
    /// share the stream's media payload takes of what it sends}
    ///
    /// The congestion controller's target counts every byte of the RTP packets it paces, headers and extensions,
    /// retransmissions and FEC included, so an encoder told the whole allocation would make the stream send more
    /// than it. The share is measured from the stream's own traffic, smoothed, and before the stream sent enough is
    /// assumed from a typical packet of its kind.
    ///
    /// @implNote This implementation leaves the SRTP tag, UDP/IP and TURN framing out: the controller estimates the
    /// path in the bytes it sees, the RTP packets, and its delay and loss feedback reacts to what those bytes cost
    /// on the wire, so its target already leaves room for them at the stream's packet rate, while libwebrtc, whose
    /// estimate counts transport overhead too, subtracts it as well.
    ///
    /// @param stream     the send stream of the encoding, or `null` before it is wired
    /// @param allocation the allocation, in bits per second
    private long encoderTarget(RtpSendStream stream, MediaKind kind, long allocation) {
        double share = -1;
        if (stream != null) {
            var volume = stream.sentVolume();
            var state = payloadShares.computeIfAbsent(stream, ignored -> new PayloadShare());
            synchronized (state) {
                var sent = volume.sentBytes() - state.sentBytes;
                if (sent >= PAYLOAD_SHARE_SAMPLE_BYTES) {
                    var measured = (double) (volume.mediaPayloadBytes() - state.payloadBytes) / sent;
                    state.share = state.share < 0 ? measured
                            : PAYLOAD_SHARE_SMOOTHING * state.share + (1 - PAYLOAD_SHARE_SMOOTHING) * measured;
                    state.payloadBytes = volume.mediaPayloadBytes();
                    state.sentBytes = volume.sentBytes();
                }
                share = state.share;
            }
        }
        if (share < 0) {
            share = assumedShare(kind, allocation);
        }
        return (long) (allocation * Math.clamp(share, MIN_PAYLOAD_SHARE, 1));
    }

    /// {@return the payload share a stream of `kind` is assumed to have at `allocation` bits per second before it
    /// measured its own: a typical packet's payload against it plus [#ASSUMED_RTP_OVERHEAD_BYTES]}
    private static double assumedShare(MediaKind kind, long allocation) {
        var payload = kind == MediaKind.AUDIO ? allocation * ASSUMED_AUDIO_PACKET_SECONDS / 8
                : ASSUMED_VIDEO_PAYLOAD_BYTES;
        return payload / (payload + ASSUMED_RTP_OVERHEAD_BYTES);
    }

    /// {@return the allocation whose encoder target is about `codecCap`, at the stream's last measured payload
    /// share or, before it measured, the assumed one; the allocator gives an encoding no more, so what its codec may
    /// not spend goes to the other encodings}
    ///
    /// Reads the measured share without taking a new measurement, which only
    /// [#encoderTarget(RtpSendStream, MediaKind, long)] does.
    ///
    /// @param stream the send stream of the encoding, or `null` before it is wired
    private long allocationFor(RtpSendStream stream, MediaKind kind, long codecCap) {
        double share = -1;
        var state = stream == null ? null : payloadShares.get(stream);
        if (state != null) {
            synchronized (state) {
                share = state.share;
            }
        }
        if (share < 0) {
            // The assumed audio share grows with the allocation: taken at the cap plus the overhead rate of one
            // assumed packet per packet time, it is at least the share at the allocation sought
            var overhead = kind == MediaKind.AUDIO
                    ? (long) (ASSUMED_RTP_OVERHEAD_BYTES * 8 / ASSUMED_AUDIO_PACKET_SECONDS) : 0;
            share = assumedShare(kind, codecCap + overhead);
        }
        return (long) Math.ceil(codecCap / Math.clamp(share, MIN_PAYLOAD_SHARE, 1));
    }

    /// {@return the most the codec an encoding sends lets its encoder spend, in bits per second: for Opus the peer's
    /// `maxaveragebitrate`, which RFC 7587 section 7.1 forbids sending above, else [#OPUS_MAX_BITRATE] for an
    /// encoding with a `maxBitrate` and [#OPUS_DEFAULT_CHANNEL_BITRATE] per channel for one without (two channels
    /// when the peer's format asks for `stereo`); for an audio codec of fixed rate the rate it always sends
    /// ([#fixedRate(Codec)]); for any other codec [Long#MAX_VALUE]}
    ///
    /// The section's codecs carry the remote description's format parameters, the peer's receive preferences.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7587.html RFC 7587: RTP Payload Format for the Opus Speech and Audio Codec
    private static long codecCap(Negotiated.Media media, Encoding encoding) {
        if (media.kind() != MediaKind.AUDIO || media.codecs().isEmpty()) {
            return Long.MAX_VALUE;
        }
        var codec = media.codecFor(encoding.codec()).codec();
        if (!codec.name().equalsIgnoreCase("opus")) {
            return fixedRate(codec);
        }
        var parameters = OpusParameters.parse(codec.formatParameters());
        if (parameters.maxAverageBitrate().isPresent()) {
            return parameters.maxAverageBitrate().getAsInt();
        }
        if (encoding.maxBitrate().isPresent()) {
            return OPUS_MAX_BITRATE;
        }
        return parameters.stereo() ? 2 * OPUS_DEFAULT_CHANNEL_BITRATE : OPUS_DEFAULT_CHANNEL_BITRATE;
    }

    /// {@return the one bitrate an audio codec of fixed rate sends, in bits per second, or [Long#MAX_VALUE] for a
    /// codec whose rate is not fixed or not known}
    ///
    /// The rates are those RFC 3551 section 4.5 gives: a sample-based codec sends its bits per sample at its
    /// sampling rate on each channel (G.722 samples at 16 kHz although its RTP clock runs at 8 kHz), a frame-based
    /// one its fixed frame size per frame duration, the larger mode where the codec has two.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3551.html RFC 3551: RTP Profile for Audio and Video Conferences with Minimal Control
    private static long fixedRate(Codec codec) {
        long channels = Math.max(1, codec.channelCount());
        long clockRate = codec.clockRate();
        return switch (codec.name().toUpperCase(Locale.ROOT)) {
            case "PCMU", "PCMA", "G722" -> 64_000 * channels;
            case "L8" -> 8 * clockRate * channels;
            case "L16" -> 16 * clockRate * channels;
            case "DVI4" -> 4 * clockRate * channels;
            case "G726-16" -> 16_000 * channels;
            case "G726-24" -> 24_000 * channels;
            case "G726-32" -> 32_000 * channels;
            case "G726-40" -> 40_000 * channels;
            case "G723" -> 6_300 * channels;
            case "G728" -> 16_000 * channels;
            case "G729" -> 8_000 * channels;
            case "G729D" -> 6_400 * channels;
            case "G729E" -> 11_800 * channels;
            case "GSM" -> 13_200 * channels;
            case "GSM-EFR" -> 12_200 * channels;
            case "LPC" -> 2_400 * channels;
            default -> Long.MAX_VALUE;
        };
    }

    /// {@return the most an encoding without a `maxBitrate` may be allocated: the configured maximum, divided for a
    /// simulcast video layer by the square of its `scaleResolutionDownBy`, the share of the full picture's pixels it
    /// carries}
    ///
    /// The allocator fills a sender's layers from the smallest up, each to its maximum before the next is enabled,
    /// so a smaller layer left at the configured maximum would take the whole target and starve the larger ones.
    private long defaultMaxBitrate(Negotiated.Media media, Encoding encoding) {
        var max = configuration.bitrates().maxBps();
        if (media.kind() != MediaKind.VIDEO || media.sendLayers().size() < 2) {
            return max;
        }
        var scale = Math.max(1.0, encoding.scaleResolutionDownBy().orElse(1));
        return (long) (max / (scale * scale));
    }

    /// {@return the most an encoding of the section `media` may send: its `maxBitrate`, else
    /// [#defaultMaxBitrate(Negotiated.Media, Encoding)], at most the section's bandwidth line and the cap of the codec
    /// it sends ([#codecCap(Negotiated.Media, Encoding)]); the configured maximum when the section is not negotiated}
    private long ceiling(Optional<Negotiated.Media> media, Encoding encoding) {
        var ceiling = encoding.maxBitrate().orElseGet(() -> media.map(value -> defaultMaxBitrate(value, encoding))
                .orElse(configuration.bitrates().maxBps()));
        var sectionCeiling = media.map(Negotiated.Media::maxBitrate).orElse(OptionalLong.empty());
        var bounded = sectionCeiling.isPresent() ? Math.min(ceiling, sectionCeiling.getAsLong()) : ceiling;
        return media.map(value -> Math.min(codecCap(value, encoding), bounded)).orElse(bounded);
    }

    /// Hands the agent the remote parameters; new credentials, or a peer that `moved` the transport to a new one of
    /// its own under the same credentials, start a remote generation, in which the agent holds none of the
    /// candidates handed to it before, so they are forgotten here too.
    private static void setRemoteParameters(TransportRuntime runtime, IceParameters parameters, boolean moved) {
        var current = runtime.ice.remoteParameters();
        var same = current.isPresent() && current.get().usernameFragment().equals(parameters.usernameFragment())
                && current.get().password().equals(parameters.password());
        if (!same || moved) {
            runtime.remoteCandidates.clear();
        }
        runtime.ice.setRemoteParameters(parameters);
        if (same && moved) {
            runtime.ice.restartRemote();
        }
    }

    @Override
    public void addRemoteCandidate(String transportId, String candidate) {
        var runtime = transports.get(transportId);
        if (runtime == null || !runtime.remoteCandidates.add(candidate)) {
            return;
        }
        try {
            runtime.ice.addRemoteCandidate(IceCandidate.parse(candidate));
        } catch (IllegalArgumentException exception) {
            LOGGER.log(Level.DEBUG, "an unusable remote candidate was skipped");
        }
    }

    @Override
    public void endOfRemoteCandidates(String transportId) {
        var runtime = transports.get(transportId);
        if (runtime != null) {
            runtime.ice.endOfRemoteCandidates();
        }
    }

    @Override
    public DataChannel createDataChannel(String label, DataChannelInit init) {
        try {
            var association = sctp();
            if (association == null || closed) {
                throw new InvalidStateException("the connection is closed");
            }
            var outcome = negotiated;
            var runtime = outcome == null ? null : outcome.data().map(data -> transports.get(data.transportId()))
                    .orElse(null);
            if (runtime != null) {
                negotiateData(runtime, outcome);
            }
            var channel = association.createDataChannel(label, init);
            track(channel);
            if (runtime != null) {
                // An association that replaced one the peer closed starts now when the data section is negotiated
                // and DTLS connected: nothing else would start it, since the description needs no renegotiation.
                startSctpIfReady(runtime);
            }
            return channel;
        } catch (IOException exception) {
            throw new OperationErrorException("the data channel could not be created", exception);
        }
    }

    /// Records a data channel for the statistics and the close of the backend, with a number of its own; a channel
    /// that closed before it was recorded is reported once.
    private void track(DataChannel channel) {
        var number = channelSequence.incrementAndGet();
        channels.put(channel, number);
        if (channel.readyState() == DataChannelState.CLOSED && channels.remove(channel) != null) {
            recordClosed(channel, number);
        }
    }

    /// Keeps the final counters of a channel that closed, for every later statistics call.
    private void recordClosed(DataChannel channel, long number) {
        var statistics = channel.statistics();
        synchronized (closedChannelsLock) {
            closedChannels.put(number, statistics);
        }
    }

    @Override
    public List<RtcStats> statistics(Instant now, long nowNanos, ClockAnchor anchor,
                                     java.util.function.Function<LocalTrack, Optional<String>> mediaSources) {
        // A close the application started raises no event while the channel is closing, so the channels that left
        // the open state since the last event are counted here, before the connection reads its counters
        for (var channel : openChannels) {
            if (channel.readyState() != DataChannelState.OPEN) {
                countLeftOpen(channel);
            }
        }
        var views = new ArrayList<StatsMapper.TransportView>();
        for (var runtime : transports.values()) {
            views.add(statsView(runtime));
        }
        // The streams of a stopped transceiver are deleted, those of one only stopping or on hold kept
        dropStoppedBindings();
        var sendBindings = new java.util.LinkedHashMap<RtpSender, SenderBinding>(heldSenders);
        sendBindings.putAll(senders);
        var receiveBindings = new java.util.LinkedHashMap<String, ReceiverBinding>(heldReceivers);
        receiveBindings.putAll(receivers);
        var sendViews = new ArrayList<StatsMapper.SendView>();
        sendBindings.forEach((sender, binding) -> binding.streams().forEach((rid, stream) -> {
            var index = indexOf(binding.layers(), rid);
            var encoding = sender.currentLayers().stream().filter(layer -> layer.rid().orElse("").equals(rid))
                    .map(Negotiated.SendLayer::encoding).findFirst()
                    .orElse(binding.layers().get(index).encoding());
            var section = Optional.ofNullable(negotiated).flatMap(outcome -> outcome.media().stream()
                    .filter(media -> media.mid().equals(binding.mid())).findFirst());
            var encodes = binding.kind() == MediaKind.VIDEO
                    && sender.track().filter(track -> track instanceof LocalForwardedTrack).isEmpty();
            // A frame is counted as encoded before its packets leave, so the frames sent are read first and the key
            // frames before the frames: one outbound-rtp object never holds more frames sent, or key frames encoded,
            // than frames encoded
            var statistics = stream.statistics();
            var keyFramesEncoded = encodes ? OptionalLong.of(sender.keyFramesEncoded(rid)) : OptionalLong.empty();
            var framesEncoded = encodes ? OptionalLong.of(sender.framesEncoded(rid)) : OptionalLong.empty();
            sendViews.add(new StatsMapper.SendView(binding.mid(), binding.transportId(), binding.kind(),
                    stream.lastPayloadType(), stream, statistics, sender.track(),
                    sender.track().flatMap(mediaSources), index, encoding, ceiling(section, encoding),
                    sender.track().map(track -> track.senderTarget(sender, rid)).orElse(OptionalLong.empty()),
                    framesEncoded, keyFramesEncoded,
                    sender.track().map(track -> track.encoderStatistics(rid, sender::encodingOf))
                            .orElse(CodecCounters.Snapshot.NONE),
                    reportedLoss(binding.transportId())));
        }));
        addUnwiredSendViews(sendBindings.keySet(), sendViews, mediaSources);
        var receiveViews = new ArrayList<StatsMapper.ReceiveView>();
        for (var binding : receiveBindings.values()) {
            receiveViews.add(new StatsMapper.ReceiveView(binding.mid(), binding.transportId(), binding.kind(),
                    binding.payloadType().get(), binding.stream(), binding.receiver().track(),
                    Optional.ofNullable(binding.playout()).map(AudioPlayouts::statistics),
                    Optional.ofNullable(binding.assembler()).map(VideoAssemblers::statistics),
                    binding.playout() != null ? binding.playout().packetsDiscarded()
                            : binding.assembler() != null ? binding.assembler().packetsDiscarded() : 0,
                    binding.source().baseline(),
                    congestionFeedback(binding.transportId())));
        }
        var channelViews = new ArrayList<StatsMapper.ChannelView>();
        synchronized (closedChannelsLock) {
            closedChannels.forEach((number, statistics) -> channelViews.add(new StatsMapper.ChannelView(statistics,
                    number)));
        }
        channels.forEach((channel, number) -> channelViews.add(new StatsMapper.ChannelView(channel.statistics(),
                number)));
        channelViews.sort(Comparator.comparingLong(StatsMapper.ChannelView::number));
        var closedStats = new ArrayList<RtcStats>();
        closedTransportStats.values().forEach(closedStats::addAll);
        return StatsMapper.map(now, nowNanos, anchor, views, closedStats, sendViews,
                receiveViews, Optional.ofNullable(negotiated), channelViews, certificates, codecIds);
    }

    /// Adds a view with zero counters for each layer of a sender the last negotiation configured to send but whose
    /// transport has not wired it yet, as before the DTLS handshake keys SRTP, or for good when the transport never
    /// connects: the outbound-rtp object exists from the answer that configures the sender on, under the SSRC the
    /// wired stream later takes.
    ///
    /// @param wired the senders that already have a send binding, live or held
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    private void addUnwiredSendViews(Set<RtpSender> wired, List<StatsMapper.SendView> sendViews,
                                     java.util.function.Function<LocalTrack, Optional<String>> mediaSources) {
        var outcome = negotiated;
        if (outcome == null) {
            return;
        }
        for (var media : outcome.media()) {
            var sender = media.transceiver().sender();
            if (wired.contains(sender) || isStopping(media.transceiver()) || !media.direction().sends()
                    || media.codecs().isEmpty()) {
                continue;
            }
            var codec = media.codecs().getFirst();
            var layers = media.sendLayers();
            for (var index = 0; index < layers.size(); index++) {
                var layer = layers.get(index);
                var rid = layer.rid().orElse("");
                var config = sendConfig(transports.get(media.transportId()), media, codec, sender, layer);
                var encoding = sender.currentLayers().stream()
                        .filter(current -> current.rid().orElse("").equals(rid))
                        .map(Negotiated.SendLayer::encoding).findFirst().orElse(layer.encoding());
                var statistics = new SendStreamStatistics(config.ssrc(), config.rtxSsrc(), config.rid(), 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, OptionalInt.empty(), OptionalInt.empty(), OptionalDouble.empty(),
                        Duration.ZERO, 0, Optional.empty(), 0, 0, Duration.ZERO, OptionalLong.empty(), 0);
                var encodes = media.kind() == MediaKind.VIDEO
                        && sender.track().filter(track -> track instanceof LocalForwardedTrack).isEmpty();
                sendViews.add(new StatsMapper.SendView(media.mid(), media.transportId(), media.kind(),
                        codec.payloadType(), null, statistics, sender.track(),
                        sender.track().flatMap(mediaSources), index, encoding, ceiling(Optional.of(media), encoding),
                        sender.track().map(track -> track.senderTarget(sender, rid)).orElse(OptionalLong.empty()),
                        encodes ? OptionalLong.of(sender.framesEncoded(rid)) : OptionalLong.empty(),
                        encodes ? OptionalLong.of(sender.keyFramesEncoded(rid)) : OptionalLong.empty(),
                        sender.track().map(track -> track.encoderStatistics(rid, sender::encodingOf))
                                .orElse(CodecCounters.Snapshot.NONE),
                        reportedLoss(media.transportId())));
            }
        }
    }

    /// {@return the losses the peer's RFC 8888 feedback reported on the transport `transportId`, kept from the close
    /// for a closed connection, or an empty optional when that feedback was not negotiated}
    private Optional<ReportedLossCounter> reportedLoss(String transportId) {
        var runtime = transports.get(transportId);
        if (runtime != null) {
            return runtime.ccfb != null ? Optional.of(runtime.reportedLoss) : Optional.empty();
        }
        return Optional.ofNullable(closedFeedback.get(transportId)).map(ClosedFeedback::reportedLoss);
    }

    /// {@return the RFC 8888 feedback generator of the transport `transportId`, kept from the close for a closed
    /// connection, or an empty optional when that feedback was not negotiated}
    private Optional<CongestionControlFeedbackGenerator> congestionFeedback(String transportId) {
        var runtime = transports.get(transportId);
        if (runtime != null) {
            return Optional.ofNullable(runtime.ccfb);
        }
        return Optional.ofNullable(closedFeedback.get(transportId)).map(ClosedFeedback::generator);
    }

    /// The RFC 8888 feedback state a transport had when the backend closed.
    ///
    /// @param reportedLoss the losses the peer's feedback reported for the SSRCs this side sends
    /// @param generator    the generator of the feedback this side sent, which keeps the losses it reported
    private record ClosedFeedback(ReportedLossCounter reportedLoss, CongestionControlFeedbackGenerator generator) {
    }

    /// {@return whether one of the send streams on `runtime` has the media SSRC `ssrc`}
    private boolean sends(TransportRuntime runtime, long ssrc) {
        for (var binding : senders.values()) {
            if (binding.transportId().equals(runtime.id)) {
                for (var stream : binding.streams().values()) {
                    if (stream.config().ssrc() == ssrc) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    /// {@return what the statistics read from one running transport}
    private StatsMapper.TransportView statsView(TransportRuntime runtime) {
        var sent = runtime.ccfbMessagesSent.get();
        var received = runtime.ccfbMessagesReceived.get();
        var ccfb = runtime.ccfb != null || sent > 0 || received > 0;
        return new StatsMapper.TransportView(runtime.id, runtime.ice, runtime.dtls,
                Optional.ofNullable(runtime.congestion), Optional.ofNullable(runtime.remb),
                candidateServers.getOrDefault(runtime.id, Map.of()),
                ccfb ? OptionalLong.of(sent) : OptionalLong.empty(),
                ccfb ? OptionalLong.of(received) : OptionalLong.empty());
    }

    /// Keeps the final statistics of every running transport for the reports made after the close, read before the
    /// transports close, while each ICE agent still knows its selected pair; a transport whose statistics cannot be
    /// read is left out.
    private void keepClosedTransportStats() {
        for (var runtime : transports.values()) {
            keepFinalStats(runtime);
        }
    }

    /// Keeps the final statistics of `runtime` for every later report, read before it closes, while its ICE agent
    /// still knows its selected pair, with the RFC 8888 feedback state its RTP streams read; left out when they
    /// cannot be read.
    private void keepFinalStats(TransportRuntime runtime) {
        // on the base of the reports that show them, which convert through the connection's anchor
        var nowNanos = configuration.clock().nanos();
        var now = listener.clockAnchor().instantOf(nowNanos);
        try {
            closedTransportStats.put(runtime.id, StatsMapper.closedTransport(now, nowNanos, statsView(runtime),
                    new HashSet<>()));
        } catch (RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> "the final statistics of a transport could not be read: " + exception);
        }
        var generator = runtime.ccfb;
        if (generator != null) {
            closedFeedback.put(runtime.id, new ClosedFeedback(runtime.reportedLoss, generator));
        }
    }

    /// {@return the index of the layer named `rid` (`""` for none)}
    private static int indexOf(List<Negotiated.SendLayer> layers, String rid) {
        for (var index = 0; index < layers.size(); index++) {
            if (layers.get(index).rid().orElse("").equals(rid)) {
                return index;
            }
        }
        return 0;
    }

    @Override
    public void updateEncodings(RtpSender sender, List<Encoding> encodings) {
        for (var runtime : transports.values()) {
            var congestion = runtime.congestion;
            if (congestion != null) {
                reallocate(runtime, congestion);
            }
            applyTrafficClass(runtime);
        }
    }

    @Override
    public void updateJitterBufferTarget(RtpReceiver receiver, Optional<Duration> target) {
        for (var binding : receivers.values()) {
            if (binding.receiver() == receiver) {
                applyJitterBufferTarget(binding, target);
            }
        }
    }

    @Override
    public void updateFrameTransform(RtpReceiver receiver, FrameTransform transform) {
        for (var binding : receivers.values()) {
            if (binding.receiver() == receiver) {
                if (binding.playout() != null) {
                    binding.playout().setFrameTransform(transform);
                }
                if (binding.assembler() != null) {
                    binding.assembler().setFrameTransform(transform);
                }
            }
        }
    }

    /// Hands a jitter buffer target to the playout buffers or frame assemblers of a receive binding.
    private static void applyJitterBufferTarget(ReceiverBinding binding, Optional<Duration> target) {
        if (binding.playout() != null) {
            binding.playout().setJitterBufferTarget(target);
        }
        if (binding.assembler() != null) {
            binding.assembler().setJitterBufferTarget(target);
        }
    }

    @Override
    public void requestKeyFrame(RtpReceiver receiver, Optional<String> rid) {
        for (var binding : receivers.values()) {
            if (binding.receiver() != receiver || (rid.isPresent() && !binding.rid().equals(rid))) {
                continue;
            }
            try {
                binding.stream().requestKeyFrame();
            } catch (IOException | RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "a key frame request could not be sent: " + exception);
            }
        }
    }

    @Override
    public Optional<PeerDtlsTransport> dtlsTransport(String transportId) {
        return Optional.ofNullable(viewOf(transportId));
    }

    /// {@return the view of a running transport, or of one that ran when the backend closed; `null` when there is
    /// none}
    private PeerDtlsTransportView viewOf(String transportId) {
        var runtime = transports.get(transportId);
        return runtime != null ? runtime.view : closedViews.get(transportId);
    }

    @Override
    public void proposeDataTransport(Optional<String> transportId, boolean movesData, boolean answered) {
        proposedDataTransport = transportId.orElse(null);
        if (transportId.isPresent()) {
            dataMayMove = true;
            dataMayMoveAway = movesData || !transportId.get().equals(dataTransportId);
        } else if (!answered) {
            dataMayMove = false;
            dataMayMoveAway = false;
        } else {
            return;
        }
        if (!dataMayMoveAway) {
            var path = dataPath;
            if (path != null) {
                path.releaseHeldAbort();
            }
        }
    }

    @Override
    public Optional<PeerSctpTransport> sctpTransport() {
        var outcome = negotiated;
        String transportId;
        if (outcome != null && outcome.data().isPresent()) {
            if (sctp == null) {
                return Optional.empty();
            }
            transportId = outcome.data().get().transportId();
        } else {
            transportId = proposedDataTransport;
            if (transportId == null) {
                return Optional.empty();
            }
        }
        var transport = viewOf(transportId);
        if (transport == null) {
            return Optional.empty();
        }
        var view = sctpView;
        if (view != null && view.transport() == transport) {
            return Optional.of(view);
        }
        dataLock.lock();
        try {
            view = sctpView;
            if (view == null || view.transport() != transport) {
                view = new PeerSctpTransportView(() -> Optional.ofNullable(sctp), this::proposesData, transport,
                        sctpStates, configuration.threadFactory());
                sctpView = view;
            }
            return Optional.of(view);
        } finally {
            dataLock.unlock();
        }
    }

    /// {@return whether an applied offer proposes a data section that no answer negotiated yet, while the backend
    /// is open: the association of such a section is connecting even before one is created}
    private boolean proposesData() {
        var outcome = negotiated;
        return !closed && proposedDataTransport != null && (outcome == null || outcome.data().isEmpty());
    }

    /// Closes a transport an answer dropped, its ICE agent in the background: an agent with a TURN allocation waits
    /// up to a second for the deallocation, and the caller holds the connection's operation lock, so a slow or
    /// unreachable TURN server never holds up the answer, and the agents of several dropped transports close in
    /// parallel. [#close()] waits for them; never throws. A transport a negotiation ran keeps its final statistics,
    /// which the RTP streams of a held section may still name; one only an offer started leaves the reports.
    private void retire(TransportRuntime runtime) {
        if (runtime == null) {
            return;
        }
        if (runtime.negotiatedRole != null) {
            keepFinalStats(runtime);
        }
        candidateServers.remove(runtime.id);
        closeLayers(runtime);
        Runnable task = () -> {
            try {
                closeQuietly(runtime.ice);
            } finally {
                closers.remove(Thread.currentThread());
            }
        };
        var closer = configuration.threadFactory().newThread(logContext.bind(task));
        if (closer == null) {
            task.run();
        } else {
            closers.add(closer);
            closer.start();
        }
        runtime.view.end();
    }

    /// Closes the layers of one transport, each on its own; never throws.
    private void close(TransportRuntime runtime) {
        if (runtime == null) {
            return;
        }
        closeLayers(runtime);
        closeQuietly(runtime.ice);
        runtime.view.end();
    }

    /// Closes the layers of one transport above its ICE agent, each on its own, and marks it closed; never throws.
    private void closeLayers(TransportRuntime runtime) {
        runtime.wiring.lock();
        try {
            runtime.closed = true;
        } finally {
            runtime.wiring.unlock();
        }
        var connector = runtime.connector;
        if (connector != null) {
            connector.interrupt();
        }
        closeQuietly(runtime.feedback, runtime.remb, runtime.ccfb, runtime.session, runtime.congestion, runtime.srtp,
                runtime.dtls);
    }

    @Override
    public void close() {
        closed = true;
        discardCandidatePool();
        // W3C "close the connection" closes every channel abruptly, without the closing procedure, and tears the
        // association down with an ABORT; each association closes the channels it carries
        List<SctpTransport> associations;
        dataLock.lock();
        try {
            associations = distinctAssociationsLocked();
        } finally {
            dataLock.unlock();
        }
        for (var association : associations) {
            try {
                association.abort();
            } catch (RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "the SCTP association failed to close: " + exception);
            }
        }
        var starter = sctpThread;
        if (starter != null) {
            starter.interrupt();
        }
        // Each transport's TURN clients may wait up to a second for their allocations, so the transports, like the
        // pooled agents, close in parallel
        transports.forEach((id, runtime) -> closedViews.put(id, runtime.view));
        keepClosedTransportStats();
        runInParallel(transports.values().stream().<Runnable>map(runtime -> () -> close(runtime)).toList());
        transports.clear();
        joinAll(List.copyOf(closers));
        // After every transport closed under its wiring lock, so no wiring still running can add a binding later
        for (var binding : receivers.values()) {
            try {
                closeJitter(binding);
            } catch (RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "a jitter buffer failed to close: " + exception);
            }
        }
        try {
            var path = dataPath;
            if (path != null) {
                path.close();
            }
        } catch (RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> "the data path failed to close: " + exception);
        }
        // The data transport, once an application could read it, raises its final CLOSED like every other source,
        // even when no association was created or the last one reported nothing on closing
        synchronized (sctpStateLock) {
            if ((lastSctpState != null || sctpView != null) && lastSctpState != SctpTransportState.CLOSED) {
                lastSctpState = SctpTransportState.CLOSED;
                sctpStates.publish(SctpTransportState.CLOSED);
            }
            sctpStates.end();
        }
        var deliveries = channelEvents;
        if (deliveries != null) {
            deliveries.end();
        }
    }

    /// A datagram path that buffers its receiver until it is attached to the DTLS application data of the transport
    /// the data section is negotiated on, and that a renegotiation moving the data section detaches and attaches again
    /// to the DTLS association of the section's new transport.
    ///
    /// While a pending local offer may move the data section onto another transport of the peer, a packet carrying an
    /// SCTP ABORT chunk is held instead of delivered: a peer that applies the answer first moves the section onto its
    /// new DTLS association and aborts the association over the one it leaves, then starts an association over the
    /// new one, which this side's association, kept across the move, takes as a restart. The held packet is dropped
    /// when the path is detached for such a move, and delivered by [#releaseHeldAbort()] when the final answer leaves
    /// the path where it was or the offer is rolled back. An ABORT read from a DTLS association the path has left is
    /// never held.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9260.html RFC 9260: Stream Control Transmission Protocol
    private static final class DeferredDatagramTransport implements DatagramTransport {
        /// The type of the SCTP ABORT chunk.
        private static final int ABORT_CHUNK = 6;
        /// The length of the SCTP common header, which the first chunk follows.
        private static final int COMMON_HEADER_LENGTH = 12;
        /// The attached transport, or `null`.
        private volatile DatagramTransport target;
        /// The receiver to install on the target.
        private volatile PacketReceiver receiver = (packet, arrival) -> { };
        /// The receiver installed on the attached target, or `null` before the first attach.
        private volatile Filter filter;
        /// Guards [#target] writes, [#heldAbort] and [#heldAbortArrival], so an ABORT read from a DTLS association
        /// the path left is never held.
        private final Object heldLock = new Object();
        /// A copy of the last packet with an ABORT chunk received while the data section may be moving away, or `null`;
        /// guarded by [#heldLock].
        private ByteBuffer heldAbort;
        /// The arrival time of [#heldAbort]; guarded by [#heldLock].
        private long heldAbortArrival;
        /// Whether the path is closed.
        private volatile boolean closed;
        /// Whether the path was detached from the transport the data section left and waits for the one it moved to,
        /// so its datagrams are dropped meanwhile.
        volatile boolean moving;
        /// Whether the data section may be moving to another transport, so a datagram the attached DTLS association
        /// refuses is dropped instead of failing the association.
        private final BooleanSupplier mayMove;
        /// Whether the pending local offer may move the data section onto another transport of the peer, so an
        /// ABORT is held.
        private final BooleanSupplier mayMoveAway;

        /// Creates a path that drops the datagrams its DTLS association refuses while `mayMove` holds, and holds an
        /// ABORT while `mayMoveAway` holds.
        DeferredDatagramTransport(BooleanSupplier mayMove, BooleanSupplier mayMoveAway) {
            this.mayMove = mayMove;
            this.mayMoveAway = mayMoveAway;
        }

        /// Attaches the path to `transport`, handing it the receiver.
        void attach(DatagramTransport transport) {
            var installed = new Filter(Objects.requireNonNull(transport));
            synchronized (heldLock) {
                target = transport;
                filter = installed;
            }
            transport.setReceiver(installed);
            moving = false;
        }

        /// Detaches the path from its transport until the next [#attach(DatagramTransport)], dropping the datagrams
        /// sent meanwhile and the ABORT held from the DTLS association it leaves.
        void detach() {
            moving = true;
            synchronized (heldLock) {
                target = null;
                heldAbort = null;
            }
        }

        /// Delivers the ABORT held while the data section may have been moving away, now that the final answer left
        /// the path on its DTLS association or the offer was rolled back.
        void releaseHeldAbort() {
            ByteBuffer held;
            long arrival;
            synchronized (heldLock) {
                held = heldAbort;
                arrival = heldAbortArrival;
                heldAbort = null;
            }
            if (held != null && !closed) {
                receiver.receive(held, arrival);
            }
        }

        /// {@return whether `packet`, read from `source`, is held or dropped instead of delivered: an ABORT while the
        /// data section may be moving away is held, and one read from a DTLS association the path has left since is
        /// dropped}
        private boolean holdsAbort(DatagramTransport source, ByteBuffer packet, long arrivalNanos) {
            if (!mayMoveAway.getAsBoolean() || !carriesAbort(packet)) {
                return false;
            }
            var copy = ByteBuffer.allocate(packet.remaining()).put(packet.duplicate()).flip();
            synchronized (heldLock) {
                // Read again under the lock, which a release takes after clearing it, so nothing is held past it
                if (!mayMoveAway.getAsBoolean()) {
                    return false;
                }
                if (target == source) {
                    heldAbort = copy;
                    heldAbortArrival = arrivalNanos;
                }
            }
            return true;
        }

        /// {@return whether the SCTP packet `packet` carries an ABORT chunk}
        private static boolean carriesAbort(ByteBuffer packet) {
            var limit = packet.limit();
            var offset = packet.position() + COMMON_HEADER_LENGTH;
            while (offset + 4 <= limit) {
                if ((packet.get(offset) & 0xFF) == ABORT_CHUNK) {
                    return true;
                }
                var length = packet.getShort(offset + 2) & 0xFFFF;
                if (length < 4) {
                    return false;
                }
                offset += (length + 3) & ~3;
            }
            return false;
        }

        /// Sends through the attached transport.
        ///
        /// @throws ClosedChannelException if the path is closed, not attached yet, or the DTLS association under it
        ///                                is not connected; a path waiting to be attached again after a move, or one
        ///                                whose data section may be moving, drops the datagram instead
        @Override
        public void send(ByteBuffer datagram) throws IOException {
            var current = target;
            if (current == null && moving && !closed) {
                return;
            }
            if (closed || current == null) {
                throw new ClosedChannelException();
            }
            try {
                current.send(datagram);
            } catch (ClosedChannelException exception) {
                if (!mayMove.getAsBoolean()) {
                    throw exception;
                }
            } catch (IllegalStateException exception) {
                if (mayMove.getAsBoolean()) {
                    return;
                }
                var closedChannel = new ClosedChannelException();
                closedChannel.initCause(exception);
                throw closedChannel;
            }
        }

        @Override
        public void setReceiver(PacketReceiver newReceiver) {
            receiver = Objects.requireNonNull(newReceiver);
            var current = target;
            var installed = filter;
            if (current != null && installed != null) {
                current.setReceiver(installed);
            }
        }

        @Override
        public int maxDatagramSize() {
            var current = target;
            return current == null ? 1200 : current.maxDatagramSize();
        }

        @Override
        public void close() {
            closed = true;
            synchronized (heldLock) {
                target = null;
                heldAbort = null;
            }
        }

        /// The receiver installed on one attached DTLS association, which holds back an ABORT read from it while the
        /// data section may be moving away.
        private final class Filter implements OwnedPacketReceiver {
            /// The DTLS association the filter is installed on.
            private final DatagramTransport source;

            /// Creates the filter of `source`.
            Filter(DatagramTransport source) {
                this.source = source;
            }

            @Override
            public void receive(ByteBuffer packet, long arrivalNanos) {
                if (!holdsAbort(source, packet, arrivalNanos)) {
                    receiver.receive(packet, arrivalNanos);
                }
            }

            @Override
            public void receiveOwned(ByteBuffer packet, long arrivalNanos) {
                if (holdsAbort(source, packet, arrivalNanos)) {
                    return;
                }
                if (receiver instanceof OwnedPacketReceiver owned) {
                    owned.receiveOwned(packet, arrivalNanos);
                } else {
                    receiver.receive(packet, arrivalNanos);
                }
            }
        }
    }
}
