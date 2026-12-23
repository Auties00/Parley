package com.github.auties00.parley.transport;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.jfr.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.dtls.DtlsSrtpKeys;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.session.RtpDemuxer;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpContextFactory;
import com.github.auties00.srtp.SrtpCryptoSuite;
import com.github.auties00.srtp.SrtpErrorStatus;
import com.github.auties00.srtp.SrtpException;
import com.github.auties00.srtp.SrtpIndexListener;
import com.github.auties00.srtp.SrtpPacket;
import com.github.auties00.srtp.SrtpPolicy;
import com.github.auties00.srtp.SrtpTransformer;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongConsumer;
import java.util.stream.LongStream;

/// The [RtpTransport] of this library: SRTP and SRTCP protection with per-SSRC contexts, keyed by a DTLS-SRTP
/// handshake, by SDES keys exchanged in the session descriptions, or by master keys the application brings.
///
/// - [#dtlsSrtp(DtlsTransport)] receives the RTP and RTCP that share the DTLS transport's path, and keys itself with
///   the [exported keys][DtlsTransport#srtpKeys()] once the handshake completes; until then sends fail and received
///   packets are dropped as unkeyed. This is the keying of `UDP/TLS/RTP/SAVPF`.
/// - [#sdes(DatagramTransport,SdesCrypto,SdesCrypto)] is keyed at once with the master keys of the two `a=crypto`
///   lines, the keying of `RTP/SAVP` and `RTP/SAVPF` without DTLS.
/// - [#keyed(DatagramTransport,SrtpKeying,SrtpOptions)] is keyed at once with an [SrtpKeying] of master keys from any
///   other key management: one key per direction, one shared key, or RTP and RTCP keyed apart. The other two
///   factories key the transport through the same keyings.
///
/// {@snippet lang = java :
/// var srtp = SrtpTransport.dtlsSrtp(dtls);
/// // the packet is valid only during the call, so a receiver that keeps it keeps a copy
/// srtp.setRtpReceiver((packet, arrival) -> received.add(ByteBuffer.allocate(packet.remaining())
///         .put(packet.duplicate()).flip()));
/// dtls.handshake(DtlsRole.CLIENT, remoteFingerprints, Duration.ofSeconds(10));
/// var buffer = ByteBuffer.allocate(1500);          // leave srtp.protectionOverhead() spare bytes
/// writeRtp(buffer.limit(rtpLength));
/// srtp.sendRtp(buffer);
/// }
///
/// Each SSRC gets its own SRTP context on first use, with its own rollover counter and replay window, of
/// [SrtpOptions#replayWindow()] packets so that a resend under the original index arrives inside it; contexts share
/// the session keys derived once per direction. Cryptex, when [SrtpOptions#cryptex()] turns it on, protects every
/// sent stream of the transport: RFC 9335 requires every RTP section of one BUNDLE group, and so of one transport, to
/// agree on it. A received packet is unprotected with cryptex whenever its extension profile marks it so, whatever the
/// option, under the AES counter-mode and GCM suites: RFC 9335 section 4 lets a sender choose per packet, and a
/// negotiation that adds an `a=cryptex` section after the transport was keyed cannot change the option.
///
/// An RTP packet is never encrypted under an index already used for other bytes, which RFC 3711 section 9.1 and
/// RFC 7714 section 14.1 forbid: sending one fails with an [IOException] naming `REPLAY_FAIL`, and one older than the
/// send window of its stream with `REPLAY_OLD`. Resending the same bytes under their index, as a NACK answered
/// without RTX does, works under every suite, AES-GCM and cryptex included, and puts the same datagram on the wire.
///
/// A received packet longer than [SrtpOptions#maxReceivedPacketLength()] bytes is dropped before it is unprotected
/// and counted as malformed.
///
/// # Keys over time
///
/// [#rekey(SrtpKeying, Duration)] moves a keyed transport to new master keys without rebuilding a context: every
/// stream keeps its rollover counter, SRTCP index and replay window, and the replaced remote keys are still tried for
/// a grace period. Under [SrtpKeying.PerSource] each remote source is keyed by a resolver the first time it sends, and
/// [#refreshSource(long)] asks the resolver again for a source it left unkeyed. [#seedRollover(long, long)] and
/// [#seedSendRollover(long, long)] start a stream from a rollover counter learned elsewhere (RFC 4771), and
/// [#rtpIndex(long, boolean)], [#rtcpIndex(long, boolean)] and the [index listener][SrtpOptions#indexListener()] report
/// how far each stream got. A [packet hook][SrtpOptions#packetHook()] carries data after the authentication tag of
/// each datagram, within tailroom the transport adds to its [protection overhead][#protectionOverhead()].
///
/// # Threading
///
/// Every method may be called from any thread. Protection is serialized under one lock. An RTCP packet is handed to
/// the path before the lock is released, so the RTCP of every stream reaches the path in the order of its SRTCP
/// indexes even when several threads send. An RTP packet is handed to the path after it, because its index comes
/// from the sequence number the caller wrote: RTP packets sent from several threads at once reach the path in the
/// order those threads reach it, and a caller that needs the packets of one stream in sequence order sends them from
/// one thread or orders the sends itself. Unprotection is serialized per stream, under one of 16 locks chosen by the low bits of
/// the SSRC, so packets of different streams that arrive on different reader threads are still processed in
/// parallel. Receivers are called after the lock is released, on the thread that delivered the packet.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc7714.html RFC 7714: AES-GCM Authenticated Encryption in the Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc6188.html RFC 6188: The Use of AES-192 and AES-256 in Secure RTP
/// @spec https://www.rfc-editor.org/rfc/rfc5764.html RFC 5764: Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
/// @spec https://www.rfc-editor.org/rfc/rfc9335.html RFC 9335: Completely Encrypting RTP Header Extensions and Contributing Sources
/// @spec https://www.rfc-editor.org/rfc/rfc5761.html RFC 5761: Multiplexing RTP Data and Control Packets on a Single Port
/// @spec https://www.rfc-editor.org/rfc/rfc4771.html RFC 4771: Integrity Transform Carrying Roll-Over Counter for the Secure Real-time Transport Protocol (SRTP)
public final class SrtpTransport implements RtpTransport {
    private static final System.Logger LOGGER = ContextLogger.of(SrtpTransport.class);

    /// The diagnostic context of the transport, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("srtp");

    /// The registration of the counters a periodic JFR event reads.
    private final Diagnostics.Registration diagnostics;

    /// The RTP header length below which a packet is malformed.
    private static final int MIN_RTP_LENGTH = 12;

    /// The RTCP header length below which a packet is malformed.
    private static final int MIN_RTCP_LENGTH = 8;

    /// The SRTCP authentication tag of every HMAC-SHA1 suite, 80 bits, the 32-bit suites included (RFC 5764 section
    /// 4.1.2, RFC 4568 section 6.2).
    private static final int SRTCP_HMAC_TAG_LENGTH = 10;

    /// The largest SRTCP expansion: a 16-byte tag plus the 4-byte index.
    private static final int MAX_RTCP_OVERHEAD = 20;

    /// The largest SRTP expansion: a 16-byte tag plus the 4 bytes cryptex may add.
    private static final int MAX_RTP_OVERHEAD = 20;

    /// An observer of authenticated packets that does nothing.
    private static final LongConsumer NO_OBSERVER = _ -> {
    };

    /// A receiver that drops everything.
    private static final PacketReceiver DISCARD = (packet, arrivalNanos) -> {
    };

    /// The path packets are sent on.
    private final DatagramTransport sendPath;

    /// The DTLS transport whose keys key this transport, or `null` for SDES.
    private final DtlsTransport dtls;

    /// The settings.
    private final SrtpOptions options;

    /// The longest received packet that is unprotected, [SrtpOptions#maxReceivedPacketLength()] read once.
    private final int maxReceivedPacketLength;

    /// The classifier of received datagrams, [SrtpOptions#classifier()], read once per datagram.
    private final PacketClassifier classifier;

    /// The receiver of received datagrams that are not RTP or RTCP, or `null` to count them as malformed.
    private volatile PacketReceiver otherReceiver;

    /// The hook on sent and received datagrams, [SrtpOptions#packetHook()].
    private final SrtpPacketHook hook;

    /// Whether [#hook] is not [SrtpPacketHook#NONE], tested before every call so the default costs one branch.
    private final boolean hooked;

    /// The bytes [#hook] may append to a protected packet, read once.
    private final int extraTailroom;

    /// The listener told the index of every packet transformed, or `null` for [SrtpOptions#NO_INDEX_LISTENER].
    private final SrtpIndexListener indexListener;

    /// Copies of the master keys the transport is keyed with, which a rekey checks the new ones against; `null`
    /// before keying, and wiped on close and when a rekey replaces them. Guarded by [#keyLock].
    private SrtpKeying keyedWith;

    /// The number of locks the unprotection of received packets is striped over, by SSRC.
    private static final int UNPROTECT_STRIPES = 16;

    /// The most remote sources the inbound protection keeps a crypto context for, as many as the RTP layer above
    /// keeps bindings: a peer that authenticates packets for ever new SSRCs evicts its own least recently used ones
    /// instead of growing the heap. The replay state of an evicted SSRC is kept for the lifetime of the key, so a
    /// recorded packet of it is still refused as a replay; once the key holds that state for
    /// [SrtpTransformer#RETIRED_PER_SOURCE] times this many SSRCs, packets of new SSRCs are dropped as unkeyed until
    /// the transport is keyed again.
    static final int MAX_INBOUND_SOURCES = RtpDemuxer.MAX_BINDINGS;

    /// The most remote sources the inbound protection keeps a crypto context for, [#MAX_INBOUND_SOURCES] but in tests
    /// that drive its eviction with a few sources.
    private final int maxInboundSources;

    /// The lock that serializes keying.
    private final Object keyLock = new Object();

    /// The lock held while an outgoing packet is protected, and released before the path sends an RTP packet, so one
    /// sender's protection overlaps another's socket write instead of waiting for it; an RTCP packet is sent under it.
    private final ReentrantLock protectLock = new ReentrantLock();

    /// The most scratch buffers kept for reuse: one per sender whose socket write overlaps another's.
    private static final int SCRATCH_POOL_SIZE = 4;

    /// The buffers a packet without tailroom, a read-only one, a retained one or one under a repeated index is
    /// protected into and sent from, each owned by one send from its protection until the path returned and then put
    /// back for reuse; an empty slot is `null`. They are heap buffers: the AES intrinsics work on arrays, so the
    /// SRTP library would stage a direct one through an array, a copy more than the socket's own.
    private final AtomicReferenceArray<ByteBuffer> scratchPool = new AtomicReferenceArray<>(SCRATCH_POOL_SIZE);

    /// The guard that admits a repeated RTP index only for the bytes first protected under it, for the suites whose
    /// send replay protection is off; `null` for the others and before keying. Guarded by [#protectLock].
    private SrtpSendIndexGuard indexGuard;

    /// The authentication tag length of sent RTP, which a rekey builds a fresh [#indexGuard] with; guarded by
    /// [#protectLock].
    private int indexGuardTagLength;

    /// The SSRCs [#retireSendSource(long)] retired, sorted; guarded by [#protectLock].
    private long[] retiredSources = new long[0];

    /// The locks that serialize unprotection, indexed by `ssrc & 15`.
    private final ReentrantLock[] unprotectLocks = new ReentrantLock[UNPROTECT_STRIPES];

    /// The counters.
    private final LongAdder rtpPacketsSent = new LongAdder();

    /// The bytes of RTP packets sent.
    private final LongAdder rtpBytesSent = new LongAdder();

    /// The RTCP packets sent.
    private final LongAdder rtcpPacketsSent = new LongAdder();

    /// The bytes of RTCP packets sent.
    private final LongAdder rtcpBytesSent = new LongAdder();

    /// The RTP packets received.
    private final LongAdder rtpPacketsReceived = new LongAdder();

    /// The bytes of RTP packets received.
    private final LongAdder rtpBytesReceived = new LongAdder();

    /// The RTCP packets received.
    private final LongAdder rtcpPacketsReceived = new LongAdder();

    /// The bytes of RTCP packets received.
    private final LongAdder rtcpBytesReceived = new LongAdder();

    /// The authentication failures.
    private final LongAdder authenticationFailures = new LongAdder();

    /// The replays.
    private final LongAdder replayedPackets = new LongAdder();

    /// The malformed packets.
    private final LongAdder malformedPackets = new LongAdder();

    /// The packets received while no key could authenticate them, as [RtpTransportStatistics#unkeyedPackets()] counts them.
    private final LongAdder unkeyedPackets = new LongAdder();

    /// The authentication failures since the last authenticated packet.
    private final AtomicLong failuresSinceAuthenticated = new AtomicLong();

    /// The receiver of RTP.
    private volatile PacketReceiver rtpReceiver = DISCARD;

    /// The receiver of RTCP.
    private volatile PacketReceiver rtcpReceiver = DISCARD;

    /// Told the arrival time of every authenticated packet, on the delivering thread and before the receiver, by
    /// the [MediaTransport] that owns this transport; replacing the receivers leaves it in place.
    private volatile LongConsumer authenticatedObserver = NO_OBSERVER;

    /// Whether a received RTP packet carries a tag that authenticates it: `false` under `UNAUTHENTICATED_SRTP`,
    /// where the RTP policy has no authenticator and any well-formed packet unprotects, so only SRTCP proves the
    /// peer sent it; written under [#keyLock] before [#keys] is published, and read after it.
    private boolean rtpAuthenticated;

    /// The protection of both directions, `null` before keying; published once, under [#keyLock].
    private volatile Keys keys;

    /// The suite, `null` before keying.
    private volatile SrtpCryptoSuite suite;

    /// The protection overhead of the keyed suite plus the hook's tailroom, or the largest one before keying.
    private volatile int overhead;

    /// Whether the transport is closed.
    private volatile boolean closed;

    /// The SDES lifetime of this side's key: the key protects fewer RTP packets, and apart from them fewer RTCP
    /// packets, than this; [Long#MAX_VALUE] for none.
    private long sendLifetime = Long.MAX_VALUE;

    /// The SDES lifetime of the peer's key: fewer received RTP packets, and apart from them fewer received RTCP
    /// packets, than this authenticate under it; [Long#MAX_VALUE] for none.
    private long receiveLifetime = Long.MAX_VALUE;

    /// The RTP packets protected with this side's key; guarded by [#protectLock].
    private long rtpPacketsProtected;

    /// The RTCP packets protected with this side's key; guarded by [#protectLock].
    private long rtcpPacketsProtected;

    /// The received RTP packets that authenticated under the peer's key, counted only while [#receiveLifetime]
    /// bounds them: without a lifetime the count serves nothing, and a shared counter written on every packet would
    /// bounce its cache line between the receiving threads.
    private final AtomicLong rtpPacketsAuthenticated = new AtomicLong();

    /// The received RTCP packets that authenticated under the peer's key, counted like [#rtpPacketsAuthenticated].
    private final AtomicLong rtcpPacketsAuthenticated = new AtomicLong();

    /// Creates a transport.
    private SrtpTransport(DatagramTransport sendPath, DtlsTransport dtls, SrtpOptions options, int maxInboundSources) {
        this.sendPath = sendPath;
        this.dtls = dtls;
        this.options = options;
        this.maxReceivedPacketLength = options.maxReceivedPacketLength();
        this.classifier = options.classifier();
        this.hook = options.packetHook();
        this.hooked = hook != SrtpPacketHook.NONE;
        this.extraTailroom = hook.extraTailroom();
        this.indexListener = options.indexListener() == SrtpOptions.NO_INDEX_LISTENER ? null
                : new ContainedIndexListener(options.indexListener());
        this.overhead = Math.max(MAX_RTP_OVERHEAD, MAX_RTCP_OVERHEAD) + extraTailroom;
        this.maxInboundSources = maxInboundSources;
        for (var index = 0; index < UNPROTECT_STRIPES; index++) {
            unprotectLocks[index] = new ReentrantLock();
        }
        this.diagnostics = Diagnostics.srtpErrors(this, logContext, SrtpTransport::readErrors);
    }

    /// {@return a transport keyed by a DTLS-SRTP handshake}
    ///
    /// The transport becomes the DTLS transport's [non-DTLS receiver][DtlsTransport#setNonDtlsReceiver(PacketReceiver)]
    /// at once and keys itself from [DtlsTransport#srtpKeys()] as soon as they exist.
    ///
    /// @param dtls the DTLS transport
    public static SrtpTransport dtlsSrtp(DtlsTransport dtls) {
        return dtlsSrtp(dtls, SrtpOptions.DEFAULT);
    }

    /// {@return a transport keyed by a DTLS-SRTP handshake, with options}
    ///
    /// @param dtls    the DTLS transport
    /// @param options the SRTP settings
    public static SrtpTransport dtlsSrtp(DtlsTransport dtls, SrtpOptions options) {
        Objects.requireNonNull(dtls, "dtls cannot be null");
        Objects.requireNonNull(options, "options cannot be null");
        var transport = new SrtpTransport(dtls.mediaPath(), dtls, options, MAX_INBOUND_SOURCES);
        dtls.setNonDtlsReceiver(transport::onPacket);
        dtls.srtpKeys().ifPresent(transport::key);
        return transport;
    }

    /// {@return a transport keyed with the master keys of two SDES `a=crypto` lines}
    ///
    /// The transport becomes the receiver of `lower`.
    ///
    /// @param lower  the path to the peer
    /// @param local  this side's `a=crypto` line, whose key protects the media this side sends
    /// @param remote the peer's `a=crypto` line, whose key protects the media the peer sends
    /// @throws IllegalArgumentException if the lines cannot key a transport together, as
    ///                                  [#sdes(DatagramTransport,SdesCrypto,SdesCrypto,SrtpOptions)] defines it
    /// @see #sdes(DatagramTransport,SdesCrypto,SdesCrypto,SrtpOptions)
    public static SrtpTransport sdes(DatagramTransport lower, SdesCrypto local, SdesCrypto remote) {
        return sdes(lower, local, remote, SrtpOptions.DEFAULT);
    }

    /// {@return a transport keyed with the master keys of two SDES `a=crypto` lines, with options}
    ///
    /// A line's lifetime bounds the RTP packets and, counted apart, the RTCP packets its key protects, each fewer than
    /// the lifetime: once this side has protected one RTP packet less than the lifetime, or one RTCP packet less, with
    /// its key, every send of that kind throws [IOException]; once one received RTP packet less than the lifetime, or
    /// one RTCP packet less, authenticated under the peer's key, later ones of that kind are dropped and counted as
    /// unkeyed. Either way new keys need a new offer and answer.
    ///
    /// The session parameters of the lines are applied: a line's `KDR` re-derives the session keys of its own key
    /// every that many packets, and `UNENCRYPTED_SRTP`, `UNENCRYPTED_SRTCP` and `UNAUTHENTICATED_SRTP` turn off the
    /// encryption of RTP, the encryption of RTCP and the authentication of RTP in both directions, so both lines must
    /// carry the same ones. The peer's `WSH` widens the replay window of the packets it sends to that many packets
    /// when it asks for more than [SrtpOptions#replayWindow()], up to [SrtpOptions#MAX_REPLAY_WINDOW]; this side's
    /// own `WSH` is advice for the peer and changes nothing here. A line the transport cannot honour, one that is not
    /// [keyable][SdesCrypto#isKeyable()], is refused rather than keyed with a meaning the peer does not share. Under
    /// `UNAUTHENTICATED_SRTP` with encryption an RTP packet cannot be resent under its index, since without a tag
    /// nothing tells its bytes apart from other bytes under the same index. Under `UNAUTHENTICATED_SRTP` any
    /// well-formed RTP packet, from any sender, is also received: nothing proves its origin, such a packet advances
    /// the rollover counter and replay window genuine packets are checked against, as the index estimate needs, and
    /// only SRTCP counts as authenticated traffic.
    ///
    /// @param lower   the path to the peer
    /// @param local   this side's `a=crypto` line, whose key protects the media this side sends
    /// @param remote  the peer's `a=crypto` line, whose key protects the media the peer sends
    /// @param options the SRTP settings
    /// @throws IllegalArgumentException if the two lines name different suites, either is not keyable, they disagree
    ///                                  on `UNENCRYPTED_SRTP`, `UNENCRYPTED_SRTCP` or `UNAUTHENTICATED_SRTP`, or cryptex
    ///                                  is asked for a suite, or a line, without encryption
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
    public static SrtpTransport sdes(DatagramTransport lower, SdesCrypto local, SdesCrypto remote,
                                     SrtpOptions options) {
        return sdes(lower, local, remote, options, MAX_INBOUND_SOURCES);
    }

    /// {@return a transport keyed as [#sdes(DatagramTransport,SdesCrypto,SdesCrypto,SrtpOptions)] keys it, whose
    /// inbound protection keeps a crypto context for at most `maxInboundSources` remote sources}
    ///
    /// @param maxInboundSources the most remote sources with a context, at least `1`
    static SrtpTransport sdes(DatagramTransport lower, SdesCrypto local, SdesCrypto remote, SrtpOptions options,
                              int maxInboundSources) {
        Objects.requireNonNull(lower, "lower cannot be null");
        Objects.requireNonNull(local, "local cannot be null");
        Objects.requireNonNull(remote, "remote cannot be null");
        Objects.requireNonNull(options, "options cannot be null");
        checkSdes(local, remote, options);
        var localKey = sdesKey(local);
        var remoteKey = sdesKey(remote);
        try {
            var parameters = new SdesParameters(local.unencryptedSrtp(), local.unencryptedSrtcp(),
                    local.unauthenticatedSrtp(), local.lifetime().orElse(Long.MAX_VALUE),
                    remote.lifetime().orElse(Long.MAX_VALUE),
                    Math.max(options.replayWindow(),
                            Math.min(remote.windowSizeHint().orElse(0), SrtpOptions.MAX_REPLAY_WINDOW)));
            return keyed(lower, SrtpKeying.directional(localKey, remoteKey), options, maxInboundSources, parameters);
        } finally {
            localKey.wipe();
            remoteKey.wipe();
        }
    }

    /// {@return the master key of an SDES line}, which the caller wipes
    private static SrtpMasterKey sdesKey(SdesCrypto line) {
        var key = line.masterKey();
        var salt = line.masterSalt();
        try {
            return new SrtpMasterKey(line.suite(), key, salt, line.keyDerivationRate().orElse(0));
        } finally {
            Arrays.fill(key, (byte) 0);
            Arrays.fill(salt, (byte) 0);
        }
    }

    /// {@return a transport keyed with master keys the application brings}
    ///
    /// The transport becomes the receiver of `lower` and is keyed at once. It copies the key material into its own
    /// contexts, so the keys of `keying` stay the caller's to [wipe][SrtpMasterKey#wipe()]. The keys protect without
    /// a master key identifier and with no lifetime beyond the suite's own, as a DTLS-SRTP transport does.
    ///
    /// [SrtpKeying.Symmetric] weakens the protection, as its documentation describes, and is never what another
    /// factory of this class keys: it is the application's explicit choice.
    ///
    /// @param lower   the path to the peer, any [DatagramTransport]: a socket, an ICE agent, a TURN allocation, a
    ///                tunnel of the application's own
    /// @param keying  the master keys and how they are used
    /// @param options the SRTP settings
    /// @throws IllegalArgumentException if `options` asks for cryptex and the RTP keys belong to a suite without
    ///                                  encryption
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
    public static SrtpTransport keyed(DatagramTransport lower, SrtpKeying keying, SrtpOptions options) {
        return keyed(lower, keying, options, MAX_INBOUND_SOURCES, SdesParameters.NONE);
    }

    /// {@return a transport keyed as [#keyed(DatagramTransport,SrtpKeying,SrtpOptions)] keys it, whose inbound
    /// protection keeps a crypto context for at most `maxInboundSources` remote sources}
    ///
    /// @param maxInboundSources the most remote sources with a context, at least `1`
    static SrtpTransport keyed(DatagramTransport lower, SrtpKeying keying, SrtpOptions options,
                               int maxInboundSources) {
        return keyed(lower, keying, options, maxInboundSources, SdesParameters.NONE);
    }

    /// {@return a transport over `lower`, keyed with `keying` and the SDES session parameters of `parameters`}
    private static SrtpTransport keyed(DatagramTransport lower, SrtpKeying keying, SrtpOptions options,
                                       int maxInboundSources, SdesParameters parameters) {
        Objects.requireNonNull(lower, "lower cannot be null");
        Objects.requireNonNull(keying, "keying cannot be null");
        Objects.requireNonNull(options, "options cannot be null");
        var rtpSuite = localKeyOf(rtpPart(keying)).suite();
        if (options.cryptex() && (parameters.unencryptedSrtp()
                || rtpSuite.policy().encryption() == SrtpPolicy.Encryption.NULL)) {
            throw new IllegalArgumentException("cryptex needs RTP encryption");
        }
        var transport = new SrtpTransport(lower, null, options, maxInboundSources);
        transport.sendLifetime = parameters.sendLifetime();
        transport.receiveLifetime = parameters.receiveLifetime();
        transport.key(keying, parameters);
        lower.setReceiver(transport::onPacket);
        return transport;
    }

    /// The SDES session parameters and lifetimes a transport keyed by two `a=crypto` lines applies; DTLS-SRTP and
    /// application keyings apply [#NONE].
    ///
    /// @param unencryptedSrtp     whether RTP is sent and received without encryption
    /// @param unencryptedSrtcp    whether RTCP is sent and received without encryption
    /// @param unauthenticatedSrtp whether RTP is sent and received without an authentication tag
    /// @param sendLifetime        the packets of each kind this side's key may protect, each count staying below it,
    ///                            [Long#MAX_VALUE] for none
    /// @param receiveLifetime     the packets of each kind the peer's key may authenticate, [Long#MAX_VALUE] for none
    /// @param inboundWindow       the replay window of received RTP, in packets, or `0` for the options' window
    private record SdesParameters(boolean unencryptedSrtp, boolean unencryptedSrtcp, boolean unauthenticatedSrtp,
                                  long sendLifetime, long receiveLifetime, int inboundWindow) {
        /// No session parameter, no lifetime, the options' window.
        static final SdesParameters NONE = new SdesParameters(false, false, false, Long.MAX_VALUE, Long.MAX_VALUE, 0);
    }

    /// {@return the part of `keying` that keys RTP}
    private static SrtpKeying.Single rtpPart(SrtpKeying keying) {
        return switch (keying) {
            case SrtpKeying.Single single -> single;
            case SrtpKeying.Split split -> split.rtp();
        };
    }

    /// {@return the part of `keying` that keys RTCP}
    private static SrtpKeying.Single rtcpPart(SrtpKeying keying) {
        return switch (keying) {
            case SrtpKeying.Single single -> single;
            case SrtpKeying.Split split -> split.rtcp();
        };
    }

    /// Checks that two SDES lines can key one transport with `options`.
    ///
    /// A remote line that carries this side's own master key or salt, as a peer that echoes the offer's line sends,
    /// is refused: both directions would share one master key, so every packet this side sends, reflected back,
    /// would authenticate as the peer's, and two sources with one SSRC would reuse a keystream.
    ///
    /// @throws IllegalArgumentException if the lines name different suites, either is not keyable, they share a
    ///                                  master key or salt, they disagree on a session parameter that applies to both
    ///                                  directions, or `options` asks for cryptex without RTP encryption
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
    static void checkSdes(SdesCrypto local, SdesCrypto remote, SrtpOptions options) {
        if (local.suite() != remote.suite()) {
            throw new IllegalArgumentException("the local line uses " + local.suite() + " and the remote one "
                    + remote.suite());
        }
        if (sharesKeyMaterial(local, remote)) {
            throw new IllegalArgumentException("the remote crypto line carries the local master key or salt");
        }
        if (!local.isKeyable() || !remote.isKeyable()) {
            throw new IllegalArgumentException("a crypto line carries an MKI or a session parameter this transport "
                    + "cannot honour");
        }
        if (local.unencryptedSrtp() != remote.unencryptedSrtp()
                || local.unencryptedSrtcp() != remote.unencryptedSrtcp()
                || local.unauthenticatedSrtp() != remote.unauthenticatedSrtp()) {
            throw new IllegalArgumentException("the crypto lines disagree on UNENCRYPTED_SRTP, UNENCRYPTED_SRTCP or "
                    + "UNAUTHENTICATED_SRTP");
        }
        if (options.cryptex() && (local.unencryptedSrtp()
                || local.suite().policy().encryption() == SrtpPolicy.Encryption.NULL)) {
            throw new IllegalArgumentException("cryptex needs RTP encryption");
        }
    }

    /// {@return whether two lines of one suite carry the same master key or the same master salt}; compared in
    /// constant time, and the copies are wiped
    private static boolean sharesKeyMaterial(SdesCrypto local, SdesCrypto remote) {
        var localKey = local.masterKey();
        var remoteKey = remote.masterKey();
        var localSalt = local.masterSalt();
        var remoteSalt = remote.masterSalt();
        try {
            var sameKey = localKey.length > 0 && MessageDigest.isEqual(localKey, remoteKey);
            var sameSalt = localSalt.length > 0 && MessageDigest.isEqual(localSalt, remoteSalt);
            return sameKey | sameSalt;
        } finally {
            Arrays.fill(localKey, (byte) 0);
            Arrays.fill(remoteKey, (byte) 0);
            Arrays.fill(localSalt, (byte) 0);
            Arrays.fill(remoteSalt, (byte) 0);
        }
    }

    /// {@return `policy` without encryption, authentication and everything else kept}
    private static SrtpPolicy withoutEncryption(SrtpPolicy policy) {
        return new SrtpPolicy(SrtpPolicy.Encryption.NULL, 0, policy.authentication(),
                policy.authenticationKeyLength(), policy.authenticationTagLength(), policy.saltLength());
    }

    @Override
    public void sendRtp(ByteBuffer plainRtp) throws IOException {
        protectAndSend(plainRtp, false, false);
    }

    @Override
    public void sendRetainedRtp(ByteBuffer plainRtp) throws IOException {
        protectAndSend(plainRtp, false, true);
    }

    @Override
    public void sendRtcp(ByteBuffer plainCompoundRtcp) throws IOException {
        protectAndSend(plainCompoundRtcp, true, false);
    }

    @Override
    public void setRtpReceiver(PacketReceiver receiver) {
        this.rtpReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    @Override
    public void setRtcpReceiver(PacketReceiver receiver) {
        this.rtcpReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    /// Sets the receiver of the received datagrams that are not RTP or RTCP by the
    /// [classifier][SrtpOptions#classifier()] of the options, replacing the previous one; until one is set they are
    /// dropped and counted as malformed.
    ///
    /// A transport run over a path that carries another protocol beside SRTP, such as a control protocol of the
    /// application's own, hands its datagrams here as they arrived, unauthenticated: the receiver authenticates them
    /// itself if it must. It is called on the delivering thread, so it must not block.
    ///
    /// @param receiver the receiver
    public void setOtherReceiver(PacketReceiver receiver) {
        this.otherReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    /// Sets the observer of authenticated packets, which [#setRtpReceiver(PacketReceiver)] and
    /// [#setRtcpReceiver(PacketReceiver)] do not replace, replacing the previous one.
    ///
    /// It is where a composition learns that the peer is alive and where its packets come from: a latching
    /// [UdpPath] moves its remote address to the source of the packet being delivered when the observer calls
    /// [UdpPath#confirmSource()], and an ICE agent without consent checks can take its liveness from the last time
    /// the observer was told.
    ///
    /// {@snippet lang = java :
    /// var path = UdpPath.open(stack, new InetSocketAddress(0), true);
    /// path.connect(signalledAddress);
    /// var srtp = SrtpTransport.keyed(path, keying, SrtpOptions.DEFAULT);
    /// srtp.setAuthenticatedObserver(arrivalNanos -> path.confirmSource());
    /// }
    ///
    /// A transport built by a [MediaTransport] already has its observer; replacing it stops the media timeout and the
    /// latching that transport runs.
    ///
    /// @param observer told each authenticated packet's arrival time, on the delivering thread, before the receiver;
    ///                 every SRTCP packet that unprotects is authenticated, an SRTP packet only when the RTP policy
    ///                 carries a tag, so never under `UNAUTHENTICATED_SRTP`. It runs on the receive path, so it must
    ///                 not block
    public void setAuthenticatedObserver(LongConsumer observer) {
        this.authenticatedObserver = Objects.requireNonNull(observer, "observer cannot be null");
    }

    @Override
    public void retireSendSource(long ssrc) {
        if (ssrc < 0 || ssrc > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("not an SSRC: " + ssrc);
        }
        protectLock.lock();
        try {
            var slot = Arrays.binarySearch(retiredSources, ssrc);
            if (slot >= 0) {
                return;
            }
            var insertion = -slot - 1;
            var grown = new long[retiredSources.length + 1];
            System.arraycopy(retiredSources, 0, grown, 0, insertion);
            grown[insertion] = ssrc;
            System.arraycopy(retiredSources, insertion, grown, insertion + 1, retiredSources.length - insertion);
            retiredSources = grown;
            if (indexGuard != null) {
                indexGuard.remove(ssrc);
            }
            var keyed = keys;
            if (keyed != null) {
                keyed.outboundRtp().removeSource(ssrc);
                if (keyed.outboundRtcp() != keyed.outboundRtp()) {
                    keyed.outboundRtcp().removeSource(ssrc);
                }
            }
        } finally {
            protectLock.unlock();
        }
    }

    /// {@return the SSRCs whose send state the transport keeps: the SRTP contexts of its outbound RTP protection};
    /// for tests.
    int sendSourceCount() {
        protectLock.lock();
        try {
            var keyed = keys;
            return keyed == null ? 0 : keyed.outboundRtp().sourceCount();
        } finally {
            protectLock.unlock();
        }
    }

    /// {@return the SSRCs the send index guard tracks, `0` without a guard}; for tests.
    int guardedSourceCount() {
        protectLock.lock();
        try {
            return indexGuard == null ? 0 : indexGuard.size();
        } finally {
            protectLock.unlock();
        }
    }

    @Override
    public int protectionOverhead() {
        return overhead;
    }

    /// {@return whether the transport is keyed and can send}
    public boolean isKeyed() {
        return !closed && (keys != null || tryKeyFromDtls() != null) && !isSendLifetimeExhausted();
    }

    /// {@return whether this side's SDES key may protect no RTP and no RTCP packet more}
    private boolean isSendLifetimeExhausted() {
        protectLock.lock();
        try {
            return sendLifetime != Long.MAX_VALUE
                    && rtpPacketsProtected >= sendLifetime - 1
                    && rtcpPacketsProtected >= sendLifetime - 1;
        } finally {
            protectLock.unlock();
        }
    }

    @Override
    public RtpTransportStatistics statistics() {
        return new RtpTransportStatistics(Optional.ofNullable(suite), rtpPacketsSent.sum(), rtpBytesSent.sum(),
                rtcpPacketsSent.sum(), rtcpBytesSent.sum(), rtpPacketsReceived.sum(), rtpBytesReceived.sum(),
                rtcpPacketsReceived.sum(), rtcpBytesReceived.sum(), authenticationFailures.sum(),
                replayedPackets.sum(), malformedPackets.sum(), unkeyedPackets.sum());
    }

    /// {@return whether [#close()] ran}
    boolean isClosed() {
        return closed;
    }

    /// {@inheritDoc}
    ///
    /// Waits for a packet being protected or unprotected on another thread to finish before wiping the keys.
    @Override
    public void close() {
        diagnostics.close();
        for (var lock : unprotectLocks) {
            lock.lock();
        }
        protectLock.lock();
        try {
            synchronized (keyLock) {
                if (closed) {
                    return;
                }
                closed = true;
                if (keys != null) {
                    keys.close();
                }
                if (keyedWith != null) {
                    wipe(keyedWith);
                    keyedWith = null;
                }
            }
        } finally {
            protectLock.unlock();
            for (var index = unprotectLocks.length - 1; index >= 0; index--) {
                unprotectLocks[index].unlock();
            }
        }
    }

    /// Reads the refusal counters of `transport` for the `parley.SrtpErrors` event.
    private static void readErrors(SrtpTransport transport, long[] counters) {
        counters[0] = transport.authenticationFailures.sum();
        counters[1] = transport.replayedPackets.sum();
        counters[2] = transport.malformedPackets.sum();
        counters[3] = transport.unkeyedPackets.sum();
    }

    /// {@return the packets that failed authentication since the last one that authenticated}
    long failuresSinceAuthenticated() {
        return failuresSinceAuthenticated.get();
    }

    /// Keys the transport from DTLS-SRTP keys the transport owns, wiping them and the copies they handed out once
    /// the SRTP factories took their own.
    private void key(DtlsSrtpKeys exported) {
        var suite = exported.profile().suite();
        var localKey = exported.localKey();
        var localSalt = exported.localSalt();
        var remoteKey = exported.remoteKey();
        var remoteSalt = exported.remoteSalt();
        SrtpMasterKey local = null;
        SrtpMasterKey remote = null;
        try {
            local = SrtpMasterKey.of(suite, localKey, localSalt);
            remote = SrtpMasterKey.of(suite, remoteKey, remoteSalt);
            key(SrtpKeying.directional(local, remote), SdesParameters.NONE);
        } finally {
            Arrays.fill(localKey, (byte) 0);
            Arrays.fill(localSalt, (byte) 0);
            Arrays.fill(remoteKey, (byte) 0);
            Arrays.fill(remoteSalt, (byte) 0);
            if (local != null) {
                local.wipe();
            }
            if (remote != null) {
                remote.wipe();
            }
            exported.wipe();
        }
    }

    /// Keys both directions; a second call has no effect.
    ///
    /// Each kind of traffic is keyed by its part of `keying`: one factory per direction derives the session keys of
    /// its master key, and when RTP and RTCP are keyed apart each kind has factories of its own. The transformers of
    /// the two directions are always distinct, so the rollover counters, SRTCP indexes and replay windows of what
    /// this side sends never mix with those of what it receives, even under one shared key.
    ///
    /// @param keying     the master keys
    /// @param parameters the SDES session parameters applied to the policies of both directions
    private void key(SrtpKeying keying, SdesParameters parameters) {
        synchronized (keyLock) {
            if (keys != null || closed) {
                return;
            }
            var rtpPart = rtpPart(keying);
            var rtcpPart = rtcpPart(keying);
            var rtpLocal = localKeyOf(rtpPart);
            var rtcpLocal = localKeyOf(rtcpPart);
            var rtpSuite = rtpLocal.suite();
            var rtcpSuite = rtcpLocal.suite();
            var rtp = rtpSuite.policy();
            if (parameters.unencryptedSrtp()) {
                rtp = withoutEncryption(rtp);
            }
            if (parameters.unauthenticatedSrtp()) {
                rtp = new SrtpPolicy(rtp.encryption(), rtp.encryptionKeyLength(), SrtpPolicy.Authentication.NULL, 0, 0,
                        rtp.saltLength());
            }
            var rtcp = rtcpPolicy(rtcpSuite);
            if (parameters.unencryptedSrtcp()) {
                rtcp = withoutEncryption(rtcp);
            }
            // A NACK answered without RTX resends a packet under its original index. Under every suite, AES-GCM and
            // cryptex included, the same bytes protect to the same packet, so the library's send replay protection
            // stays off and the index guard admits a repeat only for the bytes first protected under the index:
            // other bytes would reuse the AES-CM keystream or the AES-GCM nonce. Without encryption a repeat exposes
            // nothing, and no guard is kept. Without a tag (UNAUTHENTICATED_SRTP) the guard cannot tell the bytes
            // apart, so the library refuses every repeated index instead.
            var untagged = rtp.encryption() != SrtpPolicy.Encryption.NULL && rtp.authenticationTagLength() == 0;
            var rtpPolicy = rtp.withReplayProtection(untagged, options.replayProtection())
                    .withCryptex(options.cryptex())
                    .withReplayWindowSize(options.replayWindow());
            var rtcpPolicy = rtcp.withReplayProtection(rtcp.isAead(), options.replayProtection());
            // a sender marks each cryptex packet in its extension profile, so a cryptex receiver also takes plain ones
            var receivesCryptex = rtpPolicy.encryption() == SrtpPolicy.Encryption.AES_CTR
                    || rtpPolicy.encryption() == SrtpPolicy.Encryption.AES_GCM;
            var inboundWindow = Math.max(options.replayWindow(), parameters.inboundWindow());
            var inboundRtpPolicy = rtpPolicy.withReplayWindowSize(inboundWindow).withCryptex(receivesCryptex);
            var split = keying instanceof SrtpKeying.Split;
            var opened = new ArrayList<SrtpContextFactory>(4);
            SrtpTransformer outboundRtp;
            SrtpTransformer outboundRtcp;
            SrtpTransformer inboundRtp;
            SrtpTransformer inboundRtcp;
            PerSourceKeys rtpSources = null;
            PerSourceKeys rtcpSources = null;
            try {
                // without a split one factory per direction serves both kinds; with one, a factory keys only the
                // kind of its part, and its other policy, which nothing uses, is its suite's own
                var otherRtcpPolicy = split ? rtcpPolicy(rtpSuite) : rtcpPolicy;
                var outboundRtpFactory = open(opened, rtpLocal, rtpPolicy, otherRtcpPolicy);
                rtpSources = perSourceKeys(rtpPart, inboundRtpPolicy, otherRtcpPolicy);
                outboundRtp = new SrtpTransformer(outboundRtpFactory);
                inboundRtp = inbound(opened, rtpPart, rtpSources, inboundRtpPolicy, otherRtcpPolicy);
                if (split) {
                    outboundRtcp = new SrtpTransformer(open(opened, rtcpLocal, rtcpSuite.policy(), rtcpPolicy));
                    rtcpSources = perSourceKeys(rtcpPart, rtcpSuite.policy(), rtcpPolicy);
                    inboundRtcp = inbound(opened, rtcpPart, rtcpSources, rtcpSuite.policy(), rtcpPolicy);
                } else {
                    outboundRtcp = outboundRtp;
                    inboundRtcp = inboundRtp;
                    rtcpSources = rtpSources;
                }
            } catch (RuntimeException exception) {
                opened.forEach(SrtpContextFactory::close);
                if (rtpSources != null) {
                    rtpSources.close();
                }
                if (rtcpSources != null && rtcpSources != rtpSources) {
                    rtcpSources.close();
                }
                throw new IllegalArgumentException("invalid SRTP keys for " + rtpSuite, exception);
            }
            if (indexListener != null) {
                outboundRtp.setIndexListener(indexListener);
                inboundRtp.setIndexListener(indexListener);
                if (split) {
                    outboundRtcp.setIndexListener(indexListener);
                    inboundRtcp.setIndexListener(indexListener);
                }
            }
            SymmetricKeyGuard guard = null;
            if (rtpPart instanceof SrtpKeying.Symmetric || rtcpPart instanceof SrtpKeying.Symmetric) {
                guard = new SymmetricKeyGuard(sharedSsrcsOf(rtpPart, rtcpPart),
                        rtpPart instanceof SrtpKeying.Symmetric, rtcpPart instanceof SrtpKeying.Symmetric,
                        (int) Math.min((long) maxInboundSources * SrtpTransformer.RETIRED_PER_SOURCE,
                                Integer.MAX_VALUE));
            }
            this.overhead = Math.max(outboundRtp.factory().rtpProtectionOverhead(),
                    outboundRtcp.factory().rtcpProtectionOverhead()) + extraTailroom;
            this.suite = rtpSuite;
            // an AEAD policy names no authenticator: its cipher produces the tag
            this.rtpAuthenticated = rtpPolicy.isAead() || (rtpPolicy.authentication() != SrtpPolicy.Authentication.NULL
                    && rtpPolicy.authenticationTagLength() > 0);
            // read under the protect lock only after the volatile read of the keys published below
            this.indexGuardTagLength = rtpPolicy.authenticationTagLength();
            this.indexGuard = rtpPolicy.encryption() == SrtpPolicy.Encryption.NULL || untagged ? null
                    : new SrtpSendIndexGuard(indexGuardTagLength);
            this.keyedWith = copyOf(keying);
            this.keys = new Keys(outboundRtp, outboundRtcp, inboundRtp, inboundRtcp, guard, rtpSources, rtcpSources);
        }
    }

    /// {@return a factory of `key` under the two policies, added to `opened` so a later failure closes it}
    private static SrtpContextFactory open(List<SrtpContextFactory> opened, SrtpMasterKey key, SrtpPolicy rtp,
                                           SrtpPolicy rtcp) {
        var factory = new SrtpContextFactory(key.keyBytes(), key.saltBytes(), rtp, rtcp, key.keyDerivationRate());
        opened.add(factory);
        return factory;
    }

    /// {@return the master key of what this side sends under `part`}
    private static SrtpMasterKey localKeyOf(SrtpKeying.Single part) {
        return switch (part) {
            case SrtpKeying.Directional directional -> directional.local();
            case SrtpKeying.Symmetric symmetric -> symmetric.key();
            case SrtpKeying.PerSource perSource -> perSource.local();
        };
    }

    /// {@return the master key of what the peer sends under `part`, or `null` for a per-source part, whose remote keys
    /// a resolver chooses}
    private static SrtpMasterKey remoteKeyOf(SrtpKeying.Single part) {
        return switch (part) {
            case SrtpKeying.Directional directional -> directional.remote();
            case SrtpKeying.Symmetric symmetric -> symmetric.key();
            case SrtpKeying.PerSource _ -> null;
        };
    }

    /// {@return the inbound transformer of `part` under the two policies}: one keyed by the part's remote key, or,
    /// for a per-source part, one keyed through `sources`
    ///
    /// @param opened  the factories opened so far, which a later failure closes
    /// @param sources the per-source keys of `part`, or `null` if `part` is not per-source
    private SrtpTransformer inbound(List<SrtpContextFactory> opened, SrtpKeying.Single part, PerSourceKeys sources,
                                    SrtpPolicy rtp, SrtpPolicy rtcp) {
        if (sources != null) {
            return new SrtpTransformer(sources, maxInboundSources);
        }
        return new SrtpTransformer(open(opened, remoteKeyOf(part), rtp, rtcp), maxInboundSources);
    }

    /// {@return the per-source keys of `part` under the two policies, or `null` if `part` is not per-source}
    private PerSourceKeys perSourceKeys(SrtpKeying.Single part, SrtpPolicy rtp, SrtpPolicy rtcp) {
        if (!(part instanceof SrtpKeying.PerSource perSource)) {
            return null;
        }
        // as many sources as the inbound transformer keeps state for, live or evicted, plus those it is still
        // authenticating a first packet of
        var bound = (long) maxInboundSources * (SrtpTransformer.RETIRED_PER_SOURCE + 1)
                + SrtpTransformer.PENDING_SOURCES;
        return new PerSourceKeys(perSource, rtp, rtcp, (int) Math.min(bound, Integer.MAX_VALUE));
    }

    /// {@return the SSRCs the symmetric parts of a keying exempt from the guard, sorted and without repeats}
    private static long[] sharedSsrcsOf(SrtpKeying.Single rtpPart, SrtpKeying.Single rtcpPart) {
        var rtpShared = rtpPart instanceof SrtpKeying.Symmetric symmetric ? symmetric.sortedSharedSsrcs()
                : new long[0];
        var rtcpShared = rtcpPart instanceof SrtpKeying.Symmetric symmetric ? symmetric.sortedSharedSsrcs()
                : new long[0];
        return LongStream.concat(Arrays.stream(rtpShared), Arrays.stream(rtcpShared)).distinct().sorted().toArray();
    }

    /// The application's index listener as the transport installs it on its transformers: a listener that throws
    /// is logged, and the packet goes on as if it had returned.
    ///
    /// The srtp library tells the listener inside the protection and unprotection of a packet, after the packet's index
    /// is spent and before the transport records it: an exception that left the call there would skip the send index
    /// guard's record of the index, so other bytes could later be protected under it, and would drop a received
    /// packet whose index already moved its stream's replay window without counting it.
    ///
    /// @param delegate the application's listener
    private record ContainedIndexListener(SrtpIndexListener delegate) implements SrtpIndexListener {
        @Override
        public void onRtp(long ssrc, long index, boolean outbound) {
            try {
                delegate.onRtp(ssrc, index, outbound);
            } catch (RuntimeException exception) {
                logFailure(exception);
            }
        }

        @Override
        public void onRtcp(long ssrc, int index, boolean outbound) {
            try {
                delegate.onRtcp(ssrc, index, outbound);
            } catch (RuntimeException exception) {
                logFailure(exception);
            }
        }

        /// Logs a failure of the listener.
        private static void logFailure(RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the SRTP index listener failed", exception);
            }
        }
    }

    /// The protection of both directions, published whole once the transport is keyed.
    ///
    /// Without a split, the RTP and RTCP transformers of a direction are one object. The outbound and inbound ones
    /// are always distinct.
    ///
    /// @param outboundRtp  the protection of sent RTP
    /// @param outboundRtcp the protection of sent RTCP
    /// @param inboundRtp   the protection of received RTP
    /// @param inboundRtcp  the protection of received RTCP
    /// @param guard        the guard of a symmetric keying, or `null` for none
    /// @param rtpSources   the per-source keys of received RTP, or `null` if RTP is not keyed per source
    /// @param rtcpSources  the per-source keys of received RTCP, the same object as `rtpSources` without a split, or
    ///                     `null` if RTCP is not keyed per source
    private record Keys(SrtpTransformer outboundRtp, SrtpTransformer outboundRtcp, SrtpTransformer inboundRtp,
                        SrtpTransformer inboundRtcp, SymmetricKeyGuard guard, PerSourceKeys rtpSources,
                        PerSourceKeys rtcpSources) {
        /// Closes every transformer once, wiping the session keys and the per-source keys' copies.
        void close() {
            if (rtpSources != null) {
                rtpSources.close();
            }
            if (rtcpSources != null && rtcpSources != rtpSources) {
                rtcpSources.close();
            }
            outboundRtp.close();
            inboundRtp.close();
            if (outboundRtcp != outboundRtp) {
                outboundRtcp.close();
            }
            if (inboundRtcp != inboundRtp) {
                inboundRtcp.close();
            }
        }
    }

    /// {@return a copy of `keying` whose master keys are copies the transport wipes; a per-source part keeps its
    /// resolver}
    private static SrtpKeying copyOf(SrtpKeying keying) {
        return switch (keying) {
            case SrtpKeying.Single single -> copyOf(single);
            case SrtpKeying.Split split -> SrtpKeying.split(copyOf(split.rtp()), copyOf(split.rtcp()));
        };
    }

    /// {@return a copy of `part` whose master keys are copies}
    private static SrtpKeying.Single copyOf(SrtpKeying.Single part) {
        return switch (part) {
            case SrtpKeying.Directional directional -> SrtpKeying.directional(PerSourceKeys.copyOf(directional.local()),
                    PerSourceKeys.copyOf(directional.remote()));
            case SrtpKeying.Symmetric symmetric -> SrtpKeying.symmetric(PerSourceKeys.copyOf(symmetric.key()),
                    symmetric.sharedSsrcs());
            case SrtpKeying.PerSource perSource -> SrtpKeying.perSource(PerSourceKeys.copyOf(perSource.local()),
                    perSource.remote());
        };
    }

    /// Wipes the master keys of a copy [#copyOf(SrtpKeying)] made.
    private static void wipe(SrtpKeying keying) {
        switch (keying) {
            case SrtpKeying.Directional directional -> {
                directional.local().wipe();
                directional.remote().wipe();
            }
            case SrtpKeying.Symmetric symmetric -> symmetric.key().wipe();
            case SrtpKeying.PerSource perSource -> perSource.local().wipe();
            case SrtpKeying.Split split -> {
                wipe(split.rtp());
                wipe(split.rtcp());
            }
        }
    }

    /// Moves the transport to new master keys, keeping the rollover counter, SRTCP index and replay window of every
    /// stream in both directions, as RFC 3711 section 3.3.1 requires of a stream that moves to new keys: the rekey of
    /// an SDES re-offer, of a key management's rollover to its next key, or of a key server's refresh.
    ///
    /// Every packet sent after the call returns is protected with the new local keys. Received packets authenticate
    /// under the new remote keys at once, and, for `oldKeyGrace` after the call, under the replaced remote keys too, so
    /// that packets the peer protected before it switched keys, or protects until it does, keep arriving. The grace
    /// covers the remote streams the transport had received from before the call: a stream whose first packet arrives
    /// after it authenticates under the new keys only, as does one whose state the transport evicted. Under
    /// [SrtpKeying.PerSource] each source the transport keyed moves to the key the new resolver returns for it, and
    /// later sources are keyed through the new resolver. A source the new resolver leaves unkeyed, whether it returns
    /// `null`, a key it may not use or throws, is refused at once, grace or not, while its stream keeps its rollover
    /// counter and replay window: the transport asks the resolver again as an unkeyed source's packets arrive, a
    /// quarter of a second apart, at once after [#refreshSource(long)], and at the next rekey, and once it answers the
    /// stream goes on from where it stopped, so no packet accepted before is accepted again, even under the same key.
    /// Once the grace is over a packet under a replaced key is refused as an authentication failure, and the replaced
    /// keys are wiped as their streams carry their next packets.
    ///
    /// The call is atomic with respect to protection and unprotection: it waits for the packets being transformed on
    /// other threads, and every packet transformed after it returns sees the new keys. It moves the keys of every
    /// stream, so it costs a key derivation per direction (one per source under [SrtpKeying.PerSource]) and never
    /// rebuilds a context. The lifetimes SDES lines set apply to the keys they carried: a key the rekey repeats keeps
    /// its lifetime and the packets counted against it, while a new key has no lifetime beyond its suite's own. A key
    /// management switches the receiving side first: packets the peer protects under its new keys before this side's
    /// rekey are refused, so when both directions change keys at once, the direction whose receiver rekeys second
    /// loses what is sent between the two calls, and a loss of `2^15` packets or more in a row loses the stream's
    /// index estimate (RFC 3711 section 3.3.1) for good. The send
    /// index guard is reset when this side's RTP key changes, since a resend under the new key produces other bytes
    /// than the first send under the old one, and kept when the rekey repeats the key, so other bytes under an index
    /// sent before the rekey are still refused. Resends of packets first sent under the old keys go out under the new
    /// ones, which the peer accepts once it holds them.
    ///
    /// # Security
    ///
    /// During the grace the replaced remote keys still authenticate, so a peer that leaked them, or an attacker who
    /// holds them, keeps a window to inject packets; the grace is as short as the peer's switch needs, and zero once
    /// the peer is known to have switched. Trying the replaced key costs one extra check of a packet the new key
    /// refuses, which forged packets can trigger on purpose: each stream rations those second tries, so a flood of
    /// forged packets costs a bounded amount of work, and a packet the replaced key refuses is always tried with the
    /// new one, so such a flood never refuses the peer's packets under the new key, though it can make some of its
    /// packets under the replaced key, sent during the grace, be refused.
    ///
    /// The send index guard remembers only the indexes sent under the current local key. A local key that returns
    /// after a rekey replaced it, an earlier key given again, protects under indexes the guard no longer remembers, so
    /// other bytes under one of them reuse the keystream (RFC 3711 section 9.1) or, under AES-GCM, the nonce (RFC 7714
    /// section 14.1): a key management never hands out a replaced key again.
    ///
    /// A rekey changes keys, never the form of the keying or the protection: each part of `keying` has the form, suite
    /// and key derivation rate of the part it replaces, a symmetric part keeps its shared SSRCs, and a directional part
    /// never takes, as a new remote key, the local key it replaces, or the reverse, which would let packets reflected
    /// across the rekey authenticate. A keying of another form needs a new transport.
    ///
    /// @param keying      the new master keys, which the transport copies, so they stay the caller's to wipe
    /// @param oldKeyGrace how long the replaced remote keys are still tried, zero to refuse them at once
    /// @throws IllegalArgumentException if `oldKeyGrace` is negative, or `keying` differs from the current keying in
    ///                                  its form, a part's form, suite, key derivation rate or shared SSRCs, or a new
    ///                                  directional key equals the replaced key of the other direction
    /// @throws IllegalStateException    if the transport is not keyed yet or is closed
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html#section-3.3.1 RFC 3711 section 3.3.1: Packet Index Determination, and Sender's and Receiver's Rollover Counter
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html#section-9.1 RFC 3711 section 9.1: SSRC collision and two-time pad
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html RFC 4568: Session Description Protocol (SDP) Security Descriptions for Media Streams
    /// @spec https://www.rfc-editor.org/rfc/rfc7714.html RFC 7714: AES-GCM Authenticated Encryption in the Secure Real-time Transport Protocol (SRTP)
    public void rekey(SrtpKeying keying, Duration oldKeyGrace) {
        Objects.requireNonNull(keying, "keying cannot be null");
        Objects.requireNonNull(oldKeyGrace, "oldKeyGrace cannot be null");
        if (oldKeyGrace.isNegative()) {
            throw new IllegalArgumentException("oldKeyGrace cannot be negative: " + oldKeyGrace);
        }
        for (var lock : unprotectLocks) {
            lock.lock();
        }
        protectLock.lock();
        try {
            synchronized (keyLock) {
                var keyed = closed ? null : keys != null ? keys : tryKeyFromDtls();
                if (closed || keyed == null) {
                    throw new IllegalStateException(closed ? "the transport is closed"
                            : "the transport is not keyed yet");
                }
                checkRekey(keyedWith, keying);
                var rtpPart = rtpPart(keying);
                var rtcpPart = rtcpPart(keying);
                // a key a rekey repeats keeps what was counted against it: its send index guard and SDES lifetimes
                var rtpLocalKept = localKeyOf(rtpPart(keyedWith)).sameMaterialAs(localKeyOf(rtpPart));
                var rtcpLocalKept = localKeyOf(rtcpPart(keyedWith)).sameMaterialAs(localKeyOf(rtcpPart));
                var remoteKept = sameRemoteKeys(rtpPart(keyedWith), rtpPart)
                        & sameRemoteKeys(rtcpPart(keyedWith), rtcpPart);
                rekeyOutbound(keyed.outboundRtp(), localKeyOf(rtpPart));
                if (keyed.outboundRtcp() != keyed.outboundRtp()) {
                    rekeyOutbound(keyed.outboundRtcp(), localKeyOf(rtcpPart));
                }
                rekeyInbound(keyed.inboundRtp(), rtpPart, keyed.rtpSources(), oldKeyGrace);
                if (keyed.inboundRtcp() != keyed.inboundRtp()) {
                    rekeyInbound(keyed.inboundRtcp(), rtcpPart, keyed.rtcpSources(), oldKeyGrace);
                }
                if (indexGuard != null && !rtpLocalKept) {
                    indexGuard = new SrtpSendIndexGuard(indexGuardTagLength);
                }
                if (!(rtpLocalKept & rtcpLocalKept)) {
                    sendLifetime = Long.MAX_VALUE;
                    rtpPacketsProtected = 0;
                    rtcpPacketsProtected = 0;
                }
                if (!remoteKept) {
                    receiveLifetime = Long.MAX_VALUE;
                    rtpPacketsAuthenticated.set(0);
                    rtcpPacketsAuthenticated.set(0);
                }
                var replaced = keyedWith;
                keyedWith = copyOf(keying);
                wipe(replaced);
            }
        } finally {
            protectLock.unlock();
            for (var index = unprotectLocks.length - 1; index >= 0; index--) {
                unprotectLocks[index].unlock();
            }
        }
    }

    /// Checks that `next` may replace `current` in a rekey.
    ///
    /// @throws IllegalArgumentException as [#rekey(SrtpKeying, Duration)] describes
    private static void checkRekey(SrtpKeying current, SrtpKeying next) {
        if ((current instanceof SrtpKeying.Split) != (next instanceof SrtpKeying.Split)) {
            throw new IllegalArgumentException("a rekey cannot " + (next instanceof SrtpKeying.Split ? "split" : "join")
                    + " the keying of RTP and RTCP");
        }
        checkRekey(rtpPart(current), rtpPart(next), "RTP");
        checkRekey(rtcpPart(current), rtcpPart(next), "RTCP");
    }

    /// Checks that the part `next` may replace the part `current`.
    private static void checkRekey(SrtpKeying.Single current, SrtpKeying.Single next, String kind) {
        if (current.getClass() != next.getClass()) {
            throw new IllegalArgumentException("a rekey cannot change the " + kind + " keying from "
                    + current.getClass().getSimpleName() + " to " + next.getClass().getSimpleName());
        }
        var currentLocal = localKeyOf(current);
        var nextLocal = localKeyOf(next);
        if (currentLocal.suite() != nextLocal.suite()
                || currentLocal.keyDerivationRate() != nextLocal.keyDerivationRate()) {
            throw new IllegalArgumentException("a rekey cannot change the " + kind + " suite or key derivation rate");
        }
        switch (current) {
            case SrtpKeying.Symmetric symmetric -> {
                if (!symmetric.sharedSsrcs().equals(((SrtpKeying.Symmetric) next).sharedSsrcs())) {
                    throw new IllegalArgumentException("a rekey cannot change the shared " + kind + " SSRCs");
                }
            }
            case SrtpKeying.Directional directional -> {
                var nextDirectional = (SrtpKeying.Directional) next;
                // both compared in full before failing, so the time taken does not tell which key matched
                var reflectsLocal = nextDirectional.remote().sameMaterialAs(directional.local());
                var reflectsRemote = nextDirectional.local().sameMaterialAs(directional.remote());
                if (reflectsLocal | reflectsRemote) {
                    throw new IllegalArgumentException("a new " + kind + " key equals the replaced key of the "
                            + "other direction, so packets reflected across the rekey would authenticate");
                }
            }
            case SrtpKeying.PerSource _ -> {
            }
        }
    }

    /// {@return whether the part `next` names the remote key of the part `current`, compared in constant time}; `false`
    /// for per-source parts, whose remote keys a resolver chooses, and which carry no lifetime
    private static boolean sameRemoteKeys(SrtpKeying.Single current, SrtpKeying.Single next) {
        var currentRemote = remoteKeyOf(current);
        var nextRemote = remoteKeyOf(next);
        return currentRemote != null && nextRemote != null && currentRemote.sameMaterialAs(nextRemote);
    }

    /// Moves an outbound transformer to `key`: its contexts move at their next packet, which the protection lock the
    /// caller holds orders after this call.
    private static void rekeyOutbound(SrtpTransformer transformer, SrtpMasterKey key) {
        transformer.rekey(key.keyBytes(), key.saltBytes(), Duration.ZERO);
    }

    /// Moves an inbound transformer to the remote keys of `part`, trying the replaced ones for `grace`.
    ///
    /// @param sources the per-source keys of the transformer, or `null` if `part` is not per-source
    private static void rekeyInbound(SrtpTransformer transformer, SrtpKeying.Single part, PerSourceKeys sources,
                                     Duration grace) {
        if (part instanceof SrtpKeying.PerSource perSource) {
            sources.rekey(perSource, transformer, grace);
            return;
        }
        var remote = remoteKeyOf(part);
        transformer.rekey(remote.keyBytes(), remote.saltBytes(), grace);
    }

    /// Sets the rollover counter of a remote RTP stream that has not delivered a packet yet: for a receiver that joins
    /// a stream already past its first `2^16` packets and learns the counter from signaling or from an RFC 4771 tag,
    /// or for a stream an SFU switches onto this transport mid-flight.
    ///
    /// The stream's first packet then authenticates under the index the counter and its sequence number make, and the
    /// counter advances from there; a stream never seeded starts from `0`. The seed is kept until the stream's first
    /// packet authenticates, and seeding again before that replaces it. Seeding a counter the sender does not use makes
    /// every packet of the stream fail authentication, so a wrong seed costs the stream, never the protection.
    ///
    /// @param ssrc     the SSRC of the remote stream, from `0` to `2^32 - 1`
    /// @param rollover the rollover counter, from `0` to `2^32 - 1`
    /// @throws IllegalArgumentException if `ssrc` or `rollover` is out of range
    /// @throws IllegalStateException    if the transport is not keyed yet or is closed, or a packet of the stream
    ///                                  already authenticated
    /// @see #seedSendRollover(long, long)
    /// @spec https://www.rfc-editor.org/rfc/rfc4771.html RFC 4771: Integrity Transform Carrying Roll-Over Counter for the Secure Real-time Transport Protocol (SRTP)
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html#section-3.3.1 RFC 3711 section 3.3.1: Packet Index Determination, and Sender's and Receiver's Rollover Counter
    public void seedRollover(long ssrc, long rollover) {
        checkSsrc(ssrc);
        checkRollover(rollover);
        var lock = unprotectLocks[(int) ssrc & (UNPROTECT_STRIPES - 1)];
        lock.lock();
        try {
            requireKeysForSeed().inboundRtp().seedRollover(ssrc, rollover);
        } finally {
            lock.unlock();
        }
    }

    /// Sets the rollover counter a local RTP stream starts from, before it sends its first packet: for an SFU or a
    /// relay that moves a stream from another transport onto this one and must continue its index, or a sender that
    /// resumes a stream whose counter it kept.
    ///
    /// # Security
    ///
    /// The counter, with the sequence numbers, makes the index every packet is encrypted under, and an index used twice
    /// under one key reuses its keystream (RFC 3711 section 9.1): a seed below the counter the stream had reached under
    /// the same key, on this or another transport, exposes the XOR of the packets sent under the repeated indexes.
    /// Seed only a stream whose indexes under the current key are known not to have been used.
    ///
    /// @param ssrc     the SSRC of the local stream, from `0` to `2^32 - 1`
    /// @param rollover the rollover counter, from `0` to `2^32 - 1`
    /// @throws IllegalArgumentException if `ssrc` or `rollover` is out of range
    /// @throws IllegalStateException    if the transport is not keyed yet or is closed, or the stream already sent a
    ///                                  packet
    /// @see #seedRollover(long, long)
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html#section-9.1 RFC 3711 section 9.1: SSRC collision and two-time pad
    public void seedSendRollover(long ssrc, long rollover) {
        checkSsrc(ssrc);
        checkRollover(rollover);
        protectLock.lock();
        try {
            requireKeysForSeed().outboundRtp().seedRollover(ssrc, rollover);
        } finally {
            protectLock.unlock();
        }
    }

    /// {@return the highest 48-bit extended index of an RTP stream, its rollover counter in the high 32 bits and its
    /// sequence number in the low 16, or `-1` if the transport protected or authenticated no packet of it}
    ///
    /// The read takes no lock and allocates nothing; on a thread other than the one transforming the stream's packets
    /// it is the index of a recent packet. A stream whose state the transport evicted keeps its index.
    ///
    /// @param ssrc     the SSRC, from `0` to `2^32 - 1`
    /// @param outbound `true` for a stream this side sends, `false` for one it receives
    /// @throws IllegalArgumentException if `ssrc` is out of range
    public long rtpIndex(long ssrc, boolean outbound) {
        checkSsrc(ssrc);
        var keyed = keys;
        if (keyed == null || closed) {
            return -1;
        }
        return (outbound ? keyed.outboundRtp() : keyed.inboundRtp()).rtpIndex(ssrc);
    }

    /// {@return the highest 31-bit SRTCP index of the RTCP packets sent from an SSRC, or `-1` if the transport
    /// protected or authenticated none}
    ///
    /// The read behaves as [#rtpIndex(long, boolean)]'s does.
    ///
    /// @param ssrc     the sender SSRC, from `0` to `2^32 - 1`
    /// @param outbound `true` for RTCP this side sends, `false` for RTCP it receives
    /// @throws IllegalArgumentException if `ssrc` is out of range
    public long rtcpIndex(long ssrc, boolean outbound) {
        checkSsrc(ssrc);
        var keyed = keys;
        if (keyed == null || closed) {
            return -1;
        }
        return (outbound ? keyed.outboundRtcp() : keyed.inboundRtcp()).rtcpIndex(ssrc);
    }

    /// Makes the transport consult the [SrtpKeyResolver] of its [SrtpKeying.PerSource] keying again at the next
    /// packet of a source it has not keyed: for a source whose key became known after the resolver left it unkeyed,
    /// at its first packet or at a [rekey][#rekey(SrtpKeying, Duration)], rather than waiting for the transport to ask
    /// again. A source a rekey left unkeyed goes on from the rollover counter and replay window it had. A source
    /// already keyed keeps its key; a rekey moves it.
    ///
    /// A call made while a [rekey][#rekey(SrtpKeying, Duration)] runs on another thread waits for it, and then applies
    /// to the sources the rekey left unkeyed, so a key that became known while the rekey was asking the resolver is
    /// asked for at the source's next packet.
    ///
    /// @param ssrc the SSRC of the remote source, from `0` to `2^32 - 1`
    /// @return whether the transport remembered an answer for the source
    /// @throws IllegalArgumentException if `ssrc` is out of range
    /// @throws IllegalStateException    if the transport is not keyed yet, is closed, no part of its keying is
    ///                                  per-source, or the call comes from inside the key resolver
    public boolean refreshSource(long ssrc) {
        checkSsrc(ssrc);
        var keyed = requireKeysForSeed();
        if (keyed.rtpSources() == null && keyed.rtcpSources() == null) {
            throw new IllegalStateException("the transport is not keyed per source");
        }
        // the resolver runs under the transformer's admission lock, which a refresh takes after the key lock: called
        // from the resolver, a refresh would invert that order against a concurrent rekey
        if (keyed.rtpSources() != null && keyed.rtpSources().resolvingOnCurrentThread()
                || keyed.rtcpSources() != null && keyed.rtcpSources().resolvingOnCurrentThread()) {
            throw new IllegalStateException("refreshSource cannot be called from the key resolver");
        }
        // a rekey holds the key lock while it asks the resolver and publishes the sources it left unkeyed: a refresh
        // taken in between would be overwritten by that publication, so it waits for the rekey and applies to the
        // sources the rekey left unkeyed
        synchronized (keyLock) {
            if (closed) {
                throw new IllegalStateException("the transport is closed");
            }
            var refreshed = false;
            if (keyed.rtpSources() != null) {
                refreshed = keyed.inboundRtp().refreshSource(ssrc);
                refreshed |= keyed.rtpSources().refresh(ssrc);
            }
            if (keyed.rtcpSources() != null && keyed.inboundRtcp() != keyed.inboundRtp()) {
                refreshed |= keyed.inboundRtcp().refreshSource(ssrc);
                refreshed |= keyed.rtcpSources().refresh(ssrc);
            }
            return refreshed;
        }
    }

    /// {@return the SSRCs the per-source keys of received RTP keyed since the last rekey, `0` without them}; for tests
    int keyedSourceCount() {
        var keyed = keys;
        return keyed == null || keyed.rtpSources() == null ? 0 : keyed.rtpSources().keyedSourceCount();
    }

    /// {@return the protection of both directions, keying from DTLS first if needed}
    ///
    /// @throws IllegalStateException if the transport is closed or not keyed yet
    private Keys requireKeysForSeed() {
        var keyed = keys;
        if (keyed == null && !closed) {
            keyed = tryKeyFromDtls();
        }
        if (closed || keyed == null) {
            throw new IllegalStateException(closed ? "the transport is closed" : "the transport is not keyed yet");
        }
        return keyed;
    }

    /// Checks that `ssrc` is an SSRC.
    ///
    /// @throws IllegalArgumentException if it is not
    private static void checkSsrc(long ssrc) {
        if (ssrc < 0 || ssrc > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("not an SSRC: " + ssrc);
        }
    }

    /// Checks that `rollover` is a rollover counter.
    ///
    /// @throws IllegalArgumentException if it is not
    private static void checkRollover(long rollover) {
        if (rollover < 0 || rollover > 0xFFFFFFFFL) {
            throw new IllegalArgumentException("not a rollover counter: " + rollover);
        }
    }

    /// {@return the SRTCP policy of `suite`: its SRTP policy, except that the 32-bit HMAC-SHA1 suites authenticate
    /// SRTCP with an 80-bit tag, as every one of their definitions fixes it because RTCP is not bandwidth-critical}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc5764.html#section-4.1.2 RFC 5764 section 4.1.2: SRTP Protection Profiles
    /// @spec https://www.rfc-editor.org/rfc/rfc4568.html#section-6.2 RFC 4568 section 6.2: SRTP Crypto Suites
    /// @spec https://www.rfc-editor.org/rfc/rfc6188.html RFC 6188: The Use of AES-192 and AES-256 in Secure RTP
    static SrtpPolicy rtcpPolicy(SrtpCryptoSuite suite) {
        var policy = suite.policy();
        if (policy.authentication() != SrtpPolicy.Authentication.HMAC_SHA1
                || policy.authenticationTagLength() >= SRTCP_HMAC_TAG_LENGTH) {
            return policy;
        }
        return new SrtpPolicy(policy.encryption(), policy.encryptionKeyLength(), policy.authentication(),
                policy.authenticationKeyLength(), SRTCP_HMAC_TAG_LENGTH, policy.saltLength(),
                policy.sendReplayProtection(), policy.receiveReplayProtection(), policy.cryptex(),
                policy.replayWindowSize());
    }

    /// {@return the remote sources the inbound protection holds a crypto context for, `0` before keying}
    int inboundSourceCount() {
        var keyed = keys;
        return keyed == null ? 0 : keyed.inboundRtp().sourceCount();
    }

    /// {@return the protection of both directions, keying from DTLS first if needed}
    ///
    /// @throws ClosedChannelException if the transport is closed or not keyed yet
    private Keys requireKeys() throws ClosedChannelException {
        if (closed) {
            throw new ClosedChannelException();
        }
        var keyed = keys;
        if (keyed == null) {
            keyed = tryKeyFromDtls();
        }
        if (keyed == null) {
            throw new ClosedChannelException();
        }
        return keyed;
    }

    /// {@return the protection after keying from the DTLS transport's exported keys, or `null` before they exist}
    private Keys tryKeyFromDtls() {
        if (dtls == null) {
            return keys;
        }
        var exported = dtls.srtpKeys();
        exported.ifPresent(this::key);
        return keys;
    }

    /// Protects a packet, in place when the buffer allows it, heap or direct, and otherwise in a scratch buffer of
    /// its own, and sends it.
    ///
    /// The protection runs under [#protectLock]. An RTP packet is sent after it: its index comes from the sequence
    /// number the caller wrote, so holding the lock across the send would order nothing the caller had not ordered,
    /// and one thread's protection overlaps another's write to the path. An RTCP packet is sent under it: the SRTCP
    /// index is assigned as the packet is protected, and the RTCP of one SSRC comes from several threads (the RTCP
    /// timer, feedback sent from the receiving thread), so a sender preempted between protection and send would let
    /// others overtake it past the receiver's replay window, which then refuses its packet as too old.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc3711.html#section-3.3.2 RFC 3711 section 3.3.2: Replay Protection
    private void protectAndSend(ByteBuffer packet, boolean rtcp, boolean retained) throws IOException {
        var length = packet.remaining();
        if (length < (rtcp ? MIN_RTCP_LENGTH : MIN_RTP_LENGTH)) {
            throw new IllegalArgumentException("packet of " + length + " bytes is too short");
        }
        ByteBuffer scratch = null;
        try {
            ByteBuffer datagram;
            int protectedLength;
            protectLock.lock();
            try {
                var keyed = requireKeys();
                if ((rtcp ? rtcpPacketsProtected : rtpPacketsProtected) >= sendLifetime - 1) {
                    throw new IOException("the SDES key lifetime of " + sendLifetime + " packets is exhausted");
                }
                if (retiredSources.length != 0) {
                    var ssrc = SrtpSendIndexGuard.networkInt(packet, packet.position() + (rtcp ? 4 : 8));
                    if (Arrays.binarySearch(retiredSources, ssrc) >= 0) {
                        throw new IOException("SSRC " + ssrc + " was retired and sends nothing more");
                    }
                }
                var keyGuard = keyed.guard();
                if (keyGuard != null) {
                    var ssrc = SrtpSendIndexGuard.networkInt(packet, packet.position() + (rtcp ? 4 : 8));
                    if (rtcp ? !keyGuard.admitLocalRtcp(ssrc) : !keyGuard.admitLocal(ssrc)) {
                        throw new IOException("SSRC " + ssrc + " sends " + (rtcp ? "RTCP" : "RTP") + " to this side "
                                + "under the shared key, so sending from it would reuse its keystream");
                    }
                }
                var guard = rtcp ? null : indexGuard;
                var admission = guard == null ? SrtpSendIndexGuard.Admission.NEW : guard.admit(packet, packet.position());
                if (admission == SrtpSendIndexGuard.Admission.OLD) {
                    throw new IOException("SRTP protection failed: " + SrtpErrorStatus.REPLAY_OLD
                            + ", the index is older than the send window");
                }
                SrtpPacket source = null;
                if (admission == SrtpSendIndexGuard.Admission.REPEAT) {
                    // a repeated index is protected apart, so that the caller's buffer is left alone when the bytes
                    // turn out to differ from the first ones
                    scratch = takeScratch(length);
                    datagram = scratch.put(0, packet, packet.position(), length).limit(length);
                } else if (retained && packet.hasArray()) {
                    // out of place, from the caller's array straight into the scratch buffer, which the cipher fills
                    scratch = takeScratch(length);
                    datagram = scratch.limit(0);
                    source = new SrtpPacket(packet.array(), packet.arrayOffset() + packet.position(), length);
                } else if (!retained && !packet.isReadOnly() && packet.capacity() - packet.limit() >= overhead) {
                    // in place, in the caller's array or direct memory, through a view that leaves its bounds alone
                    datagram = packet.duplicate();
                } else {
                    scratch = takeScratch(length);
                    datagram = scratch.put(0, packet, packet.position(), length).limit(length);
                }
                var srtp = new SrtpPacket(datagram);
                SrtpErrorStatus status;
                try {
                    status = rtcp ? keyed.outboundRtcp().protectRtcp(srtp)
                            : source != null ? keyed.outboundRtp().protectRtp(source, srtp)
                            : keyed.outboundRtp().protectRtp(srtp);
                } catch (SrtpException exception) {
                    throw new IOException((rtcp ? "SRTCP" : "SRTP") + " protection failed", exception);
                }
                if (status != SrtpErrorStatus.OK) {
                    throw new IOException((rtcp ? "SRTCP" : "SRTP") + " protection failed: " + status);
                }
                if (admission == SrtpSendIndexGuard.Admission.REPEAT) {
                    if (!guard.matches(datagram)) {
                        throw new IOException("SRTP protection failed: " + SrtpErrorStatus.REPLAY_FAIL
                                + ", other bytes were protected under this index");
                    }
                } else if (guard != null) {
                    guard.commit(datagram);
                }
                if (rtcp) {
                    rtcpPacketsProtected++;
                } else {
                    rtpPacketsProtected++;
                }
                protectedLength = srtp.length();
                if (rtcp) {
                    if (hooked) {
                        runSendHook(datagram, protectedLength, true);
                    }
                    sendPath.send(datagram);
                }
            } finally {
                protectLock.unlock();
            }
            if (!rtcp) {
                if (hooked) {
                    runSendHook(datagram, protectedLength, false);
                }
                sendPath.send(datagram);
            }
            if (rtcp) {
                rtcpPacketsSent.increment();
                rtcpBytesSent.add(protectedLength);
            } else {
                rtpPacketsSent.increment();
                rtpBytesSent.add(protectedLength);
            }
        } finally {
            if (scratch != null) {
                releaseScratch(scratch);
            }
        }
    }

    /// Runs [SrtpPacketHook#afterProtect(ByteBuffer, int, int, boolean)] on a protected packet, with the limit of
    /// `datagram` past the packet's tailroom during the call, and moves the limit to the end of what the hook
    /// appended.
    ///
    /// @param datagram        the protected packet, from its position to its limit, with the tailroom after it
    /// @param protectedLength the length of the protected packet
    /// @throws IOException if the hook threw, or returned a length outside the protected length and its tailroom
    private void runSendHook(ByteBuffer datagram, int protectedLength, boolean rtcp) throws IOException {
        var offset = datagram.position();
        // the absolute accessors stop at the limit, so the tailroom is opened to the hook for the call
        datagram.limit(Math.min(datagram.capacity(), offset + protectedLength + extraTailroom));
        int length;
        try {
            length = hook.afterProtect(datagram, offset, protectedLength, rtcp);
        } catch (RuntimeException exception) {
            throw new IOException("the packet hook failed on a protected packet", exception);
        }
        if (length < protectedLength || length > protectedLength + extraTailroom
                || length > datagram.capacity() - offset) {
            throw new IOException("the packet hook returned a length of " + length + " bytes for a protected packet of "
                    + protectedLength + " with " + extraTailroom + " bytes of tailroom");
        }
        datagram.limit(offset + length).position(offset);
    }

    /// {@return a cleared scratch buffer that holds a packet of `length` bytes once protected: a pooled one when one
    /// is free and large enough, otherwise a new one}
    private ByteBuffer takeScratch(int length) {
        var needed = length + overhead;
        for (var slot = 0; slot < SCRATCH_POOL_SIZE; slot++) {
            var buffer = scratchPool.getPlain(slot);
            if (buffer != null && scratchPool.compareAndSet(slot, buffer, null)) {
                if (buffer.capacity() >= needed) {
                    return buffer.clear();
                }
                break;
            }
        }
        return ByteBuffer.allocate(Math.max(needed, 1500));
    }

    /// Puts `buffer` back in the pool once its send returned, or drops it when the pool is full.
    private void releaseScratch(ByteBuffer buffer) {
        for (var slot = 0; slot < SCRATCH_POOL_SIZE; slot++) {
            if (scratchPool.getPlain(slot) == null && scratchPool.compareAndSet(slot, null, buffer)) {
                return;
            }
        }
    }

    /// Unprotects one received packet under the lock of its stream, then hands it to its receiver.
    private void onPacket(ByteBuffer packet, long arrivalNanos) {
        if (closed) {
            unkeyedPackets.increment();
            return;
        }
        var length = packet.remaining();
        // version 2 only by default (RFC 3550 section A.1): a STUN or other non-RTP datagram on a path no ICE agent or
        // DTLS layer demultiplexes would otherwise unprotect as media under an unauthenticated suite, or count as a
        // forgery
        if (length == 0 || classifier.classify(packet.get(packet.position())) != PacketClassifier.RTP_RTCP) {
            deliverOther(packet, arrivalNanos);
            return;
        }
        var rtcp = length >= 2 && isRtcp(packet.get(packet.position() + 1) & 0xFF);
        if (length > maxReceivedPacketLength) {
            malformedPackets.increment();
            return;
        }
        if (hooked) {
            length = runReceiveHook(packet, length, rtcp);
            if (length <= 0) {
                return;
            }
        }
        if (length < (rtcp ? MIN_RTCP_LENGTH : MIN_RTP_LENGTH)) {
            malformedPackets.increment();
            return;
        }
        var keyed = keys;
        if (keyed == null) {
            keyed = tryKeyFromDtls();
        }
        // in place in the reader's buffer, heap or direct, unless the reader handed out a read-only view; the view
        // starts at index 0 and ends where the hook said the packet does, so the receiver gets it as it is
        var view = packet.isReadOnly() ? ByteBuffer.allocate(length).put(0, packet, packet.position(), length)
                : packet.slice(packet.position(), length);
        var lock = unprotectLocks[view.get(rtcp ? 7 : 11) & (UNPROTECT_STRIPES - 1)];
        var bounded = receiveLifetime != Long.MAX_VALUE;
        var authenticatedPackets = rtcp ? rtcpPacketsAuthenticated : rtpPacketsAuthenticated;
        var keyGuard = keyed == null ? null : keyed.guard();
        // the SSRC is plaintext in both kinds: a reflection of this side's own packet is refused before it costs a
        // decryption or moves a replay window
        if (keyGuard != null && keyGuard.isReflected(Integer.toUnsignedLong(view.getInt(rtcp ? 4 : 8)), rtcp)) {
            replayedPackets.increment();
            return;
        }
        var srtp = new SrtpPacket(view);
        SrtpErrorStatus status;
        lock.lock();
        try {
            if (closed) {
                unkeyedPackets.increment();
                return;
            }
            if (keyed == null || (bounded && authenticatedPackets.get() >= receiveLifetime - 1)) {
                unkeyedPackets.increment();
                return;
            }
            var sources = rtcp ? keyed.rtcpSources() : keyed.rtpSources();
            if (sources != null && sources.hasUnkeyed()) {
                sources.retry(Integer.toUnsignedLong(view.getInt(rtcp ? 4 : 8)),
                        rtcp ? keyed.inboundRtcp() : keyed.inboundRtp());
            }
            status = rtcp ? keyed.inboundRtcp().unprotectRtcp(srtp) : keyed.inboundRtp().unprotectRtp(srtp);
        } finally {
            lock.unlock();
        }
        switch (status) {
            case OK -> {
                if (keyGuard != null) {
                    var admission = rtcp ? keyGuard.admitRemoteRtcp(Integer.toUnsignedLong(view.getInt(4)))
                            : keyGuard.admitRemote(Integer.toUnsignedLong(view.getInt(8)));
                    if (admission == SymmetricKeyGuard.Admission.LOCAL) {
                        replayedPackets.increment();
                        return;
                    }
                    if (admission == SymmetricKeyGuard.Admission.FULL) {
                        unkeyedPackets.increment();
                        return;
                    }
                }
                if (bounded && authenticatedPackets.incrementAndGet() > receiveLifetime - 1) {
                    // another thread authenticated the lifetime's last packet between this one's check and here
                    unkeyedPackets.increment();
                    return;
                }
                // RTP without a tag unprotects whatever its sender, so it neither resets the failures nor reaches the
                // observer, which would otherwise let any sender move a latching path and defer the media timeout
                var authenticated = rtcp || rtpAuthenticated;
                // a plain read first: the counter is almost always zero, and a store on every packet would bounce
                // its cache line between the receiving threads
                if (authenticated && failuresSinceAuthenticated.get() != 0) {
                    failuresSinceAuthenticated.set(0);
                }
                if (rtcp) {
                    rtcpPacketsReceived.increment();
                    rtcpBytesReceived.add(length);
                } else {
                    rtpPacketsReceived.increment();
                    rtpBytesReceived.add(length);
                }
                var receiver = rtcp ? rtcpReceiver : rtpReceiver;
                try {
                    if (authenticated) {
                        authenticatedObserver.accept(arrivalNanos);
                    }
                    receiver.receive(view, arrivalNanos);
                } catch (RuntimeException exception) {
                    if (LOGGER.isLoggable(Level.WARNING)) {
                        LOGGER.log(Level.WARNING, "an RTP receiver failed", exception);
                    }
                }
            }
            case REPLAY_FAIL, REPLAY_OLD -> replayedPackets.increment();
            // a new SSRC the key can admit no more without forgetting an evicted one's replay state
            case KEY_EXPIRED -> unkeyedPackets.increment();
            case INVALID_PACKET -> malformedPackets.increment();
            case AUTH_FAIL, FAIL -> {
                authenticationFailures.increment();
                failuresSinceAuthenticated.incrementAndGet();
            }
        }
    }

    /// Runs [SrtpPacketHook#beforeUnprotect(ByteBuffer, int, int, boolean)] on a received datagram.
    ///
    /// @return the length of the SRTP or SRTCP packet at the datagram's start, or `0` or less when the datagram is
    ///         dropped: counted as malformed when the hook refused it, failed, or returned a length past the datagram,
    ///         and not counted when it consumed it
    private int runReceiveHook(ByteBuffer packet, int length, boolean rtcp) {
        var position = packet.position();
        var limit = packet.limit();
        int srtpLength;
        try {
            srtpLength = hook.beforeUnprotect(packet, position, length, rtcp);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the packet hook failed on a received datagram", exception);
            }
            srtpLength = -1;
        } finally {
            // a hook leaves the bounds alone; restored so one that does not cannot move the packet under the transport
            packet.limit(limit).position(position);
        }
        if (srtpLength < 0 || srtpLength > length) {
            malformedPackets.increment();
            return -1;
        }
        return srtpLength;
    }

    /// Hands a received datagram that is not RTP or RTCP to the [other receiver][#setOtherReceiver(PacketReceiver)],
    /// or counts it as malformed while none is set.
    private void deliverOther(ByteBuffer packet, long arrivalNanos) {
        var other = otherReceiver;
        if (other == null) {
            malformedPackets.increment();
            return;
        }
        try {
            other.receive(packet, arrivalNanos);
        } catch (RuntimeException exception) {
            if (LOGGER.isLoggable(Level.WARNING)) {
                LOGGER.log(Level.WARNING, "the receiver of non-RTP datagrams failed", exception);
            }
        }
    }

    /// {@return whether the second byte of a packet makes it RTCP: an RTCP packet type from 192 to 223}
    ///
    /// @param secondByte the second byte
    static boolean isRtcp(int secondByte) {
        return secondByte >= 192 && secondByte <= 223;
    }
}
