package com.github.auties00.parley.transport;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.dtls.DtlsSrtpKeys;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.rtp.session.RtpDemuxer;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpContextFactory;
import com.github.auties00.srtp.SrtpCryptoSuite;
import com.github.auties00.srtp.SrtpErrorStatus;
import com.github.auties00.srtp.SrtpException;
import com.github.auties00.srtp.SrtpPacket;
import com.github.auties00.srtp.SrtpPolicy;
import com.github.auties00.srtp.SrtpTransformer;

import java.io.IOException;
import java.lang.System.Logger.Level;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReferenceArray;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongConsumer;

/// The [RtpTransport] of this library: SRTP and SRTCP protection with per-SSRC contexts, keyed either by a DTLS-SRTP
/// handshake or by SDES keys exchanged in the session descriptions.
///
/// - [#dtlsSrtp(DtlsTransport)] receives the RTP and RTCP that share the DTLS transport's path, and keys itself with
///   the [exported keys][DtlsTransport#srtpKeys()] once the handshake completes; until then sends fail and received
///   packets are dropped as unkeyed. This is the keying of `UDP/TLS/RTP/SAVPF`.
/// - [#sdes(DatagramTransport,SdesCrypto,SdesCrypto)] is keyed at once with the master keys of the two `a=crypto`
///   lines, the keying of `RTP/SAVP` and `RTP/SAVPF` without DTLS.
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
/// A received packet longer than [#MAX_RECEIVED_PACKET_LENGTH] bytes is dropped before it is unprotected and
/// counted as malformed: no sender puts media larger than a path's MTU in one datagram, while the ICE and TURN
/// framing deliver up to 65535 bytes, and the jitter buffers above keep a copy of every packet they hold.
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

    /// The longest received RTP or RTCP packet, protected, that is unprotected: 2048 bytes, libwebrtc's
    /// `kMaxRtpPacketLen`, past every path MTU media is sent over.
    public static final int MAX_RECEIVED_PACKET_LENGTH = 2048;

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
    /// peer sent it; written under [#keyLock] before [#inbound] is published, and read after it.
    private boolean rtpAuthenticated;

    /// The protection of outgoing packets, `null` before keying.
    private volatile SrtpTransformer outbound;

    /// The protection of incoming packets, `null` before keying.
    private volatile SrtpTransformer inbound;

    /// The suite, `null` before keying.
    private volatile SrtpCryptoSuite suite;

    /// The protection overhead of the keyed suite.
    private volatile int overhead = Math.max(MAX_RTP_OVERHEAD, MAX_RTCP_OVERHEAD);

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
        var rtpPolicy = local.suite().policy();
        var rtcpPolicy = rtcpPolicy(local.suite());
        if (local.unencryptedSrtp()) {
            rtpPolicy = withoutEncryption(rtpPolicy);
        }
        if (local.unauthenticatedSrtp()) {
            rtpPolicy = new SrtpPolicy(rtpPolicy.encryption(), rtpPolicy.encryptionKeyLength(),
                    SrtpPolicy.Authentication.NULL, 0, 0, rtpPolicy.saltLength());
        }
        if (local.unencryptedSrtcp()) {
            rtcpPolicy = withoutEncryption(rtcpPolicy);
        }
        var transport = new SrtpTransport(lower, null, options, maxInboundSources);
        transport.sendLifetime = local.lifetime().orElse(Long.MAX_VALUE);
        transport.receiveLifetime = remote.lifetime().orElse(Long.MAX_VALUE);
        var inboundWindow = Math.max(options.replayWindow(),
                Math.min(remote.windowSizeHint().orElse(0), SrtpOptions.MAX_REPLAY_WINDOW));
        transport.key(local.suite(), rtpPolicy, rtcpPolicy, local.masterKey(), local.masterSalt(),
                local.keyDerivationRate().orElse(0), remote.masterKey(), remote.masterSalt(),
                remote.keyDerivationRate().orElse(0), inboundWindow);
        lower.setReceiver(transport::onPacket);
        return transport;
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

    /// Sets the observer of authenticated packets, which [#setRtpReceiver(PacketReceiver)] and
    /// [#setRtcpReceiver(PacketReceiver)] do not replace.
    ///
    /// @param observer told each authenticated packet's arrival time, on the delivering thread, before the receiver;
    ///                 every SRTCP packet that unprotects is authenticated, an SRTP packet only when the RTP policy
    ///                 carries a tag, so never under `UNAUTHENTICATED_SRTP`
    void setAuthenticatedObserver(LongConsumer observer) {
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
            var transformer = outbound;
            if (transformer != null) {
                transformer.removeSource(ssrc);
            }
        } finally {
            protectLock.unlock();
        }
    }

    /// {@return the SSRCs whose send state the transport keeps: the SRTP contexts of its outbound protection}; for
    /// tests.
    int sendSourceCount() {
        protectLock.lock();
        try {
            var transformer = outbound;
            return transformer == null ? 0 : transformer.sourceCount();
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
        return !closed && (outbound != null || tryKeyFromDtls() != null) && !isSendLifetimeExhausted();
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
                if (outbound != null) {
                    outbound.close();
                }
                if (inbound != null) {
                    inbound.close();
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
    private void key(DtlsSrtpKeys keys) {
        var localKey = keys.localKey();
        var localSalt = keys.localSalt();
        var remoteKey = keys.remoteKey();
        var remoteSalt = keys.remoteSalt();
        try {
            var suite = keys.profile().suite();
            key(suite, suite.policy(), rtcpPolicy(suite), localKey, localSalt, 0, remoteKey, remoteSalt, 0,
                    options.replayWindow());
        } finally {
            java.util.Arrays.fill(localKey, (byte) 0);
            java.util.Arrays.fill(localSalt, (byte) 0);
            java.util.Arrays.fill(remoteKey, (byte) 0);
            java.util.Arrays.fill(remoteSalt, (byte) 0);
            keys.wipe();
        }
    }

    /// Keys both directions; a second call has no effect.
    ///
    /// @param suite             the suite the keys belong to
    /// @param rtp               the SRTP policy of both directions, before the transport's replay and cryptex
    ///                          settings
    /// @param rtcp              the SRTCP policy of both directions, before the transport's replay settings
    /// @param localRate         the key derivation rate of the local key in packets, `0` to derive once
    /// @param remoteRate        the key derivation rate of the remote key in packets, `0` to derive once
    /// @param inboundWindow     the replay window of received RTP, in packets, at least the options' window
    private void key(SrtpCryptoSuite suite, SrtpPolicy rtp, SrtpPolicy rtcp, byte[] localKey, byte[] localSalt,
                     long localRate, byte[] remoteKey, byte[] remoteSalt, long remoteRate, int inboundWindow) {
        synchronized (keyLock) {
            if (outbound != null || closed) {
                return;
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
            SrtpContextFactory outboundFactory;
            SrtpContextFactory inboundFactory;
            try {
                outboundFactory = new SrtpContextFactory(localKey, localSalt, rtpPolicy, rtcpPolicy, localRate);
                inboundFactory = new SrtpContextFactory(remoteKey, remoteSalt,
                        rtpPolicy.withReplayWindowSize(inboundWindow).withCryptex(receivesCryptex), rtcpPolicy,
                        remoteRate);
            } catch (RuntimeException exception) {
                throw new IllegalArgumentException("invalid SRTP keys for " + suite, exception);
            }
            if (localKey.length != suite.masterKeyLength() || localSalt.length != suite.masterSaltLength()
                    || remoteKey.length != suite.masterKeyLength() || remoteSalt.length != suite.masterSaltLength()) {
                outboundFactory.close();
                inboundFactory.close();
                throw new IllegalArgumentException(suite + " needs a " + suite.masterKeyLength() + "-byte key and a "
                        + suite.masterSaltLength() + "-byte salt");
            }
            this.overhead = Math.max(outboundFactory.rtpProtectionOverhead(), outboundFactory.rtcpProtectionOverhead());
            this.suite = suite;
            // an AEAD policy names no authenticator: its cipher produces the tag
            this.rtpAuthenticated = rtpPolicy.isAead() || (rtpPolicy.authentication() != SrtpPolicy.Authentication.NULL
                    && rtpPolicy.authenticationTagLength() > 0);
            this.inbound = new SrtpTransformer(inboundFactory, maxInboundSources);
            this.indexGuard = rtpPolicy.encryption() == SrtpPolicy.Encryption.NULL || untagged ? null
                    : new SrtpSendIndexGuard(rtpPolicy.authenticationTagLength());
            this.outbound = new SrtpTransformer(outboundFactory);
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
        var transformer = inbound;
        return transformer == null ? 0 : transformer.sourceCount();
    }

    /// {@return the outbound protection, keying from DTLS first if needed}
    ///
    /// @throws ClosedChannelException if the transport is closed or not keyed yet
    private SrtpTransformer requireOutbound() throws ClosedChannelException {
        if (closed) {
            throw new ClosedChannelException();
        }
        var transformer = outbound;
        if (transformer == null) {
            transformer = tryKeyFromDtls();
        }
        if (transformer == null) {
            throw new ClosedChannelException();
        }
        return transformer;
    }

    /// {@return the outbound protection after keying from the DTLS transport's exported keys, or `null` before they
    /// exist}
    private SrtpTransformer tryKeyFromDtls() {
        if (dtls == null) {
            return outbound;
        }
        var keys = dtls.srtpKeys();
        keys.ifPresent(this::key);
        return outbound;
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
                var transformer = requireOutbound();
                if ((rtcp ? rtcpPacketsProtected : rtpPacketsProtected) >= sendLifetime - 1) {
                    throw new IOException("the SDES key lifetime of " + sendLifetime + " packets is exhausted");
                }
                if (retiredSources.length != 0) {
                    var ssrc = SrtpSendIndexGuard.networkInt(packet, packet.position() + (rtcp ? 4 : 8));
                    if (Arrays.binarySearch(retiredSources, ssrc) >= 0) {
                        throw new IOException("SSRC " + ssrc + " was retired and sends nothing more");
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
                    status = rtcp ? transformer.protectRtcp(srtp)
                            : source != null ? transformer.protectRtp(source, srtp) : transformer.protectRtp(srtp);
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
                    sendPath.send(datagram);
                }
            } finally {
                protectLock.unlock();
            }
            if (!rtcp) {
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
        var rtcp = length >= 2 && isRtcp(packet.get(packet.position() + 1) & 0xFF);
        // version 2 only (RFC 3550 section A.1): a STUN or other non-RTP datagram on a path no ICE agent or DTLS layer
        // demultiplexes would otherwise unprotect as media under an unauthenticated suite, or count as a forgery
        if (length < (rtcp ? MIN_RTCP_LENGTH : MIN_RTP_LENGTH) || length > MAX_RECEIVED_PACKET_LENGTH
                || (packet.get(packet.position()) & 0xC0) != 0x80) {
            malformedPackets.increment();
            return;
        }
        if (inbound == null) {
            tryKeyFromDtls();
        }
        // in place in the reader's buffer, heap or direct, unless the reader handed out a read-only view; the view
        // starts at index 0, so the receiver gets it as it is
        var view = packet.isReadOnly() ? ByteBuffer.allocate(length).put(0, packet, packet.position(), length)
                : packet.slice();
        var lock = unprotectLocks[view.get(rtcp ? 7 : 11) & (UNPROTECT_STRIPES - 1)];
        var bounded = receiveLifetime != Long.MAX_VALUE;
        var authenticatedPackets = rtcp ? rtcpPacketsAuthenticated : rtpPacketsAuthenticated;
        var srtp = new SrtpPacket(view);
        SrtpErrorStatus status;
        lock.lock();
        try {
            var transformer = inbound;
            if (closed) {
                unkeyedPackets.increment();
                return;
            }
            if (transformer == null || (bounded && authenticatedPackets.get() >= receiveLifetime - 1)) {
                unkeyedPackets.increment();
                return;
            }
            status = rtcp ? transformer.unprotectRtcp(srtp) : transformer.unprotectRtp(srtp);
        } finally {
            lock.unlock();
        }
        switch (status) {
            case OK -> {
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

    /// {@return whether the second byte of a packet makes it RTCP: an RTCP packet type from 192 to 223}
    ///
    /// @param secondByte the second byte
    static boolean isRtcp(int secondByte) {
        return secondByte >= 192 && secondByte <= 223;
    }
}
