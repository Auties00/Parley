package com.github.auties00.parley.dtls;

import com.github.auties00.parley.net.OwnedPacketReceiver;
import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.jfr.Diagnostics;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketClassifier;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.threads.ContextThreads;
import com.github.auties00.parley.timeout.ScheduledTimer;
import com.github.auties00.parley.timeout.TaskScope;
import com.github.auties00.parley.timeout.Timeouts;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.System.Logger.Level;
import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.LongAdder;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;

/// The implementation of [DtlsTransport]: the receive path, the flight and retransmission machinery shared by both
/// versions, the DTLS 1.3 acknowledgements and key updates, application data, alerts and statistics.
///
/// Until the handshake completes, received DTLS datagrams are copied, queued and processed by the handshake thread;
/// afterwards the lower transport's reader thread processes them directly, decoding from the buffer it delivered. All
/// protocol state is guarded by one lock, except that application data is sealed under the record layer's write lock
/// alone, so sending does not wait while a received datagram is decrypted. Listeners and receivers are always called
/// after the lock is released, one thread at a time and in the order the state changes and records happened under
/// it.
///
/// @implNote This implementation exists because the JDK's DTLS engine cannot negotiate `use_srtp` (SunJSSE registers
///           the extension id with no producer or consumer) and does not implement DTLS 1.3.
/// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
final class DtlsConnection implements DtlsTransport {
    /// The source of randoms of the whole package.
    static final SecureRandom RANDOM = new SecureRandom();

    private static final System.Logger LOGGER = ContextLogger.of(DtlsConnection.class);

    /// The diagnostic context of the transport, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("dtls");

    /// The largest retransmission timeout, the 60 seconds RFC 6347 and RFC 9147 cap the doubling at.
    private static final long MAX_RETRANSMIT_NANOS = TimeUnit.SECONDS.toNanos(60);

    /// The retransmissions after which a post-handshake flight is abandoned.
    private static final int MAX_POST_HANDSHAKE_RETRANSMISSIONS = 10;

    /// The largest datagram a handshake flight uses, the size WebRTC stacks assume crosses any path unfragmented.
    private static final int HANDSHAKE_MTU = 1200;

    /// The datagram size flights fall back to after repeated retransmissions, which RFC 9147 section 4.4 suggests
    /// when the path MTU is unknown: the IPv4 minimum of 576 bytes less IP and UDP headers.
    private static final int REDUCED_MTU = 548;

    /// The retransmissions after which flights use [#REDUCED_MTU].
    private static final int RETRANSMISSIONS_BEFORE_REDUCING_MTU = 2;

    /// The largest per-record expansion of any protection this library negotiates, for the application data budget.
    private static final int MAX_RECORD_EXPANSION = RecordLayer.PLAINTEXT_HEADER_LENGTH
            + Dtls12RecordCipher.EXPLICIT_NONCE_LENGTH + Aead.TAG_LENGTH;

    /// The number of received datagrams queued before the handshake processes them.
    private static final int INBOUND_CAPACITY = 256;

    /// The datagram that wakes the handshake thread when the transport closes.
    private static final byte[] WAKE_UP = new byte[0];

    /// A receiver that drops everything.
    private static final PacketReceiver DISCARD = (packet, arrivalNanos) -> {
    };

    /// The lower transport.
    private final DatagramTransport lower;

    /// The settings.
    private final DtlsConfig config;

    /// The classifier of the lower transport's datagrams, [DtlsConfig#classifier()], read once per datagram.
    private final PacketClassifier classifier;

    /// The lock that guards the protocol state.
    private final ReentrantLock lock = new ReentrantLock();

    /// Signalled when the timer thread must re-evaluate its deadline.
    private final Condition timerSignal = lock.newCondition();

    /// The datagrams received before the handshake completed.
    private final LinkedBlockingQueue<byte[]> inbound = new LinkedBlockingQueue<>(INBOUND_CAPACITY);

    /// The record encoding and keys.
    private final RecordLayer records = new RecordLayer();

    /// The handler of each record [#processDatagram(byte\[\], int, int)] decodes, built once rather than per
    /// datagram: a capturing lambda escapes into the record layer, so escape analysis cannot remove it.
    private final RecordLayer.RecordHandler recordHandler = this::onRecord;

    /// Whether a record of the datagram being processed repeated a handshake message of the peer's last flight;
    /// guarded by [#lock].
    private boolean peerRepeated;

    /// The reassembly of the peer's handshake messages.
    private final HandshakeReassembler reassembler = new HandshakeReassembler();

    /// The application data view.
    private final ApplicationData applicationData = new ApplicationData();

    /// The RTP and RTCP view.
    private final MediaPath mediaPath = new MediaPath();

    /// The state changes to report once the lock is released.
    private final List<DtlsState> pendingStates = new ArrayList<>();

    /// The application data payloads to deliver once the lock is released.
    private final List<ByteBuffer> pendingData = new ArrayList<>();

    /// The application data payloads released by the lock and not delivered yet, in record order.
    private final ConcurrentLinkedQueue<ByteBuffer> deliveries = new ConcurrentLinkedQueue<>();

    /// Whether a thread is delivering [#deliveries], so only one does at a time and payloads keep their order.
    private final AtomicBoolean delivering = new AtomicBoolean();

    /// The state changes released by the lock and not reported yet, in the order they happened.
    private final ConcurrentLinkedQueue<DtlsState> stateDeliveries = new ConcurrentLinkedQueue<>();

    /// Whether a thread is reporting [#stateDeliveries], so only one does at a time and the listener sees the states
    /// in order.
    private final AtomicBoolean reportingStates = new AtomicBoolean();

    /// The DTLS 1.3 record numbers of handshake records to acknowledge, as `epoch << 48 | sequence`.
    private final TreeSet<Long> pendingAcks = new TreeSet<>();

    /// The receiver of RTP and RTCP.
    private volatile PacketReceiver nonDtlsReceiver = DISCARD;

    /// The receiver of application data.
    private volatile PacketReceiver applicationReceiver = DISCARD;

    /// Held from each read of [#nonDtlsReceiver] to the end of the call to the receiver read, so closing the media
    /// path can wait for a call that read the receiver it detaches.
    private final Object mediaReceiveLock = new Object();

    /// Held from each read of [#applicationReceiver] to the end of the call to the receiver read, so closing the
    /// application data view can wait for a call that read the receiver it detaches.
    private final Object applicationReceiveLock = new Object();

    /// The listener of state changes.
    private volatile Consumer<? super DtlsState> stateListener = _ -> {
    };

    /// The current state.
    private volatile DtlsState state = DtlsState.NEW;
    /// The error that moved the association to `FAILED`, or `null`; written under the lock.
    private volatile DtlsException failure;

    /// The handshake role.
    private volatile DtlsRole role;

    /// The negotiated version.
    private volatile DtlsVersion version;

    /// The negotiated cipher suite.
    private volatile DtlsCipherSuite suite;

    /// The negotiated SRTP profile.
    private volatile SrtpProfile srtpProfile;

    /// The peer's certificate.
    private volatile X509Certificate remoteCertificate;

    /// The certificate chain the peer presented, leaf first; empty before the handshake completed.
    private volatile List<X509Certificate> remoteCertificates = List.of();

    /// The certificate this endpoint presented in the completed handshake, or `null` when it presented none.
    private volatile X509Certificate localCertificate;

    /// The exported SRTP keys, `null` before the handshake completed, when no profile was agreed, and once the
    /// association closed or failed, when they are wiped; only ever copied out, under [#keysLock].
    private DtlsSrtpKeys srtpKeys;

    /// The copy of the exported SRTP keys [#handshake(DtlsRole,List,Duration)] returns, taken when the handshake
    /// completes so a close or failure right after it leaves the caller's keys intact; `null` once handed over;
    /// guarded by [#keysLock].
    private DtlsSrtpKeys handshakeKeys;

    /// Guards [#srtpKeys] and [#handshakeKeys], so a copy never reads keys being wiped.
    private final Object keysLock = new Object();

    /// The exporter of the configured labels, `null` before the handshake completed and when no label is configured;
    /// written once and read under [#lock], wiped when the association closes or fails.
    private KeyingMaterialExporter exporter;

    /// Why the association offers no exporter although labels are configured, or `null`; written once with
    /// [#exporter] and read under [#lock].
    private String exporterRefusal;

    /// The handshake, `null` before it started; guarded by [#lock].
    private Handshake handshake;

    /// Whether the handshake completed; written under [#lock], read without it by application data senders.
    private volatile boolean established;

    /// The verifier of a handshake whose decision comes after it, or `null`; written under [#lock].
    private DtlsDeferredVerifier deferredVerifier;

    /// Whether the handshake completed and the association waits for a deferred verifier's decision: nothing is
    /// sent or delivered meanwhile; written under [#lock], read without it by application data senders.
    private volatile boolean held;

    /// Signalled when a held association is confirmed, rejected, closed or failed.
    private final Condition verdictSignal = lock.newCondition();

    /// The SRTP keys of a held association, published on confirmation, or `null`; guarded by [#keysLock].
    private DtlsSrtpKeys heldKeys;

    /// The peer's chain of a held association, leaf first, published on confirmation; guarded by [#lock].
    private List<X509Certificate> heldChain = List.of();

    /// The application data a held association received, delivered on confirmation; guarded by [#lock].
    private final List<ByteBuffer> heldData = new ArrayList<>();

    /// Whether the transport closed or failed; written under [#lock], read without it by application data senders.
    private volatile boolean closed;

    /// Whether this transport gave the lower transport's receiver back; guarded by [#lock]. Kept apart from
    /// [#closed], which the peer's alerts also set, so a later [#close()] still detaches, and only once: a
    /// [restarted][#restart()] transport's receiver installed afterwards is never replaced.
    private boolean detached;

    /// The epoch of outgoing alerts, acknowledgements and application data; written under [#lock] once the epoch is
    /// installed, read without it by application data senders.
    private volatile long writeEpoch;

    /// The current DTLS 1.3 read epoch of application data; guarded by [#lock].
    private long readEpoch = 3;

    /// The DTLS 1.3 read epoch whose authentication failures already made this side ask the peer to update its keys,
    /// or `-1`; guarded by [#lock].
    private long integrityUpdateRequested = -1;

    /// The authentication failures, in every epoch, the integrity limit was last checked against, so a datagram whose
    /// records all authenticated costs no check; guarded by [#lock].
    private long checkedFailures;

    /// The flight that may need retransmission, or `null`; guarded by [#lock].
    private Flight flight;

    /// Whether a caller's [#updateKeys(boolean)] waits for the outstanding flight to be acknowledged before its
    /// `KeyUpdate` is sent; guarded by [#lock].
    private boolean queuedUpdate;

    /// Whether the queued caller's update asks the peer to update its keys too; guarded by [#lock].
    private boolean queuedUpdateRequest;

    /// Whether the peer asked for this side's `KeyUpdate` while a flight was outstanding, so the answer is sent once
    /// that flight is acknowledged (RFC 8446 section 4.6.3); guarded by [#lock].
    private boolean queuedAnswer;

    /// This side's `KeyUpdate` the timer stopped retransmitting before it was acknowledged, or `null`; guarded by
    /// [#lock].
    ///
    /// Whether the peer received it is unknown: a peer that did moved its read epoch past the current write epoch
    /// and refuses another `KeyUpdate` in it, so the next update this side sends is this one again, and a late
    /// acknowledgement of it still installs its write epoch.
    private Flight parkedUpdate;

    /// The post-handshake timer thread, or `null`; guarded by [#lock].
    private Thread timerThread;

    /// The transport's tasks on the configured scheduler, `null` without one.
    private final TaskScope timerScope;

    /// The post-handshake timer on [#timerScope], `null` without a scheduler.
    private final ScheduledTimer scheduledTimer;

    /// Whether [#scheduledTimer] runs the post-handshake timer, the scheduled counterpart of a non-null
    /// [#timerThread]; guarded by [#lock].
    private boolean timerActive;

    /// Whether an acknowledgement of a partially received DTLS 1.3 handshake flight is scheduled; guarded by [#lock].
    private boolean ackScheduled;

    /// The clock time the scheduled acknowledgement is sent; guarded by [#lock].
    private long ackDeadline;

    /// The clock time a flight was last sent again because the peer repeated itself; guarded by [#lock].
    private long lastDuplicateRetransmit = Long.MIN_VALUE / 2;

    /// The bytes of DTLS datagrams sent.
    private final LongAdder bytesSent = new LongAdder();

    /// The bytes of DTLS datagrams received; guarded by [#lock].
    private long bytesReceived;

    /// The DTLS datagrams sent.
    private final LongAdder packetsSent = new LongAdder();

    /// The DTLS datagrams received; guarded by [#lock].
    private long packetsReceived;

    /// The flights sent again; guarded by [#lock].
    private long retransmissions;

    /// The last epoch 0 handshake message the handshake refused, reported if the handshake times out, or `null`;
    /// guarded by [#lock].
    private DtlsException refusedMessage;

    /// The last epoch 0 alert the peer appears to have sent during the handshake, or `null`; guarded by [#lock].
    ///
    /// An epoch 0 alert carries no authentication, so anyone who can reach this side's address could forge one. It
    /// ends the handshake only when the peer then stays silent through a retransmission of this side's flight, which a
    /// live peer answers; any handshake record from the peer forgets it, and a timeout reports it.
    private DtlsException unverifiedAlert;

    /// The retransmission timer expiries since [#unverifiedAlert] arrived; guarded by [#lock].
    private int unverifiedAlertExpiries;

    /// Whether the peer sent a protected record during the handshake, after which it protects its alerts too;
    /// guarded by [#lock].
    private boolean peerProtected;

    /// The record sequence number of the epoch 0 record being processed when it carries a `ClientHello` fragment: the
    /// record that completes a hello the handshake answers, whose number the answer repeats; guarded by [#lock].
    private long peerHelloSequence;

    /// Creates a transport and takes over the lower transport's receiver.
    ///
    /// @param lower  the lower transport
    /// @param config the settings
    DtlsConnection(DatagramTransport lower, DtlsConfig config) {
        this.lower = Objects.requireNonNull(lower, "lower cannot be null");
        this.config = Objects.requireNonNull(config, "config cannot be null");
        this.classifier = config.classifier();
        var scheduler = config.scheduler().orElse(null);
        if (scheduler != null) {
            this.timerScope = logContext.call(() -> new TaskScope(scheduler));
            this.scheduledTimer = new ScheduledTimer(timerScope, config.clock(), this::runScheduledTimer);
        } else {
            this.timerScope = null;
            this.scheduledTimer = null;
        }
        lower.setReceiver(this::onLowerPacket);
    }

    @Override
    public DtlsSrtpKeys handshake(DtlsRole role, List<DtlsFingerprint> remoteFingerprints, Duration timeout)
            throws DtlsException, InterruptedException {
        return handshake(role, DtlsCertificateVerifier.fingerprints(remoteFingerprints), timeout);
    }

    @Override
    public DtlsSrtpKeys handshake(DtlsRole role, DtlsCertificateVerifier verifier, Duration timeout)
            throws DtlsException, InterruptedException {
        try {
            runHandshake(role, verifier, timeout, true);
        } catch (Throwable failure) {
            wipeHandshakeKeys();
            throw failure;
        }
        return takeHandshakeKeys();
    }

    /// Wipes the keys meant for the handshake caller when nobody will receive them.
    private void wipeHandshakeKeys() {
        var unclaimed = takeHandshakeKeys();
        if (unclaimed != null) {
            unclaimed.wipe();
        }
    }

    /// {@return the keys the handshake caller receives, `null` once taken or when none were exported}
    private DtlsSrtpKeys takeHandshakeKeys() {
        synchronized (keysLock) {
            var keys = handshakeKeys;
            handshakeKeys = null;
            return keys;
        }
    }

    @Override
    public void handshakeWithoutSrtp(DtlsRole role, List<DtlsFingerprint> remoteFingerprints, Duration timeout)
            throws DtlsException, InterruptedException {
        handshakeWithoutSrtp(role, DtlsCertificateVerifier.fingerprints(remoteFingerprints), timeout);
    }

    @Override
    public void handshakeWithoutSrtp(DtlsRole role, DtlsCertificateVerifier verifier, Duration timeout)
            throws DtlsException, InterruptedException {
        try {
            runHandshake(role, verifier, timeout, false);
        } finally {
            // a profile agreed anyway leaves keys only the SRTP layer reads, through srtpKeys()
            wipeHandshakeKeys();
        }
    }

    @Override
    public DtlsState state() {
        return state;
    }

    @Override
    public Optional<DtlsException> failure() {
        return Optional.ofNullable(failure);
    }

    @Override
    public Optional<DtlsRole> role() {
        return Optional.ofNullable(role);
    }

    @Override
    public Optional<DtlsVersion> negotiatedVersion() {
        return Optional.ofNullable(version);
    }

    @Override
    public Optional<SrtpProfile> srtpProfile() {
        return Optional.ofNullable(srtpProfile);
    }

    @Override
    public Optional<DtlsSrtpKeys> srtpKeys() {
        return copyOfSrtpKeys();
    }

    /// {@return a copy of the exported SRTP keys, absent when [#srtpKeys] holds none}
    private Optional<DtlsSrtpKeys> copyOfSrtpKeys() {
        synchronized (keysLock) {
            return srtpKeys == null ? Optional.empty() : Optional.of(srtpKeys.copy());
        }
    }

    @Override
    public Optional<X509Certificate> remoteCertificate() {
        return Optional.ofNullable(remoteCertificate);
    }

    @Override
    public List<X509Certificate> remoteCertificates() {
        return remoteCertificates;
    }

    @Override
    public Optional<X509Certificate> localCertificate() {
        return Optional.ofNullable(localCertificate);
    }

    @Override
    public DatagramTransport applicationData() {
        return applicationData;
    }

    @Override
    public DatagramTransport mediaPath() {
        return mediaPath;
    }

    @Override
    public void setNonDtlsReceiver(PacketReceiver receiver) {
        this.nonDtlsReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
    }

    @Override
    public void setStateListener(Consumer<? super DtlsState> listener) {
        this.stateListener = Objects.requireNonNull(listener, "listener cannot be null");
    }

    @Override
    public byte[] exportKeyingMaterial(String label, byte[] context, int length) {
        Objects.requireNonNull(label, "label cannot be null");
        if (!config.exporterLabels().contains(label)) {
            throw new IllegalArgumentException("exporter label not configured: " + label);
        }
        KeyingMaterialExporter keying;
        lock.lock();
        try {
            if (!established || held || closed) {
                throw new IllegalStateException(closed ? "the association closed and its exporter secrets were wiped"
                        : held ? "the peer awaits confirmation" : "the handshake has not completed");
            }
            if (exporterRefusal != null) {
                throw new IllegalStateException(exporterRefusal);
            }
            keying = exporter;
        } finally {
            unlock();
        }
        // computed outside the lock, so the reader thread never waits for it; a close meanwhile wipes the secrets
        // under the exporter's own lock, and the export then throws
        return keying.export(label, context, length);
    }

    @Override
    public void updateKeys(boolean requestPeerUpdate) throws IOException {
        lock.lock();
        try {
            if (!established || closed || version != DtlsVersion.DTLS_1_3) {
                throw new IllegalStateException("key updates need a connected DTLS 1.3 transport");
            }
            if (queuedUpdate || (flight != null && flight.callerUpdate)) {
                throw new IllegalStateException("an earlier update is not acknowledged yet");
            }
            if (handshake.messageSeqExhausted()
                    || (queuedAnswer && requestPeerUpdate && handshake.sendSeq == Handshake.MAX_MESSAGE_SEQ)) {
                throw new IllegalStateException("the handshake message sequence is exhausted");
            }
            if ((flight != null && flight.retransmitOnTimer) || parkedUpdate != null) {
                // DTLS 1.3 keeps one flight in flight (RFC 9147 section 8): the client's Finished until the server
                // acknowledges it, or a KeyUpdate this side or the peer started
                queuedUpdate = true;
                queuedUpdateRequest = requestPeerUpdate;
                reviveParkedUpdate();
                return;
            }
            sendKeyUpdate(requestPeerUpdate, true);
        } finally {
            unlock();
        }
    }

    @Override
    public DtlsTransport restart() {
        close();
        return new DtlsConnection(lower, config);
    }

    @Override
    public DtlsTransportStatistics statistics() {
        lock.lock();
        try {
            return new DtlsTransportStatistics(state, Optional.ofNullable(role), Optional.ofNullable(version),
                    Optional.ofNullable(suite).map(Enum::name), Optional.ofNullable(srtpProfile), bytesSent.sum(),
                    bytesReceived, packetsSent.sum(), packetsReceived, retransmissions, records.dropped(),
                    records.authenticationFailures());
        } finally {
            unlock();
        }
    }

    @Override
    public void close() {
        lock.lock();
        try {
            if (closed) {
                detach();
                return;
            }
            closed = true;
            if (established) {
                sendAlertQuietly(DtlsAlert.CLOSE_NOTIFY);
            }
            transition(DtlsState.CLOSED);
            flight = null;
            parkedUpdate = null;
            queuedUpdate = false;
            queuedAnswer = false;
            signalTimer();
            inbound.clear();
            inbound.offer(WAKE_UP);
            detach();
            applicationReceiver = DISCARD;
            pendingData.clear();
            deliveries.clear();
        } finally {
            unlock();
            if (timerScope != null) {
                timerScope.close();
            }
        }
    }

    /// Gives the lower transport's receiver back, once; the caller holds the lock.
    private void detach() {
        if (!detached) {
            detached = true;
            lower.setReceiver(DISCARD);
        }
    }

    /// {@return whether no flight awaits acknowledgement and no `KeyUpdate` waits to be sent}
    boolean isIdle() {
        lock.lock();
        try {
            return (flight == null || !flight.retransmitOnTimer) && !queuedUpdate && !queuedAnswer;
        } finally {
            unlock();
        }
    }

    /// {@return the settings}
    DtlsConfig config() {
        return config;
    }

    /// {@return the record layer, used by the handshake under the lock}
    RecordLayer records() {
        return records;
    }

    /// Sets the epoch of outgoing alerts, acknowledgements and application data; the caller holds the lock.
    ///
    /// @param epoch the epoch, which must be installed
    void setWriteEpoch(long epoch) {
        writeEpoch = epoch;
    }

    /// {@return the record sequence number of the `ClientHello` being answered}
    ///
    /// The caller holds the lock.
    long peerHelloSequence() {
        return peerHelloSequence;
    }

    /// Continues the epoch 0 record sequence numbers from the `ClientHello` a server accepted, before its first
    /// flight; the caller holds the lock.
    void continueFromAcceptedHello() {
        records.continuePlaintextAt(peerHelloSequence);
    }

    /// Records the version and suite the hellos settled; the caller holds the lock.
    ///
    /// @param version the version
    /// @param suite   the suite
    void onVersionNegotiated(DtlsVersion version, DtlsCipherSuite suite) {
        this.version = version;
        this.suite = suite;
        records.setVersion(version);
    }

    /// Sends a new flight, replacing the previous one, which the new flight implicitly acknowledges; the caller holds
    /// the lock.
    ///
    /// @param items             the flight
    /// @param retransmitOnTimer whether the flight is sent again when the retransmission timer expires; a flight that
    ///                          is not (a `HelloVerifyRequest`, a stateless `HelloRetryRequest`, the DTLS 1.2
    ///                          server's last flight) is sent again only when the peer repeats its own
    /// Once the handshake completed, a flight the lower transport fails to send is treated as lost: the timer sends
    /// it again, so a transient failure (no selected ICE pair during a restart, a full socket buffer) cannot leave a
    /// `KeyUpdate` unacknowledged forever.
    ///
    /// @throws DtlsException if a record cannot be protected
    /// @throws IOException   if the lower transport fails during the handshake
    void sendFlight(List<Outgoing> items, boolean retransmitOnTimer) throws IOException {
        sendFlight(new Flight(items, retransmitOnTimer, config.initialRetransmit().toNanos(), config.clock().nanos()));
    }

    /// Sends a flight built by the caller, with its acknowledgement action already set, so a lower transport that
    /// delivers the peer's acknowledgement on the sending thread runs that action; the caller holds the lock.
    ///
    /// @param sent the flight
    /// @throws DtlsException if a record cannot be protected
    /// @throws IOException   if the lower transport fails during the handshake
    private void sendFlight(Flight sent) throws IOException {
        pendingAcks.clear();
        ackScheduled = false;
        flight = sent;
        if (!established) {
            transmit(sent);
            return;
        }
        try {
            transmit(sent);
        } catch (DtlsException exception) {
            if (flight == sent) {
                flight = null;
            }
            throw exception;
        } catch (IOException exception) {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "DTLS flight not sent, retransmitting it on the timer", exception);
            }
        }
        ensureTimer();
    }

    /// Replaces the flight that awaits retransmission without sending it, restarting its timer; the caller holds the
    /// lock.
    ///
    /// A client uses it when the server answers an earlier hello than the last one it sent.
    ///
    /// @param items the flight
    void replaceFlight(List<Outgoing> items) {
        flight = new Flight(items, true, config.initialRetransmit().toNanos(), config.clock().nanos());
    }

    /// Cancels every retransmission of the current flight, which the peer's answer implicitly acknowledged (RFC 9147
    /// section 7.2); the caller holds the lock.
    ///
    /// A DTLS 1.3 client uses it once it takes the `ServerHello`: the rest of the server's flight is recovered by
    /// `ACK`s and the server's own retransmissions, never by sending the `ClientHello` again.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    void cancelFlight() {
        flight = null;
    }

    /// Adds an item to the flight that awaits retransmission without sending it or restarting its timer, so the
    /// next retransmission carries it too; the caller holds the lock.
    ///
    /// A client uses it to keep sending an earlier hello whose answer it waits to see repeated.
    ///
    /// @param item the item, placed first
    void extendFlight(Outgoing item) {
        if (flight == null) {
            return;
        }
        var items = new ArrayList<Outgoing>(flight.items.size() + 1);
        items.add(item);
        items.addAll(flight.items);
        var extended = new Flight(items, flight.retransmitOnTimer, flight.rto, config.clock().nanos());
        extended.deadline = flight.deadline;
        extended.retransmissions = flight.retransmissions;
        flight = extended;
    }

    /// Sends the flight again because the peer repeated a message it answers, at most once every half
    /// [DtlsConfig#initialRetransmit()], so a sender that repeats the peer's messages cannot make this side send one
    /// datagram for each; the caller holds the lock.
    ///
    /// @throws IOException if the lower transport fails during the handshake
    void retransmitForRepeat() throws IOException {
        if (flight == null) {
            return;
        }
        var now = config.clock().nanos();
        if (now - lastDuplicateRetransmit >= config.initialRetransmit().toNanos() / 2) {
            lastDuplicateRetransmit = now;
            retransmit(flight);
        }
    }

    /// Runs a handshake on the calling thread, then, with a deferred verifier, waits for the application's decision.
    private void runHandshake(DtlsRole role, DtlsCertificateVerifier verifier, Duration timeout,
                              boolean requireSrtp) throws DtlsException, InterruptedException {
        Objects.requireNonNull(role, "role cannot be null");
        Objects.requireNonNull(verifier, "verifier cannot be null");
        Objects.requireNonNull(timeout, "timeout cannot be null");
        lock.lock();
        try {
            if (handshake != null || closed) {
                throw new IllegalStateException(closed ? "transport is closed" : "a handshake already ran");
            }
            if (verifier instanceof DtlsDeferredVerifier deferred) {
                deferred.claim(this);
                this.deferredVerifier = deferred;
            }
            this.role = role;
            handshake = role == DtlsRole.CLIENT
                    ? new ClientHandshake(this, verifier, requireSrtp)
                    : new ServerHandshake(this, verifier, requireSrtp);
            transition(DtlsState.CONNECTING);
        } finally {
            unlock();
        }
        var trace = Diagnostics.dtlsHandshake(logContext, role);
        try {
            handshakeLoop(timeout);
            awaitVerdict();
            trace.connected(version, suite, srtpProfile);
        } catch (DtlsException exception) {
            trace.failed(version, exception.alert().orElse(null), exception.isRemote(), exception);
            throw exception;
        } catch (InterruptedException | RuntimeException exception) {
            trace.failed(version, null, false, exception);
            throw exception;
        }
    }

    /// Drives a started handshake on the calling thread until it completes, fails, or the timeout elapses.
    private void handshakeLoop(Duration timeout) throws DtlsException, InterruptedException {
        var clock = config.clock();
        var deadline = Timeouts.deadline(clock.nanos(), timeout);
        var realDeadline = Timeouts.deadline(System.nanoTime(), timeout);
        try {
            lock.lock();
            try {
                handshake.start();
            } finally {
                unlock();
            }
            while (true) {
                long due;
                lock.lock();
                try {
                    if (established) {
                        break;
                    }
                    if (closed) {
                        throw new DtlsException("the transport was closed during the handshake");
                    }
                    var now = clock.nanos();
                    if (now - deadline >= 0 || timerScope != null && System.nanoTime() - realDeadline >= 0) {
                        var message = "the DTLS handshake did not complete within "
                                + Timeouts.nanos(timeout) / 1_000_000 + " ms";
                        if (unverifiedAlert != null) {
                            throw new DtlsException(unverifiedAlert.alert().orElse(null), true,
                                    message + "; " + unverifiedAlert.getMessage(), unverifiedAlert);
                        }
                        if (refusedMessage != null) {
                            throw new DtlsException(refusedMessage.alert().orElse(null), false,
                                    message + "; the last unauthenticated handshake message was refused: "
                                            + refusedMessage.getMessage(), refusedMessage);
                        }
                        throw new DtlsException(message);
                    }
                    var wait = deadline - now;
                    if (flight != null && flight.retransmitOnTimer) {
                        wait = Math.min(wait, flight.deadline - now);
                    }
                    if (ackScheduled) {
                        wait = Math.min(wait, ackDeadline - now);
                    }
                    due = now + wait;
                } finally {
                    unlock();
                }
                var datagram = awaitInbound(due, realDeadline);
                lock.lock();
                try {
                    if (datagram == null || datagram == WAKE_UP) {
                        if (ackScheduled && clock.nanos() - ackDeadline >= 0) {
                            ackScheduled = false;
                            sendAck();
                        }
                        if (flight != null && flight.retransmitOnTimer && clock.nanos() - flight.deadline >= 0) {
                            // the peer stayed silent through one retransmission after its alert: the alert was real
                            if (unverifiedAlert != null && unverifiedAlertExpiries++ > 0) {
                                throw unverifiedAlert;
                            }
                            retransmit(flight);
                        }
                    } else {
                        processDatagram(datagram, 0, datagram.length);
                    }
                } finally {
                    unlock();
                }
            }
            lock.lock();
            try {
                byte[] queued;
                while ((queued = inbound.poll()) != null) {
                    if (queued != WAKE_UP) {
                        processDatagram(queued, 0, queued.length);
                    }
                }
                ensureTimer();
            } finally {
                unlock();
            }
        } catch (DtlsException exception) {
            failHandshake(exception);
            throw exception;
        } catch (IOException exception) {
            var failure = new DtlsException("the lower transport failed", exception);
            failHandshake(failure);
            throw failure;
        } catch (InterruptedException exception) {
            failHandshake(new DtlsException("interrupted"));
            throw exception;
        } catch (RuntimeException exception) {
            var failure = new DtlsException(DtlsAlert.INTERNAL_ERROR, false, "the handshake failed internally",
                    exception);
            failHandshake(failure);
            throw failure;
        }
    }

    /// Waits, after the handshake completed, until a deferred verifier's decision releases or ends the association,
    /// rejecting the peer once the verifier's timeout passes; returns at once without a deferred verifier.
    ///
    /// @throws DtlsException       if the peer was rejected, the wait timed out, or the association closed or failed
    /// @throws InterruptedException if the calling thread is interrupted, which rejects the peer
    private void awaitVerdict() throws DtlsException, InterruptedException {
        var verifier = deferredVerifier;
        if (verifier == null) {
            return;
        }
        var deadline = config.clock().nanos() + verifier.timeoutNanos();
        lock.lock();
        try {
            while (held && !closed) {
                var left = deadline - config.clock().nanos();
                if (left <= 0) {
                    if (verifier.abandon()) {
                        failConnected(new DtlsException(DtlsAlert.BAD_CERTIFICATE,
                                "the peer was not confirmed within " + verifier.timeout().toMillis() + " ms"));
                        break;
                    }
                    // a decision is being applied on another thread; it signals once it holds the lock
                    left = 1_000_000;
                }
                try {
                    verdictSignal.awaitNanos(left);
                } catch (InterruptedException exception) {
                    if (verifier.abandon()) {
                        failConnected(new DtlsException(DtlsAlert.BAD_CERTIFICATE, "interrupted while the peer "
                                + "awaited confirmation"));
                    }
                    throw exception;
                }
            }
            if (closed) {
                throw failure != null ? failure : new DtlsException("the transport was closed while the peer "
                        + "awaited confirmation");
            }
        } finally {
            unlock();
        }
    }

    /// Releases a held association once its deferred verifier confirmed the peer: publishes the SRTP keys and the
    /// peer's chain, moves to [DtlsState#CONNECTED], wakes the handshake call, and delivers the held application data
    /// on the calling thread.
    ///
    /// @return whether the association was held and is now connected
    boolean confirmPeer() {
        lock.lock();
        try {
            if (!held || closed) {
                return false;
            }
            held = false;
            synchronized (keysLock) {
                if (heldKeys != null) {
                    srtpKeys = heldKeys;
                    handshakeKeys = heldKeys.copy();
                    heldKeys = null;
                }
            }
            remoteCertificates = heldChain;
            remoteCertificate = heldChain.isEmpty() ? null : heldChain.getFirst();
            heldChain = List.of();
            pendingData.addAll(heldData);
            heldData.clear();
            transition(DtlsState.CONNECTED);
            verdictSignal.signalAll();
            return true;
        } finally {
            unlock();
        }
    }

    /// Ends a held association once its deferred verifier rejected the peer: sends `bad_certificate`, moves to
    /// [DtlsState#FAILED] and wakes the handshake call, which throws.
    ///
    /// @param reason the detail message of the failure
    /// @return whether the association was held and is now failed
    boolean rejectPeer(String reason) {
        lock.lock();
        try {
            if (!held || closed) {
                return false;
            }
            failConnected(new DtlsException(DtlsAlert.BAD_CERTIFICATE, reason));
            return true;
        } finally {
            unlock();
        }
    }

    /// Ends a failed handshake: sends this side's alert, best effort, and moves to [DtlsState#FAILED].
    private void failHandshake(DtlsException exception) {
        lock.lock();
        try {
            if (!closed && failure == null) {
                failure = exception;
            }
            if (exception.alert().isPresent() && !exception.isRemote() && !closed) {
                sendAlertQuietly(exception.alert().get());
            }
            if (!closed) {
                closed = true;
                transition(DtlsState.FAILED);
                flight = null;
                signalTimer();
                detach();
            }
        } finally {
            unlock();
        }
        if (LOGGER.isLoggable(Level.DEBUG)) {
            LOGGER.log(Level.DEBUG, "DTLS handshake failed", exception);
        }
    }

    /// Classifies a datagram from the lower transport by [#classifier]: a DTLS record is processed, RTP, RTCP and
    /// the custom classes go to the non-DTLS receiver, and anything else is dropped.
    private void onLowerPacket(ByteBuffer packet, long arrivalNanos) {
        if (!packet.hasRemaining()) {
            return;
        }
        var classId = classifier.classify(packet.get(packet.position()));
        if (classId != PacketClassifier.DTLS) {
            if (classId == PacketClassifier.RTP_RTCP || classId >= PacketClassifier.CUSTOM_BASE) {
                synchronized (mediaReceiveLock) {
                    nonDtlsReceiver.receive(packet, arrivalNanos);
                }
            }
            return;
        }
        lock.lock();
        try {
            if (closed) {
                return;
            }
            if (!established) {
                inbound.offer(copyOf(packet));
                return;
            }
            // decoded where the lower transport put it: no record keeps a reference to the buffer once decoded
            if (packet.hasArray()) {
                processDatagram(packet.array(), packet.arrayOffset() + packet.position(), packet.remaining());
            } else {
                var datagram = copyOf(packet);
                processDatagram(datagram, 0, datagram.length);
            }
        } catch (DtlsException exception) {
            failConnected(exception);
        } catch (IOException exception) {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "DTLS send failed", exception);
            }
        } finally {
            unlock();
        }
    }

    /// {@return a copy of the remaining bytes of a buffer}
    private static byte[] copyOf(ByteBuffer packet) {
        var datagram = new byte[packet.remaining()];
        packet.duplicate().get(datagram);
        return datagram;
    }

    /// Ends a connected association after a fatal error; the caller holds the lock.
    private void failConnected(DtlsException exception) {
        if (failure == null) {
            failure = exception;
        }
        if (exception.alert().isPresent() && !exception.isRemote()) {
            sendAlertQuietly(exception.alert().get());
        }
        closed = true;
        transition(DtlsState.FAILED);
        flight = null;
        signalTimer();
        if (LOGGER.isLoggable(Level.DEBUG)) {
            LOGGER.log(Level.DEBUG, "DTLS association failed", exception);
        }
    }

    /// Processes one DTLS datagram held in part of an array, which is not referenced once this method returns; the
    /// caller holds the lock.
    ///
    /// @throws IOException if the handshake rejects a message or a send fails
    private void processDatagram(byte[] source, int offset, int length) throws IOException {
        packetsReceived++;
        bytesReceived += length;
        // a record handled below may send, and a lower transport that delivers the reply on the sending thread
        // enters this method again under the reentrant lock: the flag of the outer datagram is kept aside meanwhile
        var outerRepeated = peerRepeated;
        peerRepeated = false;
        boolean repeated;
        try {
            records.decode(source, offset, length, recordHandler);
        } finally {
            repeated = peerRepeated;
            peerRepeated = outerRepeated;
        }
        if (closed) {
            return;
        }
        checkIntegrityLimit();
        requestIntegrityKeyUpdate();
        if (version == DtlsVersion.DTLS_1_3 && !pendingAcks.isEmpty()) {
            if (established) {
                sendAck();
            } else if (!ackScheduled && writeEpoch >= 2) {
                ackScheduled = true;
                ackDeadline = config.clock().nanos() + config.initialRetransmit().toNanos() / 4;
            }
        }
        if (repeated && !(established && version == DtlsVersion.DTLS_1_3 && role == DtlsRole.SERVER)) {
            retransmitForRepeat();
        }
    }

    /// Handles one record of the datagram being processed; the caller holds the lock.
    ///
    /// @throws IOException if the handshake rejects a message or a send fails
    private void onRecord(RecordLayer.Record record) throws IOException {
        if (closed) {
            return;
        }
        checkIntegrityLimit();
        switch (record.type()) {
            case RecordLayer.HANDSHAKE -> peerRepeated |= onHandshakeRecord(record);
            case RecordLayer.ALERT -> onAlert(record);
            case RecordLayer.ACK -> onAck(record);
            case RecordLayer.APPLICATION_DATA -> onApplicationData(record);
            default -> {
            }
        }
    }

    /// Applies the DTLS 1.3 integrity limit of RFC 9147 section 4.5.3, which counts the records that failed
    /// authentication with each key; the caller holds the lock.
    ///
    /// A replaced read epoch whose key reached the limit is forgotten, as the section allows, and only the key the
    /// peer currently protects with ends the association. DTLS 1.2 has no integrity limit: RFC 6347 section 4.1.2.7
    /// discards a record that fails authentication, and its record header is plaintext, so a limit would let anyone
    /// who can reach the 5-tuple end the association with forged records.
    ///
    /// @throws DtlsException with `bad_record_mac` when the current DTLS 1.3 key reached the limit
    /// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    private void checkIntegrityLimit() throws DtlsException {
        var failures = records.authenticationFailures();
        if (version != DtlsVersion.DTLS_1_3 || failures == checkedFailures) {
            return;
        }
        checkedFailures = failures;
        var current = records.newestReadEpoch13();
        records.dropExhaustedReadEpochsBelow(current);
        if (records.integrityLimitReached(current)) {
            throw new DtlsException(DtlsAlert.BAD_RECORD_MAC, "too many records failed authentication with one key");
        }
    }

    /// Asks the peer, once per read epoch, to update its keys when half the integrity limit of the key it protects
    /// with failed authentication, so the limit is reached only by a peer that ignores the request (RFC 9147 section
    /// 4.5.3); the caller holds the lock. The request waits for a datagram after an earlier flight is acknowledged.
    ///
    /// @throws IOException if sending the `KeyUpdate` fails
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    private void requestIntegrityKeyUpdate() throws IOException {
        if (version != DtlsVersion.DTLS_1_3 || !established || closed
                || integrityUpdateRequested == readEpoch || !records.integrityUpdateDue(readEpoch)
                || (flight != null && flight.retransmitOnTimer)) {
            return;
        }
        if (reviveParkedUpdate()) {
            // the request goes out with a datagram that arrives once the revived update is acknowledged
            return;
        }
        if (handshake.messageSeqExhausted()) {
            // no request can be sent: the integrity limit ends the association instead
            return;
        }
        integrityUpdateRequested = readEpoch;
        sendKeyUpdate(true, false);
    }

    /// Processes the handshake fragments of one record.
    ///
    /// Once a DTLS 1.3 handshake completed, records of the handshake epochs never reach the reassembler: epoch 0
    /// carries no authentication (the record layer already drops it) and epoch 2 only repeats the peer's final
    /// flight, which is acknowledged again. Anyone who can reach this side's address can forge epoch 0, so nothing in
    /// it that the genuine peer would not send ends the handshake:
    ///
    /// - a malformed fragment is dropped and counted;
    /// - a message the handshake refuses is dropped and counted, and the refusal becomes the failure only if the
    ///   handshake then times out; the expected message sequence stays where it was, so the genuine message it may
    ///   have overtaken is still taken. The same holds for a hello that leaves the peer unverified, one answered with
    ///   a `HelloVerifyRequest` or `HelloRetryRequest`;
    /// - once the peer is verified, a hello or a `Finished` at or after the expected message sequence (a client's
    ///   hello answering a forged retry request; a `Finished` is always protected), and any epoch 0 message at all
    ///   once the peer sent every message of its epoch 0 flights (after a DTLS 1.3 `ServerHello` or `ClientHello`, a
    ///   DTLS 1.2 `ServerHelloDone` or `CertificateVerify`), is dropped and counted.
    ///
    /// A forged DTLS 1.2 message that the handshake accepts, one it cannot tell from the peer's (an unsigned
    /// `CertificateRequest`, a valid `ClientKeyExchange` point), still takes the genuine message's place: nothing
    /// authenticates the epoch 0 messages of DTLS 1.2 before the `Finished` covers them, so the transcripts of the
    /// two sides differ and the handshake fails or times out.
    ///
    /// @return whether the record repeated messages already processed, a sign that the peer missed this side's flight
    private boolean onHandshakeRecord(RecordLayer.Record record) throws IOException {
        if (established && version == DtlsVersion.DTLS_1_3 && record.epoch() < 3) {
            if (record.epoch() > 0) {
                pendingAcks.add(record.epoch() << 48 | record.sequence());
            }
            return role == DtlsRole.CLIENT;
        }
        var unkeyed = record.epoch() == 0;
        var reader = record.reader();
        var repeated = false;
        while (reader.remaining() >= HandshakeMessage.DTLS_HEADER_LENGTH) {
            int type;
            int messageSeq;
            HandshakeReassembler.Result result;
            try {
                type = reader.u8();
                var length = reader.u24();
                messageSeq = reader.u16();
                var fragmentOffset = reader.u24();
                var fragment = reader.vector24();
                if (unkeyed && !established && handshake.helloAccepted() && messageSeq >= reassembler.nextReceiveSeq()
                        && (HandshakeReassembler.isHello(type) || type == HandshakeMessage.FINISHED
                        || handshake.unkeyedFlightsReceived())) {
                    records.countDropped();
                    continue;
                }
                if (unkeyed && type == HandshakeMessage.CLIENT_HELLO) {
                    peerHelloSequence = record.sequence();
                }
                if (established && version == DtlsVersion.DTLS_1_2) {
                    repeated |= onHandshakeAfterEstablished12(record, type, messageSeq);
                    continue;
                }
                result = reassembler.offer(type, length, messageSeq, fragmentOffset, fragment, record.epoch());
            } catch (DtlsException exception) {
                if (!unkeyed) {
                    throw exception;
                }
                records.countDropped();
                return repeated;
            }
            if (result == HandshakeReassembler.Result.DROPPED && unkeyed) {
                records.countDropped();
            } else if (!established) {
                // the peer is alive and still in the handshake, so an epoch 0 alert before this was not its own
                unverifiedAlert = null;
                peerProtected |= !unkeyed;
            }
            if (version == DtlsVersion.DTLS_1_3 && !unkeyed && result != HandshakeReassembler.Result.DROPPED) {
                pendingAcks.add(record.epoch() << 48 | record.sequence());
                if (!established) {
                    // a protected record of the peer's flight answers this side's last one, which RFC 9147 section 7.2
                    // takes as its implicit acknowledgement: the server's flight once the client's final flight
                    // arrives in part
                    flight = null;
                }
            }
            if (result == HandshakeReassembler.Result.OLD) {
                repeated = true;
                continue;
            }
            Optional<HandshakeReassembler.Received> received;
            while ((received = reassembler.poll()).isPresent()) {
                var message = received.get();
                if (established) {
                    onPostHandshakeMessage13(message.message(), message.epoch());
                } else if (handshake.helloAccepted()) {
                    onVerifiedPhaseMessage(message);
                } else {
                    onHelloPhaseMessage(message);
                }
            }
        }
        return repeated;
    }

    /// Hands the handshake a message that arrived before the peer's first flight was verified, which only a hello
    /// can be; the caller holds the lock.
    ///
    /// @throws IOException if a send fails, or the message is a protected one the handshake refuses
    private void onHelloPhaseMessage(HandshakeReassembler.Received received) throws IOException {
        try {
            handshake.onMessage(received.message(), received.epoch());
        } catch (DtlsException exception) {
            if (received.epoch() != 0 || exception.isRemote()) {
                throw exception;
            }
            records.countDropped();
            refusedMessage = exception;
            reassembler.refuse(received.message().messageSeq());
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "dropped a DTLS hello the handshake refused", exception);
            }
        }
        if (handshake.helloAccepted()) {
            reassembler.relax();
            refusedMessage = null;
        } else {
            // nothing was accepted yet, so the first message sequence number is the one still expected
            reassembler.rewind(0);
        }
    }

    /// Hands the handshake a message that arrived after the peer's first flight was verified; the caller holds the
    /// lock.
    ///
    /// An epoch 0 message is unauthenticated, so one the peer cannot have sent (any, once it sent all of its epoch 0
    /// messages) or one the handshake refuses before adding it to its transcript is dropped and counted, and its
    /// message sequence number is expected again, so the genuine message can still be taken; a refused message
    /// completed from several fragments stays buffered, so the genuine fragments that arrive later replace the forged
    /// ones in it. Every DTLS 1.2 message is validated before it changes the handshake, so an unchanged transcript
    /// shows that a refusal changed nothing; a refusal after it grew is fatal, since the handshake cannot be taken
    /// back.
    ///
    /// @throws IOException if a send fails, or the handshake refuses a protected message
    private void onVerifiedPhaseMessage(HandshakeReassembler.Received received) throws IOException {
        var message = received.message();
        if (received.epoch() == 0 && handshake.unkeyedFlightsReceived()) {
            // buffered ahead of the peer's last epoch 0 message, so a sender other than the peer forged it
            records.countDropped();
            reassembler.rewind(message.messageSeq());
            return;
        }
        var size = handshake.transcript.size();
        try {
            handshake.onMessage(message, received.epoch());
        } catch (DtlsException exception) {
            if (received.epoch() != 0 || exception.isRemote() || handshake.transcript.size() != size) {
                throw exception;
            }
            records.countDropped();
            refusedMessage = exception;
            reassembler.rewind(message.messageSeq());
            reassembler.refuse(message.messageSeq());
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "dropped an epoch 0 DTLS handshake message the handshake refused", exception);
            }
            return;
        }
        if (received.epoch() == 0) {
            refusedMessage = null;
        }
        if (handshake.complete) {
            onHandshakeComplete();
        }
    }

    /// Handles a handshake fragment after a DTLS 1.2 handshake completed.
    ///
    /// @return whether it repeats the peer's final flight
    private boolean onHandshakeAfterEstablished12(RecordLayer.Record record, int type, int messageSeq) {
        if (record.epoch() == 0) {
            return true;
        }
        // A renegotiation starts its message sequence again at 0 (RFC 6347 section 4.2.2), so its type, not its
        // sequence number, tells it apart from a repeated final flight
        if (type == HandshakeMessage.HELLO_REQUEST || type == HandshakeMessage.CLIENT_HELLO) {
            sendAlertQuietly(DtlsAlert.NO_RENEGOTIATION, 1);
            return false;
        }
        return messageSeq < reassembler.nextReceiveSeq();
    }

    /// Handles a DTLS 1.3 post-handshake message.
    private void onPostHandshakeMessage13(HandshakeMessage message, long epoch) throws IOException {
        if (epoch < 3) {
            return;
        }
        switch (message.type()) {
            case HandshakeMessage.KEY_UPDATE -> {
                if (epoch != readEpoch) {
                    // a KeyUpdate moves the peer's current epoch forward; one from an older epoch is out of order
                    throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE, "KeyUpdate in an old epoch");
                }
                var reader = new TlsReader(message.body());
                var request = reader.u8();
                reader.expectEnd();
                if (request > 1) {
                    throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "invalid KeyUpdate");
                }
                var peerIsClient = role == DtlsRole.SERVER;
                var current = peerIsClient ? handshake.clientApplicationSecret : handshake.serverApplicationSecret;
                var next = handshake.nextApplicationSecret(current);
                if (peerIsClient) {
                    handshake.clientApplicationSecret = next;
                } else {
                    handshake.serverApplicationSecret = next;
                }
                // the replaced secret is wiped, so a later disclosure of memory cannot reopen the older epochs
                // (RFC 8446 section 7.2)
                Handshake.wipe(current);
                readEpoch++;
                records.installRead(readEpoch, Dtls13RecordCipher.fromSecret(suite, next));
                records.dropReadEpochsBelow(readEpoch - 1);
                if (request == 1) {
                    if ((flight == null || !flight.retransmitOnTimer) && parkedUpdate == null) {
                        sendKeyUpdate(false, false);
                    } else {
                        // the peer acknowledges this record, so it never repeats the request: the answer waits for
                        // this side's flight instead of being dropped
                        queuedAnswer = true;
                        reviveParkedUpdate();
                    }
                }
            }
            case HandshakeMessage.NEW_SESSION_TICKET -> {
            }
            default -> throw new DtlsException(DtlsAlert.UNEXPECTED_MESSAGE,
                    "unexpected post-handshake message " + message.type());
        }
    }

    /// Sends this side's `KeyUpdate`; the new write keys take effect when it is acknowledged, which a lower transport
    /// that delivers on the sending thread may report before this method returns. The caller holds the lock.
    ///
    /// @param callerUpdate whether the update serves a caller of [#updateKeys(boolean)]
    /// @throws DtlsException with `internal_error` if every message sequence number was used, since a wrapped one
    ///                       would be taken by the peer for a retransmission and the update would never take effect
    private void sendKeyUpdate(boolean requestPeerUpdate, boolean callerUpdate) throws IOException {
        if (handshake.messageSeqExhausted()) {
            throw new DtlsException(DtlsAlert.INTERNAL_ERROR, "the handshake message sequence is exhausted");
        }
        var update = handshake.newMessage(HandshakeMessage.KEY_UPDATE, new byte[]{(byte) (requestPeerUpdate ? 1 : 0)});
        var items = List.<Outgoing>of(new Outgoing.Message(update, writeEpoch));
        var keepAcks = new TreeSet<>(pendingAcks);
        var sent = new Flight(items, true, config.initialRetransmit().toNanos(), config.clock().nanos());
        sent.callerUpdate = callerUpdate;
        sent.onAcknowledged = () -> {
            var ownIsClient = role == DtlsRole.CLIENT;
            var current = ownIsClient ? handshake.clientApplicationSecret : handshake.serverApplicationSecret;
            var next = handshake.nextApplicationSecret(current);
            if (ownIsClient) {
                handshake.clientApplicationSecret = next;
            } else {
                handshake.serverApplicationSecret = next;
            }
            Handshake.wipe(current);
            // installed before it is published: an application data sender reads the epoch without the lock
            records.installWrite(writeEpoch + 1, Dtls13RecordCipher.fromSecret(suite, next));
            writeEpoch++;
        };
        sendFlight(sent);
        pendingAcks.addAll(keepAcks);
    }

    /// Marks the handshake complete, or, with a deferred verifier, holds the association until its decision; the
    /// caller holds the lock.
    ///
    /// @throws DtlsException with `handshake_failure` if SRTP is required and no profile was agreed: the handshakes
    ///                       refuse that earlier, and the check here keeps
    ///                       [#handshake(DtlsRole,List,Duration)] from ever returning without keys; with
    ///                       `bad_certificate` if a deferred verifier rejected the peer before the handshake completed
    private void onHandshakeComplete() throws IOException {
        if (handshake.requireSrtp && handshake.profile == null) {
            throw new DtlsException(DtlsAlert.HANDSHAKE_FAILURE, "no SRTP profile was agreed");
        }
        var rejection = deferredVerifier == null ? null : deferredVerifier.onHandshakeComplete(handshake.peerChain);
        if (rejection != null) {
            // rejected before the handshake completed: nothing of the association is published
            throw new DtlsException(DtlsAlert.BAD_CERTIFICATE, rejection);
        }
        established = true;
        srtpProfile = handshake.profile;
        held = deferredVerifier != null;
        if (srtpProfile != null) {
            var keys = handshake.srtpKeys();
            synchronized (keysLock) {
                if (held) {
                    heldKeys = keys;
                } else {
                    srtpKeys = keys;
                    handshakeKeys = keys.copy();
                }
            }
        }
        if (held) {
            heldChain = handshake.peerChain;
        } else {
            remoteCertificate = handshake.peerCertificate;
            remoteCertificates = handshake.peerChain;
        }
        localCertificate = handshake.localCertificate == null ? null : handshake.localCertificate.certificate();
        if (!config.exporterLabels().isEmpty()) {
            if (version == DtlsVersion.DTLS_1_2 && !handshake.extendedMasterSecret) {
                exporterRefusal = "the peer did not negotiate the extended master secret, without which an attacker "
                        + "can bring two associations to one master secret";
            } else {
                exporter = handshake.keyingMaterialExporter();
            }
        }
        handshake.forgetHandshakeSecrets();
        ackScheduled = false;
        // nothing of the handshake epochs is ever released again, so what a forger buffered there is freed
        reassembler.dropEpochsBelow(version == DtlsVersion.DTLS_1_2 ? Long.MAX_VALUE : 3);
        records.restrictEpochZero(version == DtlsVersion.DTLS_1_2
                ? RecordLayer.EpochZero.HANDSHAKE_ONLY
                : RecordLayer.EpochZero.NONE);
        if (version == DtlsVersion.DTLS_1_3 && role == DtlsRole.SERVER) {
            flight = null;
            sendAck();
            // the server's last handshake flight is answered by the client's Finished; the handshake epoch is done
            records.retireWriteEpochsBelow(writeEpoch);
        } else if (version == DtlsVersion.DTLS_1_2 && role == DtlsRole.CLIENT) {
            flight = null;
        }
        if (!held) {
            transition(DtlsState.CONNECTED);
        }
    }

    /// Handles an alert.
    ///
    /// An alert in epoch 0 is unauthenticated: anyone who can reach this side's address could forge one. Once the
    /// handshake completed it is ignored. During the handshake it is ignored once the peer protects its alerts, which
    /// a DTLS 1.3 server does from its `ServerHello` on and either peer does once it sent a protected record (RFC 9147
    /// section 4.5.1 lets a receiver discard such a record); before that, a peer refusing this side's flight can only
    /// alert in plaintext, so the alert is kept as [#unverifiedAlert] and ends the handshake only if the peer then
    /// answers no retransmission. A protected alert ends the handshake at once.
    ///
    /// @throws DtlsException if a protected fatal alert or `close_notify` arrives during the handshake
    /// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    private void onAlert(RecordLayer.Record record) throws DtlsException {
        var unkeyed = record.epoch() == 0;
        if (unkeyed && (established || peerProtected || (version == DtlsVersion.DTLS_1_3 && role == DtlsRole.CLIENT
                && handshake != null && handshake.helloAccepted()))) {
            if (!established) {
                records.countDropped();
            }
            return;
        }
        var payload = record.payload();
        if (payload.remaining() != 2) {
            return;
        }
        var level = payload.get(0) & 0xFF;
        var code = payload.get(1) & 0xFF;
        var alert = DtlsAlert.ofCode(code).orElse(null);
        if (code == DtlsAlert.CLOSE_NOTIFY.code()) {
            if (!established) {
                onHandshakeAlert(new DtlsException(DtlsAlert.CLOSE_NOTIFY, true,
                        "the peer closed during the handshake", null), unkeyed);
                return;
            }
            // answered with this side's own close_notify while the write keys still exist (RFC 5246 section 7.2.1 for
            // DTLS 1.2, RFC 8446 section 6.1 for DTLS 1.3): the peer then tells an orderly close from a lost link
            if (!closed && failure == null) {
                sendAlertQuietly(DtlsAlert.CLOSE_NOTIFY);
            }
            closed = true;
            flight = null;
            signalTimer();
            transition(DtlsState.CLOSED);
            return;
        }
        var warning = version == DtlsVersion.DTLS_1_3 ? code == DtlsAlert.USER_CANCELED.code() : level == 1;
        if (warning) {
            return;
        }
        var exception = new DtlsException(alert, true, "the peer sent fatal alert " + code, null);
        if (!established) {
            onHandshakeAlert(exception, unkeyed);
            return;
        }
        if (failure == null) {
            failure = exception;
        }
        closed = true;
        flight = null;
        signalTimer();
        transition(DtlsState.FAILED);
    }

    /// Applies a fatal alert or `close_notify` that arrived during the handshake; the caller holds the lock.
    ///
    /// @param unkeyed whether the alert came in epoch 0, which keeps it until the peer's silence confirms it
    /// @throws DtlsException the alert, if it came protected
    private void onHandshakeAlert(DtlsException exception, boolean unkeyed) throws DtlsException {
        if (!unkeyed) {
            throw exception;
        }
        if (unverifiedAlert == null) {
            unverifiedAlertExpiries = 0;
        }
        unverifiedAlert = exception;
        if (LOGGER.isLoggable(Level.DEBUG)) {
            LOGGER.log(Level.DEBUG, "kept an unauthenticated DTLS alert until the peer confirms it", exception);
        }
    }

    /// Handles a DTLS 1.3 acknowledgement.
    ///
    /// An acknowledgement must come from a protected epoch: one in epoch 0 carries no authentication, so anyone who
    /// can reach this side's address could forge it and mark a lost flight as delivered, stalling the handshake. It is
    /// dropped and counted, whatever its content. During the handshake a record number is only honoured when its
    /// epoch is not above the acknowledgement's own, as RFC 9147 section 7 requires of the sender.
    ///
    /// @throws DtlsException with `decode_error` if a protected acknowledgement is malformed
    /// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
    private void onAck(RecordLayer.Record record) throws IOException {
        if (version != DtlsVersion.DTLS_1_3) {
            return;
        }
        if (record.epoch() == 0) {
            records.countDropped();
            return;
        }
        var reader = record.reader();
        var list = reader.sub16();
        reader.expectEnd();
        if (list.remaining() % 16 != 0) {
            throw new DtlsException(DtlsAlert.DECODE_ERROR, "an ACK record number is truncated");
        }
        var target = flight != null && (flight.retransmitOnTimer || parkedUpdate == null) ? flight : parkedUpdate;
        if (target == null) {
            return;
        }
        while (list.hasRemaining()) {
            var epoch = list.u64();
            var sequence = list.u64();
            if (established || epoch <= record.epoch()) {
                target.acknowledge(epoch << 48 | sequence);
            }
        }
        if (target.isAcknowledged()) {
            var done = target;
            if (target == flight) {
                flight = null;
            } else {
                parkedUpdate = null;
            }
            signalTimer();
            if (done.onAcknowledged != null) {
                done.onAcknowledged.run();
            }
            if (established) {
                // nothing is sent in an older epoch once this side's last flight is acknowledged: the handshake epoch
                // after the client's final flight, the replaced application epoch after a KeyUpdate
                records.retireWriteEpochsBelow(writeEpoch);
                sendQueuedKeyUpdate();
            }
        }
    }

    /// Sends the `KeyUpdate` that waited for the flight just acknowledged; the caller holds the lock.
    ///
    /// The answer to the peer's request goes first, with `update_not_requested` as RFC 8446 section 4.6.3 requires,
    /// and also serves a queued caller's update that asks nothing of the peer; a caller's update that asks the peer
    /// to update follows once the answer is acknowledged.
    ///
    /// @throws IOException if the `KeyUpdate` cannot be protected
    /// @spec https://www.rfc-editor.org/rfc/rfc8446.html RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
    private void sendQueuedKeyUpdate() throws IOException {
        if (closed || version != DtlsVersion.DTLS_1_3 || (flight != null && flight.retransmitOnTimer)
                || (!queuedAnswer && !queuedUpdate) || reviveParkedUpdate()) {
            return;
        }
        if (queuedAnswer) {
            queuedAnswer = false;
            var servesCaller = queuedUpdate && !queuedUpdateRequest;
            if (servesCaller) {
                queuedUpdate = false;
            }
            sendKeyUpdate(false, servesCaller);
        } else if (queuedUpdate) {
            queuedUpdate = false;
            sendKeyUpdate(queuedUpdateRequest, true);
        }
    }

    /// Sends the parked `KeyUpdate` again as the outstanding flight, with a fresh retransmission budget, so the
    /// update that waits for it follows once it is acknowledged; the caller holds the lock.
    ///
    /// A failed send counts as sent and lost, as a failed retransmission does: the timer tries again.
    ///
    /// @return whether a parked update was revived
    private boolean reviveParkedUpdate() {
        if (parkedUpdate == null || closed || (flight != null && flight.retransmitOnTimer)) {
            return false;
        }
        var revived = parkedUpdate;
        parkedUpdate = null;
        flight = revived;
        revived.retransmissions = 0;
        revived.rto = config.initialRetransmit().toNanos();
        revived.deadline = config.clock().nanos() + revived.rto;
        try {
            transmit(revived);
        } catch (IOException exception) {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "DTLS key update failed, trying again on the timer", exception);
            }
        }
        ensureTimer();
        return true;
    }

    /// Handles application data.
    private void onApplicationData(RecordLayer.Record record) {
        if (!established) {
            return;
        }
        var valid = version == DtlsVersion.DTLS_1_3 ? record.epoch() >= 3 : record.epoch() == 1;
        if (valid) {
            if (version == DtlsVersion.DTLS_1_3 && record.epoch() >= 4) {
                records.dropReadEpochsBelow(record.epoch() - 1);
            }
            if (!held) {
                pendingData.add(record.payload());
            } else if (heldData.size() < DtlsDeferredVerifier.MAX_HELD_RECORDS) {
                heldData.add(record.payload());
            } else if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "dropped application data received while the peer awaits confirmation");
            }
        }
    }

    /// Sends the pending DTLS 1.3 acknowledgements; the caller holds the lock.
    ///
    /// The `ACK` lists only the newest record numbers that fit in one handshake datagram, the subset RFC 9147 section
    /// 7 allows: a peer that sends thousands of records before an acknowledgement is due would otherwise overflow the
    /// list's 16-bit length. The records left out are acknowledged again when the peer retransmits them.
    private void sendAck() throws IOException {
        if (pendingAcks.isEmpty() || !records.hasWriteEpoch(writeEpoch) || writeEpoch < 2) {
            return;
        }
        var mtu = Math.min(lower.maxDatagramSize(), HANDSHAKE_MTU);
        var count = Math.min(pendingAcks.size(), Math.max(1, (mtu - records.overhead(writeEpoch) - 2) / 16));
        var body = new TlsWriter(2 + 16 * count);
        var list = body.open16();
        var skipped = pendingAcks.size() - count;
        for (var number : pendingAcks) {
            if (skipped > 0) {
                skipped--;
                continue;
            }
            body.u64(number >>> 48).u64(number & 0xFFFF_FFFF_FFFFL);
        }
        body.close(list);
        pendingAcks.clear();
        send(records.encode(RecordLayer.ACK, writeEpoch, body.toByteArray(), DtlsVersion.DTLS_1_2.wireValue()).bytes());
    }

    /// Sends the unacknowledged part of a flight again and doubles its timeout; the caller holds the lock.
    private void retransmit(Flight target) throws IOException {
        target.retransmissions++;
        retransmissions++;
        target.rto = Math.min(target.rto * 2, MAX_RETRANSMIT_NANOS);
        target.deadline = config.clock().nanos() + target.rto;
        transmit(target);
    }

    /// Encodes a flight into records, fragmenting handshake messages, and sends them packed into datagrams; during the
    /// handshake, tells the handshake the flight went out.
    private void transmit(Flight target) throws IOException {
        if (!established && handshake != null) {
            handshake.onFlightSent();
        }
        var mtu = Math.min(lower.maxDatagramSize(), HANDSHAKE_MTU);
        if (target.retransmissions >= RETRANSMISSIONS_BEFORE_REDUCING_MTU) {
            mtu = Math.min(mtu, REDUCED_MTU);
        }
        var datagram = new ByteArrayOutputStream(mtu);
        for (var index = 0; index < target.items.size(); index++) {
            if (target.isItemAcknowledged(index)) {
                continue;
            }
            switch (target.items.get(index)) {
                case Outgoing.Record item -> append(datagram, records.encode(item.contentType(), item.epoch(),
                        item.payload(), item.recordVersion()).bytes(), mtu);
                case Outgoing.HelloVerifyRequest item -> append(datagram, records.encodePlaintextAt(RecordLayer.HANDSHAKE,
                        item.payload(), Outgoing.HelloVerifyRequest.RECORD_VERSION, item.sequence()).bytes(), mtu);
                case Outgoing.Message item -> {
                    var message = item.message();
                    var body = message.body();
                    var room = Math.max(16, mtu - records.overhead(item.epoch()) - HandshakeMessage.DTLS_HEADER_LENGTH);
                    var offset = 0;
                    do {
                        var count = Math.min(room, body.length - offset);
                        var fragment = new TlsWriter(HandshakeMessage.DTLS_HEADER_LENGTH + count)
                                .u8(message.type()).u24(body.length).u16(message.messageSeq()).u24(offset).u24(count)
                                .bytes(body, offset, count).toByteArray();
                        var encoded = records.encode(RecordLayer.HANDSHAKE, item.epoch(), fragment,
                                DtlsVersion.DTLS_1_2.wireValue());
                        if (version != DtlsVersion.DTLS_1_2) {
                            target.sentRecords.put(encoded.epoch() << 48 | encoded.sequence(), new int[]{index, offset, count});
                        }
                        append(datagram, encoded.bytes(), mtu);
                        offset += count;
                    } while (offset < body.length);
                }
            }
        }
        if (datagram.size() > 0) {
            send(datagram.toByteArray());
        }
    }

    /// Appends a record to the datagram being built, sending the datagram first when the record does not fit.
    private void append(ByteArrayOutputStream datagram, byte[] record, int mtu) throws IOException {
        if (datagram.size() > 0 && datagram.size() + record.length > mtu) {
            send(datagram.toByteArray());
            datagram.reset();
        }
        datagram.writeBytes(record);
    }

    /// Sends one datagram on the lower transport; the caller holds the lock.
    private void send(byte[] datagram) throws IOException {
        lower.send(ByteBuffer.wrap(datagram));
        packetsSent.increment();
        bytesSent.add(datagram.length);
    }

    /// Sends a fatal alert, or a warning for `close_notify`, ignoring failures; the caller holds the lock.
    private void sendAlertQuietly(DtlsAlert alert) {
        sendAlertQuietly(alert, alert == DtlsAlert.CLOSE_NOTIFY ? 1 : 2);
    }

    /// Sends an alert with a level, ignoring failures; the caller holds the lock.
    private void sendAlertQuietly(DtlsAlert alert, int level) {
        try {
            var epoch = records.hasWriteEpoch(writeEpoch) ? writeEpoch : 0;
            send(records.encode(RecordLayer.ALERT, epoch, new byte[]{(byte) level, (byte) alert.code()},
                    DtlsVersion.DTLS_1_2.wireValue()).bytes());
        } catch (IOException | RuntimeException exception) {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, () -> "could not send the DTLS alert " + alert, exception);
            }
        }
    }

    /// Waits until `dueNanos` of the configured clock for a datagram of the handshake: on the handshaking thread's
    /// timed wait, or, with a scheduler, until a task of the scheduler wakes it at that time.
    ///
    /// With a scheduler the thread blocks until the task, a datagram or a state change wakes it, and at the latest
    /// until `realDeadline`, the handshake's timeout counted on real time from its start. The configured clock is the
    /// scheduler's, which may not follow real time, so the wait never polls on it: a deterministic clock standing
    /// just short of a deadline leaves the thread blocked, with one task queued, until the clock moves. The real
    /// bound is what ends a handshake whose scheduler runs nothing (closed, or never advanced by the application):
    /// the caller fails the handshake once it passed.
    ///
    /// The task is queued at `dueNanos` itself, not after a delay, and the clock is read again once it is queued: a
    /// clock another thread advances while the caller computed the deadline then either reaches it after the task is
    /// queued, and runs it, or had passed it already, and the wait returns at once. A delay counted from the
    /// scheduler's reading would put the task as far past the deadline as the clock moved, and a deterministic clock
    /// advanced in that window would leave the thread blocked with its flight overdue.
    ///
    /// @param dueNanos     the time on the configured clock the wait ends at
    /// @param realDeadline the reading of [System#nanoTime()] the handshake times out at
    /// @return the datagram, [#WAKE_UP], or `null` when the wait ended without one
    private byte[] awaitInbound(long dueNanos, long realDeadline) throws InterruptedException {
        var clock = config.clock();
        if (timerScope == null) {
            return inbound.poll(Math.max(1, dueNanos - clock.nanos()), TimeUnit.NANOSECONDS);
        }
        var wakeUp = timerScope.scheduleAt(clock, dueNanos, () -> inbound.offer(WAKE_UP));
        try {
            if (clock.nanos() - dueNanos >= 0) {
                var datagram = inbound.poll();
                return datagram != null ? datagram : WAKE_UP;
            }
            return inbound.poll(Math.max(1, realDeadline - System.nanoTime()), TimeUnit.NANOSECONDS);
        } finally {
            wakeUp.cancel();
        }
    }

    /// Tells the post-handshake timer, and with a scheduler a handshake waiting for its wake-up task, that the flight
    /// or the state changed; the caller holds the lock.
    private void signalTimer() {
        timerSignal.signalAll();
        if (timerScope != null) {
            if (timerActive) {
                scheduledTimer.wake();
            }
            if (!established && !inbound.contains(WAKE_UP)) {
                inbound.offer(WAKE_UP);
            }
        }
    }

    /// Runs the post-handshake timer as a task of the scheduler, the scheduled counterpart of [#timerLoop()]: it
    /// retransmits what is due, abandons what retransmitted too often, and arms itself for the next deadline.
    private void runScheduledTimer() {
        lock.lock();
        try {
            while (!closed && flight != null && flight.retransmitOnTimer) {
                if (flight.deadline - config.clock().nanos() > 0) {
                    scheduledTimer.wakeAt(flight.deadline);
                    return;
                }
                if (flight.retransmissions >= MAX_POST_HANDSHAKE_RETRANSMISSIONS) {
                    abandonFlight();
                    continue;
                }
                try {
                    retransmit(flight);
                } catch (IOException exception) {
                    if (LOGGER.isLoggable(Level.DEBUG)) {
                        LOGGER.log(Level.DEBUG, "DTLS retransmission failed, trying again on the timer", exception);
                    }
                }
            }
            timerActive = false;
        } finally {
            unlock();
        }
    }

    /// Starts the post-handshake timer thread, or arms the timer on the scheduler, when a flight awaits
    /// acknowledgement; the caller holds the lock.
    private void ensureTimer() {
        if (scheduledTimer != null) {
            if (!closed && flight != null && flight.retransmitOnTimer) {
                timerActive = true;
                scheduledTimer.wakeAt(flight.deadline);
            }
            return;
        }
        if (timerThread == null && !closed && flight != null && flight.retransmitOnTimer) {
            timerThread = ContextThreads.newThread(logContext,
                    ParleyRuntime.roleThreads(config.threadFactory(), ParleyThreadRole.TIMER), this::timerLoop);
            timerThread.start();
        } else {
            timerSignal.signalAll();
        }
    }

    /// Retransmits the post-handshake flight on its timer until it is acknowledged, abandoned or the transport closes.
    ///
    /// A retransmission the lower transport fails to send counts as sent and lost: the timer keeps backing off and
    /// tries again, until [#MAX_POST_HANDSHAKE_RETRANSMISSIONS] abandon the flight.
    private void timerLoop() {
        lock.lock();
        try {
            while (!closed && flight != null && flight.retransmitOnTimer) {
                var wait = flight.deadline - config.clock().nanos();
                if (wait > 0) {
                    timerSignal.awaitNanos(wait);
                    continue;
                }
                if (flight.retransmissions >= MAX_POST_HANDSHAKE_RETRANSMISSIONS) {
                    abandonFlight();
                    continue;
                }
                try {
                    retransmit(flight);
                } catch (IOException exception) {
                    if (LOGGER.isLoggable(Level.DEBUG)) {
                        LOGGER.log(Level.DEBUG, "DTLS retransmission failed, trying again on the timer", exception);
                    }
                }
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        } finally {
            timerThread = null;
            unlock();
        }
    }

    /// Stops retransmitting the outstanding flight, parking it when it is a `KeyUpdate`, and sends the `KeyUpdate`
    /// that waited for it: a caller's, or the answer a peer that asked for one is owed (RFC 8446 section 4.6.3). The
    /// caller holds the lock.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8446.html RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3
    private void abandonFlight() {
        var abandoned = flight;
        flight = null;
        if (abandoned.onAcknowledged != null) {
            parkedUpdate = abandoned;
        }
        try {
            sendQueuedKeyUpdate();
        } catch (IOException exception) {
            if (LOGGER.isLoggable(Level.DEBUG)) {
                LOGGER.log(Level.DEBUG, "DTLS key update failed after an abandoned flight", exception);
            }
        }
    }

    /// Records a state change to report once the lock is released; the caller holds the lock.
    ///
    /// A closed or failed association wipes the secrets its handshake still holds and the SRTP keys it exported:
    /// nothing protects or opens a record after it, and the SRTP layer keyed itself from a copy.
    private void transition(DtlsState next) {
        if (state != next) {
            state = next;
            pendingStates.add(next);
            if ((next == DtlsState.CLOSED || next == DtlsState.FAILED) && handshake != null) {
                handshake.forgetSecrets();
                var keying = exporter;
                if (keying != null) {
                    keying.wipe();
                }
                synchronized (keysLock) {
                    if (srtpKeys != null) {
                        srtpKeys.wipe();
                        srtpKeys = null;
                    }
                    if (heldKeys != null) {
                        heldKeys.wipe();
                        heldKeys = null;
                    }
                }
                heldData.clear();
                heldChain = List.of();
                if (deferredVerifier != null) {
                    deferredVerifier.abandon();
                }
                verdictSignal.signalAll();
            }
        }
    }

    /// Releases the lock, then reports the state changes and delivers the application data that queued under it.
    ///
    /// Both are handed over to their queues before the lock is released, so the queues hold them in the order they
    /// happened even when several threads release the lock in turn. Only a thread that queued application data
    /// delivers: a thread that only sent (an SCTP writer, a media sender) never calls the application receiver, which
    /// would re-enter the layer above on its own sending thread.
    private void unlock() {
        var changed = false;
        var queued = false;
        if (lock.getHoldCount() == 1) {
            if (!pendingStates.isEmpty()) {
                stateDeliveries.addAll(pendingStates);
                pendingStates.clear();
                changed = true;
            }
            if (!pendingData.isEmpty()) {
                deliveries.addAll(pendingData);
                pendingData.clear();
                queued = true;
            }
        }
        lock.unlock();
        if (changed) {
            reportStates();
        }
        if (queued) {
            drainApplicationData();
        }
    }

    /// Reports the released state changes, one thread at a time and in order: a thread that finds another reporting
    /// leaves its states to it, so a listener never sees a later state before an earlier one, and a listener that
    /// closes the transport sees `CLOSED` after the state it is handling.
    private void reportStates() {
        while (!stateDeliveries.isEmpty() && reportingStates.compareAndSet(false, true)) {
            try {
                DtlsState next;
                while ((next = stateDeliveries.poll()) != null) {
                    try {
                        stateListener.accept(next);
                    } catch (RuntimeException exception) {
                        LOGGER.log(Level.WARNING, "a DTLS state listener failed", exception);
                    }
                }
            } finally {
                reportingStates.set(false);
            }
        }
    }

    /// Delivers the released application data, one thread at a time and in record order: a thread that finds another
    /// delivering leaves its payloads to it.
    ///
    /// The receiver is read again for each payload, so a payload left to this thread by another reader never reaches
    /// a receiver that closing the view or the association detached before the payload's turn.
    private void drainApplicationData() {
        while (!deliveries.isEmpty() && delivering.compareAndSet(false, true)) {
            try {
                var now = config.clock().nanos();
                ByteBuffer payload;
                while ((payload = deliveries.poll()) != null) {
                    synchronized (applicationReceiveLock) {
                        var receiver = applicationReceiver;
                        try {
                            // Each payload is over a fresh array decryption returned and nothing else references
                            if (receiver instanceof OwnedPacketReceiver owned) {
                                owned.receiveOwned(payload, now);
                            } else {
                                receiver.receive(payload, now);
                            }
                        } catch (RuntimeException exception) {
                            LOGGER.log(Level.WARNING, "a DTLS application data receiver failed", exception);
                        }
                    }
                }
            } finally {
                delivering.set(false);
            }
        }
    }

    /// A flight in flight: what it carries, which records carried which bytes, what the peer acknowledged, and its
    /// retransmission timer.
    private static final class Flight {
        /// The elements, in order.
        private final List<Outgoing> items;

        /// Whether the timer resends the flight.
        private final boolean retransmitOnTimer;

        /// The record numbers sent, mapped to the item index, fragment offset and length they carried; empty on a DTLS
        /// 1.2 association, which has no `ACK`, so a flight repeated for the life of the association keeps no entries.
        private final Map<Long, int[]> sentRecords = new HashMap<>();

        /// The acknowledged byte ranges of each item.
        private final BitSet[] acknowledged;

        /// Whether each item was acknowledged as a whole.
        private final boolean[] complete;

        /// The current timeout.
        private long rto;

        /// The clock time the timer expires.
        private long deadline;

        /// The retransmissions so far.
        private int retransmissions;

        /// What to run once every item is acknowledged, or `null`.
        private Runnable onAcknowledged;

        /// Whether the flight is a `KeyUpdate` a caller of [DtlsConnection#updateKeys(boolean)] started.
        private boolean callerUpdate;

        /// Creates a flight and arms its timer.
        private Flight(List<Outgoing> items, boolean retransmitOnTimer, long rto, long now) {
            this.items = List.copyOf(items);
            this.retransmitOnTimer = retransmitOnTimer;
            this.acknowledged = new BitSet[items.size()];
            this.complete = new boolean[items.size()];
            for (var index = 0; index < acknowledged.length; index++) {
                acknowledged[index] = new BitSet();
            }
            this.rto = rto;
            this.deadline = now + rto;
        }

        /// Marks the bytes a record carried as acknowledged.
        private void acknowledge(long recordNumber) {
            var range = sentRecords.get(recordNumber);
            if (range == null) {
                return;
            }
            var index = range[0];
            acknowledged[index].set(range[1], range[1] + range[2]);
            if (items.get(index) instanceof Outgoing.Message message
                    && acknowledged[index].cardinality() >= message.message().body().length) {
                complete[index] = true;
            }
        }

        /// {@return whether an item was acknowledged}
        private boolean isItemAcknowledged(int index) {
            return complete[index];
        }

        /// {@return whether every handshake message of the flight was acknowledged}
        private boolean isAcknowledged() {
            for (var index = 0; index < items.size(); index++) {
                if (items.get(index) instanceof Outgoing.Message && !complete[index]) {
                    return false;
                }
            }
            return true;
        }
    }

    /// The application data view of the association.
    private final class ApplicationData implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) throws IOException {
            var payload = exactArray(datagram);
            if (payload.length > RecordLayer.MAX_PLAINTEXT) {
                throw new IllegalArgumentException("application data of " + payload.length + " bytes exceeds a record");
            }
            if (!established || closed || held) {
                throw new ClosedChannelException();
            }
            // sealed under the record layer's write lock only, so a reader decrypting under the connection's lock
            // does not hold the sender up
            var epoch = writeEpoch;
            RecordLayer.EncodedRecord encoded;
            while ((encoded = records.encodeIfInstalled(RecordLayer.APPLICATION_DATA, epoch, payload,
                    DtlsVersion.DTLS_1_2.wireValue())) == null) {
                // a key update retired the epoch read above after publishing its successor
                var current = writeEpoch;
                if (current == epoch) {
                    throw new ClosedChannelException();
                }
                epoch = current;
            }
            var record = encoded.bytes();
            if (version == DtlsVersion.DTLS_1_3 && records.needsKeyUpdate(epoch)) {
                startKeyUpdate();
            }
            lower.send(ByteBuffer.wrap(record));
            packetsSent.increment();
            bytesSent.add(record.length);
        }

        /// Sends this side's `KeyUpdate` once the write epoch protected enough records, unless one is already
        /// unacknowledged, well before the epoch reaches its confidentiality limit (RFC 9147 section 4.5.3).
        private void startKeyUpdate() {
            lock.lock();
            try {
                if (established && !closed && records.needsKeyUpdate(writeEpoch)
                        && (flight == null || !flight.retransmitOnTimer) && !reviveParkedUpdate()
                        && !handshake.messageSeqExhausted()) {
                    // a revived update replaces the write epoch as well once it is acknowledged; with the message
                    // sequence exhausted the epoch's record limit ends the association instead
                    sendKeyUpdate(false, false);
                }
            } catch (IOException exception) {
                // the record that triggered it is protected already and still goes out; the next one tries again
                if (LOGGER.isLoggable(Level.DEBUG)) {
                    LOGGER.log(Level.DEBUG, "DTLS key update failed", exception);
                }
            } finally {
                unlock();
            }
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            applicationReceiver = Objects.requireNonNull(receiver, "receiver cannot be null");
        }

        @Override
        public int maxDatagramSize() {
            return lower.maxDatagramSize() - MAX_RECORD_EXPANSION;
        }

        /// Detaches the receiver and drops the payloads not delivered yet; waits for a receiver call another thread
        /// started before, so no receiver call starts after this method returns.
        @Override
        public void close() {
            applicationReceiver = DISCARD;
            deliveries.clear();
            awaitReceiverCalls(applicationReceiveLock);
        }
    }

    /// Waits until no other thread is between a read of a view's receiver and the end of its call, the receiver
    /// already swapped to [#DISCARD]; a receiver that closes its own view does not wait for itself.
    private static void awaitReceiverCalls(Object receiveLock) {
        if (!Thread.holdsLock(receiveLock)) {
            synchronized (receiveLock) {
                // the receiver read by any later call is the one swapped in before this wait
            }
        }
    }

    /// {@return the bytes of a datagram to seal: the buffer's own array when it is exactly the datagram, as the SCTP
    /// packets are, since sealing only reads it during the call, and a copy otherwise}
    private static byte[] exactArray(ByteBuffer datagram) {
        if (datagram.hasArray() && datagram.arrayOffset() == 0 && datagram.position() == 0
                && datagram.limit() == datagram.array().length) {
            return datagram.array();
        }
        var copy = new byte[datagram.remaining()];
        datagram.duplicate().get(copy);
        return copy;
    }

    /// The path RTP and RTCP share with the association.
    private final class MediaPath implements DatagramTransport {
        @Override
        public void send(ByteBuffer datagram) throws IOException {
            lower.send(datagram);
        }

        @Override
        public void setReceiver(PacketReceiver receiver) {
            setNonDtlsReceiver(receiver);
        }

        @Override
        public int maxDatagramSize() {
            return lower.maxDatagramSize();
        }

        /// Detaches the receiver; waits for a receiver call another thread started before, so no receiver call starts
        /// after this method returns.
        @Override
        public void close() {
            nonDtlsReceiver = DISCARD;
            awaitReceiverCalls(mediaReceiveLock);
        }
    }
}
