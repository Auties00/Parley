package com.github.auties00.parley.harness.trace.subjects;

import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsConfig;
import com.github.auties00.parley.dtls.DtlsException;
import com.github.auties00.parley.dtls.DtlsRole;
import com.github.auties00.parley.dtls.DtlsSrtpKeys;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.harness.trace.Side;
import com.github.auties00.parley.harness.trace.TraceContext;
import com.github.auties00.parley.harness.trace.TraceSubject;
import com.github.auties00.parley.harness.trace.TraceViolation;
import com.github.auties00.parley.net.DatagramTransport;
import com.github.auties00.parley.net.PacketReceiver;
import com.github.auties00.parley.net.SwitchableDatagramTransport;
import com.github.auties00.parley.transport.SrtpKeying;
import com.github.auties00.parley.transport.SrtpMasterKey;
import com.github.auties00.parley.transport.SrtpOptions;
import com.github.auties00.parley.transport.SrtpTransport;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/// A DTLS association between a client on side A and a server on side B over a trace's datagram pair, with SRTP keyed
/// by it on both sides, driven through adversarial paths: the sequence fuzzer of DTLS and SRTP.
///
/// Each run picks, from the scenario's seed, the versions both sides offer (DTLS 1.2, 1.3 or both), whether the server
/// exchanges cookies and the SRTP profile, runs the handshake on a thread per side while the trace moves the clock, and
/// then applies the steps. Each side's DTLS transport sits on a path of its own that can
/// [switch][SwitchableDatagramTransport] to another pair of the trace, and every datagram either side puts on it, or
/// receives from it, is read here independently of Parley (records by their RFC headers, RTP by its clear header).
///
/// Operations: `wait`; `data-a`, `data-b` (a burst of `1 + argument % 8` application data records of
/// `8 + 16 * (argument / 8)` bytes); `rtp-a`, `rtp-b` (a burst of as many SRTP packets of the stream
/// `argument / 8 % 3` of the side, at the next sequence numbers); `jump-a`, `jump-b` (one packet of the stream
/// `argument % 3` after a forward jump of `0x4000 + 64 * argument` sequence numbers, under `2^15`, so streams cross
/// `2^16`); `replay-a`, `replay-b` (the side gets again one of the last 64 datagrams its peer sent, or with an odd
/// argument one that has not arrived, as a network that duplicates or holds datagrams does); `resend-a`,
/// `resend-b` (the stream's last packet again, the same bytes); `reuse-a`, `reuse-b` (other bytes under the stream's
/// last index); `key-update-a`, `key-update-b` (a DTLS `KeyUpdate`, asking the peer to update as well when `argument`
/// is odd); `rekey` (new SRTP master keys on both sides, with no grace for the replaced keys when `argument` is even
/// and 30 s of it when odd; the path holds one packet of each side sent just before and delivers it after both
/// rekeyed); `migrate` (both sides switch to a new pair of the trace, of 1200, 1400 or 600 bytes);
/// `retire` (both sides close the paths they left); `restart` (both sides start a new association with a new
/// handshake); `churn-a`, `churn-b` (a stream of the side stops and a new SSRC takes its place); `close-a`, `close-b`;
/// `clock-jump` (the clock moves `argument` seconds more).
///
/// Rules, each from outside Parley:
///
/// - `dtls.handshake-honest`: two honest endpoints over a path that never changes a byte send no alert, so a
///   handshake either completes or times out without one (RFC 6347 section 4.1.2.7, RFC 9147 section 4.5.2);
/// - `dtls.handshake-time`: it completes within twice the bound of the retransmission rule (RFC 9147 section 5.8.2:
///   a 400 ms initial timer for DTLS-SRTP, doubling, capped at 60 s) given the datagrams the links lost
///   ([DtlsSrtpOracles#handshakeBound]), and times out only when that bound passes the timeout;
/// - `dtls.keys-agree`: both ends agree on the version, the SRTP profile, each direction's master key and salt (RFC
///   5764 section 4.2) and the material of an exporter label (RFC 5705 section 4, RFC 8446 section 7.5);
/// - `dtls.delivered-once-or-lost`: an application data record whose datagram reaches its peer while both ends are
///   connected in its association is delivered, unless its sequence number is 32 or more behind the highest the peer
///   can have seen in its epoch (the minimum window, RFC 6347 section 4.1.2.6) or a record of a newer epoch reached
///   the peer first (RFC 9147 section 8: the pre-update keys are kept until a record under the new ones arrives);
/// - `dtls.data-once`, `dtls.data-intact`: no record is delivered twice (RFC 6347 section 4.1.2.6, RFC 9147 section
///   4.5.1) and every delivered record is one the peer sent in that association, byte for byte;
/// - `dtls.record-number-once`: no DTLS 1.2 sender puts two records of one epoch, past epoch 0, under one sequence
///   number (RFC 6347 section 4.1: "any given sequence/epoch pair is unique"); epoch 0 is left out, since a
///   HelloVerifyRequest repeats the ClientHello's (section 4.2.1), and DTLS 1.3 encrypts the number (RFC 9147 section
///   4.2.3);
/// - `dtls.wire-parses`: every datagram classified as DTLS (RFC 7983) is a sequence of whole records;
/// - `srtp.delivered-once-or-lost`: an SRTP packet that reaches its peer is delivered when the peer is keyed under
///   its key, or under a key that replaced it while the grace runs for a stream it received from before
///   (`SrtpTransport.rekey`), the peer's estimate of its index from the highest index it authenticated is the index
///   it was sent under (RFC 3711 section 3.3.1 and Appendix A), and the index is not 64 or more behind that highest one (the window this
///   subject configures, RFC 3711 section 3.3.2);
/// - `srtp.replay`, `srtp.data-intact`: no index of a stream is delivered twice, and every delivered packet is one the
///   peer sent, byte for byte (RFC 3711 section 3.3.2);
/// - `srtp.keystream-once`: no two different datagrams are sent under one key, SSRC and index, and other bytes under an
///   index already used are refused (RFC 3711 section 9.1, RFC 7714 section 8.4);
/// - `srtp.retired-key`: a packet under a key the receiver replaced with no grace, or replaced before it received
///   from the stream (whose packets the grace does not cover, `SrtpTransport.rekey`), under a key it does not hold
///   yet, or under another association's keys, is never delivered;
/// - `srtp.indexes-agree`: each side's index of a stream it sends is the index the subject sent last, and of a stream
///   it receives the highest index it delivered (RFC 3711 section 3.3.1);
/// - `dtls.auth-clean`: on a path that impairs nothing, without rekeys or restarts, no record and no packet fails
///   authentication;
/// - `dtls.close-quiet`: a closed side delivers nothing, and once both sides are closed nothing is sent for 60 virtual
///   seconds (`DtlsTransport.close` stops the timer and detaches);
/// - `dtls.close-answered`: on a path that impairs nothing, a peer still connected answers a `close_notify` and closes
///   (RFC 5246 section 7.2.1 for DTLS 1.2, the `DtlsTransport` contract for 1.3);
/// - `dtls.key-update-12`: a DTLS 1.2 association, which has no `KeyUpdate`, refuses one and sends nothing.
public final class DtlsSrtpSubject implements TraceSubject {
    private static final List<String> OPERATIONS = List.of("wait", "data-a", "data-b", "rtp-a", "rtp-b", "jump-a",
            "jump-b", "resend-a", "resend-b", "reuse-a", "reuse-b", "key-update-a", "key-update-b", "rekey", "migrate",
            "retire", "restart", "churn-a", "churn-b", "close-a", "close-b", "clock-jump",
            "replay-a", "replay-b");

    /// The initial retransmission timer RFC 9147 section 5.8.2 recommends for DTLS-SRTP.
    static final Duration INITIAL_RETRANSMIT = Duration.ofMillis(400);

    /// The largest retransmission timer, RFC 9147 section 5.8.2 (RFC 6298).
    static final Duration MAX_RETRANSMIT = Duration.ofSeconds(60);

    /// The handshake timeout the subject gives, on the virtual clock.
    static final Duration HANDSHAKE_TIMEOUT = Duration.ofSeconds(600);

    /// The one-way trips of the longest handshake: a cookie exchange plus the DTLS 1.2 full handshake.
    static final int TRIPS = 6;

    /// The minimum DTLS replay window, RFC 6347 section 4.1.2.6.
    static final int DTLS_WINDOW = 32;

    /// The SRTP replay window the subject configures: RFC 3711 section 3.3.2's minimum.
    static final int SRTP_WINDOW = 64;

    /// The grace of a rekey with an odd argument.
    static final Duration LONG_GRACE = Duration.ofSeconds(30);

    /// The real time before the end of a grace after which a packet under the replaced key is judged neither way.
    static final Duration GRACE_MARGIN = Duration.ofSeconds(1);

    /// The exporter label both ends export (RFC 5705 section 4 reserves `EXPERIMENTAL`).
    static final String EXPORTER_LABEL = "EXPERIMENTAL-parley-trace";

    /// The sizes the pairs of `migrate` report.
    private static final int[] MTUS = {1200, 1400, 600};

    /// The rules, each counted when it judges something ([#judged()]).
    static final List<String> RULES = List.of("dtls.handshake-honest", "dtls.handshake-time", "dtls.keys-agree",
            "dtls.delivered-once-or-lost", "dtls.data-once", "dtls.data-intact", "dtls.record-number-once",
            "dtls.wire-parses", "srtp.delivered-once-or-lost", "srtp.replay", "srtp.data-intact",
            "srtp.keystream-once", "srtp.retired-key", "srtp.indexes-agree", "dtls.auth-clean", "dtls.close-quiet",
            "dtls.close-answered", "dtls.key-update-12");

    /// How many times each rule judged something in this JVM, every run of the subject counted.
    private static final Map<String, java.util.concurrent.atomic.LongAdder> JUDGED =
            new java.util.concurrent.ConcurrentHashMap<>();

    /// {@return how many times each rule of [#RULES] judged something in this JVM}: a rule at zero checked nothing
    static Map<String, Long> judged() {
        var counts = new java.util.LinkedHashMap<String, Long>();
        for (var rule : RULES) {
            var adder = JUDGED.get(rule);
            counts.put(rule, adder == null ? 0 : adder.sum());
        }
        return counts;
    }

    private static void judge(String rule) {
        JUDGED.computeIfAbsent(rule, _ -> new java.util.concurrent.atomic.LongAdder()).increment();
    }

    @Override
    public String name() {
        return "dtls-srtp";
    }

    @Override
    public List<String> operations() {
        return OPERATIONS;
    }

    @Override
    public Run start(TraceContext context) throws Exception {
        return new SrtpRun(context);
    }

    /// The certificates, generated once per JVM: RSA signatures have one length, so a handshake's datagrams have the
    /// same sizes in every run of a scenario.
    private static final class Certificates {
        static final DtlsCertificate CLIENT = DtlsCertificate.generateRsa();
        static final DtlsCertificate SERVER = DtlsCertificate.generateRsa();
    }

    /// What the subject sent: an application data record.
    private static final class AppSend {
        final End from;
        final int assoc;
        final byte[] payload;
        final List<Wire> wires = new ArrayList<>();
        int deliveries;

        AppSend(End from, int assoc, byte[] payload) {
            this.from = from;
            this.assoc = assoc;
            this.payload = payload;
        }
    }

    /// What the subject sent: an RTP packet.
    private static final class RtpSend {
        final End from;
        final int assoc;
        final long ssrc;
        final long index;
        final byte[] plain;

        RtpSend(End from, int assoc, long ssrc, long index, byte[] plain) {
            this.from = from;
            this.assoc = assoc;
            this.ssrc = ssrc;
            this.index = index;
            this.plain = plain;
        }
    }

    /// One record of a datagram as read from the wire: its epoch and its sequence number, the explicit one of a
    /// plaintext header or, for a unified header, its place among the records the sender sent in that epoch, which
    /// is its record number (RFC 9147 section 4.2: one number per record, in order).
    private record Record(long epoch, long sequence) {
    }

    /// A datagram a side sent.
    private static final class Wire {
        final End from;
        final int assoc;
        final int gen;
        final List<Record> records;
        long order;
        byte[] bytes;
        int arrivals;
        AppSend app;
        RtpSend rtp;

        Wire(End from, int assoc, int gen, List<Record> records) {
            this.from = from;
            this.assoc = assoc;
            this.gen = gen;
            this.records = records;
        }
    }

    /// A send of the subject under way on the trace's thread: what the datagrams it puts on the path carry.
    private static final class Pending {
        final AppSend app;
        final RtpSend rtp;
        final List<Wire> wires = new ArrayList<>();

        Pending(AppSend app, RtpSend rtp) {
            this.app = app;
            this.rtp = rtp;
        }
    }

    /// One stream a side sends.
    private static final class Slot {
        long ssrc;
        long next;
        long highestSent = -1;
        RtpSend last;
    }

    /// One side.
    private static final class End {
        final Side side;
        final String name;
        End peer;
        SwitchableDatagramTransport path;
        DatagramTransport observed;
        volatile DtlsTransport dtls;
        volatile SrtpTransport srtp;
        volatile int assoc;
        volatile boolean closed;
        volatile long closedAtNanos = -1;
        volatile DtlsSrtpKeys keys;
        volatile Throwable failure;
        volatile long doneNanos = -1;
        volatile int localGen;
        volatile int remoteGen;
        /// Odd while the side's keys, association or open state change, so an arrival that saw it move is judged
        /// neither way.
        volatile int version;
        /// Whether the path holds the next RTP datagram the side sends instead of carrying it.
        volatile boolean holdNext;
        /// The datagram the path holds, or `null`.
        volatile byte[] held;
        final List<Duration> graces = new CopyOnWriteArrayList<>(List.of(Duration.ZERO));
        final List<Long> rekeyRealNanos = new CopyOnWriteArrayList<>(List.of(0L));
        /// The SSRCs the side had received from before each rekey, by the generation the rekey reached: the streams
        /// whose replaced keys the grace covers (`SrtpTransport.rekey`).
        final List<Set<Long>> graceStreams = new CopyOnWriteArrayList<>(List.of(Set.of()));
        final Slot[] slots = new Slot[3];
        Thread handshake;

        End(Side side, String name) {
            this.side = side;
            this.name = name;
        }

        boolean ready() {
            var transport = dtls;
            return !closed && keys != null && doneNanos >= 0 && transport.state() == DtlsState.CONNECTED;
        }
    }

    /// The deliveries of the receive calls under way on a thread, innermost last: a delivery inside the call that
    /// handed a datagram over belongs to it.
    private static final ThreadLocal<ArrayDeque<List<Object>>> FRAMES = ThreadLocal.withInitial(ArrayDeque::new);

    /// What one arrival saw before it was handed over.
    private record Snapshot(Wire wire, int version, boolean mustApp, boolean mustRtp, String mustNotRtp, String why) {
    }

    /// One run.
    private final class SrtpRun implements Run {
        private final TraceContext context;
        private final Object lock = new Object();
        private final End a = new End(Side.A, "A");
        private final End b = new End(Side.B, "B");
        private final List<TraceViolation> violations = new ArrayList<>();
        private final Set<DtlsVersion> versions;
        private final SrtpProfile profile;
        private final boolean cookies;
        private final ThreadLocal<Pending> pending = new ThreadLocal<>();
        private final Map<ByteBuffer, Wire> wires = new HashMap<>();
        private final Map<ByteBuffer, AppSend> apps = new HashMap<>();
        private final Map<ByteBuffer, RtpSend> rtps = new HashMap<>();
        private final Map<String, Long> epochs13 = new HashMap<>();
        private final Map<String, Long> recordNumbers13 = new HashMap<>();
        private final Set<String> recordNumbers12 = new HashSet<>();
        private final Map<String, Long> arrivedMax = new HashMap<>();
        private final Map<String, Long> arrivedEpoch = new HashMap<>();
        private final Map<String, Integer> rtpDeliveries = new HashMap<>();
        private final Map<String, Long> highestDelivered = new HashMap<>();
        private final Map<String, Set<Long>> receivedSsrcs = new HashMap<>();
        private final Map<String, byte[]> keystreamWire = new HashMap<>();
        private final Map<String, byte[]> keystreamPlain = new HashMap<>();
        private final Set<Long> ssrcs = new HashSet<>();
        private final Map<String, List<Wire>> recent = new HashMap<>();
        private int tag;
        private boolean rekeyed;
        private boolean restarted;
        private long sentDatagrams;
        private final Map<String, Long> sentOrder = new HashMap<>();
        private final Map<String, Long> arrivedOrder = new HashMap<>();
        private long disorder;

        /// The path a side's DTLS transport runs on: it reads every datagram the side sends and receives, and hands
        /// them on.
        private final class Observed implements DatagramTransport {
            private final End end;
            private volatile PacketReceiver receiver = (_, _) -> {
            };

            Observed(End end) {
                this.end = end;
            }

            @Override
            public void send(ByteBuffer datagram) throws IOException {
                var bytes = new byte[datagram.remaining()];
                datagram.duplicate().get(bytes);
                sent(end, bytes);
                var first = bytes.length == 0 ? 0 : bytes[0] & 0xFF;
                if (end.holdNext && first >= 128 && first <= 191) {
                    // the path holds the packet, which the subject delivers later, as a network that delays it does
                    end.holdNext = false;
                    end.held = bytes;
                    return;
                }
                end.path.send(datagram);
            }

            void arrive(ByteBuffer packet, long arrivalNanos) {
                var bytes = new byte[packet.remaining()];
                packet.duplicate().get(bytes);
                var snapshot = beforeArrival(end, bytes);
                var frame = new ArrayList<Object>();
                var frames = FRAMES.get();
                frames.push(frame);
                try {
                    receiver.receive(packet, arrivalNanos);
                } finally {
                    frames.pop();
                }
                afterArrival(end, snapshot, frame);
            }

            @Override
            public void setReceiver(PacketReceiver receiver) {
                this.receiver = receiver;
            }

            @Override
            public int maxDatagramSize() {
                return end.path.maxDatagramSize();
            }

            @Override
            public void close() {
                // a DTLS transport never closes its lower transport; the subject closes the paths
            }
        }

        SrtpRun(TraceContext context) throws Exception {
            this.context = context;
            var random = context.random();
            versions = switch (random.nextInt(3)) {
                case 0 -> Set.of(DtlsVersion.DTLS_1_2);
                case 1 -> Set.of(DtlsVersion.DTLS_1_3);
                default -> Set.of(DtlsVersion.DTLS_1_2, DtlsVersion.DTLS_1_3);
            };
            var profiles = SrtpProfile.values();
            profile = profiles[random.nextInt(profiles.length)];
            cookies = random.nextBoolean();
            a.peer = b;
            b.peer = a;
            var pair = context.pair();
            for (var end : List.of(a, b)) {
                end.path = SwitchableDatagramTransport.over(pair.end(end.side));
                var observed = new Observed(end);
                end.observed = observed;
                end.path.setReceiver(observed::arrive);
                for (var i = 0; i < end.slots.length; i++) {
                    end.slots[i] = newSlot();
                }
                end.dtls = DtlsTransport.over(end.observed, config(end));
                attachSrtp(end);
            }
            context.note("versions " + versions + ", profile " + profile + ", cookies " + cookies);
            handshake();
        }

        private DtlsConfig config(End end) {
            return DtlsConfig.of(end == a ? Certificates.CLIENT : Certificates.SERVER)
                    .withVersions(versions)
                    .withSrtpProfiles(List.of(profile))
                    .withCookieExchange(cookies)
                    .withInitialRetransmit(INITIAL_RETRANSMIT)
                    .withExporterLabels(Set.of(EXPORTER_LABEL))
                    .withRuntime(context.runtime());
        }

        private Slot newSlot() {
            var slot = new Slot();
            long ssrc;
            do {
                ssrc = context.random().nextInt() & 0xFFFF_FFFFL;
            } while (!ssrcs.add(ssrc));
            slot.ssrc = ssrc;
            slot.next = context.random().nextInt(65_536);
            return slot;
        }

        private void attachSrtp(End end) {
            var srtp = SrtpTransport.dtlsSrtp(end.dtls, SrtpOptions.DEFAULT.withReplayWindow(SRTP_WINDOW));
            var assoc = end.assoc;
            srtp.setRtpReceiver((packet, _) -> deliveredRtp(end, assoc, copy(packet)));
            end.dtls.applicationData().setReceiver((packet, _) -> deliveredApp(end, assoc, copy(packet)));
            end.srtp = srtp;
        }

        private static byte[] copy(ByteBuffer packet) {
            var bytes = new byte[packet.remaining()];
            packet.duplicate().get(bytes);
            return bytes;
        }

        private void violate(String check, String message) {
            synchronized (lock) {
                violations.add(new TraceViolation(check, message));
            }
            context.note("violation " + check + ": " + message);
        }

        private void raise() {
            synchronized (lock) {
                if (!violations.isEmpty()) {
                    throw violations.getFirst();
                }
            }
        }

        /// Runs the handshake of the current association on a thread per side, moving the clock until both ended, and
        /// checks how it ended.
        private void handshake() throws Exception {
            var started = context.scheduler().nanos();
            var unsettledBefore = context.unsettledWaits();
            var assoc = a.assoc;
            for (var end : List.of(a, b)) {
                end.keys = null;
                end.failure = null;
                end.doneNanos = -1;
                var transport = end.dtls;
                var role = end == a ? DtlsRole.CLIENT : DtlsRole.SERVER;
                var fingerprints = (end == a ? Certificates.SERVER : Certificates.CLIENT).fingerprints();
                var thread = Thread.ofPlatform().daemon().name("trace-dtls-" + end.name + "-" + assoc)
                        .unstarted(() -> {
                            try {
                                end.keys = transport.handshake(role, fingerprints, HANDSHAKE_TIMEOUT);
                            } catch (Throwable failure) {
                                end.failure = failure;
                            } finally {
                                end.doneNanos = context.scheduler().nanos();
                            }
                        });
                end.handshake = thread;
                context.quiet("the DTLS handshake of " + end.name + " in association " + assoc,
                        () -> atRest(thread, transport));
                thread.start();
            }
            var ended = context.await(() -> a.doneNanos >= 0 && b.doneNanos >= 0,
                    HANDSHAKE_TIMEOUT.plusSeconds(10));
            long losses = 0;
            for (var link : context.links()) {
                losses += link.lost();
            }
            synchronized (lock) {
                // RFC 6347 section 4.2.2 lets a receiver discard a message that comes before its turn, so a datagram
                // out of the order it was sent in costs a retransmission as a loss does
                losses += disorder;
            }
            var bound = DtlsSrtpOracles.handshakeBound(TRIPS, maxOneWayNanos(), losses,
                    INITIAL_RETRANSMIT.toNanos(), MAX_RETRANSMIT.toNanos());
            context.note("handshake " + assoc + ": " + (ended ? "ended" : "still running") + ", " + losses
                    + " datagrams lost or out of order, bound " + bound / 1_000_000 + " ms");
            // a settle that gave up waiting for a handshake thread moved the clock past work that thread had not
            // done yet, as a host too loaded to answer in the settle's limit does: the handshake's virtual time then
            // says nothing about its timers
            var timed = context.unsettledWaits() == unsettledBefore;
            if (!timed) {
                context.note("handshake " + assoc + " not timed: " + (context.unsettledWaits() - unsettledBefore)
                        + " settles gave up waiting");
            }
            if (!ended && timed) {
                violate("dtls.handshake-time", "the handshakes of association " + assoc + " did not end within "
                        + HANDSHAKE_TIMEOUT.plusSeconds(10).toSeconds() + " virtual seconds, past their own timeout of "
                        + HANDSHAKE_TIMEOUT.toSeconds() + " s");
                return;
            }
            if (!ended) {
                return;
            }
            for (var end : List.of(a, b)) {
                judge("dtls.handshake-honest");
                if (timed) {
                    judge("dtls.handshake-time");
                }
                var failure = end.failure;
                var took = end.doneNanos - started;
                if (failure == null) {
                    if (timed && took > bound) {
                        violate("dtls.handshake-time", end.name + " completed the handshake of association " + assoc
                                + " after " + took / 1_000_000 + " virtual ms, past " + bound / 1_000_000 + " ms, twice"
                                + " the retransmission bound of RFC 9147 section 5.8.2 with " + losses
                                + " datagrams lost or out of order");
                    }
                    continue;
                }
                if (failure instanceof DtlsException dtls && dtls.alert().isEmpty()) {
                    if (timed && bound < HANDSHAKE_TIMEOUT.toNanos()) {
                        violate("dtls.handshake-time", end.name + " timed out in the handshake of association "
                                + assoc + " (" + failure.getMessage() + ") although the retransmission bound of"
                                + " RFC 9147"
                                + " section 5.8.2 with " + losses + " datagrams lost or out of order is "
                                + bound / 1_000_000 + " ms");
                    }
                    continue;
                }
                violate("dtls.handshake-honest", end.name + " failed the handshake of association " + assoc + " with "
                        + failure + "; two honest endpoints over a path that changes no byte send no alert (RFC 6347"
                        + " 4.1.2.7, RFC 9147 4.5.2)");
            }
            if (a.keys != null && b.keys != null) {
                checkAgreement();
            }
        }

        /// {@return whether a handshake thread is at rest: ended, or waiting in its handshake for a datagram with none
        /// queued}
        private boolean atRest(Thread thread, DtlsTransport transport) {
            if (!thread.isAlive()) {
                return true;
            }
            var state = thread.getState();
            if (state != Thread.State.WAITING && state != Thread.State.TIMED_WAITING) {
                return false;
            }
            var stack = thread.getStackTrace();
            var polling = false;
            for (var i = 0; i + 1 < stack.length; i++) {
                if (stack[i].getClassName().equals("java.util.concurrent.LinkedBlockingQueue")
                        && stack[i].getMethodName().equals("poll")
                        && stack[i + 1].getMethodName().equals("awaitInbound")) {
                    polling = true;
                    break;
                }
            }
            return polling && inboundEmpty(transport) && thread.getState() == state;
        }

        private boolean inboundEmpty(DtlsTransport transport) {
            try {
                var field = transport.getClass().getDeclaredField("inbound");
                field.setAccessible(true);
                return ((java.util.Collection<?>) field.get(transport)).isEmpty();
            } catch (ReflectiveOperationException | RuntimeException exception) {
                return true;
            }
        }

        private long maxOneWayNanos() {
            var scenario = context.scenario();
            long most = 0;
            for (var impairment : List.of(scenario.forward(), scenario.backward())) {
                var millis = impairment.delayMillis() + impairment.jitterMillis()
                        + (impairment.reorderPermille() > 0 ? impairment.holdMillis() : 0);
                most = Math.max(most, millis);
            }
            return Math.max(1, most) * 1_000_000L;
        }

        private void checkAgreement() {
            judge("dtls.keys-agree");
            var ka = a.keys;
            var kb = b.keys;
            var version = a.dtls.negotiatedVersion();
            if (!version.equals(b.dtls.negotiatedVersion()) || version.isEmpty()
                    || !versions.contains(version.get())) {
                violate("dtls.keys-agree", "the ends negotiated " + version + " and " + b.dtls.negotiatedVersion()
                        + " out of " + versions);
            }
            if (ka.profile() != profile || kb.profile() != profile) {
                violate("dtls.keys-agree", "the ends exported keys of " + ka.profile() + " and " + kb.profile()
                        + ", the only profile offered being " + profile + " (RFC 5764 section 4.1.2)");
            }
            if (!Arrays.equals(ka.localKey(), kb.remoteKey()) || !Arrays.equals(ka.localSalt(), kb.remoteSalt())
                    || !Arrays.equals(ka.remoteKey(), kb.localKey())
                    || !Arrays.equals(ka.remoteSalt(), kb.localSalt())) {
                violate("dtls.keys-agree", "the client's and the server's SRTP master keys of one direction differ "
                        + "(RFC 5764 section 4.2)");
            }
            try {
                var ea = a.dtls.exportKeyingMaterial(EXPORTER_LABEL, null, 32);
                var eb = b.dtls.exportKeyingMaterial(EXPORTER_LABEL, null, 32);
                if (!Arrays.equals(ea, eb)) {
                    violate("dtls.keys-agree", "the ends export different material under one label (RFC 5705 section 4,"
                            + " RFC 8446 section 7.5)");
                }
            } catch (IllegalStateException refused) {
                if (a.ready() && b.ready()) {
                    violate("dtls.keys-agree", "a connected association refused to export: " + refused.getMessage());
                }
            }
        }

        @Override
        public void apply(int operation, int argument) throws Exception {
            raise();
            switch (OPERATIONS.get(operation)) {
                case "wait" -> {
                }
                case "data-a" -> burst(a, argument, true);
                case "data-b" -> burst(b, argument, true);
                case "rtp-a" -> burst(a, argument, false);
                case "rtp-b" -> burst(b, argument, false);
                case "jump-a" -> rtp(a, argument, 0x4000 + 64L * argument);
                case "jump-b" -> rtp(b, argument, 0x4000 + 64L * argument);
                case "resend-a" -> resend(a, argument);
                case "resend-b" -> resend(b, argument);
                case "reuse-a" -> reuse(a, argument);
                case "reuse-b" -> reuse(b, argument);
                case "key-update-a" -> keyUpdate(a, argument);
                case "key-update-b" -> keyUpdate(b, argument);
                case "rekey" -> rekey(argument);
                case "migrate" -> migrate(argument);
                case "retire" -> retire();
                case "restart" -> restart();
                case "churn-a" -> churn(a, argument);
                case "churn-b" -> churn(b, argument);
                case "close-a" -> close(a);
                case "close-b" -> close(b);
                case "clock-jump" -> context.advance(Duration.ofSeconds(argument));
                case "replay-a" -> replay(a, argument);
                case "replay-b" -> replay(b, argument);
                default -> throw new IllegalArgumentException("operation " + operation);
            }
            raise();
        }

        private boolean bothReady(End end) {
            return end.ready() && end.peer.ready() && end.assoc == end.peer.assoc;
        }

        private byte[] tagged(int length) {
            var bytes = new byte[length];
            var value = ++tag;
            for (var i = 0; i < length; i++) {
                bytes[i] = (byte) (i < 4 ? value >>> (24 - 8 * i) : value * 31 + i);
            }
            return bytes;
        }

        /// Sends `1 + argument % 8` records of `8 + 16 * (argument / 8)` bytes, or as many RTP packets of the stream
        /// `argument / 8 % 3` with payloads of `4 + 8 * (argument / 8)` bytes: bursts, so that the links reorder,
        /// duplicate and lose records and packets of one epoch and stream among each other.
        private void burst(End end, int argument, boolean data) {
            var count = 1 + argument % 8;
            var shape = argument / 8;
            for (var i = 0; i < count; i++) {
                if (data) {
                    data(end, 16 * shape);
                } else {
                    send(end, shape % end.slots.length, 8 * shape, 0);
                }
            }
        }

        private void data(End end, int argument) {
            if (!bothReady(end)) {
                context.note("no connected association for data from " + end.name);
                return;
            }
            var payload = tagged(8 + argument);
            var app = new AppSend(end, end.assoc, payload);
            synchronized (lock) {
                apps.put(ByteBuffer.wrap(payload), app);
            }
            var sending = new Pending(app, null);
            pending.set(sending);
            try {
                end.dtls.applicationData().send(ByteBuffer.wrap(payload.clone()));
            } catch (IOException failure) {
                if (end.ready()) {
                    violate("dtls.send", end.name + " refused application data while connected: " + failure);
                }
            } finally {
                pending.remove();
            }
            if (sending.wires.size() != 1) {
                context.note("application data from " + end.name + " left in " + sending.wires.size() + " datagrams");
            }
        }

        private byte[] rtpPacket(Slot slot, long index, byte[] payload) {
            var packet = new byte[12 + payload.length];
            packet[0] = (byte) 0x80;
            packet[1] = 96;
            packet[2] = (byte) (index >>> 8);
            packet[3] = (byte) index;
            var timestamp = index * 960;
            for (var i = 0; i < 4; i++) {
                packet[4 + i] = (byte) (timestamp >>> (24 - 8 * i));
                packet[8 + i] = (byte) (slot.ssrc >>> (24 - 8 * i));
            }
            System.arraycopy(payload, 0, packet, 12, payload.length);
            return packet;
        }

        private boolean srtpReady(End end) {
            return bothReady(end) && end.srtp.isKeyed() && end.peer.srtp.isKeyed();
        }

        private void rtp(End end, int argument, long jump) {
            send(end, argument % end.slots.length, argument, jump);
        }

        /// Sends one RTP packet of a stream with a payload of `4 + size` bytes, after a forward jump of its sequence.
        private void send(End end, int stream, int size, long jump) {
            if (!srtpReady(end)) {
                context.note("no keyed SRTP for RTP from " + end.name);
                return;
            }
            var slot = end.slots[stream];
            var index = slot.next + jump;
            if (slot.highestSent < 0) {
                // a stream's first packet carries rollover counter 0 on both sides (RFC 3711 section 3.3.1)
                index &= 0xFFFF;
            }
            slot.next = index + 1;
            var plain = rtpPacket(slot, index, tagged(4 + size));
            var packet = new RtpSend(end, end.assoc, slot.ssrc, index, plain);
            slot.last = packet;
            slot.highestSent = Math.max(slot.highestSent, index);
            if (!protect(end, packet, plain)) {
                violate("srtp.send", end.name + " refused a fresh index " + index + " of SSRC " + slot.ssrc
                        + " while keyed (RFC 3711 section 3.3.1)");
            }
        }

        /// {@return whether the side's SRTP layer took the packet}
        private boolean protect(End end, RtpSend packet, byte[] plain) {
            synchronized (lock) {
                rtps.putIfAbsent(ByteBuffer.wrap(plain), packet);
            }
            var sending = new Pending(null, packet);
            pending.set(sending);
            try {
                var buffer = ByteBuffer.allocate(plain.length + end.srtp.protectionOverhead() + 64);
                buffer.put(plain).flip();
                end.srtp.sendRtp(buffer);
                return true;
            } catch (IOException refused) {
                context.note("SRTP send refused: " + refused.getMessage());
                if (!sending.wires.isEmpty()) {
                    violate("srtp.keystream-once", end.name + " put " + sending.wires.size()
                            + " datagrams on the path for a packet it refused");
                }
                return false;
            } finally {
                pending.remove();
            }
        }

        private void resend(End end, int argument) {
            var slot = end.slots[argument % end.slots.length];
            if (!srtpReady(end) || slot.last == null || slot.last.assoc != end.assoc) {
                context.note("nothing to resend from " + end.name);
                return;
            }
            var last = slot.last;
            byte[] used;
            synchronized (lock) {
                used = keystreamPlain.get(keystreamKey(end, end.assoc, end.localGen, slot.ssrc, last.index));
            }
            var other = used != null && !Arrays.equals(used, last.plain);
            if (other) {
                judge("srtp.keystream-once");
            }
            var taken = protect(end, last, last.plain.clone());
            if (!taken && !other) {
                violate("srtp.keystream-once", end.name + " refused to resend the same bytes under their index "
                        + last.index + " (RFC 3711 section 9.1 forbids only other bytes)");
            } else if (taken && other) {
                violate("srtp.keystream-once", end.name + " protected other bytes under index " + last.index
                        + " of SSRC " + slot.ssrc + ", already used under the same key (RFC 3711 section 9.1, RFC 7714"
                        + " section 8.4)");
            }
        }

        private void reuse(End end, int argument) {
            var slot = end.slots[argument % end.slots.length];
            if (!srtpReady(end) || slot.last == null || slot.last.assoc != end.assoc) {
                context.note("nothing to reuse from " + end.name);
                return;
            }
            var last = slot.last;
            var plain = rtpPacket(slot, last.index, tagged(4 + argument));
            var other = new RtpSend(end, end.assoc, slot.ssrc, last.index, plain);
            String used;
            synchronized (lock) {
                used = keystreamPlain.containsKey(keystreamKey(end, end.assoc, end.localGen, slot.ssrc, last.index))
                        ? "used" : null;
            }
            if (used != null) {
                judge("srtp.keystream-once");
            }
            var taken = protect(end, other, plain);
            if (taken && used != null) {
                violate("srtp.keystream-once", end.name + " protected other bytes under index " + last.index
                        + " of SSRC " + slot.ssrc + ", already used under the same key (RFC 3711 section 9.1, RFC 7714"
                        + " section 8.4)");
            }
        }

        private void keyUpdate(End end, int argument) throws IOException {
            if (!bothReady(end)) {
                context.note("no connected association for a KeyUpdate from " + end.name);
                return;
            }
            var version = end.dtls.negotiatedVersion().orElseThrow();
            if (version == DtlsVersion.DTLS_1_2) {
                judge("dtls.key-update-12");
            }
            var sending = new Pending(null, null);
            pending.set(sending);
            try {
                end.dtls.updateKeys((argument & 1) != 0);
                if (version == DtlsVersion.DTLS_1_2) {
                    violate("dtls.key-update-12", end.name + " accepted a KeyUpdate in DTLS 1.2, which has none");
                }
            } catch (IllegalStateException refused) {
                context.note("KeyUpdate refused: " + refused.getMessage());
            } finally {
                pending.remove();
            }
            if (version == DtlsVersion.DTLS_1_2 && !sending.wires.isEmpty()) {
                violate("dtls.key-update-12", end.name + " sent " + sending.wires.size() + " datagrams for a KeyUpdate "
                        + "in DTLS 1.2");
            }
        }

        private void rekey(int argument) {
            if (!srtpReady(a)) {
                context.note("no keyed SRTP to rekey");
                return;
            }
            var keys = a.keys;
            var suite = keys.profile().suite();
            var keyLength = keys.localKey().length;
            var saltLength = keys.localSalt().length;
            var forA = SrtpMasterKey.of(suite, randomBytes(keyLength), randomBytes(saltLength));
            var forB = SrtpMasterKey.of(suite, randomBytes(keyLength), randomBytes(saltLength));
            var grace = (argument & 1) == 0 ? Duration.ZERO : LONG_GRACE;
            rekeyed = true;
            for (var end : List.of(a, b)) {
                end.holdNext = true;
                send(end, 0, 8, 0);
                end.holdNext = false;
            }
            for (var end : List.of(a, b)) {
                end.version++;
                try {
                    end.srtp.rekey(end == a ? SrtpKeying.directional(forA, forB) : SrtpKeying.directional(forB, forA),
                            grace);
                    end.localGen++;
                    end.remoteGen++;
                    end.graces.add(grace);
                    synchronized (lock) {
                        end.graceStreams.add(Set.copyOf(receivedSsrcs.getOrDefault(receiverKey(end, end.assoc),
                                Set.of())));
                    }
                    end.rekeyRealNanos.add(System.nanoTime());
                } catch (IllegalArgumentException | IllegalStateException refused) {
                    violate("srtp.rekey", end.name + " refused a rekey of the same form: " + refused);
                } finally {
                    end.version++;
                }
            }
            context.note("rekeyed with a grace of " + grace.toMillis() + " ms");
            for (var end : List.of(a, b)) {
                var held = end.held;
                end.held = null;
                if (held != null) {
                    // a packet under the replaced key that reaches the peer after its rekey: refused without grace,
                    // delivered within it
                    deliver(end.peer, held);
                }
            }
        }

        /// Hands a datagram to a side as its path would, on the trace's thread, between deliveries of the links.
        private void deliver(End to, byte[] bytes) {
            ((Observed) to.observed).arrive(ByteBuffer.wrap(bytes.clone()), context.scheduler().nanos());
        }

        /// Delivers again to a side one of the last 64 datagrams its peer sent, as a network that duplicates or holds a
        /// datagram for long does: with an odd argument, one that has not arrived yet when there is one.
        private void replay(End to, int argument) {
            List<Wire> candidates;
            synchronized (lock) {
                var sent = recent.getOrDefault(to.peer.name, List.of());
                candidates = (argument & 1) == 0 ? List.copyOf(sent)
                        : sent.stream().filter(wire -> wire.arrivals == 0).toList();
                if (candidates.isEmpty()) {
                    candidates = List.copyOf(sent);
                }
            }
            if (candidates.isEmpty()) {
                context.note("nothing to replay to " + to.name);
                return;
            }
            var wire = candidates.get(candidates.size() - 1 - (argument / 2) % candidates.size());
            context.note("replays to " + to.name + " datagram " + wire.order + " of " + wire.bytes.length + " bytes");
            deliver(to, wire.bytes);
        }

        private byte[] randomBytes(int length) {
            var bytes = new byte[length];
            context.random().nextBytes(bytes);
            return bytes;
        }

        private void migrate(int argument) {
            var pair = context.pair(MTUS[argument % MTUS.length]);
            for (var end : List.of(a, b)) {
                try {
                    end.path.switchTo(pair.end(end.side));
                } catch (IllegalStateException closed) {
                    context.note("no migration of " + end.name + ": " + closed.getMessage());
                }
            }
        }

        private void retire() {
            for (var end : List.of(a, b)) {
                for (var path : end.path.draining()) {
                    end.path.retire(path);
                }
            }
        }

        private void restart() throws Exception {
            if (a.closed || b.closed || a.doneNanos < 0 || b.doneNanos < 0) {
                context.note("no restart: a side is closed or handshaking");
                return;
            }
            restarted = true;
            for (var end : List.of(a, b)) {
                end.version++;
                var next = end.dtls.restart();
                end.srtp.close();
                end.dtls = next;
                end.assoc++;
                end.localGen = 0;
                end.remoteGen = 0;
                end.graces.clear();
                end.graces.add(Duration.ZERO);
                end.rekeyRealNanos.clear();
                end.rekeyRealNanos.add(0L);
                end.graceStreams.clear();
                end.graceStreams.add(Set.of());
                for (var slot : end.slots) {
                    slot.last = null;
                    slot.highestSent = -1;
                }
                attachSrtp(end);
                end.version++;
            }
            handshake();
        }

        private void churn(End end, int argument) {
            var index = argument % end.slots.length;
            var old = end.slots[index];
            if (!end.closed && end.srtp.isKeyed()) {
                end.srtp.retireSendSource(old.ssrc);
            }
            end.slots[index] = newSlot();
        }

        private void close(End end) {
            if (end.closed) {
                return;
            }
            end.version++;
            end.srtp.close();
            end.dtls.close();
            end.closed = true;
            end.closedAtNanos = context.scheduler().nanos();
            end.version++;
        }

        private static String keystreamKey(End from, int assoc, int gen, long ssrc, long index) {
            return from.name + "/" + assoc + "/" + gen + "/" + ssrc + "/" + index;
        }

        private static String receiverKey(End to, int assoc) {
            return to.name + "/" + assoc;
        }

        /// Reads a datagram a side puts on its path.
        void sent(End from, byte[] bytes) {
            var current = pending.get();
            synchronized (lock) {
                sentDatagrams++;
                var first = bytes.length == 0 ? -1 : bytes[0] & 0xFF;
                var records = new ArrayList<Record>();
                if (first >= 20 && first <= 63) {
                    var headers = DtlsSrtpOracles.headers(bytes);
                    judge("dtls.wire-parses");
                    if (headers == null) {
                        violate("dtls.wire-parses", from.name + " sent a DTLS datagram of " + bytes.length
                                + " bytes that is no sequence of whole records (RFC 6347 4.1, RFC 9147 4): "
                                + java.util.HexFormat.of().formatHex(bytes, 0, Math.min(32, bytes.length)));
                    } else {
                        var sender = from.name + "/" + from.assoc;
                        for (var header : headers) {
                            if (header.unified()) {
                                var epoch = DtlsSrtpOracles.epoch(header.epoch(), epochs13.getOrDefault(sender, 2L));
                                epochs13.merge(sender, epoch, Math::max);
                                var number = recordNumbers13.merge(sender + "/" + epoch, 1L, Long::sum) - 1;
                                records.add(new Record(epoch, number));
                            } else {
                                records.add(new Record(header.epoch(), header.sequence()));
                                if (header.epoch() > 0) {
                                    judge("dtls.record-number-once");
                                }
                                if (header.epoch() > 0 && !recordNumbers12.add(sender + "/" + header.epoch() + "/"
                                        + header.sequence())) {
                                    violate("dtls.record-number-once", from.name + " sent two records of epoch "
                                            + header.epoch() + " under sequence number " + header.sequence()
                                            + " (RFC 6347 section 4.1)");
                                }
                            }
                        }
                    }
                }
                var wire = new Wire(from, from.assoc, from.localGen, records);
                wire.order = sentOrder.merge(from.name, 1L, Long::sum);
                if (current != null) {
                    current.wires.add(wire);
                    if (current.app != null) {
                        wire.app = current.app;
                        current.app.wires.add(wire);
                    }
                    if (current.rtp != null && first >= 128 && first <= 191) {
                        wire.rtp = current.rtp;
                        var key = keystreamKey(from, current.rtp.assoc, wire.gen, current.rtp.ssrc,
                                current.rtp.index);
                        judge("srtp.keystream-once");
                        var before = keystreamWire.putIfAbsent(key, bytes);
                        if (before != null && !Arrays.equals(before, bytes)) {
                            violate("srtp.keystream-once", from.name + " sent two different datagrams under one key, "
                                    + "SSRC " + current.rtp.ssrc + " and index " + current.rtp.index
                                    + " (RFC 3711 section 9.1)");
                        }
                        keystreamPlain.putIfAbsent(key, current.rtp.plain);
                    }
                }
                wire.bytes = bytes;
                wires.putIfAbsent(ByteBuffer.wrap(bytes), wire);
                var mine = recent.computeIfAbsent(from.name, _ -> new ArrayList<>());
                mine.add(wire);
                if (mine.size() > 64) {
                    mine.removeFirst();
                }
            }
        }

        /// Judges, before Parley sees it, what an arriving datagram must become.
        Snapshot beforeArrival(End to, byte[] bytes) {
            synchronized (lock) {
                var wire = wires.get(ByteBuffer.wrap(bytes));
                var version = to.version;
                if (wire == null || wire.from == to) {
                    return new Snapshot(wire, version, false, false, null, "unknown");
                }
                wire.arrivals++;
                var mustApp = false;
                var why = "";
                var arrivals = receiverKey(to, wire.assoc) + "/" + wire.from.name;
                if (wire.app != null) {
                    var app = wire.app;
                    var epochs = wire.records.stream().mapToLong(Record::epoch).distinct().count();
                    if (app.deliveries == 0 && app.wires.size() == 1 && epochs == 1 && !to.closed
                            && to.assoc == wire.assoc && to.ready() && (version & 1) == 0) {
                        var epoch = wire.records.getFirst().epoch();
                        var sequence = wire.records.stream().mapToLong(Record::sequence).min().orElse(-1);
                        var newest = arrivedEpoch.getOrDefault(arrivals, -1L);
                        var highest = arrivedMax.getOrDefault(arrivals + "/" + epoch, -1L);
                        if (sequence >= 0 && newest <= epoch
                                && (sequence > highest || highest - sequence < DTLS_WINDOW)) {
                            judge("dtls.delivered-once-or-lost");
                            mustApp = true;
                            why = "record " + epoch + "/" + sequence + ", highest arrived " + highest;
                        }
                    }
                }
                var mustRtp = false;
                String mustNot = null;
                if (wire.rtp != null && (version & 1) == 0) {
                    var packet = wire.rtp;
                    var stream = receiverKey(to, packet.assoc) + "/" + packet.ssrc;
                    if (to.assoc != packet.assoc) {
                        mustNot = "the receiver is in association " + to.assoc + ", the packet of " + packet.assoc;
                    } else if (wire.gen > to.remoteGen) {
                        mustNot = "the packet is under key " + wire.gen + ", the receiver holds " + to.remoteGen;
                    } else if (wire.gen < to.remoteGen && retiredWithoutGrace(to, wire.gen)) {
                        mustNot = "the receiver replaced key " + wire.gen + " with no grace";
                    } else if (wire.gen == to.remoteGen - 1
                            && !to.graceStreams.get(to.remoteGen).contains(packet.ssrc)) {
                        mustNot = "the receiver replaced key " + wire.gen + " before it received from the stream, whose"
                                + " packets then authenticate under the new key only (SrtpTransport.rekey)";
                    }
                    if (mustNot != null) {
                        judge("srtp.retired-key");
                    }
                    var keyHeld = wire.gen == to.remoteGen || wire.gen == to.remoteGen - 1
                            && to.graceStreams.get(to.remoteGen).contains(packet.ssrc)
                            && to.graces.get(to.remoteGen).compareTo(GRACE_MARGIN) > 0
                            && System.nanoTime() - to.rekeyRealNanos.get(to.remoteGen)
                            < to.graces.get(to.remoteGen).minus(GRACE_MARGIN).toNanos();
                    if (mustNot == null && keyHeld && !to.closed && to.srtp.isKeyed() && (version & 1) == 0
                            && rtpDeliveries.getOrDefault(stream + "/" + packet.index, 0) == 0) {
                        var highest = highestDelivered.getOrDefault(stream, -1L);
                        var estimate = DtlsSrtpOracles.estimate(highest, (int) (packet.index & 0xFFFF));
                        if (estimate == packet.index
                                && (packet.index > highest || highest - packet.index < SRTP_WINDOW)) {
                            judge("srtp.delivered-once-or-lost");
                            mustRtp = true;
                            why = "index " + packet.index + ", highest delivered " + highest;
                        }
                    }
                }
                var highestOrder = arrivedOrder.getOrDefault(to.name, 0L);
                if (wire.order != highestOrder + 1) {
                    disorder++;
                }
                arrivedOrder.merge(to.name, wire.order, Math::max);
                for (var record : wire.records) {
                    arrivedEpoch.merge(arrivals, record.epoch(), Math::max);
                    arrivedMax.merge(arrivals + "/" + record.epoch(), record.sequence(), Math::max);
                }
                return new Snapshot(wire, version, mustApp, mustRtp, mustNot, why);
            }
        }

        private boolean retiredWithoutGrace(End to, int gen) {
            for (var reached = gen + 1; reached <= to.remoteGen; reached++) {
                if (to.graces.get(reached).isZero()) {
                    return true;
                }
            }
            return false;
        }

        /// Judges what an arrival became.
        void afterArrival(End to, Snapshot snapshot, List<Object> delivered) {
            var wire = snapshot.wire();
            if (wire == null || to.version != snapshot.version()) {
                return;
            }
            if (snapshot.mustApp() && !delivered.contains(wire.app)) {
                violate("dtls.delivered-once-or-lost", to.name + " got application data of " + wire.app.payload.length
                        + " bytes from " + wire.from.name + " and did not deliver it (" + snapshot.why() + "; RFC 6347"
                        + " 4.1.2.6: a window of at least 32; RFC 9147 8: pre-update keys kept)");
            }
            if (snapshot.mustRtp() && !delivered.contains(wire.rtp)) {
                violate("srtp.delivered-once-or-lost", to.name + " got an SRTP packet of SSRC " + wire.rtp.ssrc
                        + " from " + wire.from.name + " and did not deliver it (" + snapshot.why() + "; RFC 3711 3.3.1"
                        + " and Appendix A, a window of " + SRTP_WINDOW + ")");
            }
            if (snapshot.mustNotRtp() != null && delivered.contains(wire.rtp)) {
                violate("srtp.retired-key", to.name + " delivered an SRTP packet of SSRC " + wire.rtp.ssrc + " index "
                        + wire.rtp.index + " it holds no key for: " + snapshot.mustNotRtp());
            }
        }

        private void frame(Object delivery) {
            var frames = FRAMES.get();
            if (!frames.isEmpty()) {
                frames.peek().add(delivery);
            }
        }

        /// A side's DTLS transport of association `assoc` delivered application data.
        private void deliveredApp(End to, int assoc, byte[] payload) {
            synchronized (lock) {
                var app = apps.get(ByteBuffer.wrap(payload));
                judge("dtls.data-once");
                judge("dtls.data-intact");
                judge("dtls.close-quiet");
                if (to.closed || to.assoc != assoc) {
                    violate("dtls.close-quiet", to.name + "'s association " + assoc
                            + " delivered application data after " + (to.closed ? "it closed" : "it was replaced"));
                }
                if (app == null || app.from == to || app.assoc != assoc) {
                    violate("dtls.data-intact", to.name + " delivered " + payload.length + " bytes of application data "
                            + "the peer did not send in association " + assoc);
                    return;
                }
                if (++app.deliveries > 1) {
                    violate("dtls.data-once", to.name + " delivered one application data record " + app.deliveries
                            + " times (RFC 6347 4.1.2.6, RFC 9147 4.5.1)");
                }
                frame(app);
            }
        }

        /// A side's SRTP transport of association `assoc` delivered an RTP packet.
        private void deliveredRtp(End to, int assoc, byte[] plain) {
            synchronized (lock) {
                var packet = rtps.get(ByteBuffer.wrap(plain));
                judge("srtp.replay");
                judge("srtp.data-intact");
                judge("srtp.retired-key");
                if (to.closed || to.assoc != assoc) {
                    violate("dtls.close-quiet", to.name + "'s SRTP of association " + assoc
                            + " delivered a packet after " + (to.closed ? "it closed" : "it was replaced"));
                }
                if (packet == null || packet.from == to) {
                    violate("srtp.data-intact", to.name + " delivered an RTP packet of " + plain.length + " bytes the "
                            + "peer did not send");
                    return;
                }
                if (packet.assoc != assoc) {
                    violate("srtp.retired-key", to.name + "'s SRTP of association " + assoc + " delivered a packet of "
                            + "association " + packet.assoc);
                }
                var stream = receiverKey(to, assoc) + "/" + packet.ssrc;
                var times = rtpDeliveries.merge(stream + "/" + packet.index, 1, Integer::sum);
                if (times > 1) {
                    violate("srtp.replay", to.name + " delivered index " + packet.index + " of SSRC " + packet.ssrc
                            + " " + times + " times (RFC 3711 section 3.3.2)");
                }
                highestDelivered.merge(stream, packet.index, Math::max);
                receivedSsrcs.computeIfAbsent(receiverKey(to, assoc), _ -> new HashSet<>()).add(packet.ssrc);
                frame(packet);
            }
        }

        @Override
        public void check() throws Exception {
            context.settle();
            raise();
            var clean = !context.scenario().forward().impairs() && !context.scenario().backward().impairs();
            for (var end : List.of(a, b)) {
                var peer = end.peer;
                if (end.closed && !peer.closed && clean && peer.keys != null && peer.assoc == end.assoc) {
                    judge("dtls.close-answered");
                    var answered = context.await(() -> peer.dtls.state() == DtlsState.CLOSED, Duration.ofSeconds(5));
                    if (!answered) {
                        violate("dtls.close-answered", peer.name + " is " + peer.dtls.state() + " 5 virtual s after "
                                + end.name + " closed over a path that impairs nothing (RFC 5246 section 7.2.1)");
                    }
                }
            }
            checkIndexes();
            if (clean && !rekeyed && !restarted) {
                for (var end : List.of(a, b)) {
                    judge("dtls.auth-clean");
                    var dtlsFailures = end.dtls.statistics().authenticationFailures();
                    var srtpFailures = end.srtp.statistics().authenticationFailures();
                    if (dtlsFailures != 0 || srtpFailures != 0) {
                        violate("dtls.auth-clean", end.name + " counted " + dtlsFailures + " DTLS and " + srtpFailures
                                + " SRTP authentication failures on a path that impairs nothing");
                    }
                }
            }
            raise();
            for (var end : List.of(a, b)) {
                close(end);
            }
            context.settle();
            long before;
            synchronized (lock) {
                before = sentDatagrams;
            }
            context.advance(Duration.ofSeconds(60));
            long after;
            synchronized (lock) {
                after = sentDatagrams;
            }
            judge("dtls.close-quiet");
            if (after != before) {
                violate("dtls.close-quiet", (after - before) + " datagrams sent in the 60 virtual s after both sides "
                        + "closed");
            }
            raise();
        }

        private void checkIndexes() {
            for (var end : List.of(a, b)) {
                if (end.closed || end.keys == null || !end.srtp.isKeyed()) {
                    continue;
                }
                for (var slot : end.slots) {
                    if (slot.highestSent < 0) {
                        continue;
                    }
                    judge("srtp.indexes-agree");
                    var index = end.srtp.rtpIndex(slot.ssrc, true);
                    if (index != slot.highestSent) {
                        violate("srtp.indexes-agree", end.name + " reports index " + index + " for SSRC " + slot.ssrc
                                + " it sent up to index " + slot.highestSent + " (RFC 3711 section 3.3.1)");
                    }
                }
                Set<Long> received;
                synchronized (lock) {
                    received = Set.copyOf(receivedSsrcs.getOrDefault(receiverKey(end, end.assoc), Set.of()));
                }
                for (var ssrc : received) {
                    long highest;
                    synchronized (lock) {
                        highest = highestDelivered.getOrDefault(receiverKey(end, end.assoc) + "/" + ssrc, -1L);
                    }
                    judge("srtp.indexes-agree");
                    var index = end.srtp.rtpIndex(ssrc, false);
                    if (index != highest) {
                        violate("srtp.indexes-agree", end.name + " reports index " + index + " for SSRC " + ssrc
                                + " it received, whose highest delivered index is " + highest
                                + " (RFC 3711 section 3.3.1)");
                    }
                }
            }
        }

        @Override
        public void close() {
            for (var end : List.of(a, b)) {
                try {
                    if (end.srtp != null) {
                        end.srtp.close();
                    }
                    if (end.dtls != null) {
                        end.dtls.close();
                    }
                    if (end.path != null) {
                        end.path.close();
                    }
                } catch (RuntimeException exception) {
                    context.note("close of " + end.name + " failed: " + exception);
                }
                var thread = end.handshake;
                if (thread != null) {
                    try {
                        thread.join(Duration.ofSeconds(5));
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                    }
                }
            }
        }
    }
}
