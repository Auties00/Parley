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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.LongAdder;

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
/// `clock-jump` (the clock moves `argument` seconds more); `wrap-a`, `wrap-b` (the stream `argument % 3` of the side
/// sends packets in forward jumps of at most `2^14` up to the last sequence number before `2^16`, then the one after
/// it).
///
/// Rules, each with the definition of right it takes ([#RULES] lists them with it): an RFC, an invariant, or, marked
/// as such, a contract Parley documents, which no RFC defines:
///
/// - `dtls.handshake-honest`: two honest endpoints over a path that never changes a byte send no alert, so a
///   handshake either completes or times out without one (RFC 6347 section 4.1.2.7, RFC 9147 section 4.5.2);
/// - `dtls.handshake-time`: it completes within twice the bound of the retransmission rule (RFC 9147 section 5.8.2:
///   a 400 ms initial timer for DTLS-SRTP, doubling, capped at 60 s) given the datagrams the links lost
///   ([DtlsSrtpOracles#handshakeBound]), and times out only when that bound passes the timeout; a handshake during
///   which a settle gave up waiting is not timed, and counts as a skipped verdict of this rule and of the next one;
/// - `dtls.retransmit-backoff`: a handshake message sent again on the timer, with no datagram from the peer since
///   its last transmission, waits at least the timer, which starts at 400 ms and doubles at each such expiry in a
///   row up to 60 s (RFC 6347 section 4.2.4.1, RFC 9147 section 5.8.2); the plaintext handshake messages of epoch 0
///   are read on the wire by their `message_seq`;
/// - `dtls.retransmit-once`: at one instant a sender puts each plaintext handshake fragment on the wire at most once
///   for the timer and once more for each datagram that reached it at that instant, since one expiry of the timer,
///   or one arrival that makes the sender repeat its flight, sends the flight once (RFC 6347 section 4.2.4, RFC 9147
///   section 5.8);
/// - `dtls.keys-agree`: both ends agree on the version, the SRTP profile, each direction's master key and salt (RFC
///   5764 section 4.2) and the material of an exporter label (RFC 5705 section 4, RFC 8446 section 7.5);
/// - `dtls.keys-derived`: the SRTP keys and the exporter output are what the RFCs derive from what the wire carries
///   and the ephemeral private keys the harness generated ([RecordedKeyPairs]), none of it read from Parley: the
///   handshake messages are reassembled from their fragments on the wire, the DTLS 1.3 ones of epoch 2 opened with
///   the handshake traffic keys derived here; the (EC)DHE shared secret is the JDK's key agreement of the two key
///   shares or key exchange messages (RFC 8446 section 7.4.2, RFC 8422 section 5.10); the DTLS 1.2 master secret is
///   the PRF over the session hash when both hellos carry `extended_master_secret` (RFC 7627 section 4) and over the
///   randoms otherwise (RFC 5246 section 8.1), its exporter the PRF over the master secret (RFC 5705 section 4); the
///   DTLS 1.3 key schedule is RFC 8446 section 7.1 over the transcript of RFC 9147 section 5.2, with the
///   `message_hash` of a `HelloRetryRequest` (RFC 8446 section 4.4.1), its exporter `HKDF-Expand-Label` over each
///   label's secret (RFC 8446 section 7.5, RFC 9147 section 5.9); the client's write key and salt come first (RFC
///   5764 section 4.2);
/// - `dtls.record-keys`: every DTLS 1.3 record a sender puts on the wire in epoch 2 or later authenticates under the
///   write key and IV of its epoch, derived here: the handshake traffic secrets for epoch 2, the application traffic
///   secrets for epoch 3, and for each later epoch the next secret of RFC 8446 section 7.2 (RFC 8446 section 7.3,
///   RFC 9147 sections 4, 4.2.3 and 8), and no two records are protected under one key and nonce (RFC 8446 section
///   5.3, RFC 5116 section 3.1); a record that fails is tried under the keys of the sender's other epochs, to name
///   the ones it used;
/// - `dtls.delivered-once-or-lost`: an application data record whose datagram reaches its peer while both ends are
///   connected in its association is delivered, unless its sequence number is 32 or more behind the highest the peer
///   can have seen in its epoch (the minimum window, RFC 6347 section 4.1.2.6) or a record of a newer epoch reached
///   the peer first (RFC 9147 section 8: the pre-update keys are kept until a record under the new ones arrives);
/// - `dtls.data-once`, `dtls.data-intact`: no record is delivered twice (RFC 6347 section 4.1.2.6, RFC 9147 section
///   4.5.1) and every delivered record is one the peer sent in that association, byte for byte;
/// - `dtls.record-number-once`: no sender puts two records of one epoch, past epoch 0, under one record number (RFC
///   6347 section 4.1: "any given sequence/epoch pair is unique"; RFC 9147 section 4 and RFC 8446 section 5.3, whose
///   per-record nonce it is); epoch 0 is left out, since a HelloVerifyRequest repeats the ClientHello's (section
///   4.2.1); DTLS 1.3 encrypts the number, which is read back with the record number key of each epoch (RFC 9147
///   section 4.2.3), derived as `dtls.record-keys` derives the epoch's keys, and chosen among the numbers with the
///   header's low bits as the one under which the record authenticates;
/// - `dtls.wire-parses`: every datagram classified as DTLS (RFC 7983) is a sequence of whole records;
/// - `dtls.send`: a side connected in its association takes the application data it is given (the `DtlsTransport`
///   contract); `srtp.send`: a keyed side takes a packet under a fresh index (RFC 3711 section 3.3.1); `srtp.rekey`: a
///   keyed side takes new master keys of its suite (the `SrtpTransport.rekey` contract); `srtp.rollover`: a keyed
///   side takes a packet of a stream that already sent one under a lower rollover counter, so that its index crosses
///   `2^16` (RFC 3711 section 3.3.1); a third of the streams start within four packets of the wrap, so that bursts
///   cross it;
/// - `srtp.delivered-once-or-lost`: an SRTP packet that reaches its peer is delivered when the peer is keyed under
///   its key, the peer's estimate of its index from the highest index it authenticated is the index it was sent under
///   (RFC 3711 section 3.3.1 and Appendix A), and the index is not 64 or more behind that highest one (the window this
///   subject configures, RFC 3711 section 3.3.2);
/// - `srtp.grace`, Parley's contract (`SrtpTransport.rekey`), not an RFC's, since RFC 3711 defines no grace: a packet
///   under the key a rekey replaced is delivered as the previous rule says while the grace runs, for a stream the
///   receiver received from before the rekey, and never when the rekey gave no grace or the stream had sent nothing
///   before it;
/// - `srtp.replay`, `srtp.data-intact`: no index of a stream is delivered twice, and every delivered packet is one the
///   peer sent, byte for byte (RFC 3711 section 3.3.2);
/// - `srtp.keystream-once`: no two different datagrams are sent under one key, SSRC and index, and other bytes under an
///   index already used are refused (RFC 3711 section 9.1, RFC 7714 section 8.4);
/// - `srtp.retired-key`: a packet under a key the receiver does not hold yet, or under another association's keys,
///   is never delivered;
/// - `srtp.indexes-agree`: each side's index of a stream it sends is the index the subject sent last, and of a stream
///   it receives the highest index it delivered (RFC 3711 section 3.3.1);
/// - `dtls.auth-clean`: on a path that impairs nothing, until the first rekey or restart, no record and no packet fails
///   authentication;
/// - `dtls.close-quiet`: a closed side delivers nothing, and once both sides are closed nothing is sent for 60 virtual
///   seconds (the `DtlsTransport.close` contract: it stops the timer);
/// - `dtls.close-detached`: a transport no longer receives from the lower transport once closed or replaced by
///   `restart()`: the receiver it set on the lower transport is gone (the `DtlsTransport.close` and `restart`
///   contracts);
/// - `dtls.close-answered`: on a path that impairs nothing, a peer still connected answers a `close_notify` and closes
///   (RFC 5246 section 7.2.1 for DTLS 1.2, the `DtlsTransport` contract for 1.3); a scenario that ends with both
///   sides connected closes one of them first, so every clean scenario judges it;
/// - `dtls.key-update-12`: a DTLS 1.2 association, which has no `KeyUpdate`, refuses one and sends nothing; every
///   DTLS 1.2 association is asked for one when its handshake completes.
///
/// Each subject counts what its rules judged and skipped ([#judged()], [#skipped()]) over the first run of each
/// scenario, so the runs a shrink or another test makes of a scenario do not add to them.
public final class DtlsSrtpSubject implements TraceSubject {
    private static final List<String> OPERATIONS = List.of("wait", "data-a", "data-b", "rtp-a", "rtp-b", "jump-a",
            "jump-b", "resend-a", "resend-b", "reuse-a", "reuse-b", "key-update-a", "key-update-b", "rekey", "migrate",
            "retire", "restart", "churn-a", "churn-b", "close-a", "close-b", "clock-jump",
            "replay-a", "replay-b", "wrap-a", "wrap-b");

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

    /// The exporter label of DTLS-SRTP (RFC 5764 section 4.2), configured as well, as an application that exports
    /// it itself does.
    static final String SRTP_EXPORTER_LABEL = "EXTRACTOR-dtls_srtp";

    /// The real-time slack of the timer rule: a timer fires on the virtual clock at its deadline, never earlier.
    static final long TIMER_SLACK_NANOS = 1_000_000;

    /// The sizes the pairs of `migrate` report.
    private static final int[] MTUS = {1200, 1400, 600};

    /// The rules, each counted when it judges something ([#judged()]) or skips a verdict ([#skipped()]), with the
    /// definition of right it takes: an RFC, an invariant, or `Parley contract:` a behaviour Parley documents, which
    /// no RFC defines and the owner reviews as such.
    static final Map<String, String> RULES = rules(
            "dtls.handshake-honest", "RFC 6347 4.1.2.7, RFC 9147 4.5.2",
            "dtls.handshake-time", "RFC 9147 5.8.2",
            "dtls.retransmit-backoff", "RFC 6347 4.2.4.1, RFC 9147 5.8.2",
            "dtls.retransmit-once", "RFC 6347 4.2.4, RFC 9147 5.8",
            "dtls.keys-agree", "invariant: both ends of one association (RFC 5764 4.2, RFC 5705 4, RFC 8446 7.5)",
            "dtls.keys-derived", "RFC 5246 5 and 8.1, RFC 7627 4, RFC 5705 4, RFC 5764 4.2, RFC 8422 5.10, RFC 8446"
                    + " 4.4.1, 7.1 and 7.5, RFC 9147 5.2 and 5.9",
            "dtls.record-keys", "RFC 8446 5.3, 7.2 and 7.3, RFC 9147 4, 4.2.3 and 8",
            "dtls.delivered-once-or-lost", "RFC 6347 4.1.2.6, RFC 9147 8",
            "dtls.data-once", "RFC 6347 4.1.2.6, RFC 9147 4.5.1",
            "dtls.data-intact", "invariant: the peer's bytes",
            "dtls.record-number-once", "RFC 6347 4.1, RFC 9147 4 and 4.2.3, RFC 8446 5.3",
            "dtls.wire-parses", "RFC 6347 4.1, RFC 9147 4, RFC 7983",
            "dtls.send", "Parley contract: DtlsTransport.applicationData sends while connected",
            "srtp.send", "RFC 3711 3.3.1",
            "srtp.rekey", "Parley contract: SrtpTransport.rekey",
            "srtp.rollover", "RFC 3711 3.3.1",
            "srtp.delivered-once-or-lost", "RFC 3711 3.3.1, 3.3.2 and Appendix A",
            "srtp.grace", "Parley contract: SrtpTransport.rekey (RFC 3711 defines no grace)",
            "srtp.replay", "RFC 3711 3.3.2",
            "srtp.data-intact", "invariant: the peer's bytes",
            "srtp.keystream-once", "RFC 3711 9.1, RFC 7714 8.4",
            "srtp.retired-key", "invariant: a packet authenticates only under the keys it was protected with",
            "srtp.indexes-agree", "RFC 3711 3.3.1",
            "dtls.auth-clean", "invariant: honest ends over a path that changes no byte",
            "dtls.close-quiet", "Parley contract: DtlsTransport.close stops the timer",
            "dtls.close-detached", "Parley contract: DtlsTransport.close and restart give the lower transport back",
            "dtls.close-answered", "RFC 5246 7.2.1; Parley contract: DtlsTransport for DTLS 1.3",
            "dtls.key-update-12", "RFC 6347: DTLS 1.2 has no KeyUpdate");

    private static Map<String, String> rules(String... pairs) {
        var rules = new LinkedHashMap<String, String>();
        for (var i = 0; i < pairs.length; i += 2) {
            rules.put(pairs[i], pairs[i + 1]);
        }
        return java.util.Collections.unmodifiableMap(rules);
    }

    /// How many times each rule judged something, over the first run of each scenario of this subject.
    private final Map<String, LongAdder> judged = new ConcurrentHashMap<>();

    /// How many verdicts each rule skipped, over the first run of each scenario of this subject.
    private final Map<String, LongAdder> skipped = new ConcurrentHashMap<>();

    /// The seeds of the scenarios whose first run was counted.
    private final Set<Long> counted = ConcurrentHashMap.newKeySet();

    /// {@return how many times each rule of [#RULES] judged something in the first run of each scenario of this
    /// subject}: a rule at zero checked nothing
    public Map<String, Long> judged() {
        return totals(judged);
    }

    /// {@return how many verdicts each rule of [#RULES] skipped in the first run of each scenario of this subject}
    public Map<String, Long> skipped() {
        return totals(skipped);
    }

    /// {@return the definition of right of each rule, in the order of [#judged()]}
    public static Map<String, String> sources() {
        return RULES;
    }

    private static Map<String, Long> totals(Map<String, LongAdder> adders) {
        var counts = new LinkedHashMap<String, Long>();
        for (var rule : RULES.keySet()) {
            var adder = adders.get(rule);
            counts.put(rule, adder == null ? 0 : adder.sum());
        }
        return counts;
    }

    /// Adds a run's counts to the subject's, unless a run of the same scenario was counted already.
    private void count(long seed, Map<String, LongAdder> runJudged, Map<String, LongAdder> runSkipped) {
        if (!counted.add(seed)) {
            return;
        }
        runJudged.forEach((rule, adder) -> judged.computeIfAbsent(rule, _ -> new LongAdder()).add(adder.sum()));
        runSkipped.forEach((rule, adder) -> skipped.computeIfAbsent(rule, _ -> new LongAdder()).add(adder.sum()));
    }

    /// The field of Parley's DTLS transport the subject reads through reflection: the queue a handshake thread waits
    /// on, which tells the settles when a handshake thread is at rest. No secret is read: the keys are derived from the
    /// wire and the key pairs the harness generated. A field that is not there fails the first run that needs it, as
    /// does a field it cannot read.
    private static final class Internals {
        static final Field INBOUND = field("com.github.auties00.parley.dtls.DtlsConnection", "inbound");

        private Internals() {
            throw new AssertionError("Internals cannot be instantiated");
        }

        private static Field field(String type, String name) {
            try {
                var field = Class.forName(type).getDeclaredField(name);
                field.setAccessible(true);
                return field;
            } catch (ReflectiveOperationException | RuntimeException exception) {
                throw new AssertionError("the subject cannot reach " + type + "." + name, exception);
            }
        }

        /// {@return the value of a field, failing the run when it cannot be read}
        static Object read(Field field, Object owner) {
            try {
                return field.get(owner);
            } catch (IllegalAccessException | IllegalArgumentException exception) {
                throw new AssertionError("the subject cannot read " + field + " of " + owner, exception);
            }
        }

        /// {@return whether no datagram waits in the queue of a handshake thread}
        static boolean inboundEmpty(DtlsTransport transport) {
            return ((Collection<?>) read(INBOUND, transport)).isEmpty();
        }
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
        /// The receiver the current transport set on the lower transport, or `null` when it set none.
        volatile PacketReceiver attached;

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

    /// What one arrival saw before it was handed over: whether it must deliver its record or its packet, by which
    /// rule, or which rule forbids delivering the packet and why.
    private record Snapshot(Wire wire, int version, boolean mustApp, String mustRtpRule, String mustNotRule,
                            String mustNotRtp, String why) {
    }

    /// A handshake message a side sent during a handshake, by its `message_seq`: the chain of its transmissions.
    private record Chain(End from, int sequence) {
    }

    /// The copies of one plaintext handshake fragment a side sent at one instant of the virtual clock.
    private record Copy(End from, int sequence, int offset, long instant) {
    }

    /// A unified header record a side sent, as the wire carries it: its epoch (from the header's low bits), the bits
    /// and masked value of its record number, the header as sent and the ciphertext, whose first bytes are the sample
    /// the mask is computed from.
    private record Unified(End from, int assoc, long epoch, int bits, int masked, byte[] header, byte[] ciphertext) {
    }

    /// The DTLS 1.3 secrets of one association, derived by the subject: its cipher suite, read from the `ServerHello`,
    /// the handshake traffic secrets of epoch 2 and the application traffic secrets of epoch 3, `null` until the
    /// transcript up to the server's `Finished` is known.
    private record Keys13(int suite, String mac, byte[] clientHandshake, byte[] serverHandshake,
                          byte[] clientApplication, byte[] serverApplication) {
    }

    /// The record protection of one sender, association and epoch: the write key, the IV and the record number key.
    private record RecordKeys(byte[] key, byte[] iv, byte[] sn) {
    }

    /// A receiver set on nothing yet.
    private static final PacketReceiver NONE = (_, _) -> {
    };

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
        private final Set<String> recordNumbers = new HashSet<>();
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
        /// What this run's rules judged and skipped, added to the subject's when the run closes.
        private final Map<String, LongAdder> runJudged = new ConcurrentHashMap<>();
        private final Map<String, LongAdder> runSkipped = new ConcurrentHashMap<>();
        /// Whether a handshake is under way: the timer rules read the transmissions and arrivals of that time.
        private boolean handshaking;
        /// The instants, on the virtual clock, of each transmission of a handshake message of the current handshake.
        private final Map<Chain, List<Long>> transmissions = new LinkedHashMap<>();
        /// How many copies of each plaintext handshake fragment each side sent at each instant of the current
        /// handshake.
        private final Map<Copy, Integer> copies = new LinkedHashMap<>();
        /// How many datagrams arrived at each side at each instant, on the virtual clock, during the current handshake.
        private final Map<End, TreeMap<Long, Integer>> arrivals = new HashMap<>();
        /// The client and server randoms and the cipher suite of each association, as its hellos carried them.
        private final Map<Integer, byte[]> clientRandoms = new HashMap<>();
        private final Map<Integer, byte[]> serverRandoms = new HashMap<>();
        private final Map<Integer, Integer> suites = new HashMap<>();
        /// The handshake messages each sender sent in the clear in each association, by `name/assoc`.
        private final Map<String, DtlsSrtpOracles.Messages> plainMessages = new HashMap<>();
        /// The handshake messages each sender sent in DTLS 1.3 records of epoch 2, opened by the subject, by
        /// `name/assoc`.
        private final Map<String, DtlsSrtpOracles.Messages> sealedMessages = new HashMap<>();
        /// The DTLS 1.3 secrets of each association, as far as the subject derived them.
        private final Map<Integer, Keys13> keys13 = new HashMap<>();
        /// The record protection of each sender, association and epoch, by `name/assoc/epoch`.
        private final Map<String, RecordKeys> recordKeys = new HashMap<>();
        /// The write keys and nonces of every DTLS 1.3 record opened so far, in hexadecimal.
        private final Set<String> keyNonces = new HashSet<>();
        /// The newest epoch each sender used in each association, by `name/assoc`.
        private final Map<String, Long> newestEpochs = new HashMap<>();
        /// The highest record number read back for each sender, association and epoch.
        private final Map<String, Long> lastNumbers = new HashMap<>();
        /// The unified header records sent before the secrets of their epoch were known, in the order sent.
        private final List<Unified> pending13 = new ArrayList<>();

        /// The path a side's DTLS transport runs on: it reads every datagram the side sends and receives, and hands
        /// them on.
        private final class Observed implements DatagramTransport {
            private final End end;
            private volatile PacketReceiver receiver = NONE;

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
            RecordedKeyPairs.install();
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
                end.attached = observed.receiver == NONE ? null : observed.receiver;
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
                    .withExporterLabels(Set.of(EXPORTER_LABEL, SRTP_EXPORTER_LABEL))
                    .withRuntime(context.runtime());
        }

        private Slot newSlot() {
            var slot = new Slot();
            long ssrc;
            do {
                ssrc = context.random().nextInt() & 0xFFFF_FFFFL;
            } while (!ssrcs.add(ssrc));
            slot.ssrc = ssrc;
            // a third of the streams start within four packets of 2^16, so that their bursts cross it
            slot.next = context.random().nextInt(3) == 0 ? 65_532 + context.random().nextInt(4)
                    : context.random().nextInt(65_536);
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

        private void judge(String rule) {
            runJudged.computeIfAbsent(rule, _ -> new LongAdder()).increment();
        }

        private void skip(String rule) {
            runSkipped.computeIfAbsent(rule, _ -> new LongAdder()).increment();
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
            synchronized (lock) {
                handshaking = true;
                transmissions.clear();
                copies.clear();
                arrivals.clear();
            }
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
            synchronized (lock) {
                handshaking = false;
            }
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
            checkBackoff(assoc, timed);
            if (!ended) {
                if (timed) {
                    judge("dtls.handshake-time");
                    violate("dtls.handshake-time", "the handshakes of association " + assoc + " did not end within "
                            + HANDSHAKE_TIMEOUT.plusSeconds(10).toSeconds() + " virtual seconds, past their own timeout"
                            + " of " + HANDSHAKE_TIMEOUT.toSeconds() + " s");
                } else {
                    skip("dtls.handshake-time");
                }
                return;
            }
            for (var end : List.of(a, b)) {
                judge("dtls.handshake-honest");
                if (timed) {
                    judge("dtls.handshake-time");
                } else {
                    skip("dtls.handshake-time");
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
                checkDerivation(assoc);
                if (a.dtls.negotiatedVersion().orElse(null) == DtlsVersion.DTLS_1_2 && bothReady(a)) {
                    keyUpdate((assoc & 1) == 0 ? a : b, 1);
                }
            }
        }

        /// Judges the retransmission timer of the handshake that just ended: each transmission of a plaintext
        /// handshake message after the previous one with no datagram arriving at its sender in between is an expiry of
        /// the timer, which waits at least 400 ms and twice as long at each expiry in a row, up to 60 s (RFC 6347 section
        /// 4.2.4.1, RFC 9147 section 5.8.2). An arrival may make a sender repeat its flight at once or reset its timer
        /// (RFC 6347 section 4.2.4), so it restarts the count; a handshake during which a settle gave up waiting moved
        /// the clock past work not done yet, so its gaps are skipped verdicts.
        private void checkBackoff(int assoc, boolean timed) {
            var found = new ArrayList<String>();
            synchronized (lock) {
                for (var entry : transmissions.entrySet()) {
                    var chain = entry.getKey();
                    var times = entry.getValue();
                    var heard = arrivals.getOrDefault(chain.from(), new TreeMap<>());
                    var expiries = 0;
                    for (var k = 1; k < times.size(); k++) {
                        var previous = times.get(k - 1);
                        var current = times.get(k);
                        var arrived = heard.ceilingKey(previous);
                        if (arrived != null && arrived <= current) {
                            expiries = 0;
                            continue;
                        }
                        expiries++;
                        if (!timed) {
                            skip("dtls.retransmit-backoff");
                            continue;
                        }
                        judge("dtls.retransmit-backoff");
                        var floor = DtlsSrtpOracles.retransmitFloor(expiries, INITIAL_RETRANSMIT.toNanos(),
                                MAX_RETRANSMIT.toNanos());
                        var gap = current - previous;
                        if (gap + TIMER_SLACK_NANOS < floor) {
                            found.add(chain.from().name + " sent handshake message " + chain.sequence()
                                    + " of association " + assoc + " again " + gap / 1_000_000 + " virtual ms after its"
                                    + " previous transmission with no datagram arriving in between, expiry " + expiries
                                    + " in a row of a timer that waits at least " + floor / 1_000_000 + " ms (400 ms,"
                                    + " doubling at each expiry up to 60 s: RFC 6347 4.2.4.1, RFC 9147 5.8.2)");
                        }
                    }
                }
            }
            for (var message : found) {
                violate("dtls.retransmit-backoff", message);
            }
            var repeated = new ArrayList<String>();
            synchronized (lock) {
                for (var entry : copies.entrySet()) {
                    var copy = entry.getKey();
                    if (!timed) {
                        skip("dtls.retransmit-once");
                        continue;
                    }
                    judge("dtls.retransmit-once");
                    var heard = arrivals.getOrDefault(copy.from(), new TreeMap<>()).getOrDefault(copy.instant(), 0);
                    if (entry.getValue() > 1 + heard) {
                        repeated.add(copy.from().name + " sent the fragment at offset " + copy.offset()
                                + " of handshake message " + copy.sequence() + " of association " + assoc + " "
                                + entry.getValue() + " times at virtual " + copy.instant() / 1_000_000 + " ms, when "
                                + heard + " datagrams reached it: one expiry of the timer, or one arrival, sends the"
                                + " flight once (RFC 6347 4.2.4, RFC 9147 5.8)");
                    }
                }
            }
            for (var message : repeated) {
                violate("dtls.retransmit-once", message);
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
            return polling && Internals.inboundEmpty(transport) && thread.getState() == state;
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

        /// Derives, outside Parley, the keys of the association that just completed its handshake from what the wire
        /// carried and the ephemeral key pairs the harness generated, and compares the SRTP keys and an export with
        /// what each end reports.
        private void checkDerivation(int assoc) {
            var version = a.dtls.negotiatedVersion().orElse(null);
            var lengths = DtlsSrtpOracles.srtpMasterLengths("SRTP_" + profile.name());
            int suite;
            synchronized (lock) {
                suite = suites.getOrDefault(assoc, -1);
            }
            var mac = DtlsSrtpOracles.suiteMac(suite);
            if (mac == null || lengths == null || version == null) {
                skipDerivation(assoc, "suite " + Integer.toHexString(suite) + ", profile " + profile + ", version "
                        + version);
                return;
            }
            var materialLength = 2 * (lengths[0] + lengths[1]);
            byte[][] derived;
            synchronized (lock) {
                derived = version == DtlsVersion.DTLS_1_2 ? derive12(assoc, mac, materialLength)
                        : derive13(assoc, suite, mac, materialLength);
            }
            if (derived == null) {
                return;
            }
            var material = derived[0];
            var exported = derived[1];
            judge("dtls.keys-derived");
            var expected = DtlsSrtpOracles.srtpKeys(material, lengths[0], lengths[1]);
            // A is the client: its local keys are the client's write keys
            if (!Arrays.equals(a.keys.localKey(), expected.clientKey())
                    || !Arrays.equals(a.keys.localSalt(), expected.clientSalt())
                    || !Arrays.equals(a.keys.remoteKey(), expected.serverKey())
                    || !Arrays.equals(a.keys.remoteSalt(), expected.serverSalt())
                    || !Arrays.equals(b.keys.localKey(), expected.serverKey())
                    || !Arrays.equals(b.keys.localSalt(), expected.serverSalt())
                    || !Arrays.equals(b.keys.remoteKey(), expected.clientKey())
                    || !Arrays.equals(b.keys.remoteSalt(), expected.clientSalt())) {
                violate("dtls.keys-derived", "the SRTP keys of association " + assoc + " (" + version + ", suite 0x"
                        + Integer.toHexString(suite) + ", " + profile + ") are not the " + SRTP_EXPORTER_LABEL
                        + " exporter output of the key schedule the RFCs define over the handshake on the wire, split"
                        + " as RFC 5764 section 4.2 orders it, client write key and salt first"
                        + describeKeys(expected));
            }
            try {
                var fromA = a.dtls.exportKeyingMaterial(EXPORTER_LABEL, null, 32);
                var fromB = b.dtls.exportKeyingMaterial(EXPORTER_LABEL, null, 32);
                if (!Arrays.equals(fromA, exported) || !Arrays.equals(fromB, exported)) {
                    violate("dtls.keys-derived", "association " + assoc + " (" + version + ", suite 0x"
                            + Integer.toHexString(suite) + ") exports under " + EXPORTER_LABEL + " other material than "
                            + (version == DtlsVersion.DTLS_1_2 ? "the PRF over the master secret, label and randoms"
                            + " (RFC 5705 section 4, RFC 5246 section 8.1, RFC 7627 section 4)" : "HKDF-Expand-Label"
                            + " over the label's secret of the exporter master secret (RFC 8446 sections 7.1 and"
                            + " 7.5)"));
                }
            } catch (IllegalStateException refused) {
                context.note("association " + assoc + " refused to export: " + refused.getMessage());
            }
        }

        private void skipDerivation(int assoc, String why) {
            skip("dtls.keys-derived");
            context.note("keys of association " + assoc + " not derived: " + why);
        }

        /// {@return the complete handshake messages a side sent in an association, in `message_seq` order}; the caller
        /// holds [#lock]
        private List<DtlsSrtpOracles.Message> messages(Map<String, DtlsSrtpOracles.Messages> messages, End from,
                                                       int assoc) {
            var sent = messages.get(from.name + "/" + assoc);
            return sent == null ? List.of() : sent.complete();
        }

        /// {@return the `EXTRACTOR-dtls_srtp` material and the 32-byte export of [#EXPORTER_LABEL] of a DTLS 1.2
        /// association, derived from the wire, or `null` after a skipped verdict}: the master secret of RFC 5246
        /// section 8.1 or, with `extended_master_secret` in both hellos, of RFC 7627 section 4 over the session hash,
        /// the handshake messages from the `ClientHello` that carries the cookie up to the `ClientKeyExchange` (RFC
        /// 6347 sections 4.2.1 and 4.2.6); the caller holds [#lock]
        private byte[][] derive12(int assoc, String mac, int materialLength) {
            var client = messages(plainMessages, a, assoc);
            var server = messages(plainMessages, b, assoc);
            DtlsSrtpOracles.Message hello = null;
            for (var message : client) {
                if (message.type() == DtlsSrtpOracles.CLIENT_HELLO) {
                    hello = message;
                }
            }
            if (hello == null) {
                skipDerivation(assoc, "no ClientHello on the wire");
                return null;
            }
            var transcript = new ByteArrayOutputStream();
            transcript.writeBytes(DtlsSrtpOracles.dtlsMessage(hello));
            DtlsSrtpOracles.Message serverHello = null;
            DtlsSrtpOracles.Message keyExchange = null;
            for (var message : server) {
                if (message.type() == DtlsSrtpOracles.HELLO_VERIFY_REQUEST) {
                    continue;
                }
                if (message.type() == DtlsSrtpOracles.SERVER_HELLO && serverHello == null) {
                    serverHello = message;
                } else if (message.type() == DtlsSrtpOracles.SERVER_KEY_EXCHANGE) {
                    keyExchange = message;
                }
                transcript.writeBytes(DtlsSrtpOracles.dtlsMessage(message));
            }
            DtlsSrtpOracles.Message clientKeyExchange = null;
            for (var message : client) {
                if (message.sequence() <= hello.sequence() || clientKeyExchange != null) {
                    continue;
                }
                transcript.writeBytes(DtlsSrtpOracles.dtlsMessage(message));
                if (message.type() == DtlsSrtpOracles.CLIENT_KEY_EXCHANGE) {
                    clientKeyExchange = message;
                }
            }
            if (serverHello == null || keyExchange == null || clientKeyExchange == null) {
                skipDerivation(assoc, "ServerHello " + (serverHello != null) + ", ServerKeyExchange "
                        + (keyExchange != null) + ", ClientKeyExchange " + (clientKeyExchange != null)
                        + " on the wire");
                return null;
            }
            var clientExtensions = DtlsSrtpOracles.helloExtensions(DtlsSrtpOracles.CLIENT_HELLO, hello.body());
            var serverExtensions = DtlsSrtpOracles.helloExtensions(DtlsSrtpOracles.SERVER_HELLO, serverHello.body());
            var serverPoint = DtlsSrtpOracles.serverKeyExchangePoint(keyExchange.body());
            var clientPoint = DtlsSrtpOracles.clientKeyExchangePoint(clientKeyExchange.body());
            if (clientExtensions == null || serverExtensions == null || serverPoint == null || clientPoint == null) {
                skipDerivation(assoc, "a hello or a key exchange message does not parse");
                return null;
            }
            var preMaster = RecordedKeyPairs.agree(clientPoint, serverPoint);
            if (preMaster == null) {
                skipDerivation(assoc, "the harness did not generate the ephemeral keys of the key exchange");
                return null;
            }
            var extended = clientExtensions.containsKey(DtlsSrtpOracles.EXTENDED_MASTER_SECRET)
                    && serverExtensions.containsKey(DtlsSrtpOracles.EXTENDED_MASTER_SECRET);
            var clientRandom = Arrays.copyOfRange(hello.body(), 2, 34);
            var serverRandom = Arrays.copyOfRange(serverHello.body(), 2, 34);
            var master = DtlsSrtpOracles.masterSecret12(mac, preMaster, extended,
                    DtlsSrtpOracles.digest(mac, transcript.toByteArray()), clientRandom, serverRandom);
            context.note("association " + assoc + " derived with the " + (extended ? "extended " : "")
                    + "master secret");
            return new byte[][]{
                    DtlsSrtpOracles.export12(mac, master, clientRandom, serverRandom, SRTP_EXPORTER_LABEL,
                            materialLength),
                    DtlsSrtpOracles.export12(mac, master, clientRandom, serverRandom, EXPORTER_LABEL, 32)};
        }

        /// {@return the `EXTRACTOR-dtls_srtp` material and the 32-byte export of [#EXPORTER_LABEL] of a DTLS 1.3
        /// association, derived from the wire, or `null` after a skipped verdict}: the key schedule of RFC 8446
        /// section 7.1 over the transcript of RFC 9147 section 5.2, the first `ClientHello` replaced by its
        /// `message_hash` after a `HelloRetryRequest` (RFC 8446 section 4.4.1), the server's messages of epoch 2 opened
        /// with the handshake traffic keys; keeps the traffic secrets, with which every record of the association is
        /// opened; the caller holds [#lock]
        private byte[][] derive13(int assoc, int suite, String mac, int materialLength) {
            if (DtlsSrtpOracles.keyLength13(suite) < 0) {
                skipDerivation(assoc, "suite " + Integer.toHexString(suite) + " is no DTLS 1.3 suite");
                return null;
            }
            DtlsSrtpOracles.Message first = null;
            DtlsSrtpOracles.Message hello = null;
            for (var message : messages(plainMessages, a, assoc)) {
                if (message.type() == DtlsSrtpOracles.CLIENT_HELLO) {
                    first = first == null ? message : first;
                    hello = message;
                }
            }
            DtlsSrtpOracles.Message retry = null;
            DtlsSrtpOracles.Message serverHello = null;
            for (var message : messages(plainMessages, b, assoc)) {
                if (message.type() != DtlsSrtpOracles.SERVER_HELLO || message.body().length < 34) {
                    continue;
                }
                if (Arrays.equals(Arrays.copyOfRange(message.body(), 2, 34), DtlsSrtpOracles.HELLO_RETRY_RANDOM)) {
                    retry = message;
                } else if (serverHello == null) {
                    serverHello = message;
                }
            }
            if (first == null || serverHello == null || retry != null && hello == first) {
                skipDerivation(assoc, "the hellos are not all on the wire");
                return null;
            }
            var clientExtensions = DtlsSrtpOracles.helloExtensions(DtlsSrtpOracles.CLIENT_HELLO, hello.body());
            var serverExtensions = DtlsSrtpOracles.helloExtensions(DtlsSrtpOracles.SERVER_HELLO, serverHello.body());
            var serverShare = serverExtensions == null || !serverExtensions.containsKey(DtlsSrtpOracles.KEY_SHARE)
                    ? null : DtlsSrtpOracles.serverKeyShare(serverExtensions.get(DtlsSrtpOracles.KEY_SHARE));
            var clientShares = clientExtensions == null || !clientExtensions.containsKey(DtlsSrtpOracles.KEY_SHARE)
                    ? null : DtlsSrtpOracles.clientKeyShares(clientExtensions.get(DtlsSrtpOracles.KEY_SHARE));
            byte[] shared = null;
            if (serverShare != null && clientShares != null) {
                for (var share : clientShares) {
                    if (share.group() == serverShare.group()) {
                        shared = RecordedKeyPairs.agree(share.key(), serverShare.key());
                    }
                }
            }
            if (shared == null) {
                skipDerivation(assoc, "the key shares do not parse or the harness did not generate their keys");
                return null;
            }
            var prefix = new ByteArrayOutputStream();
            if (retry != null) {
                prefix.writeBytes(DtlsSrtpOracles.tlsMessage(DtlsSrtpOracles.MESSAGE_HASH, DtlsSrtpOracles.digest(mac,
                        DtlsSrtpOracles.tlsMessage(DtlsSrtpOracles.CLIENT_HELLO, first.body()))));
                prefix.writeBytes(DtlsSrtpOracles.tlsMessage(DtlsSrtpOracles.SERVER_HELLO, retry.body()));
            }
            prefix.writeBytes(DtlsSrtpOracles.tlsMessage(DtlsSrtpOracles.CLIENT_HELLO, hello.body()));
            prefix.writeBytes(DtlsSrtpOracles.tlsMessage(DtlsSrtpOracles.SERVER_HELLO, serverHello.body()));
            var handshakeSecret = DtlsSrtpOracles.handshakeSecret13(mac, DtlsSrtpOracles.DTLS13, shared);
            var helloHash = DtlsSrtpOracles.digest(mac, prefix.toByteArray());
            var handshake = new Keys13(suite, mac,
                    DtlsSrtpOracles.deriveSecret(mac, DtlsSrtpOracles.DTLS13, handshakeSecret, "c hs traffic",
                            helloHash),
                    DtlsSrtpOracles.deriveSecret(mac, DtlsSrtpOracles.DTLS13, handshakeSecret, "s hs traffic",
                            helloHash), null, null);
            keys13.put(assoc, handshake);
            openPending();
            var transcript = new ByteArrayOutputStream();
            transcript.writeBytes(prefix.toByteArray());
            var finished = false;
            for (var message : messages(sealedMessages, b, assoc)) {
                transcript.writeBytes(DtlsSrtpOracles.tlsMessage(message.type(), message.body()));
                if (message.type() == DtlsSrtpOracles.FINISHED) {
                    finished = true;
                    break;
                }
            }
            if (!finished) {
                skipDerivation(assoc, "the server's Finished did not open under the handshake traffic keys");
                return null;
            }
            var master = DtlsSrtpOracles.masterSecret13(mac, DtlsSrtpOracles.DTLS13, handshakeSecret);
            var finishedHash = DtlsSrtpOracles.digest(mac, transcript.toByteArray());
            keys13.put(assoc, new Keys13(suite, mac, handshake.clientHandshake(), handshake.serverHandshake(),
                    DtlsSrtpOracles.deriveSecret(mac, DtlsSrtpOracles.DTLS13, master, "c ap traffic", finishedHash),
                    DtlsSrtpOracles.deriveSecret(mac, DtlsSrtpOracles.DTLS13, master, "s ap traffic", finishedHash)));
            openPending();
            var exporterMaster = DtlsSrtpOracles.deriveSecret(mac, DtlsSrtpOracles.DTLS13, master, "exp master",
                    finishedHash);
            context.note("association " + assoc + " derived" + (retry != null ? " after a HelloRetryRequest" : ""));
            return new byte[][]{
                    DtlsSrtpOracles.export13(mac, DtlsSrtpOracles.exporterSecret13(mac, exporterMaster,
                            SRTP_EXPORTER_LABEL), materialLength),
                    DtlsSrtpOracles.export13(mac, DtlsSrtpOracles.exporterSecret13(mac, exporterMaster,
                            EXPORTER_LABEL), 32)};
        }

        /// {@return which of the eight key and salt comparisons of [#checkDerivation(int)] hold}
        private String describeKeys(DtlsSrtpOracles.SrtpKeys expected) {
            return ": A local key " + Arrays.equals(a.keys.localKey(), expected.clientKey()) + ", salt "
                    + Arrays.equals(a.keys.localSalt(), expected.clientSalt()) + ", remote key "
                    + Arrays.equals(a.keys.remoteKey(), expected.serverKey()) + ", salt "
                    + Arrays.equals(a.keys.remoteSalt(), expected.serverSalt()) + "; B local key "
                    + Arrays.equals(b.keys.localKey(), expected.serverKey()) + ", salt "
                    + Arrays.equals(b.keys.localSalt(), expected.serverSalt()) + ", remote key "
                    + Arrays.equals(b.keys.remoteKey(), expected.clientKey()) + ", salt "
                    + Arrays.equals(b.keys.remoteSalt(), expected.clientSalt());
        }

        /// Opens the records that waited for the secrets of their epoch, as far as they are known now; the caller
        /// holds [#lock].
        private void openPending() {
            var waiting = new ArrayList<>(pending13);
            pending13.clear();
            for (var record : waiting) {
                openRecord13(record);
            }
        }

        /// {@return the write key, IV and record number key of a sender's epoch, derived from the secrets the subject
        /// derived: the handshake traffic secret for epoch 2, the application traffic secret for epoch 3 and, for each
        /// later epoch, the next one (RFC 8446 sections 7.2 and 7.3, RFC 9147 section 4.2.3)}; the caller holds [#lock]
        private RecordKeys protection(Keys13 keys, End from, int assoc, long epoch) {
            return recordKeys.computeIfAbsent(from.name + "/" + assoc + "/" + epoch, _ -> {
                var secret = epoch == 2 ? (from == a ? keys.clientHandshake() : keys.serverHandshake())
                        : (from == a ? keys.clientApplication() : keys.serverApplication());
                for (var next = 3; next < epoch; next++) {
                    secret = DtlsSrtpOracles.nextTrafficSecret(keys.mac(), secret);
                }
                var length = DtlsSrtpOracles.keyLength13(keys.suite());
                return new RecordKeys(DtlsSrtpOracles.trafficKey(keys.mac(), DtlsSrtpOracles.DTLS13, secret, length),
                        DtlsSrtpOracles.trafficIv(keys.mac(), DtlsSrtpOracles.DTLS13, secret),
                        DtlsSrtpOracles.snKey(keys.mac(), secret, length));
            });
        }

        /// {@return the low bits of a unified header record's number, unmasked with a record number key}
        private static int unmask(Unified record, RecordKeys protection, int suite) {
            var mask = DtlsSrtpOracles.snMask(suite, protection.sn(),
                    Arrays.copyOf(record.ciphertext(), DtlsSrtpOracles.MASK_SAMPLE));
            return record.bits() == 16 ? record.masked() ^ ((mask[0] & 0xFF) << 8 | mask[1] & 0xFF)
                    : record.masked() ^ (mask[0] & 0xFF);
        }

        /// {@return the record opened under a protection as record number `number`, or `null` when it does not
        /// authenticate}: the additional data is the header with the number's low bits in the clear (RFC 9147
        /// section 4)
        private static DtlsSrtpOracles.Inner open(Unified record, RecordKeys protection, int suite, int low,
                                                  long number) {
            var header = record.header().clone();
            if (record.bits() == 16) {
                header[1] = (byte) (low >>> 8);
                header[2] = (byte) low;
            } else {
                header[1] = (byte) low;
            }
            return DtlsSrtpOracles.open13(suite, protection.key(), protection.iv(), header, number,
                    record.ciphertext());
        }

        /// {@return the record number under which a record opens with a protection, among those with its low bits
        /// closest to `expected`, or `-1` when none does}; `opened` receives the content
        private static long openNear(Unified record, RecordKeys protection, int suite, long expected,
                                     DtlsSrtpOracles.Inner[] opened) {
            var low = unmask(record, protection, suite);
            var span = 1L << record.bits();
            var candidate = DtlsSrtpOracles.recordNumber(low, record.bits(), expected);
            for (var number : new long[]{candidate, candidate + span, candidate - span}) {
                if (number < 0) {
                    continue;
                }
                var inner = open(record, protection, suite, low, number);
                if (inner != null) {
                    opened[0] = inner;
                    return number;
                }
            }
            return -1;
        }

        /// Opens a DTLS 1.3 record under the keys the subject derived for its epoch and judges it: it authenticates,
        /// its key and nonce protect no other record, and its record number is new in its epoch; a record of epoch 2
        /// that carries handshake messages adds them to its sender's. A record whose epoch's secrets are not known yet
        /// waits. {@return its record number, or `-1` when it waits or does not open}; the caller holds [#lock]
        private long openRecord13(Unified record) {
            if (record.epoch() < 2) {
                skip("dtls.record-number-once");
                return -1;
            }
            var keys = keys13.get(record.assoc());
            if (keys == null || record.epoch() >= 3 && keys.clientApplication() == null) {
                pending13.add(record);
                return -1;
            }
            var sender = record.from().name + "/" + record.assoc();
            var newest = newestEpochs.merge(sender, record.epoch(), Math::max);
            var key = sender + "/" + record.epoch();
            var expected = lastNumbers.getOrDefault(key, -1L) + 1;
            var protection = protection(keys, record.from(), record.assoc(), record.epoch());
            var opened = new DtlsSrtpOracles.Inner[1];
            judge("dtls.record-keys");
            var number = openNear(record, protection, keys.suite(), expected, opened);
            if (number < 0) {
                var others = new ArrayList<String>();
                var used = new ArrayList<RecordKeys>();
                var usedNumbers = new ArrayList<Long>();
                for (var epoch = 2L; epoch <= newest + 1; epoch++) {
                    if (epoch == record.epoch() || epoch >= 3 && keys.clientApplication() == null) {
                        continue;
                    }
                    var other = protection(keys, record.from(), record.assoc(), epoch);
                    var otherNumber = openNear(record, other, keys.suite(), expected, opened);
                    if (otherNumber >= 0) {
                        others.add("epoch " + epoch + " as record number " + otherNumber);
                        used.add(other);
                        usedNumbers.add(otherNumber);
                    }
                }
                violate("dtls.record-keys", record.from().name + " sent a record of epoch " + record.epoch()
                        + " of association " + record.assoc() + " that does not authenticate under the key and IV"
                        + " of its epoch derived by RFC 8446 sections 7.1 to 7.3 (RFC 9147 sections 4 and 8); "
                        + (others.isEmpty() ? "it authenticates under the keys of no other epoch either"
                        : "it authenticates under the keys of " + String.join(", ", others)));
                for (var i = 0; i < used.size(); i++) {
                    checkNonce(record, used.get(i), usedNumbers.get(i));
                }
                return -1;
            }
            checkNonce(record, protection, number);
            lastNumbers.merge(key, number, Math::max);
            judge("dtls.record-number-once");
            if (!recordNumbers.add(key + "/" + number)) {
                violate("dtls.record-number-once", record.from().name + " sent two records of epoch "
                        + record.epoch() + " under record number " + number + " (RFC 9147 sections 4 and 4.2.3,"
                        + " RFC 8446 section 5.3: the number is the record's nonce)");
            }
            if (record.epoch() == 2 && opened[0].type() == DtlsSrtpOracles.HANDSHAKE) {
                var content = opened[0].content();
                var messages = sealedMessages.computeIfAbsent(sender, _ -> new DtlsSrtpOracles.Messages());
                for (var fragment : DtlsSrtpOracles.fragments(content, 0, content.length)) {
                    messages.add(fragment);
                }
            }
            return number;
        }

        /// Judges that no other record was protected under the key and nonce of a record (RFC 8446 section 5.3, RFC
        /// 5116 section 3.1); the caller holds [#lock].
        private void checkNonce(Unified record, RecordKeys protection, long number) {
            var hex = HexFormat.of();
            var id = hex.formatHex(protection.key()) + "/" + hex.formatHex(DtlsSrtpOracles.nonce13(protection.iv(),
                    number));
            if (!keyNonces.add(id)) {
                violate("dtls.record-keys", record.from().name + " protected two records of association "
                        + record.assoc() + " under one key and nonce, the second as record number " + number
                        + " of epoch " + record.epoch() + " (RFC 8446 section 5.3, RFC 5116 section 3.1)");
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
                case "close-a" -> closeAnswered(a);
                case "close-b" -> closeAnswered(b);
                case "clock-jump" -> context.advance(Duration.ofSeconds(argument));
                case "replay-a" -> replay(a, argument);
                case "replay-b" -> replay(b, argument);
                case "wrap-a" -> wrap(a, argument);
                case "wrap-b" -> wrap(b, argument);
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
            judge("dtls.send");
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
            judge("srtp.send");
            var slot = end.slots[stream];
            var index = slot.next + jump;
            if (slot.highestSent < 0) {
                // a stream's first packet carries rollover counter 0 on both sides (RFC 3711 section 3.3.1)
                index &= 0xFFFF;
            }
            slot.next = index + 1;
            // a packet whose rollover counter is past that of the stream's packets so far crosses 2^16
            var wraps = slot.highestSent >= 0 && (index >>> 16) > (slot.highestSent >>> 16);
            if (wraps) {
                judge("srtp.rollover");
            }
            var plain = rtpPacket(slot, index, tagged(4 + size));
            var packet = new RtpSend(end, end.assoc, slot.ssrc, index, plain);
            slot.last = packet;
            var previous = slot.highestSent;
            slot.highestSent = Math.max(slot.highestSent, index);
            if (!protect(end, packet, plain)) {
                if (wraps) {
                    violate("srtp.rollover", end.name + " refused index " + index + " of SSRC " + slot.ssrc
                            + ", the sequence number " + (index & 0xFFFF) + " under rollover counter " + (index >>> 16)
                            + " after index " + previous + ", while keyed (RFC 3711 section 3.3.1: the rollover"
                            + " counter counts the wraps of the sequence number)");
                } else {
                    violate("srtp.send", end.name + " refused a fresh index " + index + " of SSRC " + slot.ssrc
                            + " while keyed (RFC 3711 section 3.3.1)");
                }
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

        /// Sends packets of the stream `argument % 3` of a side in forward jumps of at most `2^14`, under the `2^15` an
        /// SRTP receiver's estimate allows (RFC 3711 Appendix A), up to the sequence number `65535`, then the packet
        /// after it, whose rollover counter is one more.
        private void wrap(End end, int argument) {
            var stream = argument % end.slots.length;
            for (var step = 0; step < 6 && srtpReady(end); step++) {
                var slot = end.slots[stream];
                var left = 0xFFFF - (slot.next & 0xFFFF);
                if (left <= 0x4000) {
                    send(end, stream, 4, left);
                    send(end, stream, 4, 0);
                    return;
                }
                send(end, stream, 4, 0x4000);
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
            authClean();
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
                judge("srtp.rekey");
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
            authClean();
            restarted = true;
            for (var end : List.of(a, b)) {
                end.version++;
                var replaced = end.attached;
                var next = end.dtls.restart();
                var receiver = ((Observed) end.observed).receiver;
                if (replaced == null) {
                    skip("dtls.close-detached");
                } else {
                    judge("dtls.close-detached");
                    if (receiver == replaced) {
                        violate("dtls.close-detached", end.name + "'s transport of association " + end.assoc
                                + " still receives from the lower transport after restart() replaced it (the"
                                + " DtlsTransport.restart contract: the new transport owns the receiver)");
                    }
                }
                end.attached = receiver == NONE || receiver == replaced ? null : receiver;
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

        /// Closes a side and, on a path that impairs nothing with its peer connected in its association, judges that
        /// the peer answers the `close_notify` and closes within 5 virtual seconds.
        private void closeAnswered(End end) throws InterruptedException {
            var peer = end.peer;
            var clean = !context.scenario().forward().impairs() && !context.scenario().backward().impairs();
            var judged = clean && !end.closed && bothReady(end);
            close(end);
            if (!judged) {
                return;
            }
            judge("dtls.close-answered");
            var answered = context.await(() -> peer.dtls.state() == DtlsState.CLOSED, Duration.ofSeconds(5));
            if (!answered) {
                violate("dtls.close-answered", peer.name + " is " + peer.dtls.state() + " 5 virtual s after "
                        + end.name + " closed over a path that impairs nothing (RFC 5246 section 7.2.1)");
            }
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
            var attached = end.attached;
            if (attached == null) {
                skip("dtls.close-detached");
                return;
            }
            judge("dtls.close-detached");
            if (((Observed) end.observed).receiver == attached) {
                violate("dtls.close-detached", end.name + "'s transport of association " + end.assoc + " still"
                        + " receives from the lower transport after close() (the DtlsTransport.close contract: it"
                        + " detaches from the lower transport)");
            }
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
                    var spans = DtlsSrtpOracles.spans(bytes);
                    judge("dtls.wire-parses");
                    if (spans == null) {
                        violate("dtls.wire-parses", from.name + " sent a DTLS datagram of " + bytes.length
                                + " bytes that is no sequence of whole records (RFC 6347 4.1, RFC 9147 4): "
                                + HexFormat.of().formatHex(bytes, 0, Math.min(32, bytes.length)));
                    } else {
                        var sender = from.name + "/" + from.assoc;
                        readHandshake(from, bytes);
                        for (var span : spans) {
                            var header = span.header();
                            if (header.unified()) {
                                var epoch = DtlsSrtpOracles.epoch(header.epoch(), epochs13.getOrDefault(sender, 2L));
                                epochs13.merge(sender, epoch, Math::max);
                                var number = recordNumbers13.merge(sender + "/" + epoch, 1L, Long::sum) - 1;
                                if (span.length() >= DtlsSrtpOracles.MASK_SAMPLE) {
                                    var at = span.start() + 1;
                                    var masked = span.sequenceBytes() == 2
                                            ? (bytes[at] & 0xFF) << 8 | bytes[at + 1] & 0xFF : bytes[at] & 0xFF;
                                    var read = openRecord13(new Unified(from, from.assoc, epoch,
                                            8 * span.sequenceBytes(), masked, Arrays.copyOfRange(bytes, span.start(),
                                            span.body()), Arrays.copyOfRange(bytes, span.body(),
                                            span.body() + span.length())));
                                    if (read >= 0) {
                                        number = read;
                                    }
                                }
                                records.add(new Record(epoch, number));
                            } else {
                                records.add(new Record(header.epoch(), header.sequence()));
                                if (header.epoch() > 0) {
                                    judge("dtls.record-number-once");
                                }
                                if (header.epoch() > 0 && !recordNumbers.add(sender + "/" + header.epoch() + "/"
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

        /// Reads the plaintext handshake fragments of a datagram a side sent: the randoms and the suite of the hellos,
        /// and, during a handshake, when each message was sent; the caller holds [#lock].
        private void readHandshake(End from, byte[] bytes) {
            var now = context.scheduler().nanos();
            var seen = new HashSet<Integer>();
            for (var fragment : DtlsSrtpOracles.fragments(bytes)) {
                plainMessages.computeIfAbsent(from.name + "/" + from.assoc, _ -> new DtlsSrtpOracles.Messages())
                        .add(fragment);
                if (handshaking) {
                    copies.merge(new Copy(from, fragment.sequence(), fragment.offset(), now), 1, Integer::sum);
                }
                if (from == a && fragment.type() == DtlsSrtpOracles.CLIENT_HELLO) {
                    var random = DtlsSrtpOracles.helloRandom(fragment);
                    if (random != null) {
                        clientRandoms.put(from.assoc, random);
                    }
                } else if (from == b && fragment.type() == DtlsSrtpOracles.SERVER_HELLO) {
                    var random = DtlsSrtpOracles.helloRandom(fragment);
                    var suite = DtlsSrtpOracles.serverHelloSuite(fragment);
                    if (random != null && suite >= 0 && !Arrays.equals(random, DtlsSrtpOracles.HELLO_RETRY_RANDOM)) {
                        serverRandoms.put(from.assoc, random);
                        suites.put(from.assoc, suite);
                    }
                }
                if (handshaking && seen.add(fragment.sequence())) {
                    var times = transmissions.computeIfAbsent(new Chain(from, fragment.sequence()),
                            _ -> new ArrayList<>());
                    if (times.isEmpty() || times.getLast() != now) {
                        times.add(now);
                    }
                }
            }
        }

        /// Judges, before Parley sees it, what an arriving datagram must become.
        Snapshot beforeArrival(End to, byte[] bytes) {
            synchronized (lock) {
                if (handshaking) {
                    arrivals.computeIfAbsent(to, _ -> new TreeMap<>()).merge(context.scheduler().nanos(), 1,
                            Integer::sum);
                }
                var wire = wires.get(ByteBuffer.wrap(bytes));
                var version = to.version;
                if (wire == null || wire.from == to) {
                    return new Snapshot(wire, version, false, null, null, null, "unknown");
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
                String mustRtpRule = null;
                String mustNot = null;
                String mustNotRule = null;
                if (wire.rtp != null && (version & 1) == 0) {
                    var packet = wire.rtp;
                    var stream = receiverKey(to, packet.assoc) + "/" + packet.ssrc;
                    if (to.assoc != packet.assoc) {
                        mustNot = "the receiver is in association " + to.assoc + ", the packet of " + packet.assoc;
                        mustNotRule = "srtp.retired-key";
                    } else if (wire.gen > to.remoteGen) {
                        mustNot = "the packet is under key " + wire.gen + ", the receiver holds " + to.remoteGen;
                        mustNotRule = "srtp.retired-key";
                    } else if (wire.gen < to.remoteGen && retiredWithoutGrace(to, wire.gen)) {
                        mustNot = "the receiver replaced key " + wire.gen + " with no grace (SrtpTransport.rekey)";
                        mustNotRule = "srtp.grace";
                    } else if (wire.gen == to.remoteGen - 1
                            && !to.graceStreams.get(to.remoteGen).contains(packet.ssrc)) {
                        mustNot = "the receiver replaced key " + wire.gen + " before it received from the stream, whose"
                                + " packets then authenticate under the new key only (SrtpTransport.rekey)";
                        mustNotRule = "srtp.grace";
                    }
                    if (mustNotRule != null) {
                        judge(mustNotRule);
                    }
                    var current = wire.gen == to.remoteGen;
                    var graced = wire.gen == to.remoteGen - 1
                            && to.graceStreams.get(to.remoteGen).contains(packet.ssrc)
                            && to.graces.get(to.remoteGen).compareTo(GRACE_MARGIN) > 0
                            && System.nanoTime() - to.rekeyRealNanos.get(to.remoteGen)
                            < to.graces.get(to.remoteGen).minus(GRACE_MARGIN).toNanos();
                    if (mustNot == null && (current || graced) && !to.closed && to.srtp.isKeyed() && (version & 1) == 0
                            && rtpDeliveries.getOrDefault(stream + "/" + packet.index, 0) == 0) {
                        var highest = highestDelivered.getOrDefault(stream, -1L);
                        var estimate = DtlsSrtpOracles.estimate(highest, (int) (packet.index & 0xFFFF));
                        if (estimate == packet.index
                                && (packet.index > highest || highest - packet.index < SRTP_WINDOW)) {
                            mustRtpRule = current ? "srtp.delivered-once-or-lost" : "srtp.grace";
                            judge(mustRtpRule);
                            why = "index " + packet.index + ", highest delivered " + highest
                                    + (current ? "" : ", under the key the last rekey replaced, in its grace");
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
                return new Snapshot(wire, version, mustApp, mustRtpRule, mustNotRule, mustNot, why);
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
            if (snapshot.mustRtpRule() != null && !delivered.contains(wire.rtp)) {
                violate(snapshot.mustRtpRule(), to.name + " got an SRTP packet of SSRC " + wire.rtp.ssrc
                        + " from " + wire.from.name + " and did not deliver it (" + snapshot.why() + "; RFC 3711 3.3.1"
                        + " and Appendix A, a window of " + SRTP_WINDOW + ")");
            }
            if (snapshot.mustNotRule() != null && delivered.contains(wire.rtp)) {
                violate(snapshot.mustNotRule(), to.name + " delivered an SRTP packet of SSRC " + wire.rtp.ssrc
                        + " index " + wire.rtp.index + " it holds no key for: " + snapshot.mustNotRtp());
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
            checkIndexes();
            authClean();
            raise();
            if (bothReady(a)) {
                closeAnswered((a.assoc & 1) == 0 ? a : b);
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

        /// Judges, on a path that impairs nothing, before the first rekey or restart, that no record and no packet
        /// failed authentication; later calls judge nothing.
        private void authClean() {
            var clean = !context.scenario().forward().impairs() && !context.scenario().backward().impairs();
            if (!clean || rekeyed || restarted) {
                return;
            }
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
            count(context.scenario().seed(), runJudged, runSkipped);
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
