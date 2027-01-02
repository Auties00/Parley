package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.harness.model.ModelCheck;
import com.github.auties00.parley.harness.model.ModelTrace;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;
import java.util.TreeMap;
import java.util.stream.Stream;

/// The retransmission history and the retransmission budget of a send stream against models written from the
/// documented contract of [RetransmissionPolicy] (RFC 4588) and of the two components, over many seeds.
///
/// The history model keeps the stored packets in storage order: a packet is found while it is no older than the
/// history length, stretched to three round trips of the path when that is longer, at most one minute
/// ([RetransmissionPolicy]'s documentation), never more than the configured bound are kept, the oldest leaving first,
/// and a packet stored under the sequence number of a kept one replaces it.
///
/// The budget is judged by an exact sliding window, from [RetransmissionPolicy]'s contract: a retransmission of `b`
/// bytes is allowed while the bytes resent over the history's window plus `b` stay within `budgetPercent` percent of
/// the media bytes sent over it, the window being the longest history the budget covered; the model keeps every
/// media and resent byte with its time. Two documented properties of the budget widen what it may count, each a row of
/// `model-differences.tsv` the owner has to approve: the window is counted from a bucket boundary, so a verdict may
/// count bytes up to one bucket (a ninth of the window, rounded up) older than the window, and bytes of a budget it
/// took over or of a narrower window it widened count from the start of the bucket that held them, so they may leave
/// that much earlier (row `retransmission-bucket-granularity`); and the window is at least one second
/// (row `retransmission-min-window`). A verdict the exact window gives needs neither; one only the wider counting gives
/// relies on the row. Probes at the margin of the exact window, and at the edges of what the wider counting allows,
/// show any difference in the totals the budget counts.
///
/// A second model keeps the bytes by absolute bucket as [RetransmissionBudget] documents its own design (ten buckets
/// of a ninth of the history, at least one second, counted while one of the ten newest; a refund from the newest
/// buckets first; a wider history or a budget taken over counting each old bucket at its start). It is a regression
/// check that pins that design, not an outside definition: the comparison table names it so. A budget that counted
/// bytes of its own before it takes over older ones is the family `budget-take-over-used`.
///
/// The family `nack-rtx` drives a send stream of an RTP session: it sends one-packet frames of random sizes and
/// injects generic NACKs of random sent and unsent numbers, encoded by the test (RFC 4585 section 6.2.1, `PID` and
/// `BLP`). Each NACKed packet the history keeps is resent once per NACK, in the NACK's order, unless it was resent
/// less than a round trip ago (5 ms while none is known), it was resent the policy's `maxResends` times, or the budget
/// declines it, which [RtpSendStream#retransmissionsDeclined()] counts ([RetransmissionPolicy]'s documentation). Each
/// resend is an RTX packet of RFC 4588 section 4: on the RTX SSRC and payload type, the original timestamp, the
/// original sequence number in its first two payload bytes followed by the original payload, and RTX sequence numbers
/// that follow one another.
///
/// The models compare outputs only, never cost: a history that finds a packet by scanning every kept one passes
/// them, and its cost is the cost check's (check 5) to catch.
@Tag("harness")
@DisplayName("Model check: retransmission history and budget")
class RetransmissionModelTest {
    private static final ModelCheck CHECK = new ModelCheck("model-retransmission");

    /// RetransmissionPolicy: "for three round trips of the path when that is longer (at most one minute)".
    private static final int ROUND_TRIPS = 3;
    private static final long MAX_STRETCH_NANOS = 60_000_000_000L;

    @AfterAll
    static void account() {
        CHECK.verify();
    }

    @TestFactory
    @DisplayName("keeps and finds sent packets as the documented history does")
    Stream<DynamicTest> history() {
        var tests = Stream.<DynamicTest>empty();
        for (var family : List.of("history-default", "history-bounded", "history-take-over")) {
            CHECK.compares(family, "packet found by sequence number (sequence, store time)",
                    "RetransmissionPolicy doc, RFC 4588")
                    .compares(family, "packets kept after each store and lookup", "RetransmissionPolicy doc")
                    .compares(family, "retention returned by followRoundTrip and setMaxAge", "RetransmissionPolicy doc")
                    .compares(family, "newest packets, newest first", "PacketHistory doc");
            tests = Stream.concat(tests, CHECK.family(family, 0x48495354L + family.hashCode(),
                    // seed: the case's seed, which ModelCheck draws from FuzzInputs for its family
                    (seed, trace) -> new HistoryRun(family, new Random(seed), trace).run()));
        }
        return tests;
    }

    @TestFactory
    @DisplayName("allows retransmissions as the documented budget does")
    Stream<DynamicTest> budget() {
        var tests = Stream.<DynamicTest>empty();
        for (var family : List.of("budget-default", "budget-cover", "budget-refund", "budget-take-over",
                "budget-take-over-used")) {
            CHECK.compares(family, "tryRetransmit verdict within the exact sliding window",
                    "RetransmissionPolicy doc (budgetPercent over the history's window)")
                    .compares(family, "tryRetransmit verdict of the bucket model (regression)",
                            "regression: RetransmissionBudget's own bucket design, not an outside definition");
            tests = Stream.concat(tests, CHECK.family(family, 0x42554447L + family.hashCode(),
                    // seed: the case's seed, which ModelCheck draws from FuzzInputs for its family
                    (seed, trace) -> new BudgetRun(family, new Random(seed), trace).run()));
        }
        return tests;
    }

    @TestFactory
    @DisplayName("answers NACKs from the history with RTX packets as the documented policy does")
    Stream<DynamicTest> rtx() {
        CHECK.compares("nack-rtx", "original numbers resent for each NACK, in order", "RetransmissionPolicy doc, "
                        + "RFC 4585 6.2.1")
                .compares("nack-rtx", "NACKed packets declined by the budget", "RetransmissionPolicy doc")
                .compares("nack-rtx", "budget verdict of each eligible packet within the exact sliding window",
                        "RetransmissionPolicy doc (budgetPercent over the history's window)")
                .compares("nack-rtx", "RTX packet: SSRC, payload type, timestamp, OSN, payload, sequence",
                        "RFC 4588 section 4");
        // seed: the case's seed, which ModelCheck draws from FuzzInputs for its family
        return CHECK.family("nack-rtx", 0x52545858L, (seed, trace) -> new RtxRun(new Random(seed), trace).run());
    }

    /// One seed of a send stream answering NACKs.
    private static final class RtxRun {
        /// RetransmissionPolicy: a packet resent "less than a round trip ago (5 ms at least)"; no round trip is known
        /// on this network.
        private static final long MIN_RESEND_NANOS = 5_000_000L;
        /// The RTX payload type of the stream.
        private static final int RTX_PAYLOAD_TYPE = 97;

        private final Random random;
        private final ModelTrace trace;

        RtxRun(Random random, ModelTrace trace) {
            this.random = random;
            this.trace = trace;
        }

        /// A packet the stream sent.
        private record Sent(int sequence, long timestamp, byte[] payload, int length, long at) {
        }

        void run() throws Exception {
            var history = Duration.ofMillis(random.nextInt(4) == 0 ? 1000 : random.nextInt(20, 3000));
            var maxPackets = random.nextBoolean() ? RetransmissionPolicy.MAX_HISTORY_PACKETS : random.nextInt(1, 200);
            var maxResends = random.nextInt(3) == 0 ? RetransmissionPolicy.UNLIMITED_RESENDS : random.nextInt(1, 5);
            var percent = random.nextInt(4) == 0 ? 100 : random.nextInt(0, 400);
            var policy = RetransmissionPolicy.DEFAULT.withHistoryLength(history).withMaxHistoryPackets(maxPackets)
                    .withMaxResends(maxResends).withBudgetPercent(percent);
            trace.op("create " + policy);
            var net = new TestNetwork();
            var session = net.session(net.left, 10).extensions(RtpSessionTest.EXTENSIONS).build();
            try {
                var stream = session.createSendStream(RtpSessionTest.video()
                        .rtx(RtpSessionTest.RTX_SSRC, RTX_PAYLOAD_TYPE)
                        .feedback(java.util.Set.of(FeedbackMechanism.NACK)).retransmission(policy).build());
                var historyModel = new HistoryModel(history.toNanos(), maxPackets);
                var window = new WindowModel(history.toNanos(), percent);
                var sent = new LinkedHashMap<Integer, Sent>();
                var resends = new java.util.HashMap<Integer, long[]>();
                var lastRtx = -1;
                var timestamp = random.nextLong(0, 1L << 32);
                for (var step = 0; step < ModelCheck.operations(300); step++) {
                    net.clock.advanceMillis(random.nextInt(5) == 0 ? random.nextInt(0, 400) : random.nextInt(0, 15));
                    var now = net.clock.nanos();
                    if (sent.isEmpty() || random.nextInt(100) < 60) {
                        var size = random.nextInt(1, 1100);
                        var payload = new byte[size];
                        random.nextBytes(payload);
                        timestamp = (timestamp + 3000) & 0xFFFFFFFFL;
                        net.left.sentRtp.clear();
                        RtpSessionTest.send(stream, List.of(ByteBuffer.wrap(payload.clone())), timestamp, true,
                                Map.of(), OutgoingPacketScheduler.Priority.VIDEO);
                        trace.same("packets sent for a frame", 1, net.left.sentRtp.size());
                        var packet = net.left.sentRtp.getFirst();
                        var record = new Sent(packet.sequence(), packet.timestamp(), payload, packet.length(), now);
                        trace.op("sent " + record.sequence() + " (" + record.length() + " bytes) at " + now);
                        sent.remove(record.sequence());
                        sent.put(record.sequence(), record);
                        historyModel.store(record.sequence(), record.length(), now);
                        window.onMedia(record.length(), now);
                        continue;
                    }
                    var numbers = nackNumbers(new ArrayList<>(sent.keySet()));
                    trace.op("NACK " + numbers + " at " + now);
                    // The model: every number the history keeps and the resend rules let through is eligible, in order
                    var eligible = new ArrayList<Integer>();
                    for (var number : numbers) {
                        if (historyModel.find(number, now).isEmpty()) {
                            continue;
                        }
                        var state = resends.computeIfAbsent(number, _ -> new long[]{0, Long.MIN_VALUE});
                        if (maxResends != RetransmissionPolicy.UNLIMITED_RESENDS && state[0] >= maxResends
                                || state[1] != Long.MIN_VALUE && now - state[1] < MIN_RESEND_NANOS) {
                            continue;
                        }
                        eligible.add(number);
                    }
                    var declinedBefore = stream.retransmissionsDeclined();
                    net.left.sentRtp.clear();
                    net.left.rtcpReceiver.receive(ByteBuffer.wrap(nack(numbers)), now);
                    var resent = new ArrayList<Integer>();
                    for (var packet : List.copyOf(net.left.sentRtp)) {
                        trace.same("SSRC of a resend", RtpSessionTest.RTX_SSRC, packet.ssrc());
                        trace.same("payload type of a resend", RTX_PAYLOAD_TYPE, packet.payloadType());
                        var body = packet.payload().duplicate();
                        var bytes = new byte[body.remaining()];
                        body.get(bytes);
                        trace.holds(bytes.length >= 2, "an RTX payload starts with the original sequence number",
                                () -> bytes.length + " bytes");
                        var original = (bytes[0] & 0xFF) << 8 | bytes[1] & 0xFF;
                        var record = sent.get(original);
                        trace.holds(record != null, "a resend repairs a packet sent", () -> "OSN " + original);
                        trace.same("timestamp of the resend of " + original, record.timestamp(), packet.timestamp());
                        trace.holds(java.util.Arrays.equals(record.payload(),
                                        java.util.Arrays.copyOfRange(bytes, 2, bytes.length)),
                                "payload of the resend of " + original, () -> "differs");
                        if (lastRtx >= 0) {
                            trace.same("RTX sequence number after " + lastRtx, (lastRtx + 1) & 0xFFFF,
                                    packet.sequence());
                        }
                        lastRtx = packet.sequence();
                        resent.add(original);
                    }
                    // Parley resends a subsequence of the eligible numbers, in order; the rest the budget declined
                    var cursor = 0;
                    for (var number : eligible) {
                        var verdict = cursor < resent.size() && resent.get(cursor).intValue() == number;
                        if (verdict) {
                            cursor++;
                        }
                        window.judge(trace, sent.get(number).length(), now, verdict, "budget for the resend of "
                                + number);
                        if (verdict) {
                            var state = resends.get(number);
                            state[0]++;
                            state[1] = now;
                        }
                    }
                    var finalCursor = cursor;
                    trace.holds(finalCursor == resent.size(), "resent numbers are eligible ones, in the NACK's order",
                            () -> "eligible " + eligible + ", resent " + resent);
                    trace.same("declined by the budget after NACK " + numbers, (long) (eligible.size() - resent.size()),
                            stream.retransmissionsDeclined() - declinedBefore);
                }
            } finally {
                session.close();
            }
        }

        /// {@return the numbers of a NACK, in increasing order: some sent, some never sent, possibly old}
        private List<Integer> nackNumbers(List<Integer> sent) {
            var newest = sent.getLast();
            var span = random.nextInt(1, 60);
            var from = newest - random.nextInt(0, Math.min(400, sent.size() + 40));
            var numbers = new ArrayList<Integer>();
            for (var offset = 0; offset < span && numbers.size() < 40; offset++) {
                if (random.nextInt(3) != 0) {
                    numbers.add((from + offset) & 0xFFFF);
                }
            }
            if (numbers.isEmpty()) {
                numbers.add(newest & 0xFFFF);
            }
            return numbers;
        }

        /// {@return a compound RTCP packet holding only a generic NACK of `numbers`, encoded by RFC 4585 section 6.2.1:
        /// each `PID` with the `BLP` bits of the numbers up to 16 after it that follow it in the list}
        private static byte[] nack(List<Integer> numbers) {
            var fci = new java.io.ByteArrayOutputStream();
            var index = 0;
            while (index < numbers.size()) {
                var pid = numbers.get(index++);
                var blp = 0;
                while (index < numbers.size()) {
                    var distance = (numbers.get(index) - pid) & 0xFFFF;
                    if (distance < 1 || distance > 16) {
                        break;
                    }
                    blp |= 1 << (distance - 1);
                    index++;
                }
                fci.write(pid >>> 8);
                fci.write(pid);
                fci.write(blp >>> 8);
                fci.write(blp);
            }
            var body = fci.toByteArray();
            var packet = ByteBuffer.allocate(12 + body.length);
            // RFC 4585 section 6.1: V=2, P=0, FMT=1; PT=205 (RTPFB); length in words minus one
            packet.put((byte) 0x81).put((byte) 205).putShort((short) ((12 + body.length) / 4 - 1));
            packet.putInt(20).putInt((int) RtpSessionTest.VIDEO_SSRC).put(body);
            return packet.array();
        }
    }

    /// {@return an RTP packet with sequence number `sequence` and `payload` payload bytes}
    private static ByteBuffer packet(int sequence, int payload) {
        var bytes = new byte[12 + payload];
        bytes[0] = (byte) 0x80;
        bytes[1] = 96;
        bytes[2] = (byte) (sequence >>> 8);
        bytes[3] = (byte) sequence;
        return ByteBuffer.wrap(bytes);
    }

    /// One seed of the history.
    private static final class HistoryRun {
        private final String family;
        private final Random random;
        private final ModelTrace trace;
        private long now = 1_000_000_000L;
        private int sequence;

        HistoryRun(String family, Random random, ModelTrace trace) {
            this.family = family;
            this.random = random;
            this.trace = trace;
        }

        void run() {
            var maxAge = random.nextLong(1_000_000L, 3_000_000_000L);
            var maxPackets = family.equals("history-bounded") ? 1 + random.nextInt(600)
                    : random.nextBoolean() ? RetransmissionPolicy.MAX_HISTORY_PACKETS : 1 + random.nextInt(40_000 / 2);
            sequence = random.nextInt(0x10000);
            trace.op("create maxAge " + maxAge + " maxPackets " + maxPackets);
            var history = new PacketHistory(maxAge, maxPackets);
            var model = new HistoryModel(maxAge, maxPackets);
            if (family.equals("history-take-over")) {
                var previous = new PacketHistory(maxAge, maxPackets);
                var previousModel = new HistoryModel(maxAge, maxPackets);
                drive(previous, previousModel, ModelCheck.operations(400));
                var otherAge = random.nextLong(1_000_000L, 3_000_000_000L);
                history = new PacketHistory(otherAge, maxPackets);
                model = new HistoryModel(otherAge, maxPackets);
                trace.op("takeOver into a new history of maxAge " + otherAge);
                history.takeOver(previous);
                model.takeOver(previousModel);
            }
            drive(history, model, ModelCheck.operations(2500));
        }

        private void drive(PacketHistory history, HistoryModel model, int steps) {
            for (var step = 0; step < steps; step++) {
                now += random.nextInt(6) == 0 ? random.nextLong(0, 600_000_000L) : random.nextLong(0, 20_000_000L);
                var choice = random.nextInt(100);
                if (choice < 55) {
                    // A stream numbers its packets consecutively and may store a recent number again; it never
                    // keeps two numbers 2^15 apart, which RetransmissionPolicy's bound rules out
                    var number = random.nextInt(20) == 0 ? sequence - random.nextInt(1, 40) : sequence++;
                    number &= 0xFFFF;
                    var size = random.nextInt(1, 1200);
                    trace.op("store " + number + " (" + (12 + size) + " bytes) at " + now);
                    history.store(packet(number, size), now, OutgoingPacketScheduler.Priority.VIDEO);
                    model.store(number, 12 + size, now);
                    trace.same("kept after store", model.size(), history.size());
                } else if (choice < 63 && model.size() > 0) {
                    // At the age bound: one nanosecond before the oldest packet leaves, at it, and after it
                    var oldest = model.oldest();
                    var at = oldest.storedNanos() + model.age() + random.nextInt(-1, 2);
                    if (at >= now) {
                        now = at;
                    }
                    trace.op("find the oldest " + oldest.sequence() + " at " + now);
                    var found = history.find(oldest.sequence(), now).map(entry -> entry.sequence + "@"
                            + entry.storedNanos + "/" + entry.length);
                    trace.same("find the oldest " + oldest.sequence(), model.find(oldest.sequence(), now), found);
                    trace.same("kept after find", model.size(), history.size());
                } else if (choice < 85) {
                    var number = random.nextBoolean() ? (sequence - random.nextInt(1, 2000)) & 0xFFFF
                            : random.nextInt(0x10000);
                    trace.op("find " + number + " at " + now);
                    var found = history.find(number, now).map(entry -> entry.sequence + "@" + entry.storedNanos
                            + "/" + entry.length);
                    trace.same("find " + number, model.find(number, now), found);
                    trace.same("kept after find", model.size(), history.size());
                    if (random.nextInt(4) == 0) {
                        var into = new PacketHistory.Entry[random.nextInt(1, 12)];
                        var count = history.newest(into);
                        var parley = new ArrayList<String>();
                        for (var index = 0; index < count; index++) {
                            parley.add(into[index].sequence + "@" + into[index].storedNanos);
                        }
                        trace.same("newest " + into.length, model.newest(into.length), parley);
                    }
                } else if (choice < 92) {
                    var rtt = random.nextInt(5) == 0 ? -1 : random.nextInt(8) == 0
                            ? random.nextLong(0, 100_000_000_000L) : random.nextLong(0, 2_000_000_000L);
                    trace.op("followRoundTrip " + rtt);
                    trace.same("retention after followRoundTrip " + rtt, model.followRoundTrip(rtt),
                            history.followRoundTrip(rtt));
                } else if (choice < 96) {
                    var age = random.nextLong(1_000_000L, 3_000_000_000L);
                    trace.op("setMaxAge " + age);
                    trace.same("retention after setMaxAge " + age, model.setMaxAge(age), history.setMaxAge(age));
                } else if (choice < 99) {
                    var bound = 1 + random.nextInt(family.equals("history-bounded") ? 600 : 5000);
                    trace.op("setMaxPackets " + bound);
                    history.setMaxPackets(bound);
                    model.setMaxPackets(bound);
                    trace.same("kept after setMaxPackets", model.size(), history.size());
                } else {
                    trace.op("clear");
                    history.clear();
                    model.clear();
                    trace.same("kept after clear", model.size(), history.size());
                }
            }
        }
    }

    /// The history model.
    private static final class HistoryModel {
        private record Stored(int sequence, int length, long storedNanos) {
        }

        private long maxAge;
        private long stretch;
        private int maxPackets;
        /// The kept packets in storage order, by sequence number.
        private final LinkedHashMap<Integer, Stored> kept = new LinkedHashMap<>();

        HistoryModel(long maxAge, int maxPackets) {
            this.maxAge = maxAge;
            this.maxPackets = maxPackets;
        }

        long age() {
            return Math.max(maxAge, stretch);
        }

        Stored oldest() {
            return kept.values().iterator().next();
        }

        long followRoundTrip(long rtt) {
            if (rtt >= 0) {
                stretch = Math.min((long) ROUND_TRIPS * rtt, MAX_STRETCH_NANOS);
            }
            return age();
        }

        long setMaxAge(long age) {
            maxAge = age;
            return age();
        }

        void setMaxPackets(int bound) {
            maxPackets = bound;
            trimToBound();
        }

        private void prune(long now) {
            kept.values().removeIf(stored -> now - stored.storedNanos > age());
        }

        private void trimToBound() {
            for (Iterator<Stored> iterator = kept.values().iterator(); kept.size() > maxPackets; ) {
                iterator.next();
                iterator.remove();
            }
        }

        void store(int sequence, int length, long now) {
            prune(now);
            kept.remove(sequence);
            kept.put(sequence, new Stored(sequence, length, now));
            trimToBound();
        }

        Optional<String> find(int sequence, long now) {
            prune(now);
            return Optional.ofNullable(kept.get(sequence))
                    .map(stored -> stored.sequence + "@" + stored.storedNanos + "/" + stored.length);
        }

        List<String> newest(int count) {
            var all = new ArrayList<>(kept.values());
            var out = new ArrayList<String>();
            for (var index = all.size() - 1; index >= 0 && out.size() < count; index--) {
                out.add(all.get(index).sequence + "@" + all.get(index).storedNanos);
            }
            return out;
        }

        void takeOver(HistoryModel previous) {
            if (previous.stretch > previous.maxAge) {
                stretch = previous.stretch;
            }
            for (var stored : previous.kept.values()) {
                kept.remove(stored.sequence);
                kept.put(stored.sequence, stored);
                trimToBound();
            }
        }

        void clear() {
            kept.clear();
        }

        int size() {
            return kept.size();
        }
    }

    /// One seed of the budget.
    private static final class BudgetRun {
        private final String family;
        private final Random random;
        private final ModelTrace trace;
        private long now;

        BudgetRun(String family, Random random, ModelTrace trace) {
            this.family = family;
            this.random = random;
            this.trace = trace;
        }

        void run() {
            now = random.nextLong(0, 1L << 40);
            var history = random.nextBoolean() ? 1_000_000_000L : random.nextLong(1_000_000L, 20_000_000_000L);
            var percent = random.nextInt(4) == 0 ? 100 : random.nextInt(4) == 0 ? 0 : random.nextInt(0, 10_001);
            trace.op("create history " + history + " percent " + percent);
            var budget = new RetransmissionBudget(history, percent);
            var model = new BudgetModel(history, percent);
            var window = new WindowModel(history, percent);
            if (family.startsWith("budget-take-over")) {
                var previousHistory = random.nextLong(1_000_000L, 20_000_000_000L);
                var previous = new RetransmissionBudget(previousHistory, percent);
                var previousModel = new BudgetModel(previousHistory, percent);
                var previousWindow = new WindowModel(previousHistory, percent);
                drive(previous, previousModel, previousWindow, ModelCheck.operations(300));
                if (family.equals("budget-take-over-used")) {
                    // The budget counted bytes of its own before it takes over the other's, older ones
                    drive(budget, model, window, 1 + random.nextInt(50));
                }
                trace.op("takeOver");
                budget.takeOver(previous);
                model.takeOver(previousModel);
                window.takeOver(previousWindow, now);
            }
            drive(budget, model, window, ModelCheck.operations(3000));
        }

        /// Asks for a retransmission of `bytes` and judges the verdict, first by the exact window, then by the
        /// bucket model.
        private void retransmit(RetransmissionBudget budget, BudgetModel model, WindowModel window, int bytes,
                                String what) {
            trace.op(what + " " + bytes + " at " + now);
            var parley = budget.tryRetransmit(bytes, now);
            window.judge(trace, bytes, now, parley, what + " " + bytes);
            trace.same(what + " " + bytes + " (bucket model, regression)", model.tryRetransmit(bytes, now), parley);
        }

        private void drive(RetransmissionBudget budget, BudgetModel model, WindowModel window, int steps) {
            for (var step = 0; step < steps; step++) {
                now += random.nextInt(10) == 0 ? random.nextLong(0, 3_000_000_000L) : random.nextLong(0, 30_000_000L);
                var choice = random.nextInt(100);
                if (choice < 50) {
                    var bytes = random.nextInt(1, 1300);
                    trace.op("media " + bytes + " at " + now);
                    budget.onMedia(bytes, now);
                    model.onMedia(bytes, now);
                    window.onMedia(bytes, now);
                } else if (choice < 70) {
                    // At a margin, one more and one fewer, so any difference in the totals the budget counts shows in
                    // a verdict: the margin of the exact window, of the bucket model, or an edge of what the wider
                    // counting allows (the most every counting must allow, the fewest every counting must refuse)
                    var left = switch (random.nextInt(4)) {
                        case 0 -> window.exactLeft(now);
                        case 1 -> window.mustAllowUpTo(now);
                        case 2 -> window.mustRefuseFrom(now);
                        default -> model.left(now);
                    };
                    var bytes = (int) Math.clamp(left + random.nextInt(-1, 2), 1, Integer.MAX_VALUE);
                    retransmit(budget, model, window, bytes, "tryRetransmit at the margin");
                } else if (choice < 85) {
                    retransmit(budget, model, window, random.nextInt(1, 1300), "tryRetransmit");
                } else if (choice < (family.equals("budget-refund") ? 95 : 88)) {
                    var bytes = random.nextInt(1, family.equals("budget-refund") ? 20_000 : 3000);
                    trace.op("refund " + bytes + " at " + now);
                    budget.refund(bytes, now);
                    model.refund(bytes, now);
                    window.refund(bytes, now);
                } else if (choice < (family.equals("budget-cover") ? 97 : 90)) {
                    var history = random.nextLong(1_000_000L, 40_000_000_000L);
                    trace.op("cover " + history);
                    budget.cover(history);
                    model.cover(history);
                    window.cover(history, now);
                } else if (choice < 99) {
                    var percent = random.nextInt(0, 10_001);
                    trace.op("setPercent " + percent);
                    budget.setPercent(percent);
                    model.percent = percent;
                    window.percent = percent;
                } else {
                    trace.op("clear");
                    budget.clear();
                    model.clear();
                    window.clear();
                }
            }
        }
    }

    /// The exact sliding window of [RetransmissionPolicy]: every media and resent byte with its time.
    private static final class WindowModel {
        /// RetransmissionBudget: the window is at least one second (row retransmission-min-window).
        private static final long MIN_WINDOW_NANOS = 1_000_000_000L;
        /// RetransmissionBudget: the window is split into ten buckets and "the history spans at most `BUCKETS - 1`
        /// of them" (row retransmission-bucket-granularity).
        private static final int SPANNED_BUCKETS = 9;

        /// Bytes sent at one time: media, and resent bytes a refund may take back.
        private static final class Bytes {
            /// The time they were sent.
            final long at;
            /// The earliest time the budget may count them from: earlier than `at` once they were counted at the start
            /// of a bucket (a budget taken over, a window widened).
            long earliest;
            final long media;
            long resent;
            /// Whether the budget may already have forgotten them: once older than its window at some operation.
            boolean mayBeForgotten;

            Bytes(long at, long media, long resent) {
                this.at = at;
                this.earliest = at;
                this.media = media;
                this.resent = resent;
            }
        }

        /// The longest history covered: the policy's window.
        private long history;
        /// The length of a bucket, for the granularity row.
        private long bucket;
        int percent;
        /// Bytes by time, oldest first.
        private final List<Bytes> bytes = new ArrayList<>();

        WindowModel(long history, int percent) {
            this.history = history;
            this.bucket = bucketOf(history);
            this.percent = percent;
        }

        /// {@return the bucket length of the budget's documented window over `history`}
        private static long bucketOf(long history) {
            return Math.max(1, Math.ceilDiv(Math.max(MIN_WINDOW_NANOS, history), SPANNED_BUCKETS));
        }

        /// {@return the longest window the budget may count over: the one-second floor}
        private long budgetWindow() {
            return Math.max(MIN_WINDOW_NANOS, history);
        }

        /// Forgets the bytes no counting may hold any more at `now`, and marks those the budget may have dropped.
        private void advance(long now) {
            var wide = budgetWindow();
            var floor = now - wide - bucket - SPANNED_BUCKETS;
            bytes.removeIf(each -> each.at < floor);
            for (var each : bytes) {
                if (each.earliest < now - wide) {
                    each.mayBeForgotten = true;
                }
            }
        }

        void onMedia(int count, long now) {
            advance(now);
            bytes.add(new Bytes(now, count, 0));
        }

        /// The totals one counting gives: media and resent, at least (`[0]`, `[2]`) and at most (`[1]`, `[3]`).
        private long[] totals(long now, long window, long slack) {
            var start = now - window;
            var totals = new long[4];
            for (var each : bytes) {
                var surely = each.earliest >= start && !each.mayBeForgotten;
                var maybe = each.at >= start - slack;
                if (surely) {
                    totals[0] += each.media;
                    totals[2] += each.resent;
                }
                if (maybe) {
                    totals[1] += each.media;
                    totals[3] += each.resent;
                }
            }
            return totals;
        }

        /// {@return the bytes the exact window counts at `now`: media, resent}
        private long[] exact(long now) {
            var start = now - history;
            var media = 0L;
            var resent = 0L;
            for (var each : bytes) {
                if (each.at >= start) {
                    media += each.media;
                    resent += each.resent;
                }
            }
            return new long[]{media, resent};
        }

        private long allowed(long media) {
            return media * percent / 100;
        }

        /// {@return the bytes the exact window still allows at `now`}
        long exactLeft(long now) {
            advance(now);
            var exact = exact(now);
            return allowed(exact[0]) - exact[1];
        }

        /// {@return the most bytes every counting the rows allow must let through at `now`}
        long mustAllowUpTo(long now) {
            advance(now);
            var totals = totals(now, history, bucket + SPANNED_BUCKETS);
            return allowed(totals[0]) - totals[3];
        }

        /// {@return the fewest bytes every counting the rows allow must refuse at `now`}
        long mustRefuseFrom(long now) {
            advance(now);
            var totals = totals(now, budgetWindow(), bucket + SPANNED_BUCKETS);
            return allowed(totals[1]) - totals[2] + 1;
        }

        /// {@return whether some counting of `window` widened by `slack` gives `verdict` for `count` bytes}
        private boolean possible(long now, long window, long slack, int count, boolean verdict) {
            var totals = totals(now, window, slack);
            var mustAllow = totals[3] + count <= allowed(totals[0]);
            var mustRefuse = totals[2] + count > allowed(totals[1]);
            return verdict ? !mustRefuse : !mustAllow;
        }

        /// Judges Parley's verdict on a retransmission of `count` bytes at `now`, and charges it when Parley allowed
        /// it.
        void judge(ModelTrace trace, int count, long now, boolean parley, String what) {
            advance(now);
            var exact = exact(now);
            var verdict = exact[1] + count <= allowed(exact[0]);
            if (verdict != parley) {
                if (possible(now, history, bucket + SPANNED_BUCKETS, count, parley)) {
                    trace.differs("retransmission-bucket-granularity");
                } else if (history < MIN_WINDOW_NANOS
                        && possible(now, budgetWindow(), bucket + SPANNED_BUCKETS, count, parley)) {
                    trace.differs("retransmission-min-window");
                } else {
                    throw trace.mismatch(what + " (exact window " + history + " ns): model " + verdict + ", Parley "
                            + parley + " (media " + exact[0] + ", resent " + exact[1] + ", percent " + percent + ")");
                }
            }
            if (parley) {
                bytes.add(new Bytes(now, 0, count));
            }
        }

        /// Takes back `count` resent bytes, newest first.
        void refund(int count, long now) {
            advance(now);
            long remaining = count;
            for (var index = bytes.size() - 1; index >= 0 && remaining > 0; index--) {
                var each = bytes.get(index);
                var taken = Math.min(remaining, each.resent);
                each.resent -= taken;
                remaining -= taken;
            }
        }

        /// Widens the window to a longer history; the bytes counted so far count from the start of the bucket that
        /// held them.
        void cover(long longer, long now) {
            var widened = bucketOf(longer);
            if (widened <= bucket) {
                return;
            }
            for (var each : bytes) {
                each.earliest -= bucket;
            }
            history = Math.max(history, longer);
            bucket = widened;
            advance(now);
        }

        /// Takes over the bytes of `previous`, each counted from the start of the bucket that held it there.
        void takeOver(WindowModel previous, long now) {
            for (var each : previous.bytes) {
                each.earliest -= previous.bucket;
                bytes.add(each);
            }
            bytes.sort(java.util.Comparator.comparingLong(each -> each.at));
            advance(now);
        }

        void clear() {
            bytes.clear();
        }
    }

    /// The budget model: bytes by absolute bucket index.
    private static final class BudgetModel {
        /// RetransmissionBudget: "the shortest window", 1 s, and "the buckets the window is split into", 10.
        private static final long MIN_WINDOW_NANOS = 1_000_000_000L;
        private static final int BUCKETS = 10;

        private long bucketNanos;
        private int percent;
        /// Media and resent bytes by bucket index.
        private final TreeMap<Long, long[]> buckets = new TreeMap<>();
        private long newest = Long.MIN_VALUE;

        BudgetModel(long history, int percent) {
            this.bucketNanos = length(history);
            this.percent = percent;
        }

        /// The history spans at most `BUCKETS - 1` buckets: a ninth of it each, rounded up.
        private static long length(long history) {
            var window = Math.max(MIN_WINDOW_NANOS, history);
            return Math.max(1, Math.ceilDiv(window, BUCKETS - 1));
        }

        private long[] bucket(long now) {
            var index = Math.floorDiv(now, bucketNanos);
            newest = Math.max(newest, index);
            buckets.headMap(newest - BUCKETS + 1).clear();
            return buckets.computeIfAbsent(newest, _ -> new long[2]);
        }

        private long total(int kind) {
            var total = 0L;
            for (var bytes : buckets.values()) {
                total += bytes[kind];
            }
            return total;
        }

        void onMedia(int bytes, long now) {
            bucket(now)[0] += bytes;
        }

        /// {@return the bytes a retransmission may still take at `now`}
        long left(long now) {
            bucket(now);
            return total(0) * percent / 100 - total(1);
        }

        boolean tryRetransmit(int bytes, long now) {
            var current = bucket(now);
            var allowed = total(0) * percent / 100;
            if (total(1) + bytes > allowed) {
                return false;
            }
            current[1] += bytes;
            return true;
        }

        void refund(int bytes, long now) {
            bucket(now);
            long remaining = bytes;
            for (var bucket : buckets.descendingMap().values()) {
                var taken = Math.min(remaining, bucket[1]);
                bucket[1] -= taken;
                remaining -= taken;
            }
        }

        void cover(long history) {
            var longer = length(history);
            if (longer <= bucketNanos) {
                return;
            }
            var old = new TreeMap<>(buckets);
            var oldLength = bucketNanos;
            clear();
            bucketNanos = longer;
            absorb(old, oldLength);
        }

        void takeOver(BudgetModel previous) {
            absorb(previous.buckets, previous.bucketNanos);
        }

        /// Counts each old bucket at its start, in the bucket of this budget's length that holds it.
        private void absorb(Map<Long, long[]> old, long oldLength) {
            for (var entry : old.entrySet()) {
                var bytes = entry.getValue();
                if (bytes[0] == 0 && bytes[1] == 0) {
                    continue;
                }
                var start = entry.getKey() * oldLength;
                var index = Math.floorDiv(start, bucketNanos);
                newest = Math.max(newest, index);
                var target = buckets.computeIfAbsent(index, _ -> new long[2]);
                target[0] += bytes[0];
                target[1] += bytes[1];
                buckets.headMap(newest - BUCKETS + 1).clear();
            }
        }

        void clear() {
            buckets.clear();
            newest = Long.MIN_VALUE;
        }
    }
}
