package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.harness.model.ModelCheck;
import com.github.auties00.parley.harness.model.ModelTrace;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.nio.ByteBuffer;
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
/// and a packet stored under the sequence number of a kept one replaces it. The budget model keeps the bytes by
/// absolute bucket: the window is ten buckets of a ninth of the history (at least one second) each, a bucket is
/// counted while it is one of the ten newest, a retransmission is allowed while the bytes resent stay within the
/// percentage of the media bytes counted, a refund takes from the newest buckets first, and a wider history or a
/// budget taken over counts each old bucket at its start in the bucket that holds it (a budget that counted bytes of
/// its own before it takes over older ones is the family `budget-take-over-used`). A probe at the margin (the bytes
/// left in the model's budget, one more and one fewer) shows any difference in the totals the budget counts.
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
            CHECK.compares(family, "tryRetransmit verdict", "RetransmissionPolicy doc, RetransmissionBudget doc");
            tests = Stream.concat(tests, CHECK.family(family, 0x42554447L + family.hashCode(),
                    (seed, trace) -> new BudgetRun(family, new Random(seed), trace).run()));
        }
        return tests;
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
            if (family.startsWith("budget-take-over")) {
                var previousHistory = random.nextLong(1_000_000L, 20_000_000_000L);
                var previous = new RetransmissionBudget(previousHistory, percent);
                var previousModel = new BudgetModel(previousHistory, percent);
                drive(previous, previousModel, ModelCheck.operations(300));
                if (family.equals("budget-take-over-used")) {
                    // The budget counted bytes of its own before it takes over the other's, older ones
                    drive(budget, model, 1 + random.nextInt(50));
                }
                trace.op("takeOver");
                budget.takeOver(previous);
                model.takeOver(previousModel);
            }
            drive(budget, model, ModelCheck.operations(3000));
        }

        private void drive(RetransmissionBudget budget, BudgetModel model, int steps) {
            for (var step = 0; step < steps; step++) {
                now += random.nextInt(10) == 0 ? random.nextLong(0, 3_000_000_000L) : random.nextLong(0, 30_000_000L);
                var choice = random.nextInt(100);
                if (choice < 50) {
                    var bytes = random.nextInt(1, 1300);
                    trace.op("media " + bytes + " at " + now);
                    budget.onMedia(bytes, now);
                    model.onMedia(bytes, now);
                } else if (choice < 70) {
                    // At the margin: the bytes left in the model's budget, one more and one fewer, so any difference
                    // in the totals the budget counts shows in a verdict
                    var left = model.left(now);
                    var bytes = (int) Math.clamp(left + random.nextInt(-1, 2), 1, Integer.MAX_VALUE);
                    trace.op("tryRetransmit at the margin " + bytes + " at " + now);
                    trace.same("tryRetransmit at the margin " + bytes, model.tryRetransmit(bytes, now),
                            budget.tryRetransmit(bytes, now));
                } else if (choice < 85) {
                    var bytes = random.nextInt(1, 1300);
                    trace.op("tryRetransmit " + bytes + " at " + now);
                    trace.same("tryRetransmit " + bytes, model.tryRetransmit(bytes, now),
                            budget.tryRetransmit(bytes, now));
                } else if (choice < (family.equals("budget-refund") ? 95 : 88)) {
                    var bytes = random.nextInt(1, family.equals("budget-refund") ? 20_000 : 3000);
                    trace.op("refund " + bytes + " at " + now);
                    budget.refund(bytes, now);
                    model.refund(bytes, now);
                } else if (choice < (family.equals("budget-cover") ? 97 : 90)) {
                    var history = random.nextLong(1_000_000L, 40_000_000_000L);
                    trace.op("cover " + history);
                    budget.cover(history);
                    model.cover(history);
                } else if (choice < 99) {
                    var percent = random.nextInt(0, 10_001);
                    trace.op("setPercent " + percent);
                    budget.setPercent(percent);
                    model.percent = percent;
                } else {
                    trace.op("clear");
                    budget.clear();
                    model.clear();
                }
            }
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
