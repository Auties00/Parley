package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.harness.model.ModelCheck;
import com.github.auties00.parley.harness.model.ModelTrace;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Random;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;

/// The NACK tracker of a receive stream against a model written from RFC 3550, RFC 4585 section 6.2.1 and the
/// documented contract of [NackPolicy] and the tracker, over many seeds.
///
/// The model keeps the missing packets in a sorted map and the packets recovered ahead of the media stream in a sorted
/// set; every bound it applies is a literal of the document that states it, never a constant of the tracker:
/// `MAX_MISORDER` 100 (RFC 3550 appendix A.1), the age of 10,000 sequence numbers, the 100 ms round trip while none is
/// known and the 10 ms shortest retry ([NackPolicy]'s documentation), and the recovered-ahead window, which the
/// tracker documents as at most the policy's list size above the newest media packet. Every operation compares the
/// return values, the numbers due (cut to their 16 wire bits, oldest first), the key frame and give-up flags, the
/// missing count and the newest sequence number exactly; the next deadline, documented as a bound that may be early
/// but never late, is compared as one.
@Tag("harness")
@DisplayName("Model check: NACK tracker")
class NackTrackerModelTest {
    private static final ModelCheck CHECK = new ModelCheck("model-nack");

    @AfterAll
    static void account() {
        CHECK.verify();
    }

    /// The families: the configuration space and the operation mix of each generator.
    private enum Family {
        /// The browser policy, the stream's ordinary losses, reorderings and retransmissions.
        DEFAULT_POLICY,
        /// Random policies (retries, multiplier, list size, reorder tolerance), changed while packets are missing.
        POLICIES,
        /// Packets recovered ahead of the media stream, up to and past the documented window, with gaps well inside the
        /// list size and no key frame clear.
        RECOVERED_AHEAD,
        /// Packets recovered ahead of the media stream, then a key frame clear before the media stream passes them:
        /// they are not missing, so the clear keeps them remembered.
        AHEAD_AND_CLEAR,
        /// Packets recovered ahead of the media stream inside a gap that reaches the list size: they are not missing,
        /// so they do not count toward it.
        AHEAD_AT_BOUND,
        /// Sequence numbers that cross the 16-bit wrap, sequence restarts and SSRC changes.
        WRAP_AND_RESTART,
        /// Small list sizes, so gaps reach the bound and clear the list.
        LIST_BOUND,
        /// Late packets of the stream's reordered start at `MAX_MISORDER - 1`, `MAX_MISORDER` and `MAX_MISORDER + 1`
        /// behind the newest one, and missing packets at the age bound minus one, at it and past it.
        BOUNDS
    }

    @TestFactory
    @DisplayName("matches the model of RFC 3550, RFC 4585 and the documented policy")
    Stream<DynamicTest> nack() {
        var tests = Stream.<DynamicTest>empty();
        for (var family : Family.values()) {
            var name = family.name().toLowerCase(java.util.Locale.ROOT).replace('_', '-');
            CHECK.compares(name, "onPacket return (was NACKed)", "RFC 4585 6.2.1, NackTracker doc")
                    .compares(name, "due numbers, 16 wire bits, oldest first", "NackPolicy doc, RFC 4585 6.2.1")
                    .compares(name, "missing count, newest sequence", "RFC 3550 A.1, NackPolicy doc")
                    .compares(name, "key frame and give-up flags", "NackPolicy doc")
                    .compares(name, "isNacked and requeue", "NackTracker doc")
                    .compares(name, "next deadline never later than the model's", "NackTracker doc");
            tests = Stream.concat(tests, CHECK.family(name, 0x4E41434BL + family.ordinal(),
                    (seed, trace) -> new Run(family, new Random(seed), trace).run()));
        }
        return tests;
    }

    /// One seed: the generator, the tracker and the model.
    private static final class Run {
        private final Family family;
        private final Random random;
        private final ModelTrace trace;
        private NackPolicy policy;
        private NackTracker tracker;
        private Model model;
        private long now;
        /// The next number the media stream sends.
        private long next;
        /// The newest media number delivered, or `-1`.
        private long delivered = -1;
        /// Numbers the media stream skipped and that may still arrive, late or recovered.
        private final List<Long> lost = new ArrayList<>();
        /// Numbers recovered ahead, which the media stream then never sends.
        private final TreeSet<Long> overtaken = new TreeSet<>();
        /// The numbers handed out by the last `due`, 16 wire bits.
        private List<Integer> lastDue = List.of();

        Run(Family family, Random random, ModelTrace trace) {
            this.family = family;
            this.random = random;
            this.trace = trace;
        }

        void run() {
            policy = policy(family);
            restart();
            var steps = ModelCheck.operations(1500);
            for (var step = 0; step < steps; step++) {
                now += random.nextLong(0, 40_000_000L);
                operation();
                trace.same("missing count", model.missingCount(), tracker.missingCount());
                trace.same("newest sequence", model.highest, tracker.highest());
            }
        }

        /// {@return the policy a family starts with}
        private NackPolicy policy(Family family) {
            return switch (family) {
                case DEFAULT_POLICY, RECOVERED_AHEAD, AHEAD_AND_CLEAR, WRAP_AND_RESTART -> NackPolicy.DEFAULT;
                case AHEAD_AT_BOUND -> randomPolicy(pick(new int[]{8, 16, 63, 64, 100, 1000}));
                case POLICIES -> randomPolicy(pick(new int[]{1, 2, 7, 64, 100, 1000, 1 + random.nextInt(10_000)}));
                case LIST_BOUND -> randomPolicy(pick(new int[]{1, 2, 3, 5, 16, 63, 64, 65}));
                // The largest list, many retries, a long retry interval: missing packets live to the age bound
                case BOUNDS -> new NackPolicy(100, 255, NackPolicy.MAX_LIST_SIZE, Duration.ZERO);
            };
        }

        private NackPolicy randomPolicy(int listSize) {
            var multiplier = random.nextInt(3) == 0 ? 1.0 : 0.1 + random.nextDouble() * 5;
            var retries = random.nextInt(4) == 0 ? 1 + random.nextInt(255) : 1 + random.nextInt(5);
            var tolerance = random.nextBoolean() ? Duration.ZERO : Duration.ofMillis(random.nextInt(1, 200));
            return new NackPolicy(multiplier, retries, listSize, tolerance);
        }

        private int pick(int[] values) {
            return values[random.nextInt(values.length)];
        }

        /// Starts a source: a new tracker on the first call, a reset (SSRC change) afterwards.
        private void restart() {
            if (tracker == null) {
                tracker = new NackTracker(policy);
                model = new Model(policy);
                trace.op("create " + policy);
            } else {
                tracker.reset();
                model.reset();
                trace.op("reset");
            }
            next = family == Family.WRAP_AND_RESTART
                    ? 65_536L * random.nextInt(1, 40) - random.nextInt(1, 300)
                    : random.nextLong(0, 1L << 31);
            delivered = -1;
            lost.clear();
            overtaken.clear();
            lastDue = List.of();
            // A stream may start reordered: numbers before the first packet arrive late, or never
            var reordered = family == Family.BOUNDS || random.nextInt(4) == 0;
            for (var skipped = reordered ? random.nextInt(1, 130) : 0; skipped > 0; skipped--) {
                lost.add(next++);
            }
        }

        /// Whether the family recovers packets ahead of the media stream.
        private boolean recoversAhead() {
            return family == Family.RECOVERED_AHEAD || family == Family.AHEAD_AND_CLEAR
                    || family == Family.AHEAD_AT_BOUND;
        }

        /// Whether the family clears the list for a key frame while packets may be recovered ahead.
        private boolean clears() {
            return family != Family.RECOVERED_AHEAD && family != Family.AHEAD_AT_BOUND;
        }

        private void operation() {
            if (family == Family.BOUNDS && delivered >= 0 && random.nextInt(4) == 0) {
                bound();
                return;
            }
            var choice = random.nextInt(1000);
            if (choice < 380) {
                media(0);
            } else if (choice < 460) {
                media(gap());
            } else if (choice < 510 && !lost.isEmpty()) {
                packet(lost.remove(random.nextInt(lost.size())), false);
            } else if (choice < 590 && !lost.isEmpty()) {
                packet(lost.remove(random.nextInt(lost.size())), true);
            } else if (choice < 680 && delivered >= 0 && recoversAhead()) {
                recoverAhead();
            } else if (choice < 740 && delivered >= 0) {
                packet(Math.max(0, delivered - random.nextInt(5)), random.nextBoolean());
            } else if (choice < 900) {
                due();
            } else if (choice < 930 && !lastDue.isEmpty()) {
                var sequence = lastDue.get(random.nextInt(lastDue.size()));
                trace.op("requeue " + sequence);
                trace.same("isNacked " + sequence, model.isNacked(sequence), tracker.isNacked(sequence));
                tracker.requeue(sequence);
                model.requeue(sequence);
            } else if (choice < 950) {
                var sequence = random.nextInt(0x10000);
                trace.op("isNacked " + sequence);
                trace.same("isNacked " + sequence, model.isNacked(sequence), tracker.isNacked(sequence));
            } else if (choice < 965 && family != Family.DEFAULT_POLICY) {
                var changed = randomPolicy(policy.maxListSize());
                trace.op("setPolicy " + changed);
                tracker.setPolicy(changed, now);
                model.setPolicy(changed, now);
                policy = changed;
            } else if (choice < 975) {
                var to = next - random.nextInt(0, 80);
                trace.op("clearUpTo " + to);
                tracker.clearUpTo(to);
                model.clearUpTo(to);
            } else if (choice < (family == Family.AHEAD_AND_CLEAR ? 995 : 985) && clears()) {
                trace.op("clear");
                tracker.clear();
                model.clear();
            } else if (choice >= 990 && choice < 990 + (family == Family.WRAP_AND_RESTART ? 10 : 2)) {
                restart();
            } else {
                due();
            }
        }

        /// Delivers a late packet of the reordered start at the misorder bound, or a media packet that puts the oldest
        /// missing packet at the age bound, one below or one past it.
        private void bound() {
            var offset = random.nextInt(-1, 2);
            if (random.nextBoolean()) {
                // RFC 3550 appendix A.1: MAX_MISORDER, 100
                var target = delivered - 100 + offset;
                if (lost.remove(Long.valueOf(target))) {
                    packet(target, false);
                    return;
                }
            }
            var oldest = model.missing.isEmpty() ? -1 : model.missing.firstKey();
            // NackPolicy: no longer asked for once it "falls 10,000 sequence numbers behind the newest one"
            var target = oldest + 10_000 + offset;
            if (oldest >= 0 && target > delivered && target - delivered - 1
                    + model.missingCount() <= policy.maxListSize()) {
                while (next < target) {
                    lost.add(next++);
                }
                media(0);
            } else {
                media(0);
            }
        }

        /// {@return the size of a gap the media stream opens}
        private int gap() {
            var list = policy.maxListSize();
            if (family == Family.RECOVERED_AHEAD || family == Family.AHEAD_AND_CLEAR) {
                // Well inside the list size, so no gap reaches it while packets are recovered ahead
                return 1 + random.nextInt(Math.max(1, Math.min(5, list / 4)));
            }
            return switch (random.nextInt(8)) {
                case 0 -> 1 + random.nextInt(Math.max(1, list + 3));
                case 1 -> list;
                case 2 -> list + 1;
                case 3 -> random.nextInt(1, 50) * (random.nextBoolean() ? 1 : 100);
                default -> 1 + random.nextInt(5);
            };
        }

        /// Sends the next media packet after `gap` lost ones.
        private void media(int gap) {
            for (var missing = 0; missing < gap; missing++) {
                if (!overtaken.remove(next)) {
                    lost.add(next);
                }
                next++;
            }
            while (overtaken.remove(next)) {
                next++;
            }
            var sequence = next++;
            delivered = Math.max(delivered, sequence);
            if (lost.size() > 20_000) {
                lost.subList(0, lost.size() - 20_000).clear();
            }
            packet(sequence, false);
        }

        /// Recovers a packet ahead of the media stream, as the redundant block of a RED packet that overtook it,
        /// at most a little past the documented window so the bound is reached.
        private void recoverAhead() {
            var reach = policy.maxListSize() + 8;
            var ahead = random.nextInt(3) == 0 ? policy.maxListSize() + random.nextInt(-2, 3)
                    : 1 + random.nextInt(Math.min(reach, 64));
            var sequence = Math.max(next, delivered + Math.max(1, ahead));
            overtaken.add(sequence);
            packet(sequence, true);
        }

        private void packet(long sequence, boolean recovered) {
            trace.op((recovered ? "recovered " : "media ") + sequence + " at " + now);
            var parley = tracker.onPacket(sequence, recovered, now);
            trace.same("onPacket " + sequence + " was NACKed", model.onPacket(sequence, recovered, now), parley);
        }

        private void due() {
            var rtt = random.nextInt(4) == 0 ? -1 : random.nextLong(1, 400_000_000L);
            trace.op("due at " + now + " rtt " + rtt);
            var count = tracker.due(now, rtt);
            var parley = new ArrayList<Integer>(count);
            for (var index = 0; index < count; index++) {
                parley.add(tracker.dueSequences()[index]);
            }
            var expected = model.due(now, rtt);
            trace.same("due numbers", expected, parley);
            lastDue = parley;
            trace.same("key frame needed", model.takeKeyFrameNeeded(), tracker.takeKeyFrameNeeded());
            trace.same("given up", model.takeGivenUp(), tracker.takeGivenUp());
            var checkRtt = random.nextBoolean() ? rtt : random.nextLong(1, 400_000_000L);
            var exact = model.nextDeadline(checkRtt);
            var deadline = tracker.nextDeadline(checkRtt);
            trace.holds(deadline <= exact, "next deadline never late",
                    () -> "model " + exact + ", Parley " + deadline + " (rtt " + checkRtt + ")");
            trace.holds((deadline == Long.MAX_VALUE) == (model.missingCount() == 0), "next deadline only without "
                    + "missing packets is none", () -> "Parley " + deadline + ", model missing "
                            + model.missingCount());
        }
    }

    /// The model, from the documents named in the class documentation.
    private static final class Model {
        /// RFC 3550 appendix A.1: `MAX_MISORDER = 100`.
        private static final long MAX_MISORDER = 100;
        /// NackPolicy: "it falls 10,000 sequence numbers behind the newest one".
        private static final long MAX_PACKET_AGE = 10_000;
        /// NackPolicy: "100 ms times it while no round trip is known".
        private static final long DEFAULT_RTT_NANOS = 100_000_000L;
        /// NackPolicy: "never shorter than 10 ms".
        private static final long MIN_RETRY_NANOS = 10_000_000L;
        /// No value.
        private static final long NONE = Long.MIN_VALUE;

        private double rttMultiplier;
        private int maxRetries;
        private final int maxListSize;
        private long toleranceNanos;
        private final TreeMap<Long, Missing> missing = new TreeMap<>();
        /// Packets recovered above the newest media packet, at most the list size above it when recovered.
        private final TreeSet<Long> ahead = new TreeSet<>();
        private long highest = NONE;
        /// The lowest media packet received, below which a late one opens a gap; none once the tracker forgot
        /// missing packets above it.
        private long lowest = NONE;
        private boolean keyFrameNeeded;
        private boolean givenUp;

        private static final class Missing {
            long seen;
            long sent = NONE;
            int retries;

            Missing(long seen) {
                this.seen = seen;
            }
        }

        Model(NackPolicy policy) {
            this.maxListSize = policy.maxListSize();
            take(policy);
        }

        private void take(NackPolicy policy) {
            rttMultiplier = policy.rttMultiplier();
            maxRetries = policy.maxRetries();
            toleranceNanos = policy.reorderTolerance().toNanos();
        }

        void setPolicy(NackPolicy policy, long nowNanos) {
            var hadTolerance = toleranceNanos != 0;
            take(policy);
            if (!hadTolerance && toleranceNanos != 0) {
                // "without one it is counted as seen at nowNanos"
                for (var entry : missing.values()) {
                    entry.seen = nowNanos;
                }
            }
        }

        boolean onPacket(long sequence, boolean recovered, long nowNanos) {
            var entry = missing.remove(sequence);
            var nacked = entry != null && entry.sent != NONE;
            if (recovered) {
                if (highest != NONE && sequence > highest && sequence - highest <= maxListSize) {
                    ahead.add(sequence);
                }
                return nacked;
            }
            if (highest == NONE) {
                highest = sequence;
                lowest = sequence;
                return nacked;
            }
            if (sequence <= highest) {
                if (lowest != NONE && sequence < lowest && highest - sequence <= MAX_MISORDER) {
                    var gap = lowest - sequence - 1;
                    if (missing.size() + gap > maxListSize) {
                        clear();
                        keyFrameNeeded = true;
                        return nacked;
                    }
                    for (var s = sequence + 1; s < lowest; s++) {
                        missing.put(s, new Missing(nowNanos));
                    }
                    lowest = sequence;
                }
                return nacked;
            }
            var added = new ArrayList<Long>();
            for (var s = highest + 1; s < sequence; s++) {
                if (!ahead.contains(s)) {
                    added.add(s);
                }
            }
            if (missing.size() + added.size() > maxListSize) {
                clear();
                keyFrameNeeded = true;
            } else {
                for (var s : added) {
                    missing.put(s, new Missing(nowNanos));
                }
            }
            ahead.headSet(sequence, true).clear();
            highest = sequence;
            clearUpTo(sequence - MAX_PACKET_AGE);
            return nacked;
        }

        private long interval(long rttNanos) {
            var rtt = rttNanos < 0 ? DEFAULT_RTT_NANOS : rttNanos;
            return Math.max(MIN_RETRY_NANOS, (long) Math.floor(rtt * rttMultiplier));
        }

        List<Integer> due(long nowNanos, long rttNanos) {
            var interval = interval(rttNanos);
            var out = new ArrayList<Integer>();
            for (Iterator<java.util.Map.Entry<Long, Missing>> iterator = missing.entrySet().iterator();
                 iterator.hasNext(); ) {
                var entry = iterator.next();
                var state = entry.getValue();
                if (state.sent != NONE) {
                    if (nowNanos - state.sent < interval) {
                        continue;
                    }
                } else if (toleranceNanos != 0 && state.retries == 0 && nowNanos < state.seen + toleranceNanos) {
                    continue;
                }
                if (state.retries >= maxRetries) {
                    iterator.remove();
                    givenUp = true;
                    continue;
                }
                state.retries++;
                state.sent = nowNanos;
                out.add((int) (entry.getKey() & 0xFFFF));
            }
            return out;
        }

        long nextDeadline(long rttNanos) {
            if (missing.isEmpty()) {
                return Long.MAX_VALUE;
            }
            var earliest = Long.MAX_VALUE;
            for (var state : missing.values()) {
                long at;
                if (state.sent != NONE) {
                    at = state.sent + interval(rttNanos);
                } else if (toleranceNanos != 0 && state.retries == 0) {
                    at = state.seen + toleranceNanos;
                } else {
                    return Long.MIN_VALUE;
                }
                earliest = Math.min(earliest, at);
            }
            return earliest;
        }

        private Missing nacked(int sequence) {
            for (var entry : missing.entrySet()) {
                if ((entry.getKey() & 0xFFFF) == sequence && entry.getValue().sent != NONE) {
                    return entry.getValue();
                }
            }
            return null;
        }

        boolean isNacked(int sequence) {
            return nacked(sequence) != null;
        }

        void requeue(int sequence) {
            var state = nacked(sequence);
            if (state != null) {
                state.retries--;
                state.sent = NONE;
            }
        }

        boolean takeKeyFrameNeeded() {
            var needed = keyFrameNeeded;
            keyFrameNeeded = false;
            return needed;
        }

        boolean takeGivenUp() {
            var gone = givenUp;
            givenUp = false;
            return gone;
        }

        /// "Forgets every missing packet": packets recovered ahead are not missing and stay remembered until the
        /// media stream passes them.
        void clear() {
            missing.clear();
            lowest = NONE;
        }

        void clearUpTo(long sequence) {
            if (lowest != NONE && lowest < sequence) {
                lowest = NONE;
            }
            missing.headMap(sequence).clear();
        }

        void reset() {
            missing.clear();
            ahead.clear();
            highest = NONE;
            lowest = NONE;
            keyFrameNeeded = false;
            givenUp = false;
        }

        int missingCount() {
            return missing.size();
        }
    }
}
