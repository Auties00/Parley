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
/// missing count and the newest sequence number exactly. The next deadline is compared as a bound: never later than
/// the model's, and, right after a `due` with the same round trip left nothing due at that instant, after it (the
/// earliest time something is due is then in the future, so a deadline at or before it is a wake-up for nothing).
/// How often the owner wakes is the cost check's to count, not this one's.
///
/// In `ahead-and-clear` and `ahead-at-bound` two rules Parley is known to break are recognised by their exact symptom:
/// a clear forgets the packets recovered ahead, and the packets recovered ahead inside a new gap count toward the list
/// size. The check runs a second model with both beside the first; when Parley agrees with it on everything one
/// operation compares and not with the first, the difference is recorded as known ([ModelTrace#diverged(String)])
/// and the first model takes the second one's state, so the seed goes on and any other difference still fails it.
/// When Parley agrees with the first, the second takes the first one's state.
///
/// The tracker takes unwrapped numbers. Every family but `wire-wrap` feeds it the generator's own unwrapped numbers,
/// some near multiples of 2^16, so only the 16-bit cut of the numbers it hands out and looks up is on the wire; the
/// `wire-wrap` family sends 16-bit wire numbers across the wrap through [com.github.auties00.parley.rtp.SequenceUnwrapper],
/// the receive stream's unwrapper, used as the receive stream uses it (a media packet moves its reference, a recovered
/// one only reads it, a new source starts a new one), and compares the number it gives with RFC 3550 appendix A.1's
/// extension of the wire number (the first media packet of a source keeps its 16 bits, every later one is its distance
/// from it, below it for a packet sent earlier; a packet recovered before the first media packet keeps its own, as
/// the unwrapper documents for a first value) before the tracker and the model take it.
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
        /// Unwrapped sequence numbers near multiples of 2^16 (the tracker's own numbering), SSRC changes, and sequence
        /// numbers that restart lower on the same source (the tracker sees older numbers, which open no gap).
        WRAP_AND_RESTART,
        /// 16-bit wire numbers that cross the wrap, unwrapped by the receive stream's unwrapper, with restarts and SSRC
        /// changes.
        WIRE_WRAP,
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
            if (family == Family.WIRE_WRAP) {
                CHECK.compares(name, "unwrapped number of each wire number", "RFC 3550 A.1");
            }
            tests = Stream.concat(tests, CHECK.family(name, 0x4E41434BL + family.ordinal(),
                    // seed: the case's seed, which ModelCheck draws from FuzzInputs for its family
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
        /// The model with the two known divergences, in the families that recognise them, else `null`.
        private Model known;
        /// The comparisons of the operation under way, when [#known] is set: property, model, known model, Parley.
        private final List<Object[]> pending = new ArrayList<>();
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
        /// The receive stream's unwrapper, for the `wire-wrap` family.
        private com.github.auties00.parley.rtp.SequenceUnwrapper unwrapper;
        /// The first number of the current source the unwrapper saw, or `Long.MIN_VALUE` before one.
        private long origin = Long.MIN_VALUE;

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
                compare("missing count", model.missingCount(), known == null ? null : known.missingCount(),
                        tracker.missingCount());
                compare("newest sequence", model.highest, known == null ? null : known.highest, tracker.highest());
                settle();
            }
        }

        /// Compares Parley's value with the model's, at once without [#known], else at the operation's
        /// [#settle()].
        private void compare(String property, Object expected, Object knownValue, Object parley) {
            if (known == null) {
                trace.same(property, expected, parley);
                return;
            }
            pending.add(new Object[]{property, expected, knownValue, parley});
        }

        /// Judges the comparisons of the operation: Parley agrees with the model, or with the known model on all of
        /// them, when the model takes its state; otherwise the first difference with the model fails the seed.
        private void settle() {
            if (known == null || pending.isEmpty()) {
                return;
            }
            Object[] first = null;
            var knownAgrees = true;
            for (var comparison : pending) {
                if (first == null && !java.util.Objects.equals(comparison[1], comparison[3])) {
                    first = comparison;
                }
                knownAgrees &= java.util.Objects.equals(comparison[2], comparison[3]);
            }
            pending.clear();
            if (first == null) {
                if (!knownAgrees) {
                    known = model.copy(true);
                }
                return;
            }
            var what = first[0] + ": model " + first[1] + ", Parley " + first[3];
            if (!knownAgrees) {
                throw trace.mismatch(what);
            }
            trace.diverged(what);
            model = known.copy(false);
        }

        /// Whether the family recognises the two known divergences.
        private boolean recognises() {
            return family == Family.AHEAD_AND_CLEAR || family == Family.AHEAD_AT_BOUND;
        }

        /// {@return the policy a family starts with}
        private NackPolicy policy(Family family) {
            return switch (family) {
                case DEFAULT_POLICY, RECOVERED_AHEAD, AHEAD_AND_CLEAR, WRAP_AND_RESTART, WIRE_WRAP -> NackPolicy.DEFAULT;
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
                model = new Model(policy, false);
                known = recognises() ? new Model(policy, true) : null;
                trace.op("create " + policy);
            } else if (family == Family.WRAP_AND_RESTART && random.nextInt(3) == 0 && delivered >= 0) {
                // The same source renumbers lower, with no SSRC change: every number it sends is older than the
                // newest one, so it opens no gap until it passes it
                next = Math.max(0, delivered - random.nextLong(200, 60_000));
                trace.op("renumber to " + next);
                lost.clear();
                overtaken.clear();
                lastDue = List.of();
                return;
            } else {
                tracker.reset();
                model.reset();
                if (known != null) {
                    known.reset();
                }
                trace.op("reset");
            }
            next = family == Family.WRAP_AND_RESTART || family == Family.WIRE_WRAP
                    ? 65_536L * random.nextInt(1, 40) - random.nextInt(1, 300)
                    : random.nextLong(0, 1L << 31);
            // A new source starts a new unwrapper, as the receive stream does for an SSRC change
            unwrapper = com.github.auties00.parley.rtp.SequenceUnwrapper.forSequenceNumbers();
            origin = Long.MIN_VALUE;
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
                compare("isNacked " + sequence, model.isNacked(sequence),
                        known == null ? null : known.isNacked(sequence), tracker.isNacked(sequence));
                tracker.requeue(sequence);
                model.requeue(sequence);
                if (known != null) {
                    known.requeue(sequence);
                }
            } else if (choice < 950) {
                var sequence = random.nextInt(0x10000);
                trace.op("isNacked " + sequence);
                compare("isNacked " + sequence, model.isNacked(sequence),
                        known == null ? null : known.isNacked(sequence), tracker.isNacked(sequence));
            } else if (choice < 965 && family != Family.DEFAULT_POLICY) {
                var changed = randomPolicy(policy.maxListSize());
                trace.op("setPolicy " + changed);
                tracker.setPolicy(changed, now);
                model.setPolicy(changed, now);
                if (known != null) {
                    known.setPolicy(changed, now);
                }
                policy = changed;
            } else if (choice < 975) {
                var to = next - random.nextInt(0, 80);
                trace.op("clearUpTo " + to);
                if (family == Family.WIRE_WRAP) {
                    if (origin == Long.MIN_VALUE) {
                        return;
                    }
                    // The receive stream clears up to the unwrapped number of a key frame's first packet
                    var parley = unwrapper.peek(to & 0xFFFF);
                    var expected = extended(to);
                    trace.same("unwrapped number of " + (to & 0xFFFF), expected, parley);
                    tracker.clearUpTo(parley);
                    model.clearUpTo(expected);
                    return;
                }
                tracker.clearUpTo(to);
                model.clearUpTo(to);
                if (known != null) {
                    known.clearUpTo(to);
                }
            } else if (choice < (family == Family.AHEAD_AND_CLEAR ? 995 : 985) && clears()) {
                trace.op("clear");
                tracker.clear();
                model.clear();
                if (known != null) {
                    known.clear();
                }
            } else if (choice >= 990 && choice < 990 + (family == Family.WRAP_AND_RESTART
                    || family == Family.WIRE_WRAP ? 10 : 2)) {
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
            if (family == Family.WIRE_WRAP) {
                // A 16-bit number names one packet only within half the sequence space of the last one: a packet
                // older than that never arrives
                lost.removeIf(number -> sequence - number > 30_000);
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
            if (family == Family.WIRE_WRAP) {
                var wire = (int) (sequence & 0xFFFF);
                // The receive stream peeks for the NACK state and moves the reference with a media packet only, so
                // the first media packet of a source is the one that keeps its 16 bits; a recovered packet before
                // it keeps its own (SequenceUnwrapper: "the first value unwraps to itself")
                if (origin == Long.MIN_VALUE && !recovered) {
                    origin = sequence;
                }
                var unwrapped = recovered ? unwrapper.peek(wire) : unwrapper.unwrap(wire);
                var expected = origin == Long.MIN_VALUE ? wire : extended(sequence);
                trace.same("unwrapped number of wire " + wire, expected, unwrapped);
                var parley = tracker.onPacket(unwrapped, recovered, now);
                trace.same("onPacket " + sequence + " was NACKed", model.onPacket(expected, recovered, now), parley);
                return;
            }
            var parley = tracker.onPacket(sequence, recovered, now);
            var expected = model.onPacket(sequence, recovered, now);
            var knownValue = known == null ? null : known.onPacket(sequence, recovered, now);
            compare("onPacket " + sequence + " was NACKed", expected, knownValue, parley);
        }

        /// {@return RFC 3550 appendix A.1's extension of the number `sequence` was sent with: the first packet of the
        /// source keeps its 16 bits, every later one is its distance from that packet away from them}
        private long extended(long sequence) {
            return (origin & 0xFFFF) + (sequence - origin);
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
            var knownDue = known == null ? null : known.due(now, rtt);
            compare("due numbers", expected, knownDue, parley);
            lastDue = parley;
            compare("key frame needed", model.takeKeyFrameNeeded(),
                    known == null ? null : known.takeKeyFrameNeeded(), tracker.takeKeyFrameNeeded());
            compare("given up", model.takeGivenUp(), known == null ? null : known.takeGivenUp(),
                    tracker.takeGivenUp());
            settle();
            var sameRtt = random.nextBoolean();
            var checkRtt = sameRtt ? rtt : random.nextLong(1, 400_000_000L);
            var exact = model.nextDeadline(checkRtt);
            var deadline = tracker.nextDeadline(checkRtt);
            trace.holds(deadline <= exact, "next deadline never late",
                    () -> "model " + exact + ", Parley " + deadline + " (rtt " + checkRtt + ")");
            trace.holds((deadline == Long.MAX_VALUE) == (model.missingCount() == 0), "next deadline only without "
                    + "missing packets is none", () -> "Parley " + deadline + ", model missing "
                            + model.missingCount());
            if (sameRtt && exact > now) {
                // NackTracker: the deadline is "the earliest time a first NACK, a retry or a give-up is due"; right
                // after a due at now with the same round trip nothing is due at now
                trace.holds(deadline > now, "next deadline after a due that left nothing due now is in the future",
                        () -> "Parley " + deadline + " at " + now + ", model " + exact + " (rtt " + rtt + ")");
            }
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

        /// Whether this model has the two known divergences: a clear forgets the packets recovered ahead, and the
        /// packets recovered ahead inside a gap count toward the list size.
        private final boolean withKnown;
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

        Model(NackPolicy policy, boolean withKnown) {
            this.maxListSize = policy.maxListSize();
            this.withKnown = withKnown;
            take(policy);
        }

        private Model(Model other, boolean withKnown) {
            this.withKnown = withKnown;
            this.rttMultiplier = other.rttMultiplier;
            this.maxRetries = other.maxRetries;
            this.maxListSize = other.maxListSize;
            this.toleranceNanos = other.toleranceNanos;
            for (var entry : other.missing.entrySet()) {
                var copy = new Missing(entry.getValue().seen);
                copy.sent = entry.getValue().sent;
                copy.retries = entry.getValue().retries;
                missing.put(entry.getKey(), copy);
            }
            ahead.addAll(other.ahead);
            this.highest = other.highest;
            this.lowest = other.lowest;
            this.keyFrameNeeded = other.keyFrameNeeded;
            this.givenUp = other.givenUp;
        }

        /// {@return a copy of this model's state, with or without the known divergences}
        Model copy(boolean withKnown) {
            return new Model(this, withKnown);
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
            if (missing.size() + (withKnown ? sequence - highest - 1 : added.size()) > maxListSize) {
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
            if (withKnown) {
                ahead.clear();
            }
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
