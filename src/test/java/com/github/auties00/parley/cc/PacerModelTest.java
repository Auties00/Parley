package com.github.auties00.parley.cc;

import com.github.auties00.parley.harness.model.ModelCheck;
import com.github.auties00.parley.harness.model.ModelTrace;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Random;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/// The pacer's budget, order and queue bounds against a model written from the documented contract of [Pacer], over
/// many seeds, the pacer driven by its own steps on a manual clock.
///
/// The budget model keeps the debt exactly, as a fraction of bytes times 8e9 (so a pacing rate in bits per second
/// times nanoseconds drains it without rounding): every byte sent adds to it, it drains at the pacing rate, it never
/// exceeds 500 ms at the pacing rate, and a packet leaves while the debt it leaves behind stays within 20 ms at the
/// rate (the class's implementation note), or once the debt is gone for a packet larger than that burst. Packets
/// leave highest priority first (audio, retransmission, video and FEC together, padding), in scheduling order within
/// a level; unpaced audio leaves on the scheduling thread and counts against the budget. When the queue would take
/// longer than the maximum queue time to drain, the rate the debt drains at and the burst is measured with is raised
/// to the queued bytes over the time the oldest queued packet has left of the maximum queue time, at least 1 ms (the
/// Queue bounds section; which time the doc means is the reading `pacer-queue-drain` of `model-differences.tsv`, and
/// the family `queue-bound` exercises it with a short bound and no congestion). The congestion model holds every
/// packet but audio while the window is full and its end not reached (the Congestion window section): queued audio
/// leaves at once when audio is not paced and, when it is, while the debt is gone; with nothing else sent for 500 ms
/// it sends the highest queued packet, or padding once media was sent, accounting the bytes the padding source
/// returned; and it drops the oldest queued packets once one waited longer than twice the queue time bound:
/// retransmissions first, then the oldest of video, FEC and padding. In `congested` the window is held for the whole
/// run with audio unpaced; in `congestion-toggles` audio is paced in most seeds and the window is set and released
/// during the run, sometimes with an end the clock then reaches, so the pacer goes into and out of the hold with
/// packets queued and debt owed.
///
/// A debt within 1e-6 bytes of a decision boundary is decided by the pacer's own floating point, which the model then
/// follows (row `pacer-boundary`); each such decision is counted in the seed's report, and a seed that needed one
/// passes only once the owner approved the row.
@Tag("harness")
@DisplayName("Model check: pacer budget")
class PacerModelTest {
    private static final ModelCheck CHECK = new ModelCheck("model-pacer");

    /// Pacer: "within 20 milliseconds at the pacing rate".
    private static final long BURST_NANOS = 20_000_000L;
    /// Pacer: the most debt, "in time at the pacing rate", 500 ms.
    private static final long MAX_DEBT_NANOS = 500_000_000L;
    /// Pacer: "a keep-alive every 500 milliseconds while it holds the window".
    private static final long KEEP_ALIVE_NANOS = 500_000_000L;
    /// The debt units of one byte: a rate in bits per second times nanoseconds is a debt in bytes times 8e9.
    private static final long UNITS_PER_BYTE = 8_000_000_000L;
    /// The margin within which a decision is the pacer's floating point: 1e-6 bytes.
    private static final Fraction BOUNDARY_UNITS = Fraction.of(8_000);
    /// The shortest time left the raised rate divides by (reading pacer-queue-drain).
    private static final long MIN_TIME_LEFT_NANOS = 1_000_000L;
    /// A bound so long the queue never reaches it.
    private static final long UNBOUNDED_QUEUE_NANOS = 86_400_000_000_000L;

    @AfterAll
    static void account() {
        CHECK.verify();
    }

    @TestFactory
    @DisplayName("matches the model of the documented budget, order and queue bounds")
    Stream<DynamicTest> pacer() {
        CHECK.compares("budget", "packets sent by each step and each schedule, in order",
                "Pacer doc (implNote, priorities, inline audio)")
                .compares("budget", "queued packets, sent packets and bytes", "Pacer doc")
                .compares("queue-bound", "packets sent by each step at the raised rate, in order",
                        "Pacer doc, Queue bounds (rate raised to drain within the maximum queue time)")
                .compares("queue-bound", "queued, dropped and sent packets, sent bytes", "Pacer doc, Queue bounds")
                .compares("congested", "keep-alive packets, in order", "Pacer doc, Congestion window")
                .compares("congested", "bytes of a keep-alive padding packet: what the source returned",
                        "OutgoingPacketScheduler.PaddingSource doc")
                .compares("congested", "dropped packets and their order", "Pacer doc, Queue bounds")
                .compares("congested", "queued and dropped counts", "Pacer doc")
                .compares("congestion-toggles", "queued audio under a hold: at once unpaced, once the debt is gone "
                        + "paced", "Pacer doc, Congestion window")
                .compares("congestion-toggles", "packets sent into and out of a hold, keep-alives, debt across the "
                        + "transitions", "Pacer doc (Congestion window, implNote), setCongested doc")
                .compares("congestion-toggles", "queued, dropped and sent packets, sent bytes", "Pacer doc");
        return Stream.of(Mode.values()).flatMap(mode -> CHECK.family(mode.family, mode.base,
                // seed: the case's seed, which ModelCheck draws from FuzzInputs for its family
                (seed, trace) -> new Run(mode, new Random(seed), seed, trace).run()));
    }

    /// The families.
    private enum Mode {
        /// The budget and order, with a queue bound never reached.
        BUDGET("budget", 0x50414345L),
        /// A short queue bound and no congestion: the rate is raised to drain the queue in time.
        QUEUE_BOUND("queue-bound", 0x51424E44L),
        /// The congestion window held for the whole run: keep-alives and drops.
        CONGESTED("congested", 0x434F4E47L),
        /// The congestion window set and released during the run, audio paced in most seeds.
        CONGESTION_TOGGLES("congestion-toggles", 0x43544F47L);

        final String family;
        final long base;

        Mode(String family, long base) {
            this.family = family;
            this.base = base;
        }
    }

    /// One seed.
    private static final class Run {
        private final Mode mode;
        private final Random random;
        private final long seed;
        private final ModelTrace trace;
        private final AtomicLong clock = new AtomicLong();
        private final List<String> sent = new ArrayList<>();
        private int nextId;

        Run(Mode mode, Random random, long seed, ModelTrace trace) {
            this.mode = mode;
            this.random = random;
            this.seed = seed;
            this.trace = trace;
        }

        void run() {
            clock.set(random.nextLong(0, 1L << 50));
            var rate = random.nextInt(3) == 0 ? random.nextLong(30_000, 300_000) : random.nextLong(100_000, 50_000_000);
            var congested = mode == Mode.CONGESTED;
            var toggles = mode == Mode.CONGESTION_TOGGLES;
            var paceAudio = toggles ? random.nextInt(4) != 0 : !congested && random.nextBoolean();
            var maxQueue = switch (mode) {
                case BUDGET -> UNBOUNDED_QUEUE_NANOS;
                // Short enough that what is scheduled outlasts it at the pacing rate, so the rate is raised
                case QUEUE_BOUND -> random.nextLong(10_000_000L, 400_000_000L);
                case CONGESTED, CONGESTION_TOGGLES -> random.nextLong(20_000_000L, 2_000_000_000L);
            };
            trace.op("create rate " + rate + " maxQueue " + maxQueue + " paceAudio " + paceAudio);
            var pacer = new Pacer(clock::get, rate, maxQueue, paceAudio, null, _ -> {
            });
            // The padding source returns what it was asked for, more by at most a packet, or nothing; the model draws
            // the same sizes from a source of its own seeded alike
            // seed: derived from the case's seed, which ModelCheck draws from FuzzInputs for its family
            var sizes = new Random(seed ^ 0x5041444C);
            // seed: derived from the case's seed, which ModelCheck draws from FuzzInputs for its family
            var model = new Model(rate, paceAudio, maxQueue, toggles, new Random(seed ^ 0x5041444C), trace);
            if (congested || toggles) {
                pacer.setPaddingSource((bytes, probe) -> {
                    var returned = padding(sizes);
                    trace.op("padding asked " + bytes + " returned " + returned);
                    sent.add("padding");
                    return returned;
                });
            }
            if (congested) {
                pacer.setCongested(true, Long.MAX_VALUE);
                model.setCongested(true, Long.MAX_VALUE);
            }
            try {
                for (var step = 0; step < ModelCheck.operations(3000); step++) {
                    clock.addAndGet(random.nextInt(8) == 0 ? random.nextLong(0, 300_000_000L)
                            : random.nextLong(0, 4_000_000L));
                    var now = clock.get();
                    if (toggles && random.nextInt(100) < 8) {
                        var hold = random.nextBoolean();
                        // Either held until released, or until a time the clock may reach first
                        var until = random.nextBoolean() ? Long.MAX_VALUE : now + random.nextLong(0, 1_500_000_000L);
                        trace.op("setCongested " + hold + " until " + until + " at " + now);
                        pacer.setCongested(hold, until);
                        model.setCongested(hold, until);
                    } else if (random.nextInt(100) < (mode == Mode.QUEUE_BOUND ? 70 : 55)) {
                        schedule(pacer, model, now);
                    } else {
                        trace.op("process at " + now);
                        sent.clear();
                        pacer.process(now);
                        var parley = List.copyOf(sent);
                        trace.same("sent by the step at " + now, model.process(now, parley), parley);
                    }
                    trace.same("queued packets", model.queued(), pacer.queuedPackets());
                    trace.same("dropped packets", model.dropped, pacer.droppedPackets());
                    trace.same("sent packets", model.sentPackets, pacer.sentPackets());
                    trace.same("sent bytes", model.sentBytes, pacer.sentBytes());
                }
            } finally {
                pacer.close();
            }
        }

        /// {@return the bytes the padding source sends for one request: nothing now and then, else up to a packet}
        static int padding(Random sizes) {
            return sizes.nextInt(6) == 0 ? 0 : sizes.nextInt(1, 1300);
        }

        private void schedule(Pacer pacer, Model model, long now) {
            var priority = Priority.values()[random.nextInt(Priority.values().length)];
            var size = random.nextInt(8) == 0 ? random.nextInt(1200, 60_000) : random.nextInt(20, 1300);
            var id = priority.name().charAt(0) + "" + nextId++;
            trace.op("schedule " + id + " " + priority + " " + size + " bytes at " + now);
            var bytes = new byte[size];
            var text = id.getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            System.arraycopy(text, 0, bytes, 0, Math.min(text.length, size));
            sent.clear();
            pacer.schedule(ByteBuffer.wrap(bytes), priority, 1, packet -> {
                var copy = new byte[Math.min(packet.remaining(), text.length)];
                packet.duplicate().get(copy);
                sent.add(new String(copy, java.nio.charset.StandardCharsets.US_ASCII));
            });
            trace.same("sent on scheduling " + id, model.schedule(id, priority, size, now), List.copyOf(sent));
        }
    }

    /// An exact non-negative rational number, for the debt.
    private record Fraction(BigInteger numerator, BigInteger denominator) implements Comparable<Fraction> {
        static final Fraction ZERO = of(0);

        static Fraction of(long value) {
            return new Fraction(BigInteger.valueOf(value), BigInteger.ONE);
        }

        static Fraction of(BigInteger numerator, BigInteger denominator) {
            var gcd = numerator.gcd(denominator);
            if (gcd.signum() == 0) {
                return new Fraction(BigInteger.ZERO, BigInteger.ONE);
            }
            return new Fraction(numerator.divide(gcd), denominator.divide(gcd));
        }

        Fraction plus(Fraction other) {
            return of(numerator.multiply(other.denominator).add(other.numerator.multiply(denominator)),
                    denominator.multiply(other.denominator));
        }

        Fraction minus(Fraction other) {
            return of(numerator.multiply(other.denominator).subtract(other.numerator.multiply(denominator)),
                    denominator.multiply(other.denominator));
        }

        Fraction times(long factor) {
            return of(numerator.multiply(BigInteger.valueOf(factor)), denominator);
        }

        Fraction abs() {
            return numerator.signum() < 0 ? new Fraction(numerator.negate(), denominator) : this;
        }

        int signum() {
            return numerator.signum();
        }

        @Override
        public int compareTo(Fraction other) {
            return numerator.multiply(other.denominator).compareTo(other.numerator.multiply(denominator));
        }

        Fraction min(Fraction other) {
            return compareTo(other) <= 0 ? this : other;
        }

        @Override
        public String toString() {
            return numerator + "/" + denominator;
        }
    }

    /// The model.
    private static final class Model {
        private record Queued(String id, Priority priority, int size, long enqueued) {
        }

        private final long rate;
        private final boolean paceAudio;
        private final long maxQueue;
        /// Whether the debt can decide a packet while the window holds: paced audio, or a hold that lifts.
        private final boolean debtCountsUnderHold;
        /// Whether the congestion window is full, and when it stops applying.
        private boolean congested;
        private long congestedUntil;
        private final Random paddingSizes;
        private final ModelTrace trace;
        private final EnumMap<Priority, ArrayDeque<Queued>> queues = new EnumMap<>(Priority.class);
        /// The debt, in bytes times 8e9.
        private Fraction debt = Fraction.ZERO;
        private long last = Long.MIN_VALUE;
        private long lastSent = Long.MIN_VALUE;
        /// Whether the debt was drained to zero by a margin the pacer's floating point may not see as zero.
        private boolean nearZero;
        private boolean mediaSent;
        long dropped;
        long sentPackets;
        long sentBytes;

        Model(long rate, boolean paceAudio, long maxQueue, boolean holdLifts, Random paddingSizes, ModelTrace trace) {
            this.rate = rate;
            this.paceAudio = paceAudio;
            this.maxQueue = maxQueue;
            this.debtCountsUnderHold = paceAudio || holdLifts;
            this.paddingSizes = paddingSizes;
            this.trace = trace;
            for (var level : List.of(Priority.AUDIO, Priority.RETRANSMISSION, Priority.VIDEO, Priority.PADDING)) {
                queues.put(level, new ArrayDeque<>());
            }
        }

        /// Pacer.setCongested: holds while `congested` is set "and the clock has not reached `untilNanos`".
        void setCongested(boolean congested, long until) {
            this.congested = congested;
            if (congested) {
                this.congestedUntil = until;
            }
        }

        private boolean holding(long now) {
            return congested && now < congestedUntil;
        }

        /// Video and FEC share a level and its order.
        private static Priority level(Priority priority) {
            return priority == Priority.FEC ? Priority.VIDEO : priority;
        }

        int queued() {
            var count = 0;
            for (var queue : queues.values()) {
                count += queue.size();
            }
            return count;
        }

        /// {@return the rate the debt drains at and the burst is measured with, in bits per second: the pacing rate,
        /// raised when the queue would not drain within the maximum queue time (Queue bounds)}
        private Fraction effectiveRate(long now) {
            var queuedBytes = 0L;
            var oldest = Long.MAX_VALUE;
            for (var queue : queues.values()) {
                for (var packet : queue) {
                    queuedBytes += packet.size;
                    oldest = Math.min(oldest, packet.enqueued);
                }
            }
            var paced = Fraction.of(rate);
            if (queuedBytes == 0) {
                return paced;
            }
            var timeLeft = Math.max(MIN_TIME_LEFT_NANOS, maxQueue - (now - oldest));
            var raised = Fraction.of(BigInteger.valueOf(queuedBytes).multiply(BigInteger.valueOf(UNITS_PER_BYTE)),
                    BigInteger.valueOf(timeLeft));
            var literal = Fraction.of(BigInteger.valueOf(queuedBytes).multiply(BigInteger.valueOf(UNITS_PER_BYTE)),
                    BigInteger.valueOf(maxQueue));
            var rateNow = raised.compareTo(paced) > 0 ? raised : paced;
            var literalRate = literal.compareTo(paced) > 0 ? literal : paced;
            if ((!holding(now) || debtCountsUnderHold) && rateNow.compareTo(literalRate) != 0) {
                // The doc read literally (the whole maximum queue time) would drain at another rate
                trace.differs("pacer-queue-drain");
            }
            return rateNow;
        }

        private void advance(long now) {
            if (last == Long.MIN_VALUE) {
                last = now;
            }
            var elapsed = now - last;
            last = Math.max(last, now);
            if (elapsed > 0) {
                var drain = effectiveRate(now).times(elapsed);
                if (drain.compareTo(debt) >= 0) {
                    nearZero = debt.signum() > 0 && drain.minus(debt).compareTo(BOUNDARY_UNITS) <= 0;
                    debt = Fraction.ZERO;
                } else {
                    nearZero = false;
                    debt = debt.minus(drain);
                }
            }
        }

        private void charge(int size) {
            debt = debt.plus(Fraction.of(size).times(UNITS_PER_BYTE)).min(Fraction.of(rate).times(MAX_DEBT_NANOS));
            nearZero = false;
        }

        private void account(int size, long now) {
            sentPackets++;
            sentBytes += size;
            mediaSent = true;
            lastSent = Math.max(lastSent, now);
            charge(size);
        }

        List<String> schedule(String id, Priority priority, int size, long now) {
            if (priority == Priority.AUDIO && !paceAudio && queues.get(Priority.AUDIO).isEmpty()) {
                advance(now);
                account(size, now);
                return List.of(id);
            }
            queues.get(level(priority)).addLast(new Queued(id, priority, size, now));
            enforceBound(now);
            return List.of();
        }

        private Queued highest() {
            for (var queue : queues.values()) {
                if (!queue.isEmpty()) {
                    return queue.peekFirst();
                }
            }
            return null;
        }

        /// Drops while the oldest queued packet but audio waited longer than twice the bound.
        private void enforceBound(long now) {
            while (true) {
                var oldest = Long.MAX_VALUE;
                for (var level : List.of(Priority.RETRANSMISSION, Priority.VIDEO, Priority.PADDING)) {
                    var first = queues.get(level).peekFirst();
                    if (first != null) {
                        oldest = Math.min(oldest, first.enqueued);
                    }
                }
                if (oldest == Long.MAX_VALUE || now - oldest <= 2 * maxQueue) {
                    return;
                }
                var victim = Priority.RETRANSMISSION;
                if (queues.get(Priority.RETRANSMISSION).isEmpty()) {
                    var video = queues.get(Priority.VIDEO).peekFirst();
                    var padding = queues.get(Priority.PADDING).peekFirst();
                    victim = video != null && (padding == null || video.enqueued <= padding.enqueued)
                            ? Priority.VIDEO : Priority.PADDING;
                }
                queues.get(victim).removeFirst();
                dropped++;
            }
        }

        /// One step at `now`; `parley` is what the pacer sent, which decides a packet at a boundary.
        List<String> process(long now, List<String> parley) {
            advance(now);
            enforceBound(now);
            var out = new ArrayList<String>();
            if (holding(now)) {
                // Congestion window: queued audio leaves unless it is paced and the debt is not gone
                var audio = queues.get(Priority.AUDIO);
                while (!audio.isEmpty()) {
                    var head = audio.peekFirst();
                    boolean leaves;
                    var boundary = paceAudio && (debt.signum() == 0 ? nearZero
                            : debt.compareTo(BOUNDARY_UNITS) <= 0);
                    if (boundary) {
                        trace.differs("pacer-boundary");
                        leaves = out.size() < parley.size() && parley.get(out.size()).equals(head.id);
                    } else {
                        leaves = !paceAudio || debt.signum() == 0;
                    }
                    if (!leaves) {
                        break;
                    }
                    audio.removeFirst();
                    account(head.size, now);
                    out.add(head.id);
                }
                if (lastSent == Long.MIN_VALUE || lastSent + KEEP_ALIVE_NANOS <= now) {
                    var head = highest();
                    if (head != null) {
                        queues.get(level(head.priority)).removeFirst();
                        account(head.size, now);
                        out.add(head.id);
                    } else if (mediaSent) {
                        // A keep-alive counts as sent whatever the source produced; the bytes it returned are what
                        // was sent
                        lastSent = now;
                        out.add("padding");
                        var returned = Run.padding(paddingSizes);
                        if (returned > 0) {
                            account(returned, now);
                        }
                    }
                }
                return out;
            }
            while (true) {
                var head = highest();
                if (head == null) {
                    return out;
                }
                var burst = effectiveRate(now).times(BURST_NANOS);
                var after = debt.plus(Fraction.of(head.size).times(UNITS_PER_BYTE));
                var margin = burst.minus(after);
                var boundary = margin.abs().compareTo(BOUNDARY_UNITS) <= 0
                        || after.compareTo(burst) > 0 && debt.compareTo(BOUNDARY_UNITS) <= 0
                        && (debt.signum() > 0 || nearZero);
                boolean leaves;
                if (boundary) {
                    trace.differs("pacer-boundary");
                    leaves = out.size() < parley.size() && parley.get(out.size()).equals(head.id);
                } else {
                    leaves = debt.signum() == 0 || margin.signum() >= 0;
                }
                if (!leaves) {
                    return out;
                }
                queues.get(level(head.priority)).removeFirst();
                account(head.size, now);
                out.add(head.id);
            }
        }
    }
}
