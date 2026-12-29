package com.github.auties00.parley.cc;

import com.github.auties00.parley.harness.model.ModelCheck;
import com.github.auties00.parley.harness.model.ModelTrace;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;

import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Random;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

/// The pacer's budget, order and queue bound against a model written from the documented contract of [Pacer], over
/// many seeds, the pacer driven by its own steps on a manual clock.
///
/// The budget model keeps the debt exactly, in bytes times 8e9 (so a pacing rate in bits per second times nanoseconds
/// drains it without rounding): every byte sent adds to it, it drains at the pacing rate, it never exceeds 500 ms at
/// that rate, and a packet leaves while the debt it leaves behind stays within 20 ms at the pacing rate (the class's
/// implementation note), or once the debt is gone for a packet larger than that burst. Packets leave highest priority
/// first (audio, retransmission, video and FEC together, padding), in scheduling order within a level; unpaced audio
/// leaves on the scheduling thread and counts against the budget. The congestion model holds every packet but audio,
/// sends the highest queued packet, or padding once media was sent, when 500 ms passed without a send, and drops the
/// oldest queued packets once one waited longer than twice the queue time bound: retransmissions first, then the
/// oldest of video, FEC and padding.
///
/// A debt within 1e-6 bytes of a decision boundary is decided by the pacer's own floating point, which the model then
/// follows (model-differences.tsv, row pacer-boundary); the seed's report counts those steps.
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
    private static final long BOUNDARY_UNITS = 8_000;

    @AfterAll
    static void account() {
        CHECK.verify();
    }

    @TestFactory
    @DisplayName("matches the model of the documented budget, order and queue bound")
    Stream<DynamicTest> pacer() {
        CHECK.compares("budget", "packets sent by each step and each schedule, in order",
                "Pacer doc (implNote, priorities, inline audio)")
                .compares("budget", "queued packets, sent packets and bytes", "Pacer doc")
                .compares("congested", "keep-alive packets, in order", "Pacer doc, Congestion window")
                .compares("congested", "dropped packets and their order", "Pacer doc, Queue bounds")
                .compares("congested", "queued and dropped counts", "Pacer doc");
        return Stream.concat(
                CHECK.family("budget", 0x50414345L, (seed, trace) -> new Run(false, new Random(seed), trace).run()),
                CHECK.family("congested", 0x434F4E47L, (seed, trace) -> new Run(true, new Random(seed), trace).run()));
    }

    /// One seed.
    private static final class Run {
        private final boolean congested;
        private final Random random;
        private final ModelTrace trace;
        private final AtomicLong clock = new AtomicLong();
        private final List<String> sent = new ArrayList<>();
        private int nextId;

        Run(boolean congested, Random random, ModelTrace trace) {
            this.congested = congested;
            this.random = random;
            this.trace = trace;
        }

        void run() {
            clock.set(random.nextLong(0, 1L << 50));
            var rate = random.nextInt(3) == 0 ? random.nextLong(30_000, 300_000) : random.nextLong(100_000, 50_000_000);
            var paceAudio = !congested && random.nextBoolean();
            // A bound so long the rate is never raised, or a short one the congestion family's packets outlive
            var maxQueue = congested ? random.nextLong(20_000_000L, 2_000_000_000L) : 86_400_000_000_000L;
            trace.op("create rate " + rate + " maxQueue " + maxQueue + " paceAudio " + paceAudio);
            var pacer = new Pacer(clock::get, rate, maxQueue, paceAudio, null, _ -> {
            });
            var model = new Model(rate, paceAudio, maxQueue);
            if (congested) {
                pacer.setPaddingSource((bytes, probe) -> {
                    sent.add("padding");
                    return bytes;
                });
                pacer.setCongested(true, Long.MAX_VALUE);
            }
            try {
                for (var step = 0; step < ModelCheck.operations(3000); step++) {
                    clock.addAndGet(random.nextInt(8) == 0 ? random.nextLong(0, 300_000_000L)
                            : random.nextLong(0, 4_000_000L));
                    var now = clock.get();
                    if (random.nextInt(100) < 55) {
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

    /// The model.
    private static final class Model {
        private record Queued(String id, Priority priority, int size, long enqueued) {
        }

        private final long rate;
        private final boolean paceAudio;
        private final long maxQueue;
        private final EnumMap<Priority, ArrayDeque<Queued>> queues = new EnumMap<>(Priority.class);
        /// The debt, in bytes times 8e9.
        private long debt;
        private long last = Long.MIN_VALUE;
        private long lastSent = Long.MIN_VALUE;
        /// Whether the debt was drained to zero by a margin the pacer's floating point may not see as zero.
        private boolean nearZero;
        /// The decisions taken at a boundary.
        long boundarySteps;
        private boolean mediaSent;
        long dropped;
        long sentPackets;
        long sentBytes;
        private final boolean holding;

        Model(long rate, boolean paceAudio, long maxQueue) {
            this.rate = rate;
            this.paceAudio = paceAudio;
            this.maxQueue = maxQueue;
            // The congestion family holds for the whole run; it is the one with a bound packets outlive
            this.holding = maxQueue < 86_400_000_000_000L;
            for (var level : List.of(Priority.AUDIO, Priority.RETRANSMISSION, Priority.VIDEO, Priority.PADDING)) {
                queues.put(level, new ArrayDeque<>());
            }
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

        private void advance(long now) {
            if (last == Long.MIN_VALUE) {
                last = now;
            }
            var elapsed = now - last;
            last = Math.max(last, now);
            if (elapsed > 0) {
                if (elapsed >= Math.ceilDiv(debt, rate)) {
                    nearZero = debt > 0 && rate * Math.min(elapsed, 4_000_000_000L) - debt <= BOUNDARY_UNITS;
                    debt = 0;
                } else {
                    nearZero = false;
                    debt -= rate * elapsed;
                }
            }
        }

        private void account(int size, long now) {
            sentPackets++;
            sentBytes += size;
            mediaSent = true;
            lastSent = Math.max(lastSent, now);
            debt = Math.min(debt + size * UNITS_PER_BYTE, rate * MAX_DEBT_NANOS);
            nearZero = false;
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
            if (holding) {
                if (lastSent == Long.MIN_VALUE || lastSent + KEEP_ALIVE_NANOS <= now) {
                    var head = highest();
                    if (head != null) {
                        queues.get(level(head.priority)).removeFirst();
                        account(head.size, now);
                        out.add(head.id);
                    } else if (mediaSent) {
                        lastSent = now;
                        out.add("padding");
                        sentPackets++;
                        sentBytes += 50;
                        debt = Math.min(debt + 50 * UNITS_PER_BYTE, rate * MAX_DEBT_NANOS);
                    }
                }
                return out;
            }
            var burst = rate * BURST_NANOS;
            while (true) {
                var head = highest();
                if (head == null) {
                    return out;
                }
                var after = debt + head.size * UNITS_PER_BYTE;
                var margin = burst - after;
                var boundary = Math.abs(margin) <= BOUNDARY_UNITS
                        || after > burst && debt <= BOUNDARY_UNITS && (debt > 0 || nearZero);
                boolean leaves;
                if (boundary) {
                    boundarySteps++;
                    leaves = out.size() < parley.size() && parley.get(out.size()).equals(head.id);
                } else {
                    leaves = debt == 0 || margin >= 0;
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
