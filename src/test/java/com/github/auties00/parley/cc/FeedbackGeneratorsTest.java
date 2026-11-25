package com.github.auties00.parley.cc;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.RepetitionInfo;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the receive-side feedback generators: the transport-wide feedback layout (reference time, 250 us deltas,
/// losses, splitting) and the REMB estimator.
@DisplayName("Feedback generators")
class FeedbackGeneratorsTest {
    private static final long MS = 1_000_000L;

    /// {@return the bytes the current thread allocates per call of `call`, after a warm-up}
    static double allocatedPerCall(java.util.function.IntConsumer call) {
        var bean = (com.sun.management.ThreadMXBean) java.lang.management.ManagementFactory.getThreadMXBean();
        var thread = Thread.currentThread().threadId();
        var warmUp = 20_000;
        for (var index = 0; index < warmUp; index++) {
            call.accept(index);
        }
        var calls = 200_000;
        var before = bean.getThreadAllocatedBytes(thread);
        for (var index = warmUp; index < warmUp + calls; index++) {
            call.accept(index);
        }
        return (double) (bean.getThreadAllocatedBytes(thread) - before) / calls;
    }

    /// {@return the fewest nanoseconds per call of `call` over a few rounds of `calls` calls each, after a warm-up
    /// round; the fewest, so a round slowed by the machine's other work does not count}
    static double nanosPerCall(java.util.function.IntConsumer call, int calls) {
        var best = Double.MAX_VALUE;
        var index = 0;
        for (var round = 0; round < 6; round++) {
            var start = System.nanoTime();
            for (var end = index + calls; index < end; index++) {
                call.accept(index);
            }
            if (round > 0) {
                best = Math.min(best, (double) (System.nanoTime() - start) / calls);
            }
        }
        return best;
    }

    private static List<TransportFeedback> feedback(List<RtcpPacket> packets) {
        return packets.stream().map(TransportFeedback.class::cast).toList();
    }

    /// Rebuilds the arrival time in microseconds of every reported packet, keyed by 16-bit sequence number; lost
    /// packets map to -1.
    private static Map<Integer, Long> decode(List<TransportFeedback> messages) {
        var result = new HashMap<Integer, Long>();
        for (var message : messages) {
            var time = message.referenceTime64ms() * 64_000;
            for (var packet : message.results()) {
                if (packet.receiveDeltaMicros().isPresent()) {
                    time += packet.receiveDeltaMicros().getAsLong();
                    assertEquals(0, packet.receiveDeltaMicros().getAsLong() % 250);
                    assertTrue(result.put(packet.transportSequence(), time) == null, "reported twice");
                } else {
                    result.putIfAbsent(packet.transportSequence(), -1L);
                }
            }
        }
        return result;
    }

    @Nested
    @DisplayName("TransportFeedbackGenerator")
    class Twcc {
        private final FakeClock clock = new FakeClock(5_000 * MS);
        private final List<RtcpPacket> out = new ArrayList<>();
        private final TransportFeedbackGenerator generator = TransportFeedbackGenerator.create(0x1234, clock, out::add);

        @Test
        @DisplayName("reports arrivals relative to the reference time and marks the gaps lost")
        void layout() {
            generator.onPacketReceived(0xAAAA, 10, clock.nanos());
            generator.onPacketReceived(0xAAAA, 11, clock.nanos() + MS);
            generator.onPacketReceived(0xBBBB, 13, clock.nanos() + 3 * MS + 300_000);
            generator.sendFeedback();
            var message = feedback(out).getFirst();
            assertEquals(0x1234, message.senderSsrc());
            assertEquals(0xAAAA, message.mediaSsrc());
            assertEquals(10, message.baseSequence());
            assertEquals(0, message.feedbackCount());
            assertEquals(List.of(
                    new TransportFeedback.PacketResult(10, OptionalLong.of(0)),
                    new TransportFeedback.PacketResult(11, OptionalLong.of(1000)),
                    new TransportFeedback.PacketResult(12, OptionalLong.empty()),
                    new TransportFeedback.PacketResult(13, OptionalLong.of(2250))), message.results());
        }

        @Test
        @DisplayName("forgets the arrivals recorded before a restart, also those inside the window it restarts to")
        void restartForgetsOldArrivals() {
            for (var sequence = 0; sequence < 10; sequence++) {
                generator.onPacketReceived(0xAAAA, sequence, clock.nanos() + sequence * MS);
            }
            // Forward past the jump limit, then back: each starts over, and packets 4 to 7 of the first run lie
            // inside the last window
            generator.onPacketReceived(0xAAAA, 0x5000, clock.nanos() + 20 * MS);
            generator.onPacketReceived(0xAAAA, 3, clock.nanos() + 30 * MS);
            generator.onPacketReceived(0xAAAA, 8, clock.nanos() + 31 * MS);
            generator.sendFeedback();
            var results = feedback(out).getFirst().results();
            assertEquals(List.of(3, 4, 5, 6, 7, 8), results.stream().map(TransportFeedback.PacketResult::transportSequence)
                    .toList());
            assertEquals(List.of(true, false, false, false, false, true), results.stream()
                    .map(result -> result.receiveDeltaMicros().isPresent()).toList());
        }

        @Test
        @DisplayName("starts over in constant time, so a peer whose sequence jumps on every packet costs no more than an orderly one")
        void restartCost() {
            var orderly = TransportFeedbackGenerator.create(1, clock, _ -> {
            });
            var jumping = TransportFeedbackGenerator.create(1, clock, _ -> {
            });
            var inOrder = nanosPerCall(index -> orderly.onPacketReceived(1, index & 0xFFFF, index * MS), 50_000);
            var jumps = nanosPerCall(index -> jumping.onPacketReceived(1, (index * 0x4001) & 0xFFFF, index * MS),
                    50_000);
            // Clearing the 32,768-slot ring per packet made the jumping peer 30 to 100 times slower
            assertTrue(jumps < 8 * inOrder + 200, jumps + " ns per jumping packet, " + inOrder + " in order");
        }

        @Test
        @DisplayName("sends nothing without news, numbers its messages, and reports each packet once")
        void incremental() {
            generator.sendFeedback();
            assertTrue(out.isEmpty());
            generator.onPacketReceived(1, 1, clock.nanos());
            generator.sendFeedback();
            generator.sendFeedback();
            assertEquals(1, out.size());
            generator.onPacketReceived(1, 2, clock.nanos() + MS);
            generator.onPacketReceived(1, 1, clock.nanos() + 2 * MS);
            generator.sendFeedback();
            assertEquals(2, out.size());
            var second = feedback(out).get(1);
            assertEquals(1, second.feedbackCount());
            assertEquals(2, second.baseSequence());
            assertEquals(1, second.results().size(), "the duplicate of an already reported packet is ignored");
        }

        @Test
        @DisplayName("reports a packet that arrives after a feedback reported it lost again, as received, with the results after it")
        void lateReportedAgain() {
            for (var sequence = 1; sequence <= 10; sequence++) {
                generator.onPacketReceived(1, sequence, clock.nanos() + sequence * MS);
            }
            generator.onPacketReceived(1, 12, clock.nanos() + 12 * MS);
            generator.sendFeedback();
            var first = feedback(out).getFirst();
            assertFalse(first.results().get(10).isReceived(), "11 is reported lost while it is missing");
            generator.onPacketReceived(1, 13, clock.nanos() + 13 * MS);
            generator.sendFeedback();
            assertEquals(13, feedback(out).get(1).baseSequence());
            // 11 arrives 40 ms after 12, after two feedbacks covered it
            generator.onPacketReceived(1, 11, clock.nanos() + 52 * MS);
            generator.onPacketReceived(1, 14, clock.nanos() + 53 * MS);
            generator.sendFeedback();
            assertEquals(3, out.size(), "the late packet was ignored");
            var again = feedback(out).get(2);
            assertEquals(11, again.baseSequence());
            assertEquals(List.of(11, 12, 13, 14), again.results().stream()
                    .map(TransportFeedback.PacketResult::transportSequence).toList());
            assertTrue(again.results().stream().allMatch(TransportFeedback.PacketResult::isReceived));
            // Arrival times relative to the first: 11 at 52 ms, then 12 and 13 back at 12 and 13 ms, 14 at 53 ms
            assertEquals(List.of(-40_000L, 1_000L, 40_000L), again.results().subList(1, 4).stream()
                    .map(result -> result.receiveDeltaMicros().getAsLong()).toList());
            generator.onPacketReceived(1, 11, clock.nanos() + 60 * MS);
            generator.sendFeedback();
            assertEquals(3, out.size(), "a duplicate of the late packet is reported again");
        }

        @Test
        @DisplayName("ignores a packet later than the back window, or further behind than one feedback's packets")
        void lateBounds() {
            generator.onPacketReceived(1, 1, clock.nanos());
            generator.onPacketReceived(1, 3, clock.nanos() + MS);
            generator.sendFeedback();
            var backWindow = TransportFeedbackGenerator.BACK_WINDOW.toNanos();
            generator.onPacketReceived(1, 2, clock.nanos() + MS + backWindow + 1);
            generator.sendFeedback();
            assertEquals(1, out.size(), "a packet past the back window was reported again");

            var limit = TransportFeedbackGenerator.MAX_PACKETS_PER_FEEDBACK;
            var base = clock.nanos() + 2 * MS;
            generator.onPacketReceived(1, 5, base);
            for (var sequence = 7; sequence <= 5 + limit; sequence++) {
                generator.onPacketReceived(1, sequence, base + MS);
            }
            generator.sendFeedback();
            out.clear();
            generator.onPacketReceived(1, 4, base + 2 * MS);
            generator.sendFeedback();
            assertTrue(out.isEmpty(), "a packet more than a feedback's packets behind was reported again");
            generator.onPacketReceived(1, 6, base + 2 * MS);
            generator.sendFeedback();
            assertEquals(6, feedback(out).getFirst().baseSequence(), "a packet a feedback's packets behind is reported again");
        }

        @Test
        @DisplayName("reports a loss burst longer than a feedback's packet limit and goes on after it")
        void longLossBurst() {
            generator.onPacketReceived(1, 1, clock.nanos());
            generator.sendFeedback();
            generator.onPacketReceived(1, 1_002, clock.nanos() + MS);
            generator.onPacketReceived(1, 1_003, clock.nanos() + 2 * MS);
            generator.sendFeedback();
            // The burst and the packet ending it fill one feedback past the packet limit; the next packet starts
            // another
            assertEquals(3, out.size(), "the feedback after the burst was held back");
            var second = feedback(out).get(1);
            assertEquals(2, second.baseSequence());
            assertEquals(1_001, second.results().size());
            assertTrue(second.results().getLast().isReceived());
            assertEquals(1_003, feedback(out).get(2).baseSequence());
            generator.onPacketReceived(1, 1_004, clock.nanos() + 3 * MS);
            generator.sendFeedback();
            assertEquals(1_004, feedback(out).get(3).baseSequence());
        }

        @Test
        @DisplayName("keeps trailing gaps open until a later packet closes them")
        void trailingGap() {
            generator.onPacketReceived(1, 1, clock.nanos());
            generator.onPacketReceived(1, 3, clock.nanos() + MS);
            generator.sendFeedback();
            assertEquals(3, feedback(out).getFirst().results().size());
            generator.onPacketReceived(1, 5, clock.nanos() + 2 * MS);
            generator.sendFeedback();
            var second = feedback(out).get(1);
            assertEquals(4, second.baseSequence());
            assertTrue(second.results().getFirst().receiveDeltaMicros().isEmpty());
        }

        @Test
        @DisplayName("splits a feedback when a delta overflows 16 bits or the packet limit is reached")
        void splitting() {
            generator.onPacketReceived(1, 1, clock.nanos());
            generator.onPacketReceived(1, 2, clock.nanos() + 9_000 * MS);
            generator.sendFeedback();
            assertEquals(2, out.size());
            assertEquals(2, feedback(out).get(1).baseSequence());
            out.clear();
            for (var sequence = 3; sequence < 3 + 1_000; sequence++) {
                generator.onPacketReceived(1, sequence, clock.nanos() + 10_000 * MS + sequence * 100_000L);
            }
            generator.sendFeedback();
            assertEquals(3, out.size());
            assertEquals(1_000, feedback(out).stream().mapToInt(message -> message.results().size()).sum());
            assertTrue(feedback(out).stream().allMatch(message -> message.results().size()
                    <= TransportFeedbackGenerator.MAX_PACKETS_PER_FEEDBACK));
        }

        @Test
        @DisplayName("continues across the 16-bit sequence wrap")
        void sequenceWrap() {
            generator.onPacketReceived(1, 65534, clock.nanos());
            generator.onPacketReceived(1, 65535, clock.nanos() + MS);
            generator.onPacketReceived(1, 1, clock.nanos() + 2 * MS);
            generator.sendFeedback();
            var results = feedback(out).getFirst().results();
            assertEquals(List.of(65534, 65535, 0, 1), results.stream().map(TransportFeedback.PacketResult::transportSequence).toList());
            assertTrue(results.get(2).receiveDeltaMicros().isEmpty());
        }

        @Test
        @DisplayName("sends on process only once the interval elapsed")
        void interval() {
            generator.onPacketReceived(1, 1, clock.nanos());
            generator.process();
            assertTrue(out.isEmpty());
            clock.advanceMillis(100);
            generator.process();
            assertEquals(1, out.size());
            generator.setInterval(Duration.ofMillis(10));
            generator.onPacketReceived(1, 2, clock.nanos());
            clock.advanceMillis(10);
            generator.process();
            assertEquals(2, out.size());
            assertThrows(IllegalArgumentException.class, () -> generator.setInterval(Duration.ZERO));
            // the probe of the finding got ArithmeticException from an interval past the nanosecond range
            assertThrows(IllegalArgumentException.class, () -> generator.setInterval(Duration.ofSeconds(Long.MAX_VALUE)));
            assertThrows(IllegalArgumentException.class, () -> generator.setInterval(Duration.ofDays(2)));
            generator.setInterval(Duration.ofDays(1));
            assertThrows(IllegalArgumentException.class, () -> generator.onPacketReceived(-1, 1, 0));
        }

        @RepeatedTest(10)
        @DisplayName("lets the sender rebuild every arrival time within one 250 us tick")
        void reconstruction(RepetitionInfo repetition) {
            var random = FuzzInputs.random(repetition.getCurrentRepetition());
            var arrivals = new HashMap<Integer, Long>();
            var time = clock.nanos();
            var start = random.nextInt(65536);
            var feedbackMessages = new ArrayList<RtcpPacket>();
            var local = TransportFeedbackGenerator.create(1, clock, feedbackMessages::add);
            var epoch = Long.MIN_VALUE;
            // Not scaled: fewer than 2^16 packets, so no transport-wide sequence number repeats in the arrival map
            var packets = 3_000;
            for (var index = 0; index < packets; index++) {
                time += random.nextInt(0, 3_000_000);
                var sequence = (start + index) & 0xFFFF;
                if (random.nextInt(10) == 0) {
                    continue;
                }
                if (epoch == Long.MIN_VALUE) {
                    epoch = time;
                }
                local.onPacketReceived(7, sequence, time);
                arrivals.put(sequence, time);
                if (random.nextInt(50) == 0) {
                    local.sendFeedback();
                }
            }
            local.sendFeedback();
            var decoded = decode(feedback(feedbackMessages));
            Long offset = null;
            for (var entry : arrivals.entrySet()) {
                var micros = decoded.get(entry.getKey());
                assertTrue(micros != null && micros >= 0, "sequence " + entry.getKey() + " reported received");
                var trueMicros = (entry.getValue() - epoch) / 1_000;
                if (offset == null) {
                    offset = micros - trueMicros;
                }
                assertEquals(trueMicros + offset, micros, 250, "sequence " + entry.getKey());
            }
            assertTrue(decoded.values().stream().filter(value -> value < 0).count() > 0);
        }
    }

    @Nested
    @DisplayName("CongestionControlFeedbackGenerator")
    class Ccfb {
        @Test
        @DisplayName("takes the report timestamp from the NTP wall clock and measures offsets back from it")
        void ntpReportTimestamp() {
            // The monotonic clock has an arbitrary origin; the wall clock is the one sender reports read NTP from
            var clock = new FakeClock(123_456_789_012L);
            var wall = java.time.Instant.parse("2026-11-21T10:15:30.123456789Z");
            var out = new ArrayList<RtcpPacket>();
            var generator = CongestionControlFeedbackGenerator.create(9, clock, java.time.InstantSource.fixed(wall),
                    out::add, CongestionControlFeedbackGenerator.DEFAULT_INTERVAL);
            generator.onPacketReceived(5, 100, clock.nanos() - 500 * MS);
            generator.onPacketReceived(5, 101, clock.nanos());
            generator.sendFeedback();
            var message = (com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback) out.getFirst();
            var ntp = com.github.auties00.parley.rtp.NtpTime.fromInstant(wall);
            // The fraction's low 16 bits are not zero, so the compact timestamp is rounded up past them
            assertTrue((ntp & 0xFFFF) != 0);
            assertEquals(com.github.auties00.parley.rtp.NtpTime.compact(ntp) + 1, message.reportTimestamp());
            var metrics = message.reports().getFirst().metrics();
            // The report timestamp names an instant up to 15 us after the report, so 500 ms becomes 512 or 513
            assertTrue(Math.abs(512 - metrics.get(0).arrivalTimeOffset()) <= 1, "offset "
                    + metrics.get(0).arrivalTimeOffset());
            assertEquals(0, metrics.get(1).arrivalTimeOffset());
        }

        @Test
        @DisplayName("refuses with IllegalArgumentException an interval past one day, and accepts one day")
        void intervalBound() {
            var clock = new FakeClock(0);
            // the probe of the finding got ArithmeticException from an interval past the nanosecond range
            for (var interval : List.of(Duration.ofSeconds(Long.MAX_VALUE), Duration.ofDays(2))) {
                assertThrows(IllegalArgumentException.class,
                        () -> CongestionControlFeedbackGenerator.create(9, clock, _ -> {}, interval));
            }
            CongestionControlFeedbackGenerator.create(9, clock, _ -> {}, Duration.ofDays(1));
        }

        @Test
        @DisplayName("reports a packet that arrives after it was reported not received again, in an overlapping report")
        void lateReported() {
            var clock = new FakeClock(1_000 * MS);
            var out = new ArrayList<RtcpPacket>();
            var generator = CongestionControlFeedbackGenerator.create(9, clock, out::add,
                    CongestionControlFeedbackGenerator.DEFAULT_INTERVAL);
            generator.onPacketReceived(5, 10, clock.nanos());
            generator.onPacketReceived(5, 12, clock.nanos());
            generator.sendFeedback();
            assertEquals(List.of(true, false, true), received(out.getLast()));
            // Only the late packet: the report starts at it and repeats 12 as received
            clock.advanceMillis(10);
            generator.onPacketReceived(5, 11, clock.nanos());
            generator.onPacketReceived(5, 11, clock.nanos() + MS);
            generator.sendFeedback();
            var report = ((com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback) out.getLast()).reports()
                    .getFirst();
            assertEquals(11, report.beginSequence());
            assertEquals(List.of(true, true), received(out.getLast()));
            assertEquals(0, report.metrics().getFirst().arrivalTimeOffset(), 1);
            out.clear();
            generator.sendFeedback();
            assertTrue(out.isEmpty(), "nothing new to report");
            // A late packet further behind than MAX_REORDER is ignored
            var high = 12 + CongestionControlFeedbackGenerator.MAX_REORDER + 10;
            generator.onPacketReceived(5, high, clock.nanos());
            generator.sendFeedback();
            generator.onPacketReceived(5, high - CongestionControlFeedbackGenerator.MAX_REORDER + 1, clock.nanos());
            generator.onPacketReceived(5, high - CongestionControlFeedbackGenerator.MAX_REORDER, clock.nanos());
            out.clear();
            generator.sendFeedback();
            report = ((com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback) out.getLast()).reports()
                    .getFirst();
            assertEquals(high - CongestionControlFeedbackGenerator.MAX_REORDER + 1, report.beginSequence());
            assertEquals(CongestionControlFeedbackGenerator.MAX_REORDER, report.metrics().size());
            assertTrue(report.metrics().getFirst().received());
            assertTrue(report.metrics().getLast().received());
        }

        @Test
        @DisplayName("counts each number reported not received once, and those a later report says arrived")
        void reportedLoss() {
            var clock = new FakeClock(1_000 * MS);
            var out = new ArrayList<RtcpPacket>();
            var generator = CongestionControlFeedbackGenerator.create(9, clock, out::add,
                    CongestionControlFeedbackGenerator.DEFAULT_INTERVAL);
            assertTrue(generator.reportedLoss(5).isEmpty(), "an SSRC not heard has no counts");
            generator.onPacketReceived(5, 10, clock.nanos());
            generator.onPacketReceived(5, 13, clock.nanos());
            generator.sendFeedback();
            assertEquals(new ReportedLoss(2, 0), generator.reportedLoss(5).orElseThrow());
            // 11 arrives late: the overlapping report repeats 12 as lost, which counts once
            generator.onPacketReceived(5, 11, clock.nanos());
            generator.sendFeedback();
            assertEquals(List.of(true, false, true), received(out.getLast()));
            assertEquals(new ReportedLoss(2, 1), generator.reportedLoss(5).orElseThrow());
            generator.onPacketReceived(5, 15, clock.nanos());
            generator.sendFeedback();
            assertEquals(new ReportedLoss(3, 1), generator.reportedLoss(5).orElseThrow());
            // a packet that arrives again after it was reported received changes nothing
            generator.onPacketReceived(5, 11, clock.nanos());
            generator.sendFeedback();
            assertEquals(new ReportedLoss(3, 1), generator.reportedLoss(5).orElseThrow());
        }

        private static List<Boolean> received(RtcpPacket packet) {
            return ((com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback) packet).reports().getFirst()
                    .metrics().stream().map(com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback.Metric::received)
                    .toList();
        }

        @Test
        @DisplayName("reports an arrival after the report timestamp as unavailable, one just before it as 0")
        void arrivalAfterReportTimestamp() {
            var clock = new FakeClock(123_456_789_012L);
            // 0.5 s plus 7 us: the NTP fraction's low 16 bits name about 7 us past a compact instant
            var wall = java.time.Instant.parse("2026-11-21T10:15:30.500007Z");
            var out = new ArrayList<RtcpPacket>();
            var generator = CongestionControlFeedbackGenerator.create(9, clock, java.time.InstantSource.fixed(wall),
                    out::add, CongestionControlFeedbackGenerator.DEFAULT_INTERVAL);
            generator.onPacketReceived(5, 100, clock.nanos() - 5_000);
            generator.onPacketReceived(5, 101, clock.nanos());
            generator.onPacketReceived(5, 102, clock.nanos() + 20 * MS);
            generator.sendFeedback();
            var message = (com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback) out.getFirst();
            var metrics = message.reports().getFirst().metrics();
            assertEquals(3, metrics.size());
            assertTrue(metrics.stream().allMatch(com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback.Metric::received));
            assertEquals(0, metrics.get(0).arrivalTimeOffset());
            assertEquals(0, metrics.get(1).arrivalTimeOffset());
            assertEquals(com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback.Metric.UNAVAILABLE,
                    metrics.get(2).arrivalTimeOffset());
        }

        /// The reported state of one SSRC in [#reference]: arrival times by unwrapped sequence number, of the numbers
        /// not yet reported and of the reported ones a late packet may still be reported again with.
        private static final class Model {
            final java.util.TreeMap<Long, Long> arrivals = new java.util.TreeMap<>();
            final java.util.TreeSet<Long> reported = new java.util.TreeSet<>();
            long next;
            long recentFrom;
            long lateFrom = Long.MAX_VALUE;
            boolean started;
            long last = Long.MIN_VALUE;
        }

        /// {@return the reports a straightforward model of the generator makes for `packets`, one list per round}
        private static List<List<String>> reference(long[][] packets, int roundEvery) {
            var models = new java.util.LinkedHashMap<Long, Model>();
            var rounds = new ArrayList<List<String>>();
            for (var index = 0; index < packets.length; index++) {
                var ssrc = packets[index][0];
                var model = models.computeIfAbsent(ssrc, _ -> new Model());
                var wrapped = packets[index][1];
                var unwrapped = model.last == Long.MIN_VALUE ? wrapped
                        : SequenceUnwrapper.nearest(model.last, wrapped, 1 << 16);
                model.last = unwrapped;
                var window = CongestionControlFeedbackGenerator.MAX_WINDOW;
                var record = true;
                if (model.started) {
                    if (unwrapped < model.next && model.next - unwrapped < window) {
                        record = false;
                        if (unwrapped >= model.recentFrom && model.reported.add(unwrapped)) {
                            model.lateFrom = Math.min(model.lateFrom, unwrapped);
                        }
                    } else if (Math.abs(unwrapped - model.next) >= window) {
                        model.arrivals.clear();
                        model.reported.clear();
                        model.next = unwrapped;
                        model.recentFrom = unwrapped;
                        model.lateFrom = Long.MAX_VALUE;
                    }
                } else if (!model.arrivals.isEmpty()) {
                    if (unwrapped - model.arrivals.firstKey() >= window) {
                        model.arrivals.clear();
                    } else if (model.arrivals.lastKey() - unwrapped >= window) {
                        record = false;
                    }
                }
                if (record) {
                    model.arrivals.putIfAbsent(unwrapped, packets[index][2]);
                }
                if (index % roundEvery == roundEvery - 1) {
                    var round = new ArrayList<String>();
                    for (var entry : models.entrySet()) {
                        var state = entry.getValue();
                        if (state.arrivals.isEmpty() && state.lateFrom == Long.MAX_VALUE) {
                            continue;
                        }
                        if (!state.started) {
                            state.started = true;
                            state.next = state.arrivals.firstKey();
                            state.recentFrom = state.next;
                        }
                        var from = Math.min(state.lateFrom, state.next);
                        var highest = state.arrivals.isEmpty() ? state.next - 1 : state.arrivals.lastKey();
                        var line = new StringBuilder().append(entry.getKey()).append('@').append(from & 0xFFFF);
                        var lostRun = 0;
                        var skipping = false;
                        for (var sequence = from; sequence <= highest; sequence++) {
                            var received = sequence < state.next ? state.reported.contains(sequence)
                                    : state.arrivals.containsKey(sequence);
                            if (received) {
                                if (skipping) {
                                    // a run past MAX_LOST_RUN goes unreported; a new block starts at the next arrival
                                    line.append(" @").append(sequence & 0xFFFF);
                                    skipping = false;
                                }
                                lostRun = 0;
                                line.append(" r");
                            } else if (!skipping) {
                                if (lostRun == CongestionControlFeedbackGenerator.MAX_LOST_RUN) {
                                    skipping = true;
                                } else {
                                    lostRun++;
                                    line.append(" x");
                                }
                            }
                        }
                        state.reported.addAll(state.arrivals.keySet());
                        state.next = highest + 1;
                        state.recentFrom = Math.max(state.recentFrom,
                                state.next - CongestionControlFeedbackGenerator.MAX_REORDER);
                        state.reported.headSet(state.recentFrom).clear();
                        state.lateFrom = Long.MAX_VALUE;
                        state.arrivals.clear();
                        round.add(line.toString());
                    }
                    rounds.add(round);
                }
            }
            return rounds;
        }

        @Test
        @DisplayName("reports what a straightforward model reports, for random losses, reordering, repeats and jumps")
        void matchesModel() {
            var random = FuzzInputs.random(8888);
            // Not scaled: the reference model keeps every packet, so a campaign varies the seed only
            var packets = new long[40_000][];
            var sequences = new int[]{random.nextInt(65_536), random.nextInt(65_536), random.nextInt(65_536)};
            for (var index = 0; index < packets.length; index++) {
                var stream = random.nextInt(3);
                var step = switch (random.nextInt(40)) {
                    case 0 -> -random.nextInt(40);
                    case 1 -> random.nextInt(20_000);
                    case 2, 3 -> 0;
                    case 4, 5, 6 -> random.nextInt(8) + 2;
                    default -> 1;
                };
                sequences[stream] = (sequences[stream] + step) & 0xFFFF;
                packets[index] = new long[]{100 + stream, sequences[stream], 1_000 * MS + index * MS};
            }
            var out = new ArrayList<RtcpPacket>();
            var clock = new FakeClock(0);
            var generator = CongestionControlFeedbackGenerator.create(9, clock, out::add, Duration.ofMillis(100));
            var actual = new ArrayList<List<String>>();
            for (var index = 0; index < packets.length; index++) {
                generator.onPacketReceived(packets[index][0], (int) packets[index][1], packets[index][2]);
                if (index % 97 == 96) {
                    clock.set(packets[index][2]);
                    out.clear();
                    generator.sendFeedback();
                    var lines = new java.util.LinkedHashMap<Long, StringBuilder>();
                    var ends = new java.util.HashMap<Long, Integer>();
                    for (var packet : out) {
                        for (var report : ((com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback) packet)
                                .reports()) {
                            var line = lines.computeIfAbsent(report.ssrc(), ssrc -> new StringBuilder()
                                    .append(ssrc).append('@').append(report.beginSequence()));
                            var end = ends.put(report.ssrc(),
                                    (report.beginSequence() + report.metrics().size()) & 0xFFFF);
                            if (end != null && end != report.beginSequence()) {
                                line.append(" @").append(report.beginSequence());
                            }
                            for (var metric : report.metrics()) {
                                line.append(metric.received() ? " r" : " x");
                            }
                        }
                    }
                    actual.add(lines.values().stream().map(StringBuilder::toString).toList());
                }
            }
            var expected = reference(packets, 97);
            assertEquals(expected.size(), actual.size());
            for (var round = 0; round < expected.size(); round++) {
                assertEquals(expected.get(round).stream().sorted().toList(), actual.get(round).stream().sorted()
                        .toList(), "round " + round);
            }
        }

        @Test
        @DisplayName("restarts a grown window in constant time, so a peer whose sequence jumps by the window on every packet costs no more than an orderly one")
        void restartCost() {
            var clock = new FakeClock(0);
            var orderly = CongestionControlFeedbackGenerator.create(9, clock, _ -> {
            }, Duration.ofMillis(100));
            var jumping = CongestionControlFeedbackGenerator.create(9, clock, _ -> {
            }, Duration.ofMillis(100));
            // 0 then 0x3FFF grows the ring to the whole window
            jumping.onPacketReceived(1, 0, 0);
            jumping.onPacketReceived(1, 0x3FFF, 0);
            var inOrder = nanosPerCall(index -> orderly.onPacketReceived(1, index & 0xFFFF, index * MS), 50_000);
            var jumps = nanosPerCall(index -> jumping.onPacketReceived(1, (0x3FFF + (index + 1) * 0x4000) & 0xFFFF,
                    index * MS), 50_000);
            // Clearing the 16,384-slot ring per packet made the jumping peer 40 to 60 times slower
            assertTrue(jumps < 8 * inOrder + 200, jumps + " ns per jumping packet, " + inOrder + " in order");
        }

        @Test
        @DisplayName("forgets the arrivals recorded before a restart and keeps the window across a growth")
        void restartThenGrow() {
            var clock = new FakeClock(1_000 * MS);
            var out = new ArrayList<RtcpPacket>();
            var generator = CongestionControlFeedbackGenerator.create(9, clock, out::add, Duration.ofMillis(100));
            for (var sequence = 0; sequence < 10; sequence++) {
                generator.onPacketReceived(1, sequence, clock.nanos());
            }
            generator.onPacketReceived(1, 0x4000, clock.nanos());
            generator.onPacketReceived(1, 0x4002, clock.nanos());
            // Grows the ring past its first 256 slots, with the window 0x4000..0x4100
            generator.onPacketReceived(1, 0x4100, clock.nanos());
            generator.sendFeedback();
            var metrics = ((com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback) out.getFirst()).reports()
                    .getFirst();
            assertEquals(0x4000, metrics.beginSequence());
            var received = new ArrayList<Integer>();
            for (var index = 0; index < metrics.metrics().size(); index++) {
                if (metrics.metrics().get(index).received()) {
                    received.add(0x4000 + index);
                }
            }
            assertEquals(List.of(0x4000, 0x4002, 0x4100), received);
        }

        @Test
        @DisplayName("records a packet of a known SSRC without allocating")
        void allocationFree() {
            var clock = new FakeClock(0);
            var generator = CongestionControlFeedbackGenerator.create(9, clock, _ -> {
            }, Duration.ofMillis(100));
            var perPacket = allocatedPerCall(index -> generator.onPacketReceived(0x1000 + (index & 1),
                    (index >> 1) & 0xFFFF, index * MS));
            assertTrue(perPacket < 8, perPacket + " bytes per received packet");
        }

        /// {@return the packets the feedback in `out` reports received}
        private static long reportedReceived(List<RtcpPacket> out) {
            return out.stream().flatMap(packet -> ((com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback)
                            packet).reports().stream()).flatMap(report -> report.metrics().stream())
                    .filter(com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback.Metric::received).count();
        }

        @ParameterizedTest
        @ValueSource(ints = {64, 65, 100, CongestionControlFeedbackGenerator.MAX_SSRCS})
        @DisplayName("reports every packet of many SSRCs arriving round robin, without allocating per packet")
        void manySsrcs(int ssrcs) {
            var clock = new FakeClock(1_000 * MS);
            var out = new ArrayList<RtcpPacket>();
            var generator = CongestionControlFeedbackGenerator.create(9, clock, out::add, Duration.ofMillis(100));
            var packets = 20 * ssrcs;
            for (var index = 0; index < packets; index++) {
                generator.onPacketReceived(0x1000 + index % ssrcs, index / ssrcs, clock.nanos());
                clock.set(clock.nanos() + 100_000);
                if (index % 1000 == 999) {
                    generator.sendFeedback();
                }
            }
            generator.sendFeedback();
            // Evicting the least recently heard SSRC on every packet reported 6.4% of them past 64 SSRCs
            assertEquals(packets, reportedReceived(out));
            var perPacket = allocatedPerCall(index -> generator.onPacketReceived(0x1000 + index % ssrcs,
                    (20 + index / ssrcs) & 0xFFFF, (index + 1_000_000L) * MS));
            assertTrue(perPacket < 64, perPacket + " bytes per received packet");
        }

        @Test
        @DisplayName("gives a new SSRC past the bound the place of an idle one, and never that of one still heard")
        void idleTakeover() {
            var clock = new FakeClock(1_000 * MS);
            var out = new ArrayList<RtcpPacket>();
            var generator = CongestionControlFeedbackGenerator.create(9, clock, out::add, Duration.ofMillis(100));
            for (var ssrc = 0; ssrc < CongestionControlFeedbackGenerator.MAX_SSRCS; ssrc++) {
                generator.onPacketReceived(ssrc, 1, clock.nanos());
            }
            // Every stream was just heard: the new SSRC is not tracked
            generator.onPacketReceived(50_000, 1, clock.nanos());
            generator.sendFeedback();
            assertEquals(CongestionControlFeedbackGenerator.MAX_SSRCS, reportedReceived(out));
            out.clear();
            // Past the idle timeout every stream but SSRC 7, heard again, is free; the newcomer takes one
            clock.set(clock.nanos() + CongestionControlFeedbackGenerator.IDLE_TIMEOUT.toNanos() - MS);
            generator.onPacketReceived(7, 2, clock.nanos());
            clock.set(clock.nanos() + 2 * MS);
            generator.onPacketReceived(50_000, 1, clock.nanos());
            generator.onPacketReceived(7, 3, clock.nanos());
            generator.sendFeedback();
            var ssrcs = out.stream().flatMap(packet -> ((com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback)
                    packet).reports().stream()).map(report -> report.ssrc()).toList();
            assertEquals(List.of(7L, 50_000L), ssrcs.stream().sorted().toList());
        }

        @Test
        @DisplayName("bounds the arrival slots of all SSRCs together, so a peer cannot grow every window")
        void ringBudget() {
            var clock = new FakeClock(1_000 * MS);
            var generator = CongestionControlFeedbackGenerator.create(9, clock, _ -> {
            }, Duration.ofMillis(100));
            for (var ssrc = 0; ssrc < CongestionControlFeedbackGenerator.MAX_SSRCS; ssrc++) {
                generator.onPacketReceived(ssrc, 0, clock.nanos());
                generator.onPacketReceived(ssrc, CongestionControlFeedbackGenerator.MAX_WINDOW - 1, clock.nanos());
            }
            assertTrue(generator.ringSlots() <= CongestionControlFeedbackGenerator.MAX_RING_SLOTS,
                    generator.ringSlots() + " slots");
        }
    }

    @Nested
    @DisplayName("RembGenerator")
    class RembEstimation {
        private final FakeClock clock = new FakeClock(0);
        private final List<RtcpPacket> out = new ArrayList<>();
        private final RembGenerator generator = RembGenerator.create(0x99, clock, out::add);

        private static int absSendTime(long nanos) {
            return (int) (((nanos << 18) / 1_000_000_000L) & 0xFFFFFF);
        }

        private long stream(long fromNanos, long durationNanos, long rateBps, double queueGrowth) {
            var packetBytes = 1200;
            var interval = packetBytes * 8 * 1_000_000_000L / rateBps;
            var time = fromNanos;
            var delay = 20 * MS;
            for (; time < fromNanos + durationNanos; time += interval) {
                delay += (long) (interval * queueGrowth);
                clock.set(time + delay);
                generator.onPacketReceived(0x10 + (time / interval) % 2, absSendTime(time), packetBytes, time + delay);
                generator.process();
            }
            return time;
        }

        @Test
        @DisplayName("estimates near the incoming rate on a clean path and reports every second")
        void steady() {
            stream(0, 10_000 * MS, 1_000_000, 0);
            var estimate = generator.currentEstimate().orElseThrow();
            assertTrue(estimate >= 900_000, "estimate " + estimate);
            var rembs = out.stream().map(Remb.class::cast).toList();
            assertTrue(rembs.size() >= 8 && rembs.size() <= 12, rembs.size() + " reports");
            assertEquals(List.of(0x10L, 0x11L), rembs.getLast().ssrcs());
            assertEquals(0x99, rembs.getLast().senderSsrc());
        }

        @Test
        @DisplayName("lowers the estimate and reports at once when the queue keeps growing")
        void overuse() {
            var end = stream(0, 5_000 * MS, 1_000_000, 0);
            var before = generator.currentEstimate().orElseThrow();
            var reportsBefore = out.size();
            stream(end, 1_000 * MS, 1_000_000, 0.2);
            var after = generator.currentEstimate().orElseThrow();
            assertTrue(after < before * 0.97, before + " -> " + after);
            assertTrue(out.size() > reportsBefore);
            assertTrue(((Remb) out.getLast()).bitrateBps() < before);
        }

        @Test
        @DisplayName("has no estimate before half a second of data")
        void warmUp() {
            generator.onPacketReceived(1, 0, 1200, 0);
            assertTrue(generator.currentEstimate().isEmpty());
            generator.process();
            assertTrue(out.isEmpty());
            assertThrows(IllegalArgumentException.class, () -> generator.onPacketReceived(1, 0, -1, 0));
            assertThrows(IllegalArgumentException.class, () -> generator.setRtt(Duration.ZERO));
            assertThrows(IllegalArgumentException.class, () -> generator.setRtt(Duration.ofSeconds(Long.MAX_VALUE)));
            assertThrows(IllegalArgumentException.class, () -> generator.setRtt(Duration.ofDays(2)));
        }

        @Test
        @DisplayName("records a packet of a known SSRC without boxing or a per-packet array")
        void allocation() {
            var perPacket = allocatedPerCall(index -> generator.onPacketReceived(0x10 + (index & 1),
                    absSendTime(index * MS), 1200, index * MS + 20 * MS));
            assertTrue(perPacket < 40, perPacket + " bytes per received packet");
        }

        @Test
        @DisplayName("lists at most 64 SSRCs, the ones heard most recently")
        void boundedSsrcs() {
            for (var index = 0; index < 1_000; index++) {
                generator.onPacketReceived(1_000 + index, absSendTime(index * MS), 1200, index * MS + 20 * MS);
            }
            clock.set(2_000 * MS);
            generator.process();
            var ssrcs = ((Remb) out.getLast()).ssrcs();
            assertEquals(RembGenerator.MAX_SSRCS, ssrcs.size());
            assertEquals(1_000L + 1_000 - RembGenerator.MAX_SSRCS, ssrcs.getFirst());
            assertEquals(1_999L, ssrcs.getLast());
        }
    }

    @Test
    @Timeout(10)
    @DisplayName("runs the periodic threads and stops them at close")
    void threads() throws Exception {
        var twccOut = new CopyOnWriteArrayList<RtcpPacket>();
        var twcc = TransportFeedbackGenerator.create(1, System::nanoTime, twccOut::add);
        twcc.setInterval(Duration.ofMillis(20));
        twcc.start(Thread.ofVirtual().factory());
        assertThrows(IllegalStateException.class, () -> twcc.start(Thread.ofVirtual().factory()));
        twcc.onPacketReceived(1, 1, System.nanoTime());
        var deadline = System.nanoTime() + 5_000 * MS;
        while (twccOut.isEmpty() && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertFalse(twccOut.isEmpty());
        twcc.close();
        var remb = RembGenerator.create(1, System::nanoTime, _ -> {
        });
        remb.start(Thread.ofVirtual().factory());
        remb.close();
        assertThrows(IllegalStateException.class, () -> remb.start(Thread.ofVirtual().factory()));
    }

    @Test
    @Timeout(10)
    @DisplayName("stays startable when the factory refuses the thread, which it reports as an IllegalStateException")
    void refusedThread() throws Exception {
        var out = new CopyOnWriteArrayList<RtcpPacket>();
        var twcc = TransportFeedbackGenerator.create(1, System::nanoTime, out::add);
        var remb = RembGenerator.create(1, System::nanoTime, _ -> {
        });
        // A factory may refuse a thread by returning null
        assertThrows(IllegalStateException.class, () -> twcc.start(_ -> null));
        assertThrows(IllegalStateException.class, () -> remb.start(_ -> null));
        twcc.setInterval(Duration.ofMillis(20));
        twcc.start(Thread.ofVirtual().factory());
        remb.start(Thread.ofVirtual().factory());
        twcc.onPacketReceived(1, 1, System.nanoTime());
        var deadline = System.nanoTime() + 5_000 * MS;
        while (out.isEmpty() && System.nanoTime() < deadline) {
            Thread.sleep(5);
        }
        assertFalse(out.isEmpty());
        twcc.close();
        remb.close();
    }
}
