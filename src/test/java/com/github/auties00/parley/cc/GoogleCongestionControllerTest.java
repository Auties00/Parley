package com.github.auties00.parley.cc;

import com.github.auties00.parley.diagnostics.JfrCapture;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.OptionalLong;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.locks.ReentrantLock;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Exercises the whole controller: closed-loop runs through a simulated bottleneck ([CongestionSimulation]) for
/// ramp-up, probing, delay-based backoff and loss-based backoff, and direct feedback for REMB and receiver reports.
@DisplayName("Google congestion control")
class GoogleCongestionControllerTest {
    private static final long MS = 1_000_000L;

    private static java.lang.reflect.Field field(Class<?> type, String name) throws ReflectiveOperationException {
        var field = type.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private static CongestionConfig config(long start, long max) {
        return CongestionConfig.defaults().withBitrates(30_000, start, max);
    }

    @Nested
    @DisplayName("through a simulated bottleneck")
    class Simulated {
        @Test
        @DisplayName("ramps up to the link capacity without building a standing queue")
        void rampUp() {
            var simulation = new CongestionSimulation(config(300_000, 5_000_000), 2_500_000);
            simulation.run(20_000);
            var target = simulation.target();
            assertTrue(target >= 1_500_000 && target <= 3_000_000, "target " + target);
            assertTrue(simulation.lastQueueDelayMillis() < 300, "queue " + simulation.lastQueueDelayMillis() + " ms");
        }

        @Test
        @DisplayName("probes to a high capacity within two seconds, far faster than the 8% per second increase")
        void probing() {
            var simulation = new CongestionSimulation(config(300_000, 10_000_000), 4_000_000);
            simulation.run(2_000);
            var target = simulation.target();
            assertTrue(target >= 1_000_000, "target after 2 s " + target);
            assertTrue(target <= 4_500_000, "target after 2 s " + target);
        }

        @Test
        @DisplayName("probes to a high capacity within two seconds when audio is sent before the first video frame")
        void probingAfterAudio() {
            var simulation = new CongestionSimulation(config(300_000, 10_000_000), 4_000_000);
            simulation.startAudioFirst(100);
            simulation.run(2_000);
            var target = simulation.target();
            assertTrue(target >= 1_000_000, "target after 2 s " + target);
            assertTrue(target <= 4_500_000, "target after 2 s " + target);
        }

        @Test
        @DisplayName("backs off when the bottleneck capacity drops, then drains the queue")
        void delayBackoff() {
            var simulation = new CongestionSimulation(config(300_000, 5_000_000), 2_000_000);
            simulation.run(15_000);
            var before = simulation.target();
            assertTrue(before >= 1_200_000, "target before the drop " + before);
            simulation.setCapacity(600_000);
            simulation.run(10_000);
            var after = simulation.target();
            assertTrue(after <= 800_000, "target after the drop " + after);
            assertTrue(after >= 200_000, "target after the drop " + after);
            assertTrue(simulation.lastQueueDelayMillis() < 500, "queue " + simulation.lastQueueDelayMillis() + " ms");
        }

        @Test
        @DisplayName("backs off on heavy random loss even without queueing delay")
        void lossBackoff() {
            var simulation = new CongestionSimulation(config(1_000_000, 5_000_000), 50_000_000);
            simulation.setLossRate(0.2);
            // A decrease waits for a sample whose loss is significantly over 10%, about one every 500 ms here
            simulation.run(20_000);
            assertTrue(simulation.target() <= 300_000, "target " + simulation.target());
            assertTrue(simulation.controller.currentTarget().lossRatio() > 0.1);
        }

        @ParameterizedTest
        @CsvSource({"40, 50", "20, 50", "40, 100"})
        @DisplayName("keeps its target over transport-wide feedback on a path that reorders but loses nothing")
        void reorderedPath(int lateMillis, int feedbackMillis) {
            var simulation = new CongestionSimulation(CongestionConfig.defaults().withBitrates(30_000, 300_000, 10_000_000), 5_000_000);
            simulation.setFeedbackIntervalMillis(feedbackMillis);
            simulation.run(15_000);
            var inOrder = simulation.target();
            assertTrue(inOrder >= 3_000_000, "the in-order target rose to " + inOrder);
            // One packet in seven arrives late; each was reported lost for good, and the target fell from about
            // 4.8 Mbps to 0.5 Mbps in 20 s with loss ratios of 0.10 to 0.20
            simulation.setReorder(1.0 / 7, lateMillis);
            var lowest = Long.MAX_VALUE;
            for (var step = 0; step < 40; step++) {
                simulation.run(500);
                lowest = Math.min(lowest, simulation.target());
            }
            assertTrue(lowest * 3 >= inOrder * 2, "the target fell to " + lowest + " bps from " + inOrder);
            assertTrue(simulation.controller.currentTarget().lossRatio() < 0.02,
                    "loss ratio " + simulation.controller.currentTarget().lossRatio());
        }

        @Test
        @DisplayName("keeps growing on light random loss")
        void lightLoss() {
            var simulation = new CongestionSimulation(config(300_000, 3_000_000), 50_000_000);
            simulation.setLossRate(0.01);
            simulation.run(15_000);
            assertTrue(simulation.target() >= 1_500_000, "target " + simulation.target());
        }

        @Test
        @DisplayName("probes periodically while the encoder is application-limited")
        void alrProbing() {
            var simulation = new CongestionSimulation(config(300_000, 5_000_000), 3_000_000);
            simulation.setEncoderCap(200_000);
            simulation.run(15_000);
            var target = simulation.target();
            assertTrue(target >= 1_000_000, "target " + target + " should be raised by probes, not media");
            assertTrue(simulation.pacer.alrStartNanos().isPresent());
        }

        @Test
        @DisplayName("starts over at the start rate on a route change and probes the new path's capacity")
        void routeChange() {
            var simulation = new CongestionSimulation(config(300_000, 10_000_000), 6_000_000);
            simulation.run(15_000);
            assertTrue(simulation.target() >= 3_000_000, "target before the change " + simulation.target());
            simulation.setCapacity(500_000);
            simulation.controller.onRouteChanged();
            assertTrue(simulation.controller.currentTarget().bitsPerSecond() <= 300_000,
                    "the old path's estimate is dropped: " + simulation.controller.currentTarget());
            simulation.run(3_000);
            assertTrue(simulation.target() <= 600_000, "target on the slow path " + simulation.target());
            assertTrue(simulation.lastQueueDelayMillis() < 300, "queue " + simulation.lastQueueDelayMillis() + " ms");
            simulation.setCapacity(4_000_000);
            simulation.controller.onRouteChanged();
            simulation.run(2_000);
            assertTrue(simulation.target() >= 1_000_000, "the new path is probed: " + simulation.target());
        }

        @Test
        @DisplayName("reports every target change to the listener in order")
        void listener() {
            var simulation = new CongestionSimulation(config(300_000, 5_000_000), 2_000_000);
            simulation.run(5_000);
            assertTrue(simulation.targets.size() > 5);
            for (var index = 1; index < simulation.targets.size(); index++) {
                assertTrue(simulation.targets.get(index)[0] >= simulation.targets.get(index - 1)[0]);
                assertFalse(Arrays.equals(simulation.targets.get(index), 1, 5, simulation.targets.get(index - 1), 1, 5));
            }
            assertEquals(simulation.target(), simulation.targets.getLast()[1]);
        }

        @Test
        @DisplayName("records target changes in parley.CongestionEstimate, at most ten a second")
        void recorded() throws Exception {
            try (var jfr = JfrCapture.of("parley.CongestionEstimate")) {
                // the events of this controller alone: another controller of the JVM records its targets too
                var connection = "con" + java.util.UUID.randomUUID().toString().substring(0, 12);
                var simulation = com.github.auties00.parley.diagnostics.LogContext.EMPTY.withConnection(connection)
                        .call(() -> new CongestionSimulation(config(300_000, 5_000_000), 2_000_000));
                var started = System.nanoTime();
                simulation.run(5_000);
                var elapsedSeconds = Math.max(1, (System.nanoTime() - started) / 1_000_000_000.0);
                var event = jfr.await("parley.CongestionEstimate", recorded -> connection.equals(recorded.getString(
                        "connection")) && recorded.getLong("targetBitrate") > 0);
                assertEquals("cc", event.getString("component"));
                assertTrue(event.getLong("stableTargetBitrate") <= event.getLong("targetBitrate"));
                var recorded = jfr.events("parley.CongestionEstimate").stream()
                        .filter(estimate -> connection.equals(estimate.getString("connection"))).count();
                assertTrue(recorded <= Math.min(simulation.targets.size(), 10 * (elapsedSeconds + 2)),
                        recorded + " events for " + simulation.targets.size() + " changes in " + elapsedSeconds + " s");
            }
        }
    }

    @Nested
    @DisplayName("with direct feedback")
    class Direct {
        private final FakeClock clock = new FakeClock(0);
        private final GoogleCongestionController controller =
                new GoogleCongestionController(config(300_000, 5_000_000).withClock(clock), false);

        @Test
        @DisplayName("starts at the start rate and paces at the pacing factor")
        void initial() {
            var target = controller.currentTarget();
            assertEquals(300_000, target.bitsPerSecond());
            assertEquals(Duration.ofMillis(200), target.rtt());
            assertEquals(750_000, controller.pacer().pacingRate());
        }

        @Test
        @DisplayName("follows the receiver's REMB and receiver-report loss when there is no transport feedback")
        void rembOnly() {
            controller.onRemb(new Remb(1, 700_000, List.of(5L)), 0);
            long sequence = 0;
            for (var second = 1; second <= 40; second++) {
                sequence += 100;
                controller.onReceptionReports(List.of(new ReceptionReport(5, 0, 0, sequence, 0, 0, 0)),
                        50 * MS, second * 1_000 * MS);
            }
            assertEquals(700_000, controller.currentTarget().bitsPerSecond());
            assertEquals(Duration.ofMillis(50), controller.currentTarget().rtt());
            controller.onRemb(new Remb(1, 400_000, List.of(5L)), 41_000 * MS);
            assertEquals(400_000, controller.currentTarget().bitsPerSecond());
            for (var second = 42; second <= 60; second++) {
                sequence += 100;
                controller.onReceptionReports(List.of(new ReceptionReport(5, 64, (int) (sequence / 4), sequence, 0, 0, 0)),
                        50 * MS, second * 1_000 * MS);
            }
            assertTrue(controller.currentTarget().bitsPerSecond() < 100_000, "25% loss in receiver reports");
        }

        @Test
        @DisplayName("lowers the target with the maximum bitrate, below the minimum too, and rejects a non-positive one")
        void maxBitrate() {
            controller.setMaxBitrate(100_000);
            assertEquals(100_000, controller.currentTarget().bitsPerSecond());
            controller.setMaxBitrate(10_000);
            assertEquals(10_000, controller.currentTarget().bitsPerSecond(), "a ceiling below the floor lowers it");
            controller.setMaxBitrate(200_000);
            assertTrue(controller.currentTarget().bitsPerSecond() >= 30_000, "a higher ceiling restores the floor");
            assertThrows(IllegalArgumentException.class, () -> controller.setMaxBitrate(0));
        }

        @Test
        @DisplayName("matches feedback to sent packets and ignores unknown sequence numbers")
        void feedbackMatching() {
            for (var sequence = 0; sequence < 50; sequence++) {
                controller.onPacketSent(new SentPacket(sequence, 1000, sequence * 10 * MS, Priority.VIDEO, false, 1,
                        sequence));
            }
            var results = new ArrayList<TransportFeedback.PacketResult>();
            for (var sequence = 0; sequence < 50; sequence++) {
                results.add(new TransportFeedback.PacketResult(sequence, sequence % 2 == 0 && sequence > 0
                        ? OptionalLong.of(10_000) : sequence == 0 ? OptionalLong.of(0) : OptionalLong.empty()));
            }
            controller.onTransportFeedback(new TransportFeedback(1, 2, 0, 100, 0, results), 600 * MS);
            // The losses of a feedback count once the next one could report the packets late
            assertEquals(0, controller.currentTarget().lossRatio());
            controller.onTransportFeedback(new TransportFeedback(1, 2, 40_000, 200, 1,
                    List.of(new TransportFeedback.PacketResult(40_000, OptionalLong.of(0)))), 700 * MS);
            assertEquals(0.48, controller.currentTarget().lossRatio(), 0.03);
        }

        /// {@return a transport-wide feedback reporting `sequences` from `base`, received at the arrival times in
        /// microseconds `arrivals` gives, or lost where it gives none}
        private static TransportFeedback feedback(int base, int end, int count,
                                                  java.util.function.IntFunction<OptionalLong> arrivals) {
            var first = -1L;
            for (var sequence = base; sequence < end && first < 0; sequence++) {
                first = arrivals.apply(sequence).orElse(-1);
            }
            var reference = first / 64_000;
            var previous = reference * 64_000;
            var results = new ArrayList<TransportFeedback.PacketResult>();
            for (var sequence = base; sequence < end; sequence++) {
                var arrival = arrivals.apply(sequence);
                results.add(new TransportFeedback.PacketResult(sequence, arrival.isEmpty() ? OptionalLong.empty()
                        : OptionalLong.of(arrival.getAsLong() - previous)));
                if (arrival.isPresent()) {
                    previous = arrival.getAsLong();
                }
            }
            return new TransportFeedback(1, 2, base, reference, count, results);
        }

        @Test
        @DisplayName("takes back the losses of packets the next feedback reports received before they lower the target")
        void lateLoss() throws Exception {
            var lossBased = field(GoogleCongestionController.class, "lossBased");
            java.util.function.LongSupplier lossEstimate = () -> {
                try {
                    return ((LossBasedController) lossBased.get(controller)).estimate();
                } catch (IllegalAccessException exception) {
                    throw new AssertionError(exception);
                }
            };
            for (var sequence = 0; sequence < 120; sequence++) {
                controller.onPacketSent(new SentPacket(sequence, 1000, sequence * 5 * MS, Priority.VIDEO, false, 1,
                        sequence));
            }
            // Each packet takes 50 ms, and one in seven 40 ms more, overtaken by the five after it
            var late = java.util.Set.of(5, 12, 19, 26, 33);
            java.util.function.IntFunction<OptionalLong> arrival = sequence -> OptionalLong.of(
                    sequence * 5_000L + 50_000 + (late.contains(sequence) ? 40_000 : 0));
            var before = lossEstimate.getAsLong();
            var lowest = before;
            // Packet 33 had not arrived when the first feedback was built, after packet 39
            controller.onTransportFeedback(feedback(0, 40, 0, sequence -> late.contains(sequence)
                    ? OptionalLong.empty() : arrival.apply(sequence)), 300 * MS);
            lowest = Math.min(lowest, lossEstimate.getAsLong());
            // The next one starts at the first late packet and repeats the results after it
            controller.onTransportFeedback(feedback(5, 80, 1, arrival), 500 * MS);
            lowest = Math.min(lowest, lossEstimate.getAsLong());
            controller.onTransportFeedback(feedback(80, 120, 2, arrival), 700 * MS);
            lowest = Math.min(lowest, lossEstimate.getAsLong());
            // Counted when the first feedback arrived, the late packets lowered the loss-based rate to 281 kbps
            assertEquals(before, lowest, "the loss-based rate fell");
            assertEquals(0, controller.currentTarget().lossRatio());
        }

        @Test
        @Timeout(10)
        @DisplayName("never lets an update computed earlier overwrite the pacer state of a newer one")
        void staleUpdate() throws Exception {
            var pacerLock = (ReentrantLock) field(Pacer.class, "lock").get(controller.pacer());
            var controllerLock = (ReentrantLock) field(GoogleCongestionController.class, "lock").get(controller);
            var newerApplied = false;
            Thread older;
            pacerLock.lock();
            try {
                older = Thread.ofPlatform().start(() -> controller.setMaxBitrate(250_000));
                while (!pacerLock.hasQueuedThread(older)) {
                    Thread.onSpinWait();
                }
                // The older update was computed and waits for the pacer. A newer update that does not wait for it
                // reaches the pacer first (this thread holds the pacer lock, so it gets in at once)
                if (!controllerLock.isLocked()) {
                    controller.onRemb(new Remb(1, 200_000, List.of()), 0);
                    newerApplied = true;
                }
            } finally {
                pacerLock.unlock();
            }
            older.join();
            if (!newerApplied) {
                controller.onRemb(new Remb(1, 200_000, List.of()), 0);
            }
            assertEquals(200_000, controller.currentTarget().bitsPerSecond());
            assertEquals(500_000, controller.pacer().pacingRate(), "the pacer kept the older update's rate");
        }

        @Test
        @Timeout(10)
        @DisplayName("records a sent packet that leaves the congestion state as it was without taking the pacer lock")
        void sentPacketSkipsPacerLock() throws Exception {
            // The first packet starts probing, which hands the pacer its initial probes
            controller.onPacketSent(new SentPacket(0, 1000, 0, Priority.VIDEO, false, 1, 0));
            var pacerLock = (ReentrantLock) field(Pacer.class, "lock").get(controller.pacer());
            Thread sender;
            pacerLock.lock();
            try {
                sender = Thread.ofPlatform().start(() -> {
                    for (var sequence = 1; sequence <= 100; sequence++) {
                        controller.onPacketSent(new SentPacket(sequence, 1000, sequence * MS, Priority.VIDEO, false, 1,
                                sequence));
                    }
                });
                sender.join(Duration.ofSeconds(5));
                assertTrue(!sender.isAlive(), "a sent packet waited for the pacer lock though the window stayed open");
            } finally {
                pacerLock.unlock();
            }
            sender.join();
            assertTrue(!controller.pacer().isCongested());
        }

        @Test
        @DisplayName("delivers targets on the calling thread, never concurrently")
        void serialListener() throws Exception {
            var active = new java.util.concurrent.atomic.AtomicInteger();
            var overlaps = new java.util.concurrent.atomic.AtomicInteger();
            var seen = new CopyOnWriteArrayList<Long>();
            var controller = new GoogleCongestionController(config(300_000, 5_000_000).withClock(clock)
                    .withTargetListener(target -> {
                        if (active.incrementAndGet() > 1) {
                            overlaps.incrementAndGet();
                        }
                        seen.add(target.bitsPerSecond());
                        active.decrementAndGet();
                    }), false);
            var threads = new ArrayList<Thread>();
            for (var thread = 0; thread < 8; thread++) {
                var rate = 100_000 + thread * 50_000L;
                threads.add(Thread.ofVirtual().start(() -> {
                    for (var round = 0; round < 50; round++) {
                        controller.onRemb(new Remb(1, rate + round, List.of()), 0);
                    }
                }));
            }
            for (var thread : threads) {
                thread.join();
            }
            assertEquals(0, overlaps.get());
            assertTrue(!seen.isEmpty());
        }
    }

    @Test
    @Timeout(10)
    @DisplayName("runs its pacer thread when created through the factory and stops it at close")
    void factory() throws Exception {
        var controller = CongestionController.gcc(CongestionConfig.defaults());
        try {
            var sent = new java.util.concurrent.CountDownLatch(1);
            controller.pacer().schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, _ -> sent.countDown());
            assertTrue(sent.await(5, java.util.concurrent.TimeUnit.SECONDS));
        } finally {
            controller.close();
        }
        assertThrows(IllegalArgumentException.class, () -> CongestionConfig.defaults().withBitrates(10, 5, 20));
        assertThrows(IllegalArgumentException.class, () -> CongestionConfig.defaults().withPacingFactor(0.5));
        assertThrows(IllegalArgumentException.class, () -> new TargetBitrate(10, 20, 0, Duration.ZERO, 0));
    }
}
