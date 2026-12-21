package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.RtcpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Covers the congestion control extension points on their own: the signal defaults, the factory of the built-in
/// estimator, the send time sources, a controller of the application's own reacting to each signal, and the receive
/// estimator on the RTP timestamp of several sources.
@DisplayName("congestion control extension points")
class CongestionExtensionPointsTest {
    private static final long MS = 1_000_000L;

    @Nested
    @DisplayName("signals")
    class Signals {
        @Test
        @DisplayName("none() is one instance that ignores every report")
        void none() {
            var none = CongestionSignal.none();
            assertSame(none, CongestionSignal.none());
            none.onSendBufferLevel(1, 2);
            none.onExternalLoss(10, 1, 2);
            none.onExternalEstimate(1_000, 2);
        }

        @Test
        @DisplayName("the built-in estimator ignores every signal: its target comes from feedback alone")
        void gccIgnoresSignals() {
            var clock = new FakeClock(1_000 * MS);
            try (var gcc = CongestionControllerFactory.gcc().create(CongestionConfig.defaults().withClock(clock))) {
                var before = gcc.currentTarget();
                gcc.onSendBufferLevel(1_000_000, clock.nanos());
                gcc.onExternalLoss(100, 90, clock.nanos());
                gcc.onExternalEstimate(10_000, clock.nanos());
                assertEquals(before, gcc.currentTarget());
            }
        }

        @Test
        @DisplayName("a composed controller lowers its target on external loss and caps it at an external estimate")
        void composed() {
            var clock = new FakeClock(1_000 * MS);
            var targets = new CopyOnWriteArrayList<TargetBitrate>();
            var controller = new ComposedController(CongestionConfig.defaults().withClock(clock)
                    .withBitrates(50_000, 500_000, 2_000_000).withTargetListener(targets::add));
            try {
                controller.onExternalLoss(100, 40, clock.nanos());
                assertEquals(1, controller.externalLosses.size());
                var afterLoss = controller.currentTarget().bitsPerSecond();
                assertTrue(afterLoss < 500_000, "heavy loss lowered the target: " + afterLoss);
                controller.onExternalEstimate(120_000, clock.nanos());
                assertEquals(120_000, controller.currentTarget().bitsPerSecond());
                controller.onSendBufferLevel(ComposedController.BUFFER_LIMIT + 1, clock.nanos());
                assertTrue(controller.pacer().isCongested(), "a deep send buffer holds the pacer");
                controller.onSendBufferLevel(0, clock.nanos());
                assertFalse(controller.pacer().isCongested());
                assertEquals(controller.currentTarget(), targets.getLast(), "every change reached the listener");
            } finally {
                controller.close();
            }
        }
    }

    @Nested
    @DisplayName("factories and sources")
    class Factories {
        @Test
        @DisplayName("the built-in factory is one instance and creates the built-in estimator")
        void gcc() {
            assertSame(CongestionControllerFactory.gcc(), CongestionControllerFactory.gcc());
            try (var controller = CongestionControllerFactory.gcc().create(CongestionConfig.defaults())) {
                assertInstanceOf(GoogleCongestionController.class, controller);
                assertFalse(controller.pacer().isClosed());
            }
        }

        @Test
        @DisplayName("send time sources compare by value and refuse a clock rate or payload type out of range")
        void sources() {
            assertSame(SendTimeSource.absSendTime(), SendTimeSource.absSendTime());
            assertEquals(SendTimeSource.rtpTimestamp(96, 90_000), SendTimeSource.rtpTimestamp(Map.of(96, 90_000)));
            assertThrows(IllegalArgumentException.class, () -> SendTimeSource.rtpTimestamp(96, 0));
            assertThrows(IllegalArgumentException.class, () -> SendTimeSource.rtpTimestamp(128, 90_000));
            assertThrows(IllegalArgumentException.class, () -> SendTimeSource.rtpTimestamp(-1, 90_000));
            assertThrows(IllegalArgumentException.class, () -> SendTimeSource.rtpTimestamp(Map.of()));
        }

        @Test
        @DisplayName("probe clusters refuse counts that are not positive")
        void clusters() {
            assertThrows(IllegalArgumentException.class, () -> new ProbeCluster(1, 1_000, 0, 10, 0));
            assertThrows(IllegalArgumentException.class, () -> new ProbeCluster(1, 1_000, 5, 0, 0));
            assertEquals(ProbeCluster.MIN_PACKETS, ProbeCluster.of(1, 1_000_000, 0).minPackets());
        }

        @Test
        @DisplayName("the exported blocks refuse bounds out of order")
        void bounds() {
            assertThrows(IllegalArgumentException.class, () -> new AimdRateController(0, 1, 2));
            assertThrows(IllegalArgumentException.class, () -> new AimdRateController(10, 10, 5));
            assertThrows(IllegalArgumentException.class, () -> new LossBasedController(10, 10, 5));
            assertThrows(IllegalArgumentException.class, () -> new AlrDetector(-1));
            assertThrows(IllegalArgumentException.class, () -> new AimdRateController(10, 10, 20).setMaxBitrate(0));
        }
    }

    @Nested
    @DisplayName("REMB on the RTP timestamp")
    class RtpTimestamp {
        /// Feeds two video sources with unrelated timestamp offsets, one wrapping, over a path with no queue.
        private List<Long> twoSources(SendTimeSource source) {
            var clock = new FakeClock(1_000 * MS);
            var estimates = new ArrayList<Long>();
            var rembs = new ArrayList<RtcpPacket>();
            var generator = RembGenerator.create(0x1234, clock, rembs::add, source, estimates::add, true);
            long first = 0xFFFF_0000L;
            long second = 0x1234_5678L;
            var arrival = 1_000 * MS;
            for (var frame = 0; frame < 300; frame++) {
                for (var packet = 0; packet < 3; packet++) {
                    generator.onPacketReceived(0xA, 96, (first + frame * 3_000L) & 0xFFFF_FFFFL, 1_000,
                            arrival + packet * MS / 10);
                    generator.onPacketReceived(0xB, 96, (second + frame * 3_000L) & 0xFFFF_FFFFL, 1_000,
                            arrival + packet * MS / 10 + MS);
                }
                arrival += 33_333_333L;
                clock.set(arrival);
            }
            generator.close();
            assertFalse(rembs.isEmpty(), "the generator reported");
            return estimates;
        }

        @Test
        @DisplayName("follows each source on its own clock, so unrelated offsets and a wrap read as no queue")
        void independentSources() {
            var estimates = twoSources(SendTimeSource.rtpTimestamp(96, 90_000));
            assertFalse(estimates.isEmpty());
            var first = estimates.getFirst();
            assertTrue(estimates.stream().allMatch(estimate -> estimate >= first), "estimates: " + estimates);
        }

        @Test
        @DisplayName("reads the arrival record's timestamp when given records")
        void records() {
            var clock = new FakeClock(1_000 * MS);
            var estimates = new ArrayList<Long>();
            var generator = RembGenerator.create(0x1234, clock, _ -> {
            }, SendTimeSource.rtpTimestamp(96, 90_000), estimates::add, false);
            var arrival = 1_000 * MS;
            for (var frame = 0; frame < 60; frame++) {
                generator.arrivalObserver().accept(new com.github.auties00.parley.rtp.session.PacketArrival(0xA, 96,
                        frame, 1_000, java.util.OptionalInt.empty(), java.util.OptionalInt.empty(), frame * 3_000L,
                        arrival));
                arrival += 33_333_333L;
            }
            assertFalse(estimates.isEmpty(), "an estimate came from the timestamps alone");
            assertTrue(generator.currentEstimate().isPresent());
        }

        @Test
        @DisplayName("counts a payload type it has no clock for toward the rate only, whatever its timestamps")
        void otherPayloadTypes() {
            var clock = new FakeClock(1_000 * MS);
            var withRepair = new ArrayList<Long>();
            var generator = RembGenerator.create(0x1234, clock, _ -> {
            }, SendTimeSource.rtpTimestamp(96, 90_000), withRepair::add, false);
            var arrival = 1_000 * MS;
            var bytes = 0L;
            for (var frame = 0; frame < 300; frame++) {
                for (var packet = 0; packet < 3; packet++) {
                    generator.onPacketReceived(0xA, 96, frame * 3_000L, 1_000, arrival + packet * MS / 10);
                }
                // A repair stream of another payload type whose timestamps run backwards, and audio on 48 kHz, both
                // of which would read as a delay trend on the video clock
                generator.onPacketReceived(0xB, 97, (1_000_000 - frame * 9_000L) & 0xFFFF_FFFFL, 1_000,
                        arrival + MS);
                generator.onPacketReceived(0xC, 111, frame * 1_600L, 100, arrival + 2 * MS);
                generator.onPacketReceived(0xD, 0, frame * 7_777L, 100, arrival + 3 * MS);
                bytes += 4_200;
                arrival += 33_333_333L;
                clock.set(arrival);
            }
            assertFalse(withRepair.isEmpty());
            var first = withRepair.getFirst();
            assertTrue(withRepair.stream().allMatch(estimate -> estimate >= first), "estimates: " + withRepair);
            assertEquals(bytes * 8 / 10, generator.incomingBitrate(), bytes * 8 / 10 / 20.0,
                    "every packet counts toward the incoming rate");
            generator.close();
        }

        @Test
        @DisplayName("refuses an arrival without a payload type, whose clock it cannot know")
        void noPayloadType() {
            var generator = RembGenerator.create(0x1234, new FakeClock(0), _ -> {
            }, SendTimeSource.rtpTimestamp(96, 90_000), _ -> {
            }, false);
            assertThrows(IllegalStateException.class, () -> generator.onPacketReceived(0xA, 3_000, 1_000, MS));
            assertEquals(0, generator.incomingBitrate(), "the refused arrival counts toward nothing");
        }

        @Test
        @DisplayName("stops a source's detector state from driving the rate once its delay is no longer read")
        void staleState() {
            var clock = new FakeClock(1_000 * MS);
            var estimates = new ArrayList<Long>();
            var generator = RembGenerator.create(0x1234, clock, _ -> {
            }, SendTimeSource.rtpTimestamp(96, 90_000), estimates::add, false);
            var arrival = 1_000 * MS;
            for (var frame = 0; frame < 450; frame++) {
                // For 3 s source A's frames leave every 30 ms and arrive every 33.3 ms, a queue that keeps growing,
                // so its detector over-uses; then A moves to a payload type without a clock and is heard on time,
                // while source B runs without a queue throughout
                var overuse = frame < 90;
                var payloadType = overuse ? 96 : 100;
                var timestamp = overuse ? frame * 2_700L : frame * 3_000L;
                for (var packet = 0; packet < 3; packet++) {
                    generator.onPacketReceived(0xA, payloadType, timestamp, 1_000, arrival + packet * MS / 10);
                    generator.onPacketReceived(0xB, 96, frame * 3_000L, 1_000, arrival + packet * MS / 10 + MS);
                }
                arrival += 33_333_333L;
                clock.set(arrival);
            }
            assertFalse(estimates.isEmpty());
            assertTrue(estimates.getLast() > generator.incomingBitrate(),
                    "the estimate grows past the incoming rate once A's over-use ages out: " + estimates);
            generator.close();
        }

        @Test
        @DisplayName("restarts a source's delay history when its packets move to a payload type on another clock")
        void clockChange() {
            var clock = new FakeClock(1_000 * MS);
            var estimates = new ArrayList<Long>();
            var generator = RembGenerator.create(0x1234, clock, _ -> {
            }, SendTimeSource.rtpTimestamp(Map.of(96, 90_000, 98, 48_000)), estimates::add, false);
            var arrival = 1_000 * MS;
            for (var frame = 0; frame < 600; frame++) {
                // The same source switches from a 90 kHz payload type to a 48 kHz one halfway, its timestamps going on
                var payloadType = frame < 300 ? 96 : 98;
                var step = frame < 300 ? 3_000L : 1_600L;
                var timestamp = frame < 300 ? frame * 3_000L : 300 * 3_000L + (frame - 300) * step;
                generator.onPacketReceived(0xA, payloadType, timestamp, 1_000, arrival);
                arrival += 33_333_333L;
                clock.set(arrival);
            }
            assertFalse(estimates.isEmpty());
            var first = estimates.getFirst();
            assertTrue(estimates.stream().allMatch(estimate -> estimate >= first), "estimates: " + estimates);
            generator.close();
        }
    }
}
