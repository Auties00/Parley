package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.cc.AimdRateController;
import com.github.auties00.parley.cc.AlrDetector;
import com.github.auties00.parley.cc.BandwidthUsage;
import com.github.auties00.parley.cc.ComposedController;
import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.cc.CongestionController;
import com.github.auties00.parley.cc.CongestionControllerFactory;
import com.github.auties00.parley.cc.InterArrival;
import com.github.auties00.parley.cc.LossBasedController;
import com.github.auties00.parley.cc.OveruseDetector;
import com.github.auties00.parley.cc.TargetBitrate;
import com.github.auties00.parley.cc.TransportFeedbackGenerator;
import com.github.auties00.parley.cc.TrendlineEstimator;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.payload.PacketizedPayload;
import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs a congestion controller of the application's own, [ComposedController], built from the exported estimator
/// blocks and a pacer from the public builder, inside an RTP session that the session created from a
/// [CongestionControllerFactory], end to end: the sender's packets cross a simulated bottleneck to a receiver whose
/// transport-wide feedback generator reports them back, and the controller's delay estimator reacts to the queue.
///
/// Every clock is a manual one and the sessions run no timer thread, so the outcomes do not depend on the host. The
/// stream is audio, which the pacer sends inline on the sending thread, so the pacer's own thread never runs a packet.
@Timeout(60)
@DisplayName("RTP session with a custom congestion controller")
class CongestionControllerSessionTest {
    private static final long SENDER_SSRC = 0x5E11;
    private static final long RECEIVER_SSRC = 0x2EC1;
    private static final long STREAM_SSRC = 0x11223344L;
    private static final HeaderExtensionMap EXTENSIONS =
            HeaderExtensionMap.of(Map.of(4, HeaderExtensionUris.TRANSPORT_WIDE_CC));
    private static final int PAYLOAD_BYTES = 1_000;
    private static final long START_BPS = 300_000;

    /// One call over a simulated path: the sender with its controller, the receiver with its feedback generator.
    private static final class Call implements AutoCloseable {
        final SimulatedPath path;
        final List<TargetBitrate> targets = new CopyOnWriteArrayList<>();
        final AtomicReference<CongestionConfig> given = new AtomicReference<>();
        final AtomicReference<ComposedController> controller = new AtomicReference<>();
        final RtpSession sender;
        final RtpSession receiver;
        final RtpSendStream stream;
        final TransportFeedbackGenerator feedback;
        final AtomicInteger received = new AtomicInteger();
        long timestamp;

        Call(long capacityBps) {
            this(capacityBps, ComposedController.Tuning.DEFAULT);
        }

        Call(long capacityBps, ComposedController.Tuning tuning) {
            path = new SimulatedPath(capacityBps);
            var config = CongestionConfig.defaults()
                    .withBitrates(50_000, START_BPS, 2_000_000)
                    .withTargetListener(targets::add);
            CongestionControllerFactory factory = forSession -> {
                given.set(forSession);
                var created = new ComposedController(forSession, tuning);
                controller.set(created);
                return created;
            };
            sender = RtpSession.builder(path.sender).clock(path.clock)
                    // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                    .wallClock(path.clock).manualTimers().random(new java.util.SplittableRandom(1))
                    .localSsrc(SENDER_SSRC).cname("sender")
                    .congestionController(factory, config)
                    .build();
            var holder = new RtpSession[1];
            feedback = TransportFeedbackGenerator.create(RECEIVER_SSRC, path.clock, packet -> {
                try {
                    holder[0].sendRtcp(packet);
                } catch (java.io.IOException exception) {
                    throw new java.io.UncheckedIOException(exception);
                }
            });
            receiver = RtpSession.builder(path.receiver).clock(path.clock).wallClock(path.clock).manualTimers()
                    // seed: fixed, so the session's random SSRCs and names repeat; no input to the code under test
                    .random(new java.util.SplittableRandom(2)).localSsrc(RECEIVER_SSRC).cname("receiver")
                    .extensions(EXTENSIONS).arrivalObserver(feedback::onPacketReceived).build();
            holder[0] = receiver;
            stream = sender.createSendStream(SendStreamConfig.bySsrc(STREAM_SSRC, 111, 48_000)
                    .extensions(EXTENSIONS).build());
            receiver.createReceiveStream(ReceiveStreamConfig.bySsrc(STREAM_SSRC, 111, 48_000)
                    .extensions(EXTENSIONS).build()).setPacketReceiver(_ -> received.incrementAndGet());
        }

        /// Sends one 20 ms audio packet, then lets 20 ms pass, delivering and generating feedback on the way.
        void tick() throws Exception {
            timestamp += 960;
            stream.send(List.of(new PacketizedPayload(ByteBuffer.wrap(new byte[PAYLOAD_BYTES]), true, Map.of())),
                    timestamp & 0xFFFFFFFFL, OutgoingPacketScheduler.Priority.AUDIO);
            for (var step = 0; step < 4; step++) {
                path.advance(5);
                feedback.process();
            }
        }

        /// Lets the path drain: 300 ms with nothing sent, delivering and generating feedback on the way.
        void drain() {
            for (var step = 0; step < 60; step++) {
                path.advance(5);
                feedback.process();
            }
        }

        @Override
        public void close() {
            sender.close();
            receiver.close();
            feedback.close();
        }
    }

    @Test
    @DisplayName("lowers the target of a controller built from the exported blocks while a bottleneck queue grows")
    void bottleneck() throws Exception {
        // About 420 kbit/s of audio, headers included, into a 250 kbit/s bottleneck: the queue grows without end
        try (var call = new Call(250_000)) {
            for (var tick = 0; tick < 300; tick++) {
                call.tick();
            }
            var controller = call.controller.get();
            assertEquals(300, controller.packetsSent.get(), "the session told the controller of every packet");
            assertEquals(300, controller.pacer().inlinePackets(), "audio left inline through the controller's pacer");
            assertTrue(controller.feedbacks.get() > 10, "feedback reached the controller: " + controller.feedbacks);
            assertTrue(controller.delaySamples.get() > 10, "the delay estimator compared groups");
            assertTrue(controller.usages.contains(BandwidthUsage.OVERUSING), "the detector saw the queue grow");
            var last = call.targets.getLast().bitsPerSecond();
            assertTrue(last < START_BPS, "the target fell below the start rate: " + last);
            assertEquals(controller.currentTarget(), call.targets.getLast());
            assertEquals(controller.currentTarget().bitsPerSecond() * 5 / 2, controller.pacer().pacingRate(), 2);
        }
    }

    @Test
    @DisplayName("decreases by the factor the controller's tuned rate controller is given")
    void tunedDecrease() throws Exception {
        var tuned = new ComposedController.Tuning(InterArrival.Parameters.DEFAULT,
                TrendlineEstimator.Parameters.DEFAULT, AimdRateController.Parameters.DEFAULT.withBeta(0.5),
                LossBasedController.Parameters.DEFAULT, AlrDetector.Parameters.DEFAULT);
        assertEquals(0.85, firstDecrease(ComposedController.Tuning.DEFAULT), 0.03);
        assertEquals(0.5, firstDecrease(tuned), 0.03);
    }

    /// {@return the ratio of the first target that fell to the one before it, on a growing bottleneck queue}
    private static double firstDecrease(ComposedController.Tuning tuning) throws Exception {
        try (var call = new Call(250_000, tuning)) {
            for (var tick = 0; tick < 300; tick++) {
                call.tick();
            }
            var targets = call.targets;
            for (var index = 1; index < targets.size(); index++) {
                var before = targets.get(index - 1).bitsPerSecond();
                var after = targets.get(index).bitsPerSecond();
                if (after < before) {
                    return (double) after / before;
                }
            }
            throw new AssertionError("the target never fell: " + targets);
        }
    }

    @Test
    @DisplayName("reads no over-use from the same queue when the tuned detector's threshold is out of its reach")
    void tunedDetector() throws Exception {
        var defaults = OveruseDetector.Parameters.DEFAULT;
        var detector = new OveruseDetector.Parameters(defaults.kUp(), defaults.kDown(), 50_000, 50_000, 100_000,
                defaults.maxAdaptOffsetMs(), defaults.overuseTime());
        var tuned = new ComposedController.Tuning(InterArrival.Parameters.DEFAULT,
                TrendlineEstimator.Parameters.DEFAULT.withDetector(detector), AimdRateController.Parameters.DEFAULT,
                LossBasedController.Parameters.DEFAULT, AlrDetector.Parameters.DEFAULT);
        try (var call = new Call(250_000, tuned)) {
            for (var tick = 0; tick < 300; tick++) {
                call.tick();
            }
            var controller = call.controller.get();
            assertTrue(controller.delaySamples.get() > 10, "the delay estimator compared groups");
            assertFalse(controller.usages.contains(BandwidthUsage.OVERUSING), "usages: " + controller.usages);
        }
    }

    @Test
    @DisplayName("raises the target of the same controller on a path with room to spare")
    void headroom() throws Exception {
        try (var call = new Call(10_000_000)) {
            for (var tick = 0; tick < 300; tick++) {
                call.tick();
            }
            call.drain();
            var controller = call.controller.get();
            assertTrue(controller.delaySamples.get() > 10);
            assertFalse(controller.usages.contains(BandwidthUsage.OVERUSING), "no queue built: " + controller.usages);
            assertTrue(controller.currentTarget().bitsPerSecond() > START_BPS,
                    "the target rose: " + controller.currentTarget());
            assertEquals(300, call.received.get(), "every packet arrived");
            assertEquals(0, controller.bytesInFlight(), "feedback settled every packet");
        }
    }

    @Test
    @DisplayName("gives the factory the configuration with the session's clock, and closes the controller it made")
    void factoryOwnership() throws Exception {
        var call = new Call(1_000_000);
        var controller = call.controller.get();
        assertSame(call.path.clock, call.given.get().clock(), "the session's clock replaced the system clock");
        assertSame(controller, call.sender.congestionController().orElseThrow());
        assertFalse(controller.closed);
        call.close();
        assertTrue(controller.closed, "the session closed the controller it created");
        assertTrue(controller.pacer().isClosed());
    }

    @Test
    @DisplayName("leaves open a controller it was given, and sends through its pacer")
    void givenController() throws Exception {
        var path = new SimulatedPath(1_000_000);
        var controller = new ComposedController(CongestionConfig.defaults().withClock(path.clock));
        try {
            var session = RtpSession.builder(path.sender).clock(path.clock).manualTimers().localSsrc(SENDER_SSRC)
                    .congestionController(controller).build();
            var stream = session.createSendStream(SendStreamConfig.bySsrc(STREAM_SSRC, 111, 48_000).build());
            stream.send(List.of(new PacketizedPayload(ByteBuffer.wrap(new byte[100]), true, Map.of())), 960,
                    OutgoingPacketScheduler.Priority.AUDIO);
            assertEquals(1, controller.packetsSent.get());
            assertEquals(1, path.sender.sentRtp);
            assertSame(controller, session.congestionController().orElseThrow());
            session.close();
            assertFalse(controller.closed, "a given controller stays the caller's");
        } finally {
            controller.close();
        }
    }

    @Test
    @DisplayName("refuses a controller beside a scheduler or a feedback observer, before calling the factory")
    void exclusive() {
        var path = new SimulatedPath(1_000_000);
        var calls = new AtomicInteger();
        CongestionControllerFactory factory = config -> {
            calls.incrementAndGet();
            return CongestionController.gcc(config);
        };
        assertThrows(IllegalStateException.class, () -> RtpSession.builder(path.sender).manualTimers()
                .scheduler(OutgoingPacketScheduler.immediate()).feedbackObserver(new TransportFeedbackObserver() {
                    @Override
                    public void onPacketSent(SentPacket packet) {
                    }

                    @Override
                    public void onTransportFeedback(com.github.auties00.parley.rtp.rtcp.TransportFeedback feedback,
                                                    long arrivalNanos) {
                    }

                    @Override
                    public void onRemb(com.github.auties00.parley.rtp.rtcp.Remb remb, long arrivalNanos) {
                    }

                    @Override
                    public void onReceptionReports(List<com.github.auties00.parley.rtp.rtcp.ReceptionReport> reports,
                                                   long rttNanos, long arrivalNanos) {
                    }
                }).congestionController(factory, CongestionConfig.defaults()).build());
        assertEquals(0, calls.get());
    }

    @Test
    @DisplayName("gives the factory the runtime's pacer threads and clock when the session has a runtime")
    void runtime() {
        var path = new SimulatedPath(1_000_000);
        var pacerThreads = new AtomicInteger();
        ThreadFactory counting = runnable -> {
            pacerThreads.incrementAndGet();
            return Thread.ofVirtual().unstarted(runnable);
        };
        MonotonicClock runtimeClock = path.clock;
        var runtime = ParleyRuntime.builder().clock(runtimeClock).threads(ParleyThreadRole.PACER, counting).build();
        var given = new AtomicReference<CongestionConfig>();
        var session = RtpSession.builder(path.sender).runtime(runtime).manualTimers()
                .congestionController(config -> {
                    given.set(config);
                    return new ComposedController(config);
                }, CongestionConfig.defaults()).build();
        try {
            assertSame(runtimeClock, given.get().clock());
            assertEquals(1, pacerThreads.get(), "the pacer's thread came from the runtime's PACER role");
        } finally {
            session.close();
        }
    }
}
