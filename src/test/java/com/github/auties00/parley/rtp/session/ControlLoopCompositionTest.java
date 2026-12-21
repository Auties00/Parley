package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.cc.CongestionConfig;
import com.github.auties00.parley.cc.CongestionControllerFactory;
import com.github.auties00.parley.cc.CustomCongestionController;
import com.github.auties00.parley.cc.Pacer;
import com.github.auties00.parley.cc.TargetBitrate;
import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.jitter.CustomPlayoutDelayPolicy;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.Nack;
import com.github.auties00.parley.rtp.rtcp.ReceptionReport;
import com.github.auties00.parley.rtp.rtcp.Remb;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongUnaryOperator;
import java.util.function.UnaryOperator;

import static com.github.auties00.parley.rtp.session.RtpSessionTest.EXTENSIONS;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.VIDEO_SSRC;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.patterned;
import static com.github.auties00.parley.rtp.session.RtpSessionTest.valueOf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Runs every control loop an application can bring through one call between two RTP sessions over the in-memory
/// network: a congestion controller of its own, created by the session from a factory, whose pacer carries every
/// packet; a video stream protected by a forward error correction scheme of its own, repaired by NACKs under a NACK
/// policy whose reorder tolerance leaves the losses FEC repairs alone; an audio stream played out by a delay policy of
/// its own; and a live reconfiguration of the controller, both video streams and the playout buffer half way through.
///
/// Every clock is the network's manual one and the sessions run no timer thread. The video packets leave on the
/// pacer's own thread, so the test waits for the pacer to hand over every packet it holds before it delivers.
@Timeout(120)
@DisplayName("every control loop of an application composed in one call")
class ControlLoopCompositionTest {
    private static final long MS = 1_000_000L;
    private static final long REPAIR_SSRC = 3333;
    private static final int REPAIR_PAYLOAD_TYPE = 120;
    private static final long AUDIO_SSRC = 0x5150;
    private static final int AUDIO_PT = 100;
    private static final int AUDIO_CLOCK = 16_000;
    private static final int AUDIO_TICKS = CustomFormats.SpeechFormat.FRAME_TICKS;
    private static final long BASE_TIMESTAMP = 7_000;
    private static final int PACKETS_PER_FRAME = 4;
    private static final long MIN_BPS = 100_000;
    private static final long START_BPS = 400_000;
    private static final long MAX_BPS = 2_000_000;
    private static final long LOWERED_MAX_BPS = 150_000;
    private static final Set<FeedbackMechanism> VIDEO_FEEDBACK = Set.of(FeedbackMechanism.NACK,
            FeedbackMechanism.PLI);
    private static final NackPolicy NACKS = NackPolicy.DEFAULT.withRttMultiplier(1.5).withMaxRetries(3)
            .withMaxListSize(200).withReorderTolerance(Duration.ofMillis(5));

    /// A controller of the application's own: its target follows the loss the receiver reports, down by half the
    /// loss fraction on a lossy report and up by 5% on a clean one, within the configured bounds, and its pacer paces
    /// at ten times the target. It is configured through a [CongestionConfig], so it implements the reconfiguration
    /// the built-in estimator does for its bounds.
    static final class ReportDrivenController implements CustomCongestionController {
        private static final int PACING_MULTIPLIER = 10;

        private final Object lock = new Object();
        private final Pacer pacer;
        private volatile CongestionConfig config;
        private long targetBps;
        private long rttNanos;
        final AtomicLong packetsSent = new AtomicLong();
        final AtomicLong reports = new AtomicLong();
        final AtomicLong feedbacks = new AtomicLong();

        ReportDrivenController(CongestionConfig config) {
            this.config = config;
            this.targetBps = config.startBitrateBps();
            this.pacer = Pacer.builder(config.clock(), config.threadFactory())
                    .pacingRate(targetBps * PACING_MULTIPLIER).paceAudio(config.paceAudio()).build();
        }

        @Override
        public Pacer pacer() {
            return pacer;
        }

        @Override
        public TargetBitrate currentTarget() {
            synchronized (lock) {
                return target();
            }
        }

        private TargetBitrate target() {
            return new TargetBitrate(targetBps, targetBps, 0, Duration.ofNanos(Math.max(0, rttNanos)),
                    config.clock().nanos());
        }

        @Override
        public long bytesInFlight() {
            return 0;
        }

        @Override
        public void setMaxBitrate(long maxBitrateBps) {
            if (maxBitrateBps <= 0) {
                throw new IllegalArgumentException("maxBitrateBps must be positive: " + maxBitrateBps);
            }
            move(current -> Math.min(current, maxBitrateBps));
        }

        @Override
        public CongestionConfig config() {
            return config;
        }

        @Override
        public CongestionConfig reconfigure(UnaryOperator<CongestionConfig> update) {
            CongestionConfig next;
            TargetBitrate told;
            synchronized (lock) {
                var current = config;
                next = Objects.requireNonNull(update.apply(current), "update returned null");
                if (next.clock() != current.clock() || next.threadFactory() != current.threadFactory()
                        || next.targetListener() != current.targetListener()) {
                    throw new IllegalArgumentException("the clock, the threads and the listener are fixed");
                }
                config = next;
                told = apply(Math.clamp(targetBps, next.minBitrateBps(), next.maxBitrateBps()));
            }
            tell(told);
            return next;
        }

        @Override
        public void onRouteChanged() {
            move(_ -> config.startBitrateBps());
        }

        @Override
        public void onPacketSent(SentPacket packet) {
            packetsSent.incrementAndGet();
        }

        @Override
        public void onTransportFeedback(TransportFeedback feedback, long arrivalNanos) {
            feedbacks.incrementAndGet();
        }

        @Override
        public void onRemb(Remb remb, long arrivalNanos) {
            feedbacks.incrementAndGet();
        }

        @Override
        public void onCongestionControlFeedback(CongestionControlFeedback feedback, long arrivalNanos) {
            feedbacks.incrementAndGet();
        }

        @Override
        public void onReceptionReports(List<ReceptionReport> reports, long rttNanos, long arrivalNanos) {
            this.reports.incrementAndGet();
            var worst = 0;
            for (var report : reports) {
                worst = Math.max(worst, report.fractionLost());
            }
            var lost = worst / 256.0;
            synchronized (lock) {
                if (rttNanos >= 0) {
                    this.rttNanos = rttNanos;
                }
            }
            move(current -> lost > 0 ? (long) (current * (1 - lost / 2)) : current + current / 20);
        }

        /// Moves the target by `step`, clamped to the bounds, and tells the listener when it changed.
        private void move(LongUnaryOperator step) {
            TargetBitrate told;
            synchronized (lock) {
                var bounds = config;
                told = apply(Math.clamp(step.applyAsLong(targetBps), bounds.minBitrateBps(), bounds.maxBitrateBps()));
            }
            tell(told);
        }

        /// Installs a target and paces at its multiple; returns it when it changed, else `null`. Holds [#lock].
        private TargetBitrate apply(long bps) {
            if (bps == targetBps) {
                return null;
            }
            targetBps = bps;
            pacer.setRates(bps * PACING_MULTIPLIER, 0);
            return target();
        }

        private void tell(TargetBitrate target) {
            if (target != null) {
                config.targetListener().accept(target);
            }
        }

        @Override
        public void close() {
            pacer.close();
        }
    }

    /// A playout delay policy holding a fixed target, adapting at every frame toward it.
    static final class FixedTargetPolicy implements CustomPlayoutDelayPolicy {
        private final long target;
        int packets;

        FixedTargetPolicy(long target) {
            this.target = target;
        }

        @Override
        public void onPacket(long transitNanos, long arrivalNanos, boolean marker) {
            packets++;
        }

        @Override
        public long targetDelayNanos() {
            return target;
        }

        @Override
        public Decision decide(long bufferedNanos, long targetNanos, long frameNanos) {
            return bufferedNanos - targetNanos >= frameNanos ? Decision.ACCELERATE
                    : bufferedNanos < targetNanos ? Decision.DECELERATE : Decision.PLAY;
        }
    }

    /// The call: the left session sends audio and video through its controller's pacer, the right one receives them.
    private static final class Call implements AutoCloseable {
        final TestNetwork net = new TestNetwork();
        final List<TargetBitrate> targets = new CopyOnWriteArrayList<>();
        final AtomicReference<ReportDrivenController> controller = new AtomicReference<>();
        final XorParityScheme senderScheme = new XorParityScheme();
        final XorParityScheme receiverScheme = new XorParityScheme();
        final List<KeyFrameRequest> keyFrameRequests = new CopyOnWriteArrayList<>();
        final FixedTargetPolicy delayPolicy = new FixedTargetPolicy(40 * MS);
        final RtpSession left;
        final RtpSession right;
        final RtpSendStream video;
        final RtpReceiveStream videoReceiver;
        final RtpSendStream audio;
        final AudioPlayoutBuffer playout;
        final CustomFormats.SpeechFormat format = new CustomFormats.SpeechFormat(
                Codec.of(CustomFormats.SPEECH, AUDIO_CLOCK));
        final Packetizer packetizer = format.packetizer();
        /// The video values delivered, recovered or not.
        final Set<Integer> delivered = new HashSet<>();
        /// The video values whose first transmission the network drops.
        final Set<Integer> lose = new HashSet<>();
        /// The video values the network drops every time, retransmissions included.
        final Set<Integer> loseForever = new HashSet<>();
        /// When each audio frame was sent, by RTP timestamp.
        final Map<Long, Long> audioSentAt = new HashMap<>();
        /// The playout delay of each audio frame played, by its index.
        final Map<Integer, Long> audioDelays = new HashMap<>();
        int frame;

        Call() {
            var rtcp = RtcpConfig.webrtc().withIntervalPolicy(RtcpIntervalPolicy.fixed(Duration.ofMillis(100)));
            var config = CongestionConfig.defaults().withBitrates(MIN_BPS, START_BPS, MAX_BPS)
                    .withTargetListener(targets::add);
            CongestionControllerFactory factory = forSession -> {
                var created = new ReportDrivenController(forSession);
                controller.set(created);
                return created;
            };
            left = net.session(net.left, 10).extensions(EXTENSIONS).rtcp(rtcp).congestionController(factory, config)
                    .build();
            right = net.session(net.right, 20).extensions(EXTENSIONS).rtcp(rtcp).build();
            video = left.createSendStream(videoConfig(100));
            videoReceiver = right.createReceiveStream(videoReceiverConfig(NACKS, KeyFrameEscalationPolicy.DEFAULT));
            videoReceiver.setPacketReceiver(packet -> delivered.add(valueOf(packet)));
            var firstTransmission = new HashSet<Integer>();
            net.left.dropRtp = packet -> packet.ssrc() == VIDEO_SSRC && (loseForever.contains(valueOf(packet))
                    || lose.contains(valueOf(packet)) && firstTransmission.add(valueOf(packet)));
            audio = left.createSendStream(SendStreamConfig.builder("a", AUDIO_SSRC, AUDIO_PT, AUDIO_CLOCK).build());
            var audioReceiver = right.createReceiveStream(ReceiveStreamConfig.builder(AUDIO_PT, AUDIO_CLOCK)
                    .ssrc(AUDIO_SSRC).build());
            playout = AudioPlayoutBuffer.create(format, AudioPlayoutConfig.defaults().withClock(net.clock)
                    .withDelayRange(Duration.ZERO, Duration.ofSeconds(1)).withDelayPolicy(_ -> delayPolicy));
            audioReceiver.setPacketReceiver(packet -> playout.insert(packet, net.clock.nanos()));
        }

        SendStreamConfig videoConfig(int protectionPercent) {
            return RtpSessionTest.video().feedback(VIDEO_FEEDBACK)
                    .fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, protectionPercent, senderScheme))
                    .keyFrameRequestListener(keyFrameRequests::add).build();
        }

        ReceiveStreamConfig videoReceiverConfig(NackPolicy nacks, KeyFrameEscalationPolicy escalation) {
            return RtpSessionTest.videoReceiver().feedback(VIDEO_FEEDBACK)
                    .fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, 0, receiverScheme))
                    .nackPolicy(nacks).keyFrameEscalation(escalation).build();
        }

        ReportDrivenController controller() {
            return controller.get();
        }

        /// Sends one audio and one video frame, the video packets at `lost` dropped on their first transmission,
        /// then lets 20 ms pass one millisecond at a time, delivering and playing out on the way.
        void slot(int... lost) throws Exception {
            var index = frame++;
            var payloads = new ArrayList<ByteBuffer>();
            for (var packet = 0; packet < PACKETS_PER_FRAME; packet++) {
                payloads.add(patterned(index * PACKETS_PER_FRAME + packet, 40 + 9 * packet));
            }
            for (var packet : lost) {
                lose.add(index * PACKETS_PER_FRAME + packet);
            }
            var timestamp = BASE_TIMESTAMP + (long) AUDIO_TICKS * index;
            audioSentAt.put(timestamp, net.clock.nanos());
            audio.send(EncodedFrame.of(MediaKind.AUDIO, ByteBuffer.wrap(new byte[]{0x10, (byte) index, 1, 2}),
                    timestamp, true), packetizer, OutgoingPacketScheduler.Priority.AUDIO);
            RtpSessionTest.send(video, payloads, 1_800L * index, true, Map.of(),
                    OutgoingPacketScheduler.Priority.VIDEO);
            settle();
            for (var ms = 0; ms < 20; ms++) {
                net.clock.advanceMillis(1);
                left.tick();
                right.tick();
                settle();
                Optional<AudioPlayout> outcome;
                while ((outcome = playout.poll()).isPresent()) {
                    if (outcome.get() instanceof AudioPlayout.Frame(var played, _)) {
                        audioDelays.put((int) ((played.rtpTimestamp() - BASE_TIMESTAMP) / AUDIO_TICKS),
                                net.clock.nanos() - audioSentAt.get(played.rtpTimestamp()));
                    }
                }
            }
        }

        /// Delivers until nothing is in flight: no datagram queued, and every packet the pacer was given handed to
        /// the network.
        void settle() throws InterruptedException {
            var deadline = System.nanoTime() + 10_000_000_000L;
            while (true) {
                net.deliver();
                var pacer = controller().pacer();
                var handed = pacer.sentPackets() + pacer.failedPackets();
                if (pacer.queuedPackets() == 0 && handed == net.left.sentRtp.size() && net.idle()) {
                    return;
                }
                if (System.nanoTime() > deadline) {
                    throw new AssertionError("the pacer kept " + pacer.queuedPackets() + " packets");
                }
                Thread.sleep(1);
            }
        }

        /// {@return the video values the receiver NACKed, in the order the NACKs left}
        List<Integer> nackedValues() {
            var valuesBySequence = new HashMap<Integer, Integer>();
            synchronized (net.left.sentRtp) {
                for (var packet : net.left.sentRtp) {
                    if (packet.ssrc() == VIDEO_SSRC) {
                        valuesBySequence.putIfAbsent(packet.sequence(), valueOf(packet));
                    }
                }
            }
            var out = new ArrayList<Integer>();
            for (var nack : net.right.sentRtcpOf(Nack.class)) {
                for (var sequence : nack.sequences()) {
                    out.add(valuesBySequence.get(sequence));
                }
            }
            return out;
        }

        static Set<Integer> valuesOf(int fromFrame, int toFrame) {
            var out = new TreeSet<Integer>();
            for (var value = fromFrame * PACKETS_PER_FRAME; value < toFrame * PACKETS_PER_FRAME; value++) {
                out.add(value);
            }
            return out;
        }

        @Override
        public void close() {
            playout.close();
            left.close();
            right.close();
        }
    }

    @Test
    @DisplayName("repairs, paces and plays out through the application's loops, then takes a live reconfiguration")
    void composed() throws Exception {
        try (var call = new Call()) {
            var controller = call.controller();
            assertSame(controller, call.left.congestionController().orElseThrow(),
                    "the session runs the controller its factory created");

            // Before: every third frame loses one packet, which the scheme's parity rebuilds; frames 10 and 20 lose
            // two, beyond one parity packet, which NACKs bring back
            for (var frame = 0; frame < 30; frame++) {
                if (frame == 10 || frame == 20) {
                    call.slot(1, 2);
                } else if (frame % 3 == 0) {
                    call.slot(1);
                } else {
                    call.slot();
                }
            }
            assertEquals(Call.valuesOf(0, 30), new TreeSet<>(call.delivered), "every video packet arrived");
            assertEquals(Set.of(41, 42, 81, 82), new HashSet<>(call.nackedValues()),
                    "the reorder tolerance let the parity rebuild every single loss before a NACK was due");
            var statistics = call.videoReceiver.statistics();
            assertTrue(statistics.packetsRecovered() >= 10, "the scheme rebuilt " + statistics.packetsRecovered());
            assertEquals(30, statistics.fecPacketsReceived(), "one parity packet per frame");
            assertTrue(call.video.statistics().retransmittedPacketsSent() >= 2);
            assertEquals(call.net.left.sentRtp.size(), controller.packetsSent.get(),
                    "the session told the controller of every packet its pacer sent");
            assertEquals(call.net.left.sentRtp.size(), controller.pacer().sentPackets(),
                    "every packet, audio, video, parity and retransmission, left through the controller's pacer");
            assertTrue(controller.reports.get() > 0, "receiver reports reached the controller");
            assertTrue(!call.targets.isEmpty(), "the controller moved its target");
            assertEquals(30, call.delayPolicy.packets, "every audio packet reached the delay policy");
            for (var index = 3; index < 27; index++) {
                assertEquals(40 * MS, call.audioDelays.get(index), "playout delay of audio frame " + index);
            }
            assertEquals(1, call.senderScheme.encoders);
            assertEquals(1, call.receiverScheme.decoders);

            // A live reconfiguration, as a deployment whose server pushes new settings mid-call does: the controller
            // gets a lower ceiling, the sender half the protection, the receiver one NACK per loss and a key frame on
            // a give-up, and the playout buffer a lower delay bound
            var installed = call.left.congestionController().orElseThrow().reconfigure(config ->
                    config.withBitrates(MIN_BPS, LOWERED_MAX_BPS, LOWERED_MAX_BPS));
            assertEquals(LOWERED_MAX_BPS, installed.maxBitrateBps());
            assertTrue(controller.currentTarget().bitsPerSecond() <= LOWERED_MAX_BPS);
            assertTrue(call.targets.getLast().bitsPerSecond() <= LOWERED_MAX_BPS, "the listener heard the clamp");
            assertEquals(controller.currentTarget().bitsPerSecond() * 10, controller.pacer().pacingRate());
            call.video.reconfigure(_ -> call.videoConfig(50));
            assertEquals(2, call.senderScheme.encoders, "the new protection rate made a new encoder");
            call.videoReceiver.reconfigure(_ -> call.videoReceiverConfig(NACKS.withMaxRetries(1),
                    KeyFrameEscalationPolicy.DEFAULT.withOnGiveUp(true)));
            call.playout.reconfigure(config -> config.withDelayRange(Duration.ZERO, Duration.ofMillis(20)));
            assertThrows(IllegalArgumentException.class, () -> call.videoReceiver.reconfigure(_ ->
                    call.videoReceiverConfig(NACKS.withMaxListSize(100), KeyFrameEscalationPolicy.DEFAULT)),
                    "the NACK list size sizes the tracker");
            assertThrows(IllegalArgumentException.class, () -> call.video.reconfigure(_ -> RtpSessionTest.video()
                    .feedback(VIDEO_FEEDBACK).fec(new FecConfig.Custom(REPAIR_PAYLOAD_TYPE, REPAIR_SSRC, 50,
                            new XorParityScheme())).keyFrameRequestListener(call.keyFrameRequests::add).build()),
                    "the receiver decodes with the scheme it was given");
            var nackedBefore = call.nackedValues().size();

            // After: single losses still repaired by the new encoder; frame 40 loses two packets for good, which
            // one NACK asks for once before they are given up and a key frame is asked for instead
            call.loseForever.addAll(Set.of(161, 162));
            for (var frame = 30; frame < 60; frame++) {
                if (frame == 40) {
                    call.slot(1, 2);
                } else if (frame % 3 == 0) {
                    call.slot(1);
                } else {
                    call.slot();
                }
            }
            var expected = Call.valuesOf(0, 60);
            expected.removeAll(Set.of(161, 162));
            assertEquals(expected, new TreeSet<>(call.delivered), "the given-up packets never came");
            var nacked = call.nackedValues();
            assertEquals(List.of(161, 162), nacked.subList(nackedBefore, nacked.size()),
                    "one NACK round under the new retry limit");
            assertEquals(1, call.keyFrameRequests.size(), "the give-up asked for one key frame");
            assertEquals(KeyFrameMethod.PLI, call.keyFrameRequests.getFirst().method());
            assertEquals(1, call.videoReceiver.statistics().pliCount());
            assertTrue(controller.currentTarget().bitsPerSecond() <= LOWERED_MAX_BPS,
                    "the target stayed under the new ceiling");
            for (var index = 50; index < 57; index++) {
                assertEquals(20 * MS, call.audioDelays.get(index), "playout delay of audio frame " + index
                        + " under the lower bound");
            }
            assertEquals(1, call.receiverScheme.decoders, "the receiver kept its decoder");
        }
    }
}
