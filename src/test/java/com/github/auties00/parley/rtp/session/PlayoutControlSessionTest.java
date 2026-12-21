package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutConfig;
import com.github.auties00.parley.jitter.CustomPlayoutDelayPolicy;
import com.github.auties00.parley.jitter.FecLookahead;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.payload.Packetizer;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.rtcp.SenderReport;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.nio.ByteBuffer;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.function.IntFunction;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Drives the control-loop extension points through two sessions over the in-memory network: a custom playout delay
/// policy and a redundancy lookahead behind a receive stream, and the runtime reconfiguration of a send stream, a
/// receive stream, the RTCP timing and the playout buffer, one at a time and while traffic flows. The stream carries
/// the 16 kHz speech format of [CustomFormats], 20 ms (320 ticks) per packet.
@DisplayName("playout control and reconfiguration through an RTP session")
class PlayoutControlSessionTest {
    private static final long SSRC = 0x5150;
    private static final int PT = 100;
    private static final int RED_PT = 101;
    private static final int CLOCK = 16_000;
    private static final int TICKS = CustomFormats.SpeechFormat.FRAME_TICKS;
    private static final long BASE_TIMESTAMP = 7_000;
    private static final long MS = 1_000_000L;
    private static final Codec CODEC = Codec.of(CustomFormats.SPEECH, CLOCK);

    /// One speech stream from the left session to the right one.
    private static final class Call {
        final TestNetwork net = new TestNetwork();
        final RtpSession left;
        final RtpSession right;
        final RtpSendStream send;
        final RtpReceiveStream receive;
        final CustomFormats.SpeechFormat format = new CustomFormats.SpeechFormat(CODEC);
        final Packetizer packetizer = format.packetizer();
        /// When each frame was sent, by RTP timestamp.
        final Map<Long, Long> sentAt = new HashMap<>();

        Call(SendStreamConfig sendConfig, ReceiveStreamConfig receiveConfig, RtcpConfig rtcp,
             Consumer<RtpPacket> receiver) {
            left = net.session(net.left, 10).rtcp(rtcp).build();
            right = net.session(net.right, 20).rtcp(rtcp).build();
            send = left.createSendStream(sendConfig);
            receive = right.createReceiveStream(receiveConfig);
            receive.setPacketReceiver(receiver::accept);
        }

        static long timestamp(int index) {
            return BASE_TIMESTAMP + (long) TICKS * index;
        }

        /// Sends frame `index` with `first` as its first byte and delivers it.
        void send(int index, int first) throws Exception {
            var timestamp = timestamp(index);
            sentAt.put(timestamp, net.clock.nanos());
            var data = ByteBuffer.wrap(new byte[]{(byte) first, (byte) index, 1, 2});
            send.send(EncodedFrame.of(MediaKind.AUDIO, data, timestamp, true), packetizer,
                    OutgoingPacketScheduler.Priority.AUDIO);
            net.deliver();
        }

        /// Advances one millisecond, runs both sessions' timers and delivers.
        void step() {
            net.clock.advanceMillis(1);
            left.tick();
            right.tick();
            net.deliver();
        }
    }

    /// A delay policy whose target the test moves, which adapts at every frame toward it and records what it is
    /// told.
    private static final class StepPolicy implements CustomPlayoutDelayPolicy {
        volatile long target;
        int clockRate;
        int packets;
        long firstTransit = Long.MIN_VALUE;
        boolean constantTransit = true;
        int decisions;

        @Override
        public void onPacket(long transitNanos, long arrivalNanos, boolean marker) {
            packets++;
            if (firstTransit == Long.MIN_VALUE) {
                firstTransit = transitNanos;
            } else if (transitNanos != firstTransit) {
                constantTransit = false;
            }
        }

        @Override
        public long targetDelayNanos() {
            return target;
        }

        @Override
        public Decision decide(long bufferedNanos, long targetNanos, long frameNanos) {
            decisions++;
            return bufferedNanos - targetNanos >= frameNanos ? Decision.ACCELERATE
                    : bufferedNanos < targetNanos ? Decision.DECELERATE : Decision.PLAY;
        }
    }

    /// The playout delay of every frame played, by its index, measured from its send time.
    private static Map<Integer, Long> play(Call call, AudioPlayoutBuffer buffer, int from, int to,
                                           IntFunction<Integer> first) throws Exception {
        var delays = new HashMap<Integer, Long>();
        for (var index = from; index < to; index++) {
            call.send(index, first.apply(index));
            for (var ms = 0; ms < 20; ms++) {
                call.step();
                Optional<AudioPlayout> outcome;
                while ((outcome = buffer.poll()).isPresent()) {
                    if (outcome.get() instanceof AudioPlayout.Frame(var frame, _)) {
                        var played = (int) ((frame.rtpTimestamp() - BASE_TIMESTAMP) / TICKS);
                        delays.put(played, call.net.clock.nanos() - call.sentAt.get(frame.rtpTimestamp()));
                    }
                }
            }
        }
        return delays;
    }

    private static Call plainCall(Consumer<RtpPacket> receiver) {
        return new Call(SendStreamConfig.builder("a", SSRC, PT, CLOCK).build(),
                ReceiveStreamConfig.builder(PT, CLOCK).ssrc(SSRC).build(), RtcpConfig.webrtc(), receiver);
    }

    @Nested
    @DisplayName("a custom playout delay policy")
    class DelayPolicy {
        @Test
        @DisplayName("sets the delay of a stream received through a session, and moves it when its target moves")
        void followsTarget() throws Exception {
            var policy = new StepPolicy();
            policy.target = 60 * MS;
            var call = plainCall(_ -> {
            });
            var clock = call.net.clock;
            var config = AudioPlayoutConfig.defaults().withClock(clock)
                    .withDelayRange(Duration.ZERO, Duration.ofSeconds(1))
                    .withDelayPolicy(rate -> {
                        policy.clockRate = rate;
                        return policy;
                    });
            var buffer = AudioPlayoutBuffer.create(call.format, config);
            call.receive.setPacketReceiver(packet -> buffer.insert(packet, clock.nanos()));
            assertEquals(CLOCK, policy.clockRate, "the factory is told the stream's clock rate");

            var steady = play(call, buffer, 0, 50, index -> 0x10);
            for (var index = 0; index < 47; index++) {
                assertEquals(60 * MS, steady.get(index), "delay of frame " + index);
            }
            assertEquals(50, policy.packets, "every packet reaches the policy");
            assertTrue(policy.constantTransit, "a path without jitter has one transit time");

            policy.target = 20 * MS;
            var shrunk = play(call, buffer, 50, 150, index -> 0x10);
            assertTrue(buffer.statistics().removedSamplesForAcceleration() > 0, "the buffer skipped frames");
            for (var index = 120; index < 147; index++) {
                assertEquals(20 * MS, shrunk.get(index), "delay of frame " + index + " at the lower target");
            }

            policy.target = 100 * MS;
            var grown = play(call, buffer, 150, 250, index -> 0x10);
            assertEquals(4L * TICKS, buffer.statistics().insertedSamplesForDeceleration(),
                    "four frames concealed grow the delay by 80 ms");
            for (var index = 220; index < 245; index++) {
                assertEquals(100 * MS, grown.get(index), "delay of frame " + index + " at the higher target");
            }
            assertTrue(policy.decisions > 100, "the policy decided " + policy.decisions + " times");
        }

        @Test
        @DisplayName("cannot take the buffer outside the delay bounds and the preferred delay the application sets")
        void bounded() throws Exception {
            var policy = new StepPolicy();
            var call = plainCall(_ -> {
            });
            var buffer = AudioPlayoutBuffer.create(call.format, AudioPlayoutConfig.defaults()
                    .withClock(call.net.clock).withDelayRange(Duration.ofMillis(10), Duration.ofMillis(300))
                    .withDelayPolicy(_ -> policy));
            call.receive.setPacketReceiver(packet -> buffer.insert(packet, call.net.clock.nanos()));
            play(call, buffer, 0, 5, _ -> 0x10);
            policy.target = 5_000 * MS;
            assertEquals(Duration.ofMillis(300), buffer.targetDelay());
            policy.target = -7;
            assertEquals(Duration.ofMillis(10), buffer.targetDelay());
            buffer.setJitterBufferTarget(Duration.ofMillis(150));
            assertEquals(Duration.ofMillis(150), buffer.targetDelay());
            assertEquals(Optional.of(Duration.ofMillis(150)), buffer.config().jitterBufferTarget());
        }

        @Test
        @DisplayName("is created once per buffer")
        void perBuffer() {
            var created = new ArrayList<StepPolicy>();
            var config = AudioPlayoutConfig.defaults().withDelayPolicy(_ -> {
                var policy = new StepPolicy();
                created.add(policy);
                return policy;
            });
            var format = new CustomFormats.SpeechFormat(CODEC);
            try (var first = AudioPlayoutBuffer.create(format, config);
                 var second = AudioPlayoutBuffer.create(format, config)) {
                assertEquals(2, created.size());
                assertTrue(created.get(0) != created.get(1));
                assertSame(first.config().delayPolicy(), second.config().delayPolicy());
            }
        }
    }

    @Nested
    @DisplayName("a redundancy lookahead")
    class Lookahead {
        /// A lookahead for a payload format whose first byte has its top bit set when the frame carries the 20 ms
        /// before it.
        private static final FecLookahead TOP_BIT = (frame, offset, length) ->
                length > 0 && (frame.get(offset) & 0x80) != 0 ? TICKS : 0;

        @Test
        @DisplayName("hands each lost frame out with the next frame when that frame carries it, and only then")
        void recovers() throws Exception {
            var lost = Set.of(10, 20, 21, 30);
            var buffers = new AudioPlayoutBuffer[2];
            var call = plainCall(_ -> {
            });
            var clock = call.net.clock;
            var config = AudioPlayoutConfig.defaults().withClock(clock)
                    .withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1));
            buffers[0] = AudioPlayoutBuffer.create(call.format, config.withFecLookahead(TOP_BIT));
            buffers[1] = AudioPlayoutBuffer.create(call.format, config);
            call.receive.setPacketReceiver(packet -> {
                buffers[0].insert(packet, clock.nanos());
                buffers[1].insert(packet, clock.nanos());
            });
            call.net.left.dropRtp = packet -> lost.contains(
                    (int) ((packet.timestamp() - BASE_TIMESTAMP) / TICKS));
            var withLookahead = new HashMap<Integer, Integer>();
            var without = new HashMap<Integer, Integer>();
            var played = new ArrayList<Integer>();
            for (var index = 0; index < 45; index++) {
                // Frame 31 carries no redundancy, so the loss of frame 30 is concealed
                call.send(index, index == 31 ? 0x10 : 0x90);
                for (var ms = 0; ms < 20; ms++) {
                    call.step();
                    collect(buffers[0], withLookahead, played);
                    collect(buffers[1], without, new ArrayList<>());
                }
            }
            assertEquals(Map.of(10, 11, 20, -1, 21, 22, 30, -1), withLookahead);
            assertEquals(Map.of(10, -1, 20, -1, 21, -1, 30, -1), without);
            assertTrue(played.contains(11) && played.contains(22), "the frames lent as redundancy still play");
        }

        /// Records each missing outcome's frame index with the index of its lookahead frame, `-1` without one, and
        /// each frame played.
        private static void collect(AudioPlayoutBuffer buffer, Map<Integer, Integer> missing, List<Integer> played) {
            Optional<AudioPlayout> outcome;
            while ((outcome = buffer.poll()).isPresent()) {
                switch (outcome.get()) {
                    case AudioPlayout.Missing(var timestamp, var duration, var lookahead) -> {
                        assertEquals(Duration.ofMillis(20), duration);
                        var index = (int) ((timestamp - BASE_TIMESTAMP) / TICKS);
                        var next = lookahead.map(frame -> {
                            var data = frame.data();
                            var nextIndex = (int) ((frame.rtpTimestamp() - BASE_TIMESTAMP) / TICKS);
                            assertEquals((byte) nextIndex, data.get(data.position() + 1), "the frame's own bytes");
                            return nextIndex;
                        }).orElse(-1);
                        missing.put(index, next);
                    }
                    case AudioPlayout.Frame(var frame, _) ->
                            played.add((int) ((frame.rtpTimestamp() - BASE_TIMESTAMP) / TICKS));
                    case AudioPlayout.Silence _ -> {
                    }
                }
            }
        }
    }

    @Nested
    @DisplayName("reconfiguration")
    class Reconfiguration {
        /// {@return the redundant blocks of each RED packet the left endpoint sent}
        private static List<Integer> redundantBlocks(TestNetwork net) {
            var counts = new ArrayList<Integer>();
            for (var packet : net.left.sentRtp) {
                if (packet.payloadType() != RED_PT) {
                    continue;
                }
                var payload = packet.payload();
                var position = payload.position();
                var count = 0;
                while ((payload.get(position) & 0x80) != 0) {
                    count++;
                    position += 4;
                }
                counts.add(count);
            }
            return counts;
        }

        @Test
        @DisplayName("changes the redundancy of a RED send stream between two frames, restarting it")
        void sendStreamRed() throws Exception {
            var received = new AtomicInteger();
            var call = new Call(SendStreamConfig.builder("a", SSRC, PT, CLOCK).red(new RedConfig(RED_PT, 1)).build(),
                    ReceiveStreamConfig.builder(PT, CLOCK).ssrc(SSRC).redPayloadType(RED_PT).build(),
                    RtcpConfig.webrtc(), _ -> received.incrementAndGet());
            for (var index = 0; index < 10; index++) {
                call.send(index, 0x10);
            }
            var before = redundantBlocks(call.net);
            assertEquals(List.of(0, 1, 1, 1, 1, 1, 1, 1, 1, 1), before);
            var installed = call.send.reconfigure(config -> SendStreamConfig.builder("a", SSRC, PT, CLOCK)
                    .red(new RedConfig(RED_PT, 2))
                    .retransmission(RetransmissionPolicy.DEFAULT.withHistoryLength(Duration.ofSeconds(3))).build());
            assertEquals(2, installed.red().orElseThrow().distance());
            assertSame(installed, call.send.config());
            for (var index = 10; index < 15; index++) {
                call.send(index, 0x10);
            }
            assertEquals(List.of(0, 1, 2, 2, 2), redundantBlocks(call.net).subList(10, 15));
            assertEquals(15, received.get(), "every frame decoded from its RED packet");
        }

        @Test
        @DisplayName("rejects a change to a fixed send stream setting and keeps the settings in force")
        void sendStreamFixed() throws Exception {
            var call = new Call(SendStreamConfig.builder("a", SSRC, PT, CLOCK).red(new RedConfig(RED_PT, 1)).build(),
                    ReceiveStreamConfig.builder(PT, CLOCK).ssrc(SSRC).build(), RtcpConfig.webrtc(), _ -> {
            });
            var before = call.send.config();
            assertThrows(IllegalArgumentException.class, () -> call.send.reconfigure(config ->
                    SendStreamConfig.builder("a", SSRC + 1, PT, CLOCK).red(new RedConfig(RED_PT, 2)).build()));
            assertThrows(IllegalArgumentException.class, () -> call.send.reconfigure(config ->
                    SendStreamConfig.builder("a", SSRC, PT, CLOCK).build()));
            assertThrows(IllegalArgumentException.class, () -> call.send.reconfigure(config ->
                    SendStreamConfig.builder("a", SSRC, PT, CLOCK).red(new RedConfig(RED_PT + 1, 1)).build()));
            assertSame(before, call.send.config());
            call.left.removeSendStream(call.send);
            assertThrows(IllegalStateException.class, () -> call.send.reconfigure(config -> config));
        }

        @Test
        @DisplayName("releases the packets a shorter reorder delay no longer holds at the next timer run")
        void receiveStreamReorder() throws Exception {
            var delivered = new ArrayList<Long>();
            var call = new Call(SendStreamConfig.builder("a", SSRC, PT, CLOCK).build(),
                    ReceiveStreamConfig.builder(PT, CLOCK).ssrc(SSRC).reorderDelay(Duration.ofMillis(500)).build(),
                    RtcpConfig.webrtc(), packet -> delivered.add(packet.timestamp()));
            call.net.left.dropRtp = packet -> packet.timestamp() == Call.timestamp(5);
            for (var index = 0; index < 7; index++) {
                call.send(index, 0x10);
            }
            for (var ms = 0; ms < 100; ms++) {
                call.step();
            }
            assertEquals(5, delivered.size(), "the frames after the gap are held");
            var installed = call.receive.reconfigure(config -> ReceiveStreamConfig.builder(PT, CLOCK).ssrc(SSRC)
                    .reorderDelay(Duration.ZERO).nackPolicy(NackPolicy.DEFAULT.withMaxRetries(3)).build());
            assertEquals(3, installed.nackPolicy().maxRetries());
            call.right.tick();
            assertEquals(6, delivered.size(), "the held frame is released");
            assertThrows(IllegalArgumentException.class, () -> call.receive.reconfigure(config ->
                    ReceiveStreamConfig.builder(PT + 1, CLOCK).ssrc(SSRC).build()));
            assertSame(installed, call.receive.config());
        }

        @Test
        @DisplayName("retimes the regular RTCP reports of a running session")
        void rtcpInterval() throws Exception {
            var rtcp = RtcpConfig.webrtc().withIntervalPolicy(RtcpIntervalPolicy.fixed(Duration.ofMillis(100)));
            var call = new Call(SendStreamConfig.builder("a", SSRC, PT, CLOCK).build(),
                    ReceiveStreamConfig.builder(PT, CLOCK).ssrc(SSRC).build(), rtcp, _ -> {
            });
            var fast = reportsOver(call, 0, 50);
            assertTrue(fast >= 9 && fast <= 11, fast + " reports in one second at 100 ms");
            var installed = call.left.reconfigureRtcp(config ->
                    config.withIntervalPolicy(RtcpIntervalPolicy.fixed(Duration.ofMillis(400))));
            assertSame(installed, call.left.rtcpConfig());
            var slow = reportsOver(call, 50, 150);
            assertTrue(slow >= 4 && slow <= 6, slow + " reports in two seconds at 400 ms");
            assertThrows(IllegalArgumentException.class, () -> call.left.reconfigureRtcp(config ->
                    RtcpConfig.rfc3550(config.sessionBandwidthBps())));
            assertSame(installed, call.left.rtcpConfig());
        }

        /// {@return the sender reports the left session sent while sending frames `from` to `to`}
        private static int reportsOver(Call call, int from, int to) throws Exception {
            var before = call.net.left.sentRtcpOf(SenderReport.class).size();
            for (var index = from; index < to; index++) {
                call.send(index, 0x10);
                for (var ms = 0; ms < 20; ms++) {
                    call.step();
                }
            }
            return call.net.left.sentRtcpOf(SenderReport.class).size() - before;
        }

        @Test
        @DisplayName("changes the delay bounds, the packet limit and the lookahead of a running playout buffer")
        void playoutBuffer() throws Exception {
            var call = plainCall(_ -> {
            });
            var buffer = AudioPlayoutBuffer.create(call.format, AudioPlayoutConfig.defaults()
                    .withClock(call.net.clock).withDelayRange(Duration.ofMillis(40), Duration.ofSeconds(1)));
            call.receive.setPacketReceiver(packet -> buffer.insert(packet, call.net.clock.nanos()));
            var steady = play(call, buffer, 0, 30, _ -> 0x10);
            assertEquals(40 * MS, steady.get(20));
            buffer.reconfigure(config -> config.withDelayRange(Duration.ofMillis(120), Duration.ofSeconds(1)));
            var grown = play(call, buffer, 30, 100, _ -> 0x10);
            assertEquals(120 * MS, grown.get(90), "the buffer grew its delay to the new minimum");
            for (var index = 100; index < 106; index++) {
                call.send(index, 0x10);
            }
            var discarded = buffer.statistics().packetsDiscarded();
            buffer.reconfigure(config -> config.withMaxPackets(2));
            var trimmed = buffer.statistics().packetsDiscarded();
            assertTrue(trimmed - discarded >= 6, "the oldest frames beyond the new limit are dropped at once");
            for (var index = 106; index < 109; index++) {
                call.send(index, 0x10);
            }
            assertEquals(trimmed + 3, buffer.statistics().packetsDiscarded(), "each frame beyond two drops one");
            assertThrows(IllegalArgumentException.class, () -> buffer.reconfigure(config ->
                    config.withClock(() -> 0)));
            assertThrows(IllegalArgumentException.class, () -> buffer.reconfigure(config ->
                    config.withDelayPolicy(_ -> new StepPolicy())));
            assertEquals(2, buffer.config().maxPackets());
        }

        @Test
        @Timeout(60)
        @DisplayName("applies every change atomically while traffic flows on another thread")
        void concurrent() throws Exception {
            var lastSequence = new AtomicInteger(-1);
            var outOfOrder = new AtomicInteger();
            var delivered = new AtomicInteger();
            // The settings each pair of the observer's checks holds from the start: step 1 of the reconfigurer
            var rtcp = new RtcpConfig(true, true, true, Duration.ofSeconds(1), Duration.ZERO, 1_000_000,
                    RtcpIntervalPolicy.fixed(Duration.ofMillis(100)), RtcpCompoundPolicy.perSession());
            var call = new Call(SendStreamConfig.builder("a", SSRC, PT, CLOCK).red(new RedConfig(RED_PT, 1)).build(),
                    ReceiveStreamConfig.builder(PT, CLOCK).ssrc(SSRC).redPayloadType(RED_PT)
                            .reorderDelay(Duration.ofMillis(10)).nackPolicy(NackPolicy.DEFAULT.withMaxRetries(4))
                            .build(), rtcp, _ -> {
            });
            var clock = call.net.clock;
            var buffer = AudioPlayoutBuffer.create(call.format, AudioPlayoutConfig.defaults().withClock(clock)
                    .withDelayRange(Duration.ofMillis(20), Duration.ofMillis(500)).withMaxPackets(100));
            call.receive.setPacketReceiver(packet -> {
                var previous = lastSequence.getAndSet(packet.sequence());
                if (previous >= 0 && packet.sequence() != ((previous + 1) & 0xFFFF)) {
                    outOfOrder.incrementAndGet();
                }
                delivered.incrementAndGet();
                buffer.insert(packet, clock.nanos());
            });
            var failures = new ConcurrentLinkedQueue<Throwable>();
            var done = new AtomicBoolean();
            var frames = 400;
            var played = new AtomicInteger();
            var changes = new AtomicInteger();
            var traffic = Thread.ofPlatform().start(() -> {
                try {
                    for (var index = 0; index < frames; index++) {
                        if (index % 10 == 0) {
                            // Traffic runs on a manual clock, far faster than real time: every ten frames wait for
                            // one more round of changes, so the changes interleave with the whole stream
                            var seen = changes.get();
                            while (changes.get() == seen && failures.isEmpty()) {
                                Thread.onSpinWait();
                            }
                        }
                        call.send(index, 0x90);
                        for (var ms = 0; ms < 20; ms++) {
                            call.step();
                            Optional<AudioPlayout> outcome;
                            while ((outcome = buffer.poll()).isPresent()) {
                                if (outcome.get() instanceof AudioPlayout.Frame) {
                                    played.incrementAndGet();
                                }
                            }
                        }
                    }
                } catch (Throwable throwable) {
                    failures.add(throwable);
                } finally {
                    done.set(true);
                }
            });
            var reconfigurer = Thread.ofPlatform().start(() -> {
                try {
                    for (var round = 0; !done.get(); round++) {
                        var step = 1 + round % 2;
                        call.send.reconfigure(config -> SendStreamConfig.builder("a", SSRC, PT, CLOCK)
                                .red(new RedConfig(RED_PT, step)).retransmission(RetransmissionPolicy.DEFAULT
                                        .withHistoryLength(Duration.ofSeconds(step))).build());
                        call.receive.reconfigure(config -> ReceiveStreamConfig.builder(PT, CLOCK).ssrc(SSRC)
                                .redPayloadType(RED_PT).reorderDelay(Duration.ofMillis(10L * step))
                                .nackPolicy(NackPolicy.DEFAULT.withMaxRetries(3 + step)).build());
                        call.left.reconfigureRtcp(config -> new RtcpConfig(config.avpf(), config.reducedSize(),
                                config.extendedReports(), config.minimumInterval(), config.trrInterval(),
                                1_000_000L * step, RtcpIntervalPolicy.fixed(Duration.ofMillis(100L * step)),
                                config.compoundPolicy()));
                        buffer.reconfigure(config -> config
                                .withDelayRange(Duration.ofMillis(20L * step), Duration.ofMillis(500L * step))
                                .withMaxPackets(100 * step)
                                .withFecLookahead(step == 1 ? FecLookahead.NONE : Lookahead.TOP_BIT));
                        changes.incrementAndGet();
                        Thread.onSpinWait();
                    }
                } catch (Throwable throwable) {
                    failures.add(throwable);
                }
            });
            var observed = new AtomicInteger();
            var observer = Thread.ofPlatform().start(() -> {
                try {
                    while (!done.get()) {
                        var send = call.send.config();
                        assertEquals(Duration.ofSeconds(send.red().orElseThrow().distance()),
                                send.retransmission().historyLength());
                        var receive = call.receive.config();
                        assertEquals(receive.reorderDelay().toMillis() / 10 + 3, receive.nackPolicy().maxRetries());
                        var reports = call.left.rtcpConfig();
                        assertEquals(RtcpIntervalPolicy.fixed(Duration.ofMillis(reports.sessionBandwidthBps()
                                / 10_000)), reports.intervalPolicy());
                        var playout = buffer.config();
                        assertEquals(playout.minimumDelay().multipliedBy(25), playout.maximumDelay());
                        assertEquals(playout.maximumDelay().toMillis() / 5, playout.maxPackets());
                        observed.incrementAndGet();
                    }
                } catch (Throwable throwable) {
                    failures.add(throwable);
                }
            });
            traffic.join();
            reconfigurer.join();
            observer.join();
            if (!failures.isEmpty()) {
                var first = failures.peek();
                failures.stream().skip(1).forEach(first::addSuppressed);
                throw new AssertionError("a thread failed", first);
            }
            assertTrue(changes.get() >= frames / 10, "only " + changes.get() + " reconfigurations ran");
            assertTrue(observed.get() > 10, "only " + observed.get() + " observations ran");
            assertEquals(0, outOfOrder.get(), "the receive stream delivered out of sequence");
            assertEquals(frames, delivered.get(), "every frame reached the receiver");
            assertTrue(played.get() > frames * 3 / 4, "played " + played.get() + " of " + frames);
        }
    }
}
