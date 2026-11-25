package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.TransportFeedback;
import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler.Priority;
import com.github.auties00.parley.rtp.session.SentPacket;

import java.nio.ByteBuffer;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.List;
import java.util.PriorityQueue;
import java.util.Random;

/// A discrete-event simulation of one video flow through a drop-tail bottleneck, like [CongestionSimulation], whose
/// feedback messages (transport-wide or RFC 8888) are lost at random; with optional key frames, cross traffic, jitter
/// and audio. Deterministic: every random choice comes from a fixed seed.
final class FeedbackLossSimulation {
    static final long MS = 1_000_000L;

    private record Event(long atNanos, long order, Runnable action) {
    }

    final FakeClock clock = new FakeClock(1_000 * MS);
    final GoogleCongestionController controller;
    final Pacer pacer;
    final TransportFeedbackGenerator twcc;
    final CongestionControlFeedbackGenerator ccfb;
    final boolean useCcfb;
    final List<long[]> targets = new ArrayList<>();
    private final PriorityQueue<Event> events = new PriorityQueue<>((a, b) -> a.atNanos() != b.atNanos()
            ? Long.compare(a.atNanos(), b.atNanos()) : Long.compare(a.order(), b.order()));
    private final Random random = new Random(42);
    private long order;
    long capacityBps;
    long propagationNanos = 25 * MS;
    double lossRate;
    double feedbackLoss;
    long jitterNanos;
    long queueLimitBytes = Long.MAX_VALUE;
    long encoderCapBps = Long.MAX_VALUE;
    long crossBps;
    long keyIntervalNanos;
    int keyFactor = 1;
    boolean audio;
    private long linkFreeAtNanos;
    private int transportSequence;
    private int videoSeq;
    private int audioSeq;
    private long nextFrameNanos;
    private long nextKeyNanos;
    private long nextFeedbackNanos;
    private long nextCrossNanos;
    private long nextAudioNanos;
    long feedbackIntervalNanos = 100 * MS;
    long deliveredBytes;
    long maxQueueDelayNanos;
    long lastQueueDelayNanos;
    boolean videoSent;
    long lastArrival;

    FeedbackLossSimulation(CongestionConfig config, long capacityBps, boolean useCcfb) {
        this.useCcfb = useCcfb;
        this.controller = new GoogleCongestionController(config.withClock(clock)
                .withTargetListener(t -> targets.add(new long[]{t.atNanos(), t.bitsPerSecond()})), false);
        this.pacer = controller.pacer();
        this.capacityBps = capacityBps;
        this.twcc = TransportFeedbackGenerator.create(2, clock, p -> {
            if (random.nextDouble() >= feedbackLoss) {
                var f = (TransportFeedback) p;
                schedule(clock.nanos() + propagationNanos, () -> controller.onTransportFeedback(f, clock.nanos()));
            }
        });
        InstantSource wall = () -> Instant.ofEpochSecond(1_700_000_000L).plusNanos(clock.nanos());
        this.ccfb = CongestionControlFeedbackGenerator.create(2, clock, wall, p -> {
            if (random.nextDouble() >= feedbackLoss) {
                var f = (CongestionControlFeedback) p;
                schedule(clock.nanos() + propagationNanos, () -> controller.onCongestionControlFeedback(f, clock.nanos()));
            }
        }, java.time.Duration.ofMillis(100));
        pacer.setPaddingSource((bytes, probe) -> {
            if (!videoSent) {
                return 0;
            }
            var size = Math.clamp(bytes, 200, 1200);
            transmit(size, Priority.PADDING, 3, videoSeq++ & 0xFFFF);
            return size;
        });
        nextFrameNanos = clock.nanos();
        nextKeyNanos = clock.nanos();
        nextFeedbackNanos = clock.nanos() + 100 * MS;
        nextCrossNanos = clock.nanos();
        nextAudioNanos = clock.nanos();
    }

    long target() {
        return controller.currentTarget().bitsPerSecond();
    }

    void run(long millis) {
        var end = clock.nanos() + millis * MS;
        var pacerNext = clock.nanos();
        while (clock.nanos() < end) {
            var next = Math.min(Math.min(nextFrameNanos, nextFeedbackNanos), Math.max(pacerNext, clock.nanos() + 1));
            if (audio) {
                next = Math.min(next, nextAudioNanos);
            }
            if (crossBps > 0) {
                next = Math.min(next, nextCrossNanos);
            }
            if (!events.isEmpty()) {
                next = Math.min(next, events.peek().atNanos());
            }
            next = Math.min(Math.max(next, clock.nanos()), end);
            clock.set(next);
            while (!events.isEmpty() && events.peek().atNanos() <= clock.nanos()) {
                events.poll().action().run();
            }
            if (crossBps > 0 && clock.nanos() >= nextCrossNanos) {
                var start = Math.max(clock.nanos(), linkFreeAtNanos);
                linkFreeAtNanos = start + (long) (1200 * 8e9 / capacityBps);
                nextCrossNanos += (long) (1200 * 8e9 / crossBps);
            } else if (crossBps == 0) {
                nextCrossNanos = clock.nanos();
            }
            if (audio && clock.nanos() >= nextAudioNanos) {
                var seq = audioSeq++ & 0xFFFF;
                pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 1, p -> transmit(p.remaining(), Priority.AUDIO, 1, seq));
                nextAudioNanos += 20 * MS;
            }
            if (clock.nanos() >= nextFrameNanos) {
                var key = keyIntervalNanos > 0 && clock.nanos() >= nextKeyNanos;
                if (key) {
                    nextKeyNanos += keyIntervalNanos;
                }
                encodeFrame(key ? keyFactor : 1);
                nextFrameNanos += 1_000_000_000L / 30;
            }
            if (clock.nanos() >= nextFeedbackNanos) {
                if (useCcfb) {
                    ccfb.sendFeedback();
                } else {
                    twcc.sendFeedback();
                }
                nextFeedbackNanos += feedbackIntervalNanos;
            }
            pacerNext = pacer.process(clock.nanos());
        }
    }

    private void encodeFrame(int factor) {
        var rate = Math.min(target(), encoderCapBps);
        var bytes = (int) (rate / 8 / 30) * factor;
        while (bytes > 0) {
            var size = Math.min(bytes, 1200);
            bytes -= size;
            var seq = videoSeq++ & 0xFFFF;
            pacer.schedule(ByteBuffer.allocate(size), Priority.VIDEO, 3, p -> transmit(p.remaining(), Priority.VIDEO, 3, seq));
        }
    }

    private void transmit(int size, Priority priority, long ssrc, int rtpSeq) {
        var sequence = useCcfb ? -1 : transportSequence++ & 0xFFFF;
        var now = clock.nanos();
        videoSent |= priority == Priority.VIDEO;
        controller.onPacketSent(new SentPacket(sequence, size, now, priority, false, ssrc, rtpSeq));
        if (random.nextDouble() < lossRate) {
            return;
        }
        var start = Math.max(now, linkFreeAtNanos);
        var queued = (start - now) * (double) capacityBps / 8e9;
        if (queued > queueLimitBytes) {
            return;
        }
        var finish = start + (long) (size * 8e9 / capacityBps);
        linkFreeAtNanos = finish;
        lastQueueDelayNanos = start - now;
        maxQueueDelayNanos = Math.max(maxQueueDelayNanos, lastQueueDelayNanos);
        var jitter = jitterNanos > 0 ? (long) (random.nextDouble() * jitterNanos) : 0;
        var arrival = Math.max(finish + propagationNanos + jitter, lastArrival);
        lastArrival = arrival;
        schedule(arrival, () -> {
            deliveredBytes += size;
            if (useCcfb) {
                ccfb.onPacketReceived(ssrc, rtpSeq, clock.nanos());
            } else {
                twcc.onPacketReceived(ssrc, sequence, size, clock.nanos());
            }
        });
    }

    private void schedule(long atNanos, Runnable action) {
        events.add(new Event(atNanos, order++, action));
    }
}
