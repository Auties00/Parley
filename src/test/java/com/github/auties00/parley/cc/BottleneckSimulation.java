package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.rtcp.CongestionControlFeedback;
import com.github.auties00.parley.rtp.rtcp.Remb;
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
import java.util.function.LongConsumer;

/// A discrete-event simulation of a sender driven by the controller through a bottleneck that can be replaced (a
/// route change onto another path), with the receiver's transport-wide, RFC 8888 or REMB feedback, optional audio,
/// an encoder cap (an application-limited sender) and constant-rate cross traffic sharing the bottleneck. Everything
/// runs on one [FakeClock], so a run is deterministic.
final class BottleneckSimulation {
    static final long MS = 1_000_000L;

    /// The feedback the receiver sends.
    enum Feedback {
        TRANSPORT_CC, CCFB, REMB
    }

    /// One network path: a drop-tail bottleneck with propagation delay and random loss.
    static final class Path {
        long capacityBps;
        long propagationNanos;
        double lossRate;
        long queueLimitBytes = Long.MAX_VALUE;
        long crossTrafficBps;
        long freeAtNanos;
        final Random random;
        long lastQueueDelayNanos;
        long deliveredBytes;
        long droppedPackets;
        double reorderRate;
        long reorderNanos;
        long lostPackets;
        long sentPackets;

        Path(long capacityBps, long propagationMillis, long seed) {
            this.capacityBps = capacityBps;
            this.propagationNanos = propagationMillis * MS;
            this.random = new Random(seed);
        }

        /// {@return the arrival time of a packet entering the bottleneck now, or -1 when it is lost}
        long enter(long nowNanos, int size) {
            sentPackets++;
            if (lossRate > 0 && random.nextDouble() < lossRate) {
                lostPackets++;
                return -1;
            }
            var start = Math.max(nowNanos, freeAtNanos);
            var queued = (start - nowNanos) * (double) capacityBps / 8e9;
            if (queued > queueLimitBytes) {
                droppedPackets++;
                return -1;
            }
            var finish = start + (long) (size * 8e9 / capacityBps);
            freeAtNanos = finish;
            lastQueueDelayNanos = start - nowNanos;
            deliveredBytes += size;
            var late = reorderRate > 0 && random.nextDouble() < reorderRate ? reorderNanos : 0;
            return finish + propagationNanos + late;
        }
    }

    private record Event(long atNanos, long order, Runnable action) {
    }

    final FakeClock clock;
    final GoogleCongestionController controller;
    final Pacer pacer;
    final Feedback feedback;
    final List<TargetBitrate> targets = new ArrayList<>();
    TransportFeedbackGenerator transportFeedback;
    CongestionControlFeedbackGenerator ccfb;
    RembGenerator remb;
    private final PriorityQueue<Event> events;
    private long order;
    Path path;
    private int transportSequence;
    private int videoSequence;
    private int audioSequence;
    private int paddingSequence;
    private long nextFrameNanos;
    private long nextFeedbackNanos;
    private long nextAudioNanos = Long.MAX_VALUE;
    private long nextCrossNanos = Long.MAX_VALUE;
    private long nextReportNanos = Long.MAX_VALUE;
    private long receivedVideoHighest = -1;
    private long receivedVideoCount;
    private long feedbackIntervalNanos = 100 * MS;
    long encoderCapBps = Long.MAX_VALUE;
    /// The share of the target the encoder leaves to audio, when audio runs.
    long audioShareBps = 40_000;
    double feedbackLossRate;
    private final Random feedbackRandom;
    private boolean videoSent;
    boolean videoEnabled = true;
    long sentVideoBytes;
    long sentPaddingBytes;
    long receivedBytes;
    long receivedPackets;
    int framesEncoded;
    /// Called with the time of every packet the pacer sends, any kind.
    LongConsumer sendObserver = _ -> {
    };

    BottleneckSimulation(CongestionConfig config, Feedback feedback, Path path, long seed) {
        this.clock = new FakeClock(1_000 * MS);
        this.feedback = feedback;
        this.path = path;
        this.feedbackRandom = new Random(seed);
        this.controller = new GoogleCongestionController(config.withClock(clock)
                .withTargetListener(targets::add), false);
        this.pacer = controller.pacer();
        this.events = new PriorityQueue<>((a, b) -> a.atNanos() != b.atNanos()
                ? Long.compare(a.atNanos(), b.atNanos()) : Long.compare(a.order(), b.order()));
        switch (feedback) {
            case TRANSPORT_CC -> transportFeedback = TransportFeedbackGenerator.create(9, clock,
                    packet -> reverse(() -> controller.onTransportFeedback((TransportFeedback) packet, clock.nanos())));
            case CCFB -> ccfb = CongestionControlFeedbackGenerator.create(9, clock, new InstantSource() {
                @Override
                public Instant instant() {
                    return Instant.ofEpochSecond(1_700_000_000L).plusNanos(clock.nanos());
                }
            }, packet -> reverse(() -> controller.onCongestionControlFeedback((CongestionControlFeedback) packet,
                    clock.nanos())), java.time.Duration.ofMillis(100));
            case REMB -> remb = RembGenerator.create(9, clock,
                    packet -> reverse(() -> controller.onRemb((Remb) packet, clock.nanos())));
        }
        pacer.setPaddingSource((bytes, probe) -> {
            if (!videoSent) {
                return 0;
            }
            var size = Math.clamp(bytes, 200, 1200);
            transmit(size, Priority.PADDING, 3, paddingSequence++ & 0xFFFF);
            sentPaddingBytes += size;
            return size;
        });
        this.nextFrameNanos = clock.nanos();
        this.nextFeedbackNanos = clock.nanos() + feedbackIntervalNanos;
    }

    /// Sends a receiver report about the video stream every second from now on.
    void startReceiverReports() {
        nextReportNanos = clock.nanos() + 1_000 * MS;
    }

    void startAudio() {
        nextAudioNanos = clock.nanos();
    }

    void setFeedbackIntervalMillis(long millis) {
        this.feedbackIntervalNanos = millis * MS;
    }

    /// Starts constant-rate cross traffic of 1200-byte packets on the current path.
    void startCrossTraffic(long bps) {
        path.crossTrafficBps = bps;
        nextCrossNanos = bps > 0 ? clock.nanos() : Long.MAX_VALUE;
    }

    /// Moves the media onto another path and tells the controller, as an ICE route change does.
    void changeRoute(Path next) {
        this.path = next;
        controller.onRouteChanged();
    }

    long target() {
        return controller.currentTarget().bitsPerSecond();
    }

    void run(long millis) {
        var end = clock.nanos() + millis * MS;
        var pacerNext = clock.nanos();
        while (clock.nanos() < end) {
            var next = Math.min(Math.min(nextFrameNanos, nextFeedbackNanos), Math.max(pacerNext, clock.nanos() + 1));
            next = Math.min(next, Math.min(nextAudioNanos, nextCrossNanos));
            if (!events.isEmpty()) {
                next = Math.min(next, events.peek().atNanos());
            }
            next = Math.min(Math.max(next, clock.nanos()), end);
            clock.set(next);
            while (!events.isEmpty() && events.peek().atNanos() <= clock.nanos()) {
                events.poll().action().run();
            }
            if (clock.nanos() >= nextReportNanos) {
                if (receivedVideoHighest >= 0) {
                    var lost = (int) Math.max(0, receivedVideoHighest + 1 - receivedVideoCount);
                    var report = new com.github.auties00.parley.rtp.rtcp.ReceptionReport(1, 0, Math.min(lost, 0x7FFFFF),
                            receivedVideoHighest, 0, 0, 0);
                    var rtt = 2 * path.propagationNanos;
                    schedule(clock.nanos() + path.propagationNanos,
                            () -> controller.onReceptionReports(List.of(report), rtt, clock.nanos()));
                }
                nextReportNanos += 1_000 * MS;
            }
            if (clock.nanos() >= nextCrossNanos) {
                path.enter(clock.nanos(), 1200);
                nextCrossNanos += Math.max(1, (long) (1200 * 8e9 / path.crossTrafficBps));
            }
            if (clock.nanos() >= nextAudioNanos) {
                var sequence = audioSequence++ & 0xFFFF;
                pacer.schedule(ByteBuffer.allocate(100), Priority.AUDIO, 2,
                        packet -> transmit(packet.remaining(), Priority.AUDIO, 2, sequence));
                nextAudioNanos += 20 * MS;
            }
            if (clock.nanos() >= nextFrameNanos) {
                if (videoEnabled) {
                    encodeFrame();
                }
                nextFrameNanos += 1_000_000_000L / 30;
            }
            if (clock.nanos() >= nextFeedbackNanos) {
                switch (feedback) {
                    case TRANSPORT_CC -> transportFeedback.sendFeedback();
                    case CCFB -> ccfb.sendFeedback();
                    case REMB -> remb.process();
                }
                nextFeedbackNanos += feedbackIntervalNanos;
            }
            pacerNext = pacer.process(clock.nanos());
        }
    }

    private void encodeFrame() {
        var rate = Math.min(target() - (nextAudioNanos == Long.MAX_VALUE ? 0 : audioShareBps), encoderCapBps);
        var bytes = (int) (rate / 8 / 30);
        framesEncoded++;
        while (bytes > 0) {
            var size = Math.min(bytes, 1200);
            bytes -= size;
            var sequence = videoSequence++ & 0xFFFF;
            pacer.schedule(ByteBuffer.allocate(size), Priority.VIDEO, 1,
                    packet -> transmit(packet.remaining(), Priority.VIDEO, 1, sequence));
        }
    }

    /// Whether the last packet of each probe cluster arrives after the packet sent right after it: at least
    /// [#lastProbePacketLateNanos] later than the path would deliver it, and 100 microseconds after that packet. A
    /// path that reorders and loses nothing.
    boolean swapLastProbePacket;
    /// The least delay of a swapped last probe packet.
    long lastProbePacketLateNanos;
    /// The arrival of the latest probe packet, held until the next packet shows whether it ended its cluster.
    private Runnable heldProbeArrival;
    private long heldProbeAt;
    private int heldProbeCluster = -1;

    private void transmit(int size, Priority priority, long ssrc, int rtpSequence) {
        var sequence = transportSequence++ & 0xFFFF;
        var now = clock.nanos();
        var cluster = Pacer.PROBE.isBound() ? Pacer.PROBE.get().id() : -1;
        var held = heldProbeArrival;
        var heldAt = heldProbeAt;
        var heldEndsCluster = held != null && cluster != heldProbeCluster;
        heldProbeArrival = null;
        if (held != null && !heldEndsCluster) {
            schedule(heldAt, held);
        }
        videoSent |= priority == Priority.VIDEO;
        if (priority == Priority.VIDEO) {
            sentVideoBytes += size;
        }
        sendObserver.accept(now);
        controller.onPacketSent(new SentPacket(sequence, size, now, priority, false, ssrc, rtpSequence));
        var arrival = path.enter(now, size);
        if (heldEndsCluster) {
            schedule(Math.max(heldAt + lastProbePacketLateNanos, arrival + 100_000), held);
        }
        if (arrival < 0) {
            return;
        }
        var absSendTime = (int) ((now / 1000 * (1 << 18) / 1_000_000) & 0xFFFFFF);
        var videoIndex = ssrc == 1 ? videoIndexOf(rtpSequence) : -1;
        Runnable delivery = () -> {
            if (videoIndex >= 0) {
                receivedVideoHighest = Math.max(receivedVideoHighest, videoIndex);
                receivedVideoCount++;
            }
            receivedBytes += size;
            receivedPackets++;
            switch (feedback) {
                case TRANSPORT_CC -> transportFeedback.onPacketReceived(ssrc, sequence, size, clock.nanos());
                case CCFB -> ccfb.onPacketReceived(ssrc, rtpSequence, clock.nanos());
                case REMB -> remb.onPacketReceived(ssrc, absSendTime, size, clock.nanos());
            }
        };
        if (cluster >= 0 && swapLastProbePacket) {
            heldProbeArrival = delivery;
            heldProbeAt = arrival;
            heldProbeCluster = cluster;
        } else {
            schedule(arrival, delivery);
        }
    }

    private long videoIndexBase;
    private int lastVideoSequence = -1;

    /// {@return the extended index of a video sequence number, assuming video is sent in order}
    private long videoIndexOf(int rtpSequence) {
        if (lastVideoSequence >= 0 && rtpSequence < lastVideoSequence) {
            videoIndexBase += 65536;
        }
        lastVideoSequence = rtpSequence;
        return videoIndexBase + rtpSequence;
    }

    /// Carries a feedback message back to the sender over the current path's propagation delay.
    private void reverse(Runnable delivery) {
        if (feedbackLossRate > 0 && feedbackRandom.nextDouble() < feedbackLossRate) {
            return;
        }
        schedule(clock.nanos() + path.propagationNanos, delivery);
    }

    void schedule(long atNanos, Runnable action) {
        events.add(new Event(atNanos, order++, action));
    }
}
