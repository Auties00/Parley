package com.github.auties00.parley.peer;

import com.github.auties00.parley.jitter.VideoAssemblerStatistics;
import com.github.auties00.parley.jitter.VideoFrameAssembler;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.session.FrameTransform;
import com.github.auties00.parley.rtp.session.NtpRtpMapping;
import com.github.auties00.parley.rtp.RtpPacket;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.Function;

/// The video jitter buffers of one receive stream: one [VideoFrameAssembler] per negotiated video codec the peer
/// actually sends, so a sender that switches to another negotiated payload type (RFC 3264 lets it use any of them,
/// and the W3C `RTCRtpEncodingParameters.codec` makes browsers do so) keeps being assembled with the right payload
/// format.
///
/// The assembler of the first negotiated codec exists from the start; the others are created, with their delivery
/// loop, on the first packet of their payload type. A packet whose payload type names no negotiated video codec goes
/// to the first one, as the stream already resolved retransmission and FEC payload types to the media ones.
///
/// The frames reach the sink one at a time, in a single timeline: the assembler of the codec the sender sends now
/// delivers, and the one it switched away from delivers what it still holds only until the new one delivers its first
/// frame. A sink is therefore never called concurrently, and never gets a frame of the old codec after one of the new.
/// The sink runs while no lock of the stream is held, so it may read the stream's statistics or set its jitter buffer
/// target.
/// An assembler that neither delivers nor drains any more is closed with the packets it holds, so a sender that
/// switches through every negotiated payload type holds at most two assemblers' packets; a later packet of its
/// payload type creates a new one.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3264.html RFC 3264: An Offer/Answer Model with the Session Description Protocol (SDP)
final class VideoAssemblers {
    private static final Logger LOGGER = System.getLogger(VideoAssemblers.class.getName());

    /// How long a payload type whose delivery thread was refused discards its packets before a new assembler is
    /// tried, so a refusing thread factory costs no assembler per packet.
    static final Duration REFUSAL_BACKOFF = Duration.ofSeconds(1);

    /// The negotiated video codecs by payload type; replaced whole under [#assemblers].
    private volatile Map<Integer, Codec> codecs;
    /// Creates the assembler of a codec, without starting it.
    private final Function<Codec, VideoFrameAssembler> factory;
    /// Starts a delivery loop on a thread of the connection's factory, or throws when no thread can run it.
    private final Consumer<Runnable> starter;
    /// Adds an assembler whose delivery loop started to the stream's synchronization group.
    private final Consumer<VideoFrameAssembler> started;
    /// Takes the frames the assemblers deliver, one at a time.
    private final Consumer<EncodedFrame> sink;
    /// Whether the delivery loops keep running.
    private final BooleanSupplier running;
    /// The payload type of the first negotiated codec; written under [#assemblers].
    private volatile int primaryPayloadType;
    /// The assemblers by payload type; guarded by itself.
    private final Map<Integer, VideoFrameAssembler> assemblers = new HashMap<>();
    /// When each payload type's delivery thread was last refused, in arrival nanoseconds; guarded by [#assemblers].
    private final Map<Integer, Long> refusals = new HashMap<>();
    /// Guards [#draining] and [#delivering]; held only to decide which frame is delivered, never while the sink runs,
    /// so a sink that reads the statistics, which take [#assemblers], never waits for a thread that holds
    /// [#assemblers] and waits for it.
    private final Object deliveryLock = new Object();
    /// Whether a delivery loop is handing a frame to the sink, which serializes the sink calls in the order their
    /// frames were chosen; guarded by [#deliveryLock].
    private boolean delivering;
    /// The assembler that took the latest packet.
    private volatile VideoFrameAssembler current;
    /// The assembler the sender switched away from, which delivers its remaining frames until [#current] delivers
    /// one, or `null`; guarded by [#deliveryLock].
    private VideoFrameAssembler draining;
    /// The sender clock last set, applied to assemblers created later, or `null`.
    private volatile NtpRtpMapping senderClock;
    /// The jitter buffer target last set, applied to assemblers created later.
    private volatile Optional<Duration> target = Optional.empty();

    /// The in-place frame transform, applied to assemblers created later.
    private volatile FrameTransform frameTransform = FrameTransform.NONE;
    /// The round-trip time last measured, applied to assemblers created later, or `null` before the first.
    private volatile Duration roundTripTime;
    /// The counters of the assemblers that left the stream, summed, or `null` before the first; guarded by
    /// [#assemblers].
    private VideoAssemblerStatistics closedTotals;
    /// The packets dropped because their payload type's delivery thread was refused.
    private volatile long packetsDiscarded;
    /// Whether [#close()] ran; guarded by [#assemblers].
    private boolean closed;

    /// Creates the assemblers of a stream and starts the one of its first codec.
    ///
    /// @param codecs             the negotiated video codecs by payload type
    /// @param primaryPayloadType the payload type of the first negotiated codec, a key of `codecs`
    /// @param factory            creates the assembler of a codec, without starting it
    /// @param starter            starts a delivery loop on a thread, or throws when no thread can run it
    /// @param started            adds an assembler whose delivery loop started to the stream's synchronization group
    /// @param sink               takes the frames the assemblers deliver
    /// @param running            whether the delivery loops keep running
    /// @throws RuntimeException what `starter` throws for the first assembler, which is then closed
    VideoAssemblers(Map<Integer, Codec> codecs, int primaryPayloadType, Function<Codec, VideoFrameAssembler> factory,
                    Consumer<Runnable> starter, Consumer<VideoFrameAssembler> started, Consumer<EncodedFrame> sink,
                    BooleanSupplier running) {
        this.codecs = Map.copyOf(codecs);
        this.factory = factory;
        this.starter = starter;
        this.started = started;
        this.sink = sink;
        this.running = running;
        this.primaryPayloadType = primaryPayloadType;
        synchronized (assemblers) {
            this.current = start(primaryPayloadType, Objects.requireNonNull(this.codecs.get(primaryPayloadType)));
        }
    }

    /// {@return a started assembler of a payload type, published and joined to the synchronization group only once
    /// its delivery loop runs}; the caller holds [#assemblers]
    ///
    /// @throws RuntimeException what the starter throws, after the assembler is closed
    private VideoFrameAssembler start(int payloadType, Codec codec) {
        var assembler = factory.apply(codec);
        var clock = senderClock;
        if (clock != null) {
            assembler.setSenderClock(clock);
        }
        target.ifPresent(assembler::setJitterBufferTarget);
        assembler.setFrameTransform(frameTransform);
        var rtt = roundTripTime;
        if (rtt != null) {
            assembler.updateRtt(rtt);
        }
        try {
            starter.accept(() -> deliver(assembler));
        } catch (RuntimeException exception) {
            assembler.close();
            throw exception;
        }
        assemblers.put(payloadType, assembler);
        started.accept(assembler);
        return assembler;
    }

    /// Hands out the frames of one assembler until the stream ends or the assembler closes.
    private void deliver(VideoFrameAssembler assembler) {
        try {
            var retired = new ArrayList<VideoFrameAssembler>(1);
            while (running.getAsBoolean()) {
                var frame = assembler.next();
                boolean delivered;
                synchronized (deliveryLock) {
                    while (delivering) {
                        deliveryLock.wait();
                    }
                    delivered = delivers(assembler, retired);
                    delivering = delivered;
                }
                if (delivered) {
                    try {
                        sink.accept(frame);
                    } finally {
                        // the sink runs the receive transform, and an interrupt status it left set would end this
                        // loop for the rest of the stream: nothing interrupts it, it stops when the stream ends
                        Thread.interrupted();
                        synchronized (deliveryLock) {
                            delivering = false;
                            deliveryLock.notifyAll();
                        }
                    }
                }
                retire(retired);
                retired.clear();
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        } catch (NoSuchElementException exception) {
            // The assembler closed with the stream
        } catch (RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> "the video assembly loop stopped: " + exception);
        }
    }

    /// {@return whether a frame of `assembler` is delivered}; the caller holds [#deliveryLock]
    ///
    /// @param retired takes the draining assembler when the frame is the first of [#current], which ends the drain
    private boolean delivers(VideoFrameAssembler assembler, List<VideoFrameAssembler> retired) {
        if (assembler == current) {
            if (draining != null) {
                retired.add(draining);
                draining = null;
            }
            return true;
        }
        return assembler == draining;
    }

    /// Closes the assemblers that neither deliver nor drain, dropping the packets they hold, and forgets them, so a
    /// later packet of their payload type creates a new one; one that took a packet again since is kept.
    private void retire(List<VideoFrameAssembler> retired) {
        if (retired.isEmpty()) {
            return;
        }
        var closing = new ArrayList<VideoFrameAssembler>();
        synchronized (assemblers) {
            for (var assembler : retired) {
                synchronized (deliveryLock) {
                    if (assembler == current || assembler == draining) {
                        continue;
                    }
                }
                if (assemblers.values().remove(assembler)) {
                    closing.add(assembler);
                    fold(assembler);
                }
            }
        }
        closing.forEach(VideoFrameAssembler::close);
    }

    /// Inserts a packet into the assembler of its payload type, creating and starting it on its first packet; a
    /// packet of a payload type whose delivery thread was refused less than [#REFUSAL_BACKOFF] ago is discarded.
    void insert(RtpPacket packet, long arrivalNanos) {
        VideoFrameAssembler target;
        VideoFrameAssembler retired = null;
        int payloadType;
        synchronized (assemblers) {
            if (closed) {
                return;
            }
            var codecs = this.codecs;
            payloadType = codecs.containsKey(packet.payloadType()) ? packet.payloadType() : primaryPayloadType;
            target = assemblers.get(payloadType);
            if (target == null) {
                var refused = refusals.get(payloadType);
                if (refused != null && arrivalNanos - refused < REFUSAL_BACKOFF.toNanos()) {
                    packetsDiscarded++;
                    return;
                }
                try {
                    target = start(payloadType, codecs.get(payloadType));
                    refusals.remove(payloadType);
                } catch (RuntimeException exception) {
                    refusals.put(payloadType, arrivalNanos);
                    packetsDiscarded++;
                    LOGGER.log(Level.WARNING, () -> "no thread assembles video payload type " + payloadType
                            + ", its packets are discarded: " + exception);
                    return;
                }
            }
            var previous = current;
            if (target != previous) {
                synchronized (deliveryLock) {
                    if (draining != null && draining != target) {
                        retired = draining;
                    }
                    draining = previous;
                    current = target;
                }
            }
        }
        if (retired != null) {
            retire(List.of(retired));
        }
        target.insert(packet, arrivalNanos);
    }

    /// Follows a renegotiation of the stream's codecs without interrupting the assembly: the assembler of every
    /// payload type that keeps its codec is kept, with the packets it holds and its counters, while the assembler of
    /// a payload type no longer negotiated, or negotiated for another codec, is closed. When the assembler that took
    /// the latest packet is one of those, the assembler of the new first codec takes its place.
    ///
    /// @param codecs             the negotiated video codecs by payload type
    /// @param primaryPayloadType the payload type of the first negotiated codec, a key of `codecs`
    /// @return the assemblers closed, which the caller takes out of the stream's synchronization group
    /// @throws RuntimeException what the starter throws when the current assembler must be replaced and no thread
    ///                          can run the new one; nothing is changed then
    List<VideoFrameAssembler> retarget(Map<Integer, Codec> codecs, int primaryPayloadType) {
        var next = Map.copyOf(codecs);
        var removed = new HashMap<Integer, VideoFrameAssembler>();
        synchronized (assemblers) {
            if (closed) {
                return List.of();
            }
            var previous = this.codecs;
            assemblers.forEach((payloadType, assembler) -> {
                if (!Objects.equals(previous.get(payloadType), next.get(payloadType))) {
                    removed.put(payloadType, assembler);
                }
            });
            removed.keySet().forEach(assemblers::remove);
            var foldedBefore = closedTotals;
            removed.values().forEach(this::fold);
            var latest = current;
            var replaced = removed.containsValue(latest);
            if (replaced) {
                var existing = assemblers.get(primaryPayloadType);
                try {
                    latest = existing != null ? existing
                            : start(primaryPayloadType, Objects.requireNonNull(next.get(primaryPayloadType)));
                } catch (RuntimeException exception) {
                    assemblers.putAll(removed);
                    closedTotals = foldedBefore;
                    throw exception;
                }
            }
            this.codecs = next;
            this.primaryPayloadType = primaryPayloadType;
            removed.keySet().forEach(refusals::remove);
            synchronized (deliveryLock) {
                if (removed.containsValue(draining)) {
                    draining = null;
                }
                if (replaced) {
                    current = latest;
                }
            }
        }
        var closedAssemblers = List.copyOf(removed.values());
        closedAssemblers.forEach(VideoFrameAssembler::close);
        return closedAssemblers;
    }

    /// Reports a sequence number whose packet carried no media to the assembler that took the latest packet: the
    /// padding and FEC of the stream follow the media of the codec it sends.
    void insertEmpty(int sequence) {
        current.insertEmpty(sequence);
    }

    /// {@return the assembler that took the latest packet}
    VideoFrameAssembler current() {
        return current;
    }

    /// Adds the counters of an assembler leaving the stream to [#closedTotals]; the caller holds [#assemblers] and
    /// took it out of the map, so no read of the statistics counts it twice or misses it.
    private void fold(VideoFrameAssembler assembler) {
        var statistics = assembler.statistics();
        closedTotals = closedTotals == null ? statistics : PlayoutTotals.add(closedTotals, statistics);
    }

    /// {@return the counters of every assembler the stream used, live or closed, summed, with the gauges of the one
    /// that took the latest packet: they never decrease while the stream lives, even when the sender switches codec}
    VideoAssemblerStatistics statistics() {
        synchronized (assemblers) {
            var latest = current;
            var used = new LinkedHashSet<>(assemblers.values());
            used.remove(latest);
            var totals = closedTotals;
            for (var assembler : used) {
                var statistics = assembler.statistics();
                totals = totals == null ? statistics : PlayoutTotals.add(totals, statistics);
            }
            var now = latest.statistics();
            return totals == null ? now : PlayoutTotals.add(totals, now);
        }
    }

    /// {@return every assembler created so far and not closed}
    List<VideoFrameAssembler> all() {
        synchronized (assemblers) {
            return new ArrayList<>(assemblers.values());
        }
    }

    /// {@return the packets dropped because their payload type's delivery thread was refused}
    long packetsDiscarded() {
        return packetsDiscarded;
    }

    /// Gives every assembler, and those created later, the sender's RTP to NTP mapping.
    void setSenderClock(NtpRtpMapping mapping) {
        senderClock = mapping;
        for (var assembler : all()) {
            assembler.setSenderClock(mapping);
        }
    }

    /// Sets the jitter buffer target of every assembler and of those created later, or clears it when empty.
    void setJitterBufferTarget(Optional<Duration> value) {
        target = value;
        for (var assembler : all()) {
            value.ifPresentOrElse(assembler::setJitterBufferTarget, assembler::clearJitterBufferTarget);
        }
    }

    /// Gives every assembler, and those created later, an in-place frame transform.
    void setFrameTransform(FrameTransform transform) {
        frameTransform = transform;
        for (var assembler : all()) {
            assembler.setFrameTransform(transform);
        }
    }

    /// Gives every assembler, and those created later, the measured round-trip time their wait for a missing packet
    /// follows, so a retransmission the stream requested arrives before its frame is given up.
    ///
    /// @param rtt the round-trip time, positive, at most one day
    void updateRtt(Duration rtt) {
        roundTripTime = rtt;
        for (var assembler : all()) {
            assembler.updateRtt(rtt);
        }
    }

    /// Closes every assembler; later packets are dropped.
    void close() {
        List<VideoFrameAssembler> snapshot;
        synchronized (assemblers) {
            closed = true;
            snapshot = new ArrayList<>(assemblers.values());
        }
        for (var assembler : snapshot) {
            assembler.close();
        }
    }
}
