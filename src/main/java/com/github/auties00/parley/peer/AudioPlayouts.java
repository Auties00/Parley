package com.github.auties00.parley.peer;

import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.jitter.AudioPlayoutBuffer;
import com.github.auties00.parley.jitter.AudioPlayoutStatistics;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.payload.PayloadFormatException;
import com.github.auties00.parley.payload.TelephoneEventDetector;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.session.FrameTransform;
import com.github.auties00.parley.rtp.session.NtpRtpMapping;

import java.lang.System.Logger;
import java.lang.System.Logger.Level;
import java.time.Duration;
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

/// The audio jitter buffers of one receive stream, one per negotiated audio codec the peer sends: a sender that
/// switches to another negotiated payload type (RFC 3264 lets it use any of them, the W3C
/// `RTCRtpEncodingParameters.codec` or a SIP gateway makes it do so, and an RFC 3389 sender alternates its speech
/// codec with comfort noise at every talkspurt) is played out with that codec's payload format and clock rate.
///
/// The buffer of the first negotiated codec exists from the start; the buffer of another codec is created, with its
/// playout loop, on that codec's first packet, and kept for the stream's lifetime, so a sender that alternates
/// codecs costs no new buffer, thread or synchronization group member per switch. The outcomes reach the sink one at a
/// time, in a single timeline: the buffer of the codec the sender sends now plays, and the buffer it switched away
/// from, which gets no packet any more, still plays the frames it holds, so the end of a talkspurt is not cut, until
/// it runs dry; meanwhile the new buffer's first frame waits and its concealment and silence outcomes are dropped,
/// and no other buffer plays, so the playout never doubles and a sink is never called concurrently. The sink runs
/// while no lock of the stream is held, so it may read the stream's statistics or set its jitter buffer target.
/// A payload type whose playout thread is refused discards its packets for [#REFUSAL_BACKOFF] before a new buffer is
/// tried.
/// A packet of a negotiated telephone-event payload type goes to a [TelephoneEventDetector], which reports each DTMF
/// tone once; a packet whose payload type names no other negotiated audio format is dropped and counted. A tone whose
/// final packets are all lost is reported, not ended, once no packet of it arrived for three packet interarrival
/// times (the largest seen between its packets, at least [#TONE_PACKET_INTERVAL]), the most RFC 4733 section 2.5.2.2
/// lets a receiver extend it, so the last tone of a sequence is never held until another one arrives; a thread of the
/// connection's factory waits out that time while such a tone is in progress.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3264.html RFC 3264: An Offer/Answer Model with the Session Description Protocol (SDP)
/// @spec https://www.rfc-editor.org/rfc/rfc3389.html RFC 3389: Real-time Transport Protocol (RTP) Payload for Comfort Noise (CN)
/// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
final class AudioPlayouts {
    private static final Logger LOGGER = System.getLogger(AudioPlayouts.class.getName());

    /// How long a payload type whose playout thread was refused discards its packets before a new buffer is tried, so
    /// a refusing thread factory costs no buffer per packet.
    static final Duration REFUSAL_BACKOFF = Duration.ofSeconds(1);

    /// How often a frame held back for a draining buffer checks whether the stream still runs, in milliseconds: one
    /// 20 ms audio frame, since `running` is a supplier that signals nothing.
    private static final long DRAIN_POLL_MILLIS = 20;

    /// The interval between the packets of a tone that RFC 4733 section 2.5.1.2 recommends, assumed for a tone until
    /// two of its packets arrived further apart.
    static final Duration TONE_PACKET_INTERVAL = Duration.ofMillis(50);

    /// How many packet interarrival times a tone whose final packets are lost is extended before it is reported: the
    /// most RFC 4733 section 2.5.2.2 lets a receiver extend it.
    private static final int TONE_EXTENSION_INTERVALS = 3;

    /// How often the thread ending a tone reads the clock again, in milliseconds, so a clock other than the
    /// system's still times it.
    private static final long TONE_POLL_MILLIS = 20;

    /// The negotiated audio codecs the buffers play, by payload type; replaced whole under `this`.
    private volatile Map<Integer, Codec> codecs;
    /// Creates a buffer for a codec.
    private final Function<Codec, AudioPlayoutBuffer> factory;
    /// Starts a playout loop on a thread of the connection's factory.
    private final Consumer<Runnable> starter;
    /// Adds a buffer whose playout loop started to the stream's synchronization group.
    private final Consumer<AudioPlayoutBuffer> started;
    /// Takes the outcomes the playing buffers hand out.
    private final Consumer<AudioPlayout> sink;
    /// Whether the playout loops keep running.
    private final BooleanSupplier running;
    /// The clock rate of each negotiated telephone-event payload type; replaced whole under `this`.
    private volatile Map<Integer, Integer> telephoneEvents;
    /// Takes the DTMF tones the peer sends.
    private final Consumer<RemoteTrackEvent.ToneReceived> tones;
    /// Turns the telephone-event packets into one report per tone; guarded by itself, as are the `tone` fields.
    private final TelephoneEventDetector detector = new TelephoneEventDetector();
    /// The clock the arrival times are read on.
    private final MonotonicClock clock;
    /// The RTP timestamp of the tone in progress the `tone` fields describe, or `-1`; guarded by [#detector].
    private long toneTimestamp = -1;
    /// When the last packet of the tone in progress arrived, in [#clock] nanoseconds; guarded by [#detector].
    private long toneArrival;
    /// The largest time between two packets of the tone in progress, in nanoseconds; guarded by [#detector].
    private long toneInterval;
    /// The clock rate of the tone in progress; guarded by [#detector].
    private int toneClockRate;
    /// Whether a thread waits to end the tone in progress; guarded by [#detector].
    private boolean toneWatched;
    /// The buffers created so far, by payload type; guarded by `this`.
    private final Map<Integer, AudioPlayoutBuffer> buffers = new HashMap<>();
    /// When each payload type's playout thread was last refused, in arrival nanoseconds; guarded by `this`.
    private final Map<Integer, Long> refusals = new HashMap<>();
    /// Guards [#draining] and [#delivering]; held only to decide which outcome plays, never while the sink runs, so
    /// a sink that reads the statistics or sets the target, which take `this`, never waits for a thread that holds
    /// `this` and waits for it.
    private final Object deliveryLock = new Object();
    /// Whether a playout loop is handing an outcome to the sink, which serializes the sink calls in the order their
    /// outcomes were chosen; guarded by [#deliveryLock].
    private boolean delivering;
    /// The buffer the sender switched away from, which plays the frames it still holds, or `null`; guarded by
    /// [#deliveryLock].
    private AudioPlayoutBuffer draining;
    /// The payload type of [#current]; guarded by `this`.
    private int currentPayloadType;
    /// The buffer of the codec the sender sends now.
    private volatile AudioPlayoutBuffer current;
    /// The sender clock last set, applied to buffers created later, or `null`; guarded by `this`.
    private NtpRtpMapping senderClock;
    /// The jitter buffer target last set, applied to buffers created later; guarded by `this`.
    private Optional<Duration> target;

    /// The in-place frame transform, applied to buffers created later; guarded by `this`.
    private FrameTransform frameTransform = FrameTransform.NONE;
    /// The counters of the buffers a renegotiation closed, summed, or `null` before the first; guarded by `this`.
    private AudioPlayoutStatistics closedTotals;
    /// The packets dropped because their payload type is no negotiated audio codec.
    private volatile long packetsDiscarded;
    /// Whether [#close()] ran; written under `this`.
    private volatile boolean closed;

    /// Creates the buffers of a stream and starts the one of its first codec.
    ///
    /// @param codecs             the negotiated audio codecs by payload type
    /// @param primaryPayloadType the payload type of the first negotiated codec, a key of `codecs`
    /// @param target             the jitter buffer target of the receiver
    /// @param factory            creates a buffer for a codec
    /// @param starter            starts a playout loop on a thread, or throws when no thread can run it
    /// @param started            adds a buffer whose playout loop started to the stream's synchronization group
    /// @param sink               takes the outcomes of the playing buffers
    /// @param running            whether the playout loops keep running
    /// @param telephoneEvents    the clock rate of each negotiated telephone-event payload type
    /// @param tones              takes the DTMF tones the peer sends
    AudioPlayouts(Map<Integer, Codec> codecs, int primaryPayloadType, Optional<Duration> target,
                  Function<Codec, AudioPlayoutBuffer> factory, Consumer<Runnable> starter,
                  Consumer<AudioPlayoutBuffer> started, Consumer<AudioPlayout> sink, BooleanSupplier running, Map<Integer, Integer> telephoneEvents,
                  Consumer<RemoteTrackEvent.ToneReceived> tones) {
        this(codecs, primaryPayloadType, target, factory, starter, started, sink, running, telephoneEvents, tones,
                MonotonicClock.system());
    }

    /// Creates the buffers of a stream whose packet arrival times are read on `clock`, and starts the one of its
    /// first codec.
    ///
    /// @param clock the clock of the arrival times [#insert(RtpPacket, long)] takes; the other parameters are those
    ///              of the constructor without it
    AudioPlayouts(Map<Integer, Codec> codecs, int primaryPayloadType, Optional<Duration> target,
                  Function<Codec, AudioPlayoutBuffer> factory, Consumer<Runnable> starter,
                  Consumer<AudioPlayoutBuffer> started, Consumer<AudioPlayout> sink, BooleanSupplier running, Map<Integer, Integer> telephoneEvents,
                  Consumer<RemoteTrackEvent.ToneReceived> tones, MonotonicClock clock) {
        this.clock = Objects.requireNonNull(clock);
        this.codecs = Map.copyOf(codecs);
        this.telephoneEvents = Map.copyOf(telephoneEvents);
        this.tones = tones;
        this.factory = factory;
        this.starter = starter;
        this.started = started;
        this.sink = sink;
        this.running = running;
        this.target = target;
        synchronized (this) {
            this.currentPayloadType = primaryPayloadType;
            this.current = bufferOf(primaryPayloadType, Objects.requireNonNull(this.codecs.get(primaryPayloadType)));
        }
    }

    /// {@return the buffer of a payload type, created and started on first use with the current target and sender
    /// clock}; the caller holds `this`
    ///
    /// A buffer is published, and joins the synchronization group, only once its playout loop started: when no
    /// thread can run the loop, the buffer is closed and the failure propagates, so no buffer nobody reads is fed and
    /// the caller decides when to try again.
    private AudioPlayoutBuffer bufferOf(int payloadType, Codec codec) {
        var existing = buffers.get(payloadType);
        if (existing != null) {
            return existing;
        }
        var buffer = factory.apply(codec);
        target.ifPresent(buffer::setJitterBufferTarget);
        buffer.setFrameTransform(frameTransform);
        if (senderClock != null) {
            buffer.setSenderClock(senderClock);
        }
        try {
            starter.accept(() -> play(buffer));
        } catch (RuntimeException exception) {
            buffer.close();
            throw exception;
        }
        buffers.put(payloadType, buffer);
        started.accept(buffer);
        return buffer;
    }

    /// Hands out the outcomes of one buffer while it plays, until the stream ends or the buffer closes.
    private void play(AudioPlayoutBuffer buffer) {
        try {
            while (running.getAsBoolean()) {
                var outcome = buffer.next();
                synchronized (deliveryLock) {
                    var emitted = clock.nanos();
                    var held = false;
                    while (true) {
                        while (delivering) {
                            deliveryLock.wait();
                        }
                        held |= awaitDrained(buffer, outcome);
                        if (!delivering) {
                            break;
                        }
                    }
                    if (!plays(buffer, outcome)) {
                        continue;
                    }
                    if (held) {
                        // The hold comes after the buffer handed the frame out: playout delay, not jitter buffer delay
                        buffer.reportPlayoutDelay(outcome, Duration.ofNanos(Math.max(0, clock.nanos() - emitted)));
                    }
                    delivering = true;
                }
                try {
                    sink.accept(outcome);
                } finally {
                    // the sink runs the receive transform, and an interrupt status it left set would end this loop
                    // for the rest of the stream: nothing interrupts it, it stops when the stream ends
                    Thread.interrupted();
                    synchronized (deliveryLock) {
                        delivering = false;
                        deliveryLock.notifyAll();
                    }
                }
            }
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
        } catch (NoSuchElementException exception) {
            // The buffer closed with the stream
        } catch (RuntimeException exception) {
            LOGGER.log(Level.DEBUG, () -> "the audio playout loop stopped: " + exception);
        } finally {
            synchronized (deliveryLock) {
                // A buffer whose loop ended plays nothing more, so the new buffer need not wait for it
                if (draining == buffer) {
                    draining = null;
                    deliveryLock.notifyAll();
                }
            }
        }
    }

    /// Holds a frame of the current buffer back while the previous buffer still plays the frames it held, so the
    /// end of a talkspurt is never cut by a buffer whose target delay is shorter; the caller holds [#deliveryLock].
    ///
    /// The wait ends when the previous buffer runs dry, its loop ends, the sender switches again or the stream ends.
    ///
    /// @return whether the frame was held back
    /// @throws InterruptedException if the playout thread is interrupted while it waits
    private boolean awaitDrained(AudioPlayoutBuffer buffer, AudioPlayout outcome) throws InterruptedException {
        if (!(outcome instanceof AudioPlayout.Frame)) {
            return false;
        }
        var held = false;
        while (buffer == current && draining != null && running.getAsBoolean()) {
            held = true;
            deliveryLock.wait(DRAIN_POLL_MILLIS);
        }
        return held;
    }

    /// {@return whether an outcome of `buffer` is played}; the caller holds [#deliveryLock]
    ///
    /// The current buffer's frames play once the previous buffer is drained (see [#awaitDrained]); its concealment
    /// and silence are dropped while the previous buffer still plays the frames it held. The previous buffer plays
    /// every outcome until it holds no frame and hands out another outcome, which shows it ran dry: a
    /// concealment or a delay stretch while it still holds frames belongs to the talkspurt and plays. No other buffer
    /// plays.
    private boolean plays(AudioPlayoutBuffer buffer, AudioPlayout outcome) {
        var frame = outcome instanceof AudioPlayout.Frame;
        if (buffer == current) {
            if (frame && draining != null) {
                draining = null;
                deliveryLock.notifyAll();
            }
            return frame || draining == null;
        }
        if (buffer == draining) {
            if (!frame && !buffer.hasBufferedFrames()) {
                draining = null;
                deliveryLock.notifyAll();
                return false;
            }
            return true;
        }
        return false;
    }

    /// Inserts a packet into the buffer of its payload type; the first packet of another codec makes that codec's
    /// buffer the one that plays.
    void insert(RtpPacket packet, long arrivalNanos) {
        var payloadType = packet.payloadType();
        var eventClockRate = telephoneEvents.get(payloadType);
        if (eventClockRate != null) {
            detectTones(packet, eventClockRate, arrivalNanos);
            return;
        }
        if (!codecs.containsKey(payloadType)) {
            packetsDiscarded++;
            return;
        }
        AudioPlayoutBuffer buffer;
        synchronized (this) {
            if (closed) {
                return;
            }
            if (payloadType != currentPayloadType) {
                // Read under the lock retarget() replaces the map under, so a packet that raced a renegotiation
                // never creates a buffer for a payload type it dropped or renumbered
                var codec = codecs.get(payloadType);
                if (codec == null) {
                    packetsDiscarded++;
                    return;
                }
                var refused = refusals.get(payloadType);
                if (refused != null && arrivalNanos - refused < REFUSAL_BACKOFF.toNanos()) {
                    packetsDiscarded++;
                    return;
                }
                AudioPlayoutBuffer next;
                try {
                    next = bufferOf(payloadType, codec);
                    refusals.remove(payloadType);
                } catch (RuntimeException exception) {
                    refusals.put(payloadType, arrivalNanos);
                    packetsDiscarded++;
                    LOGGER.log(Level.WARNING, () -> "no thread plays audio payload type " + payloadType
                            + ", its packets are discarded: " + exception);
                    return;
                }
                synchronized (deliveryLock) {
                    draining = current;
                    current = next;
                    deliveryLock.notifyAll();
                }
                currentPayloadType = payloadType;
            }
            buffer = current;
        }
        buffer.insert(packet, arrivalNanos);
    }

    /// Follows a renegotiation of the stream's codecs without interrupting the playout: the buffer of every payload
    /// type that keeps its codec is kept, with the frames it holds and its counters, while the buffer of a payload
    /// type no longer negotiated, or negotiated for another codec, is closed. When the buffer that plays now is one
    /// of those, the buffer of the new first codec takes its place.
    ///
    /// @param codecs             the negotiated audio codecs by payload type
    /// @param primaryPayloadType the payload type of the first negotiated codec, a key of `codecs`
    /// @param telephoneEvents    the clock rate of each negotiated telephone-event payload type
    /// @return the buffers closed, which the caller takes out of the stream's synchronization group
    /// @throws RuntimeException what the starter throws when the playing buffer must be replaced and no thread can
    ///                          run the new one; nothing is changed then
    synchronized List<AudioPlayoutBuffer> retarget(Map<Integer, Codec> codecs, int primaryPayloadType,
                                                   Map<Integer, Integer> telephoneEvents) {
        if (closed) {
            return List.of();
        }
        var next = Map.copyOf(codecs);
        var previous = this.codecs;
        var removed = new HashMap<Integer, AudioPlayoutBuffer>();
        buffers.forEach((payloadType, buffer) -> {
            if (!Objects.equals(previous.get(payloadType), next.get(payloadType))) {
                removed.put(payloadType, buffer);
            }
        });
        removed.keySet().forEach(buffers::remove);
        var playing = current;
        var replaced = removed.containsValue(playing);
        if (replaced) {
            try {
                playing = bufferOf(primaryPayloadType, Objects.requireNonNull(next.get(primaryPayloadType)));
            } catch (RuntimeException exception) {
                buffers.putAll(removed);
                throw exception;
            }
        }
        this.codecs = next;
        this.telephoneEvents = Map.copyOf(telephoneEvents);
        removed.keySet().forEach(refusals::remove);
        synchronized (deliveryLock) {
            if (removed.containsValue(draining)) {
                draining = null;
            }
            if (replaced) {
                current = playing;
                currentPayloadType = primaryPayloadType;
            }
            deliveryLock.notifyAll();
        }
        var closedBuffers = List.copyOf(removed.values());
        closedBuffers.forEach(AudioPlayoutBuffer::close);
        for (var buffer : closedBuffers) {
            var statistics = buffer.statistics();
            closedTotals = closedTotals == null ? statistics : PlayoutTotals.add(closedTotals, statistics);
        }
        return closedBuffers;
    }

    /// Feeds a telephone-event packet to the detector and reports the DTMF tones it completes; a malformed one is
    /// dropped and counted. A packet that leaves a tone in progress starts the thread that ends it should its final
    /// packets be lost, unless one already waits.
    private void detectTones(RtpPacket packet, int clockRate, long arrivalNanos) {
        synchronized (detector) {
            try {
                report(detector.accept(EncodedFrame.of(MediaKind.AUDIO, packet.payload(), packet.timestamp(),
                        false)), clockRate);
            } catch (PayloadFormatException exception) {
                packetsDiscarded++;
                return;
            }
            var pending = detector.pendingTimestamp();
            if (pending.isEmpty()) {
                toneTimestamp = -1;
                detector.notifyAll();
                return;
            }
            if (pending.getAsLong() == toneTimestamp) {
                toneInterval = Math.max(toneInterval, arrivalNanos - toneArrival);
            } else {
                toneTimestamp = pending.getAsLong();
                toneInterval = 0;
            }
            toneArrival = arrivalNanos;
            toneClockRate = clockRate;
            detector.notifyAll();
            if (toneWatched || closed) {
                return;
            }
            try {
                starter.accept(this::endLostTones);
                toneWatched = true;
            } catch (RuntimeException exception) {
                LOGGER.log(Level.DEBUG, () -> "no thread ends a tone whose final packets are lost: " + exception);
            }
        }
    }

    /// Reports, not ended, each tone in progress once no packet of it arrived for three packet interarrival times,
    /// and returns once no tone is in progress or the stream ends.
    private void endLostTones() {
        synchronized (detector) {
            try {
                while (!closed && running.getAsBoolean() && detector.pending()) {
                    var deadline = toneArrival + TONE_EXTENSION_INTERVALS
                            * Math.max(toneInterval, TONE_PACKET_INTERVAL.toNanos());
                    var left = deadline - clock.nanos();
                    if (left > 0) {
                        detector.wait(Math.clamp(left / 1_000_000, 1, TONE_POLL_MILLIS));
                        continue;
                    }
                    var expired = detector.expire();
                    toneTimestamp = -1;
                    expired.ifPresent(event -> report(List.of(event), toneClockRate));
                }
            } catch (InterruptedException exception) {
                Thread.currentThread().interrupt();
            } finally {
                toneWatched = false;
            }
        }
    }

    /// Reports the DTMF tones among `detected`, events of a payload type at `clockRate`; the caller holds
    /// [#detector], so the tones reach the track in the order they were detected.
    private void report(List<TelephoneEventDetector.DetectedEvent> detected, int clockRate) {
        for (var event : detected) {
            if (event.symbol().isPresent()) {
                tones.accept(new RemoteTrackEvent.ToneReceived(event.symbol().get(),
                        Duration.ofNanos(event.duration() * 1_000_000_000L / clockRate), event.volume()));
            }
        }
    }

    /// {@return the buffer that plays now}
    AudioPlayoutBuffer current() {
        return current;
    }

    /// {@return the counters of every buffer the stream used, live or closed, summed, with the gauges of the buffer
    /// that plays now: they never decrease while the stream lives, even when the sender switches codec and another
    /// buffer plays}
    ///
    /// The sample counts are at the highest sample rate of those buffers, see [PlayoutTotals#add(AudioPlayoutStatistics,
    /// AudioPlayoutStatistics)].
    synchronized AudioPlayoutStatistics statistics() {
        var playing = current;
        var used = new LinkedHashSet<>(buffers.values());
        used.remove(playing);
        var totals = closedTotals;
        for (var buffer : used) {
            var statistics = buffer.statistics();
            totals = totals == null ? statistics : PlayoutTotals.add(totals, statistics);
        }
        var now = playing.statistics();
        return totals == null ? now : PlayoutTotals.add(totals, now);
    }

    /// {@return every buffer of the stream}
    synchronized List<AudioPlayoutBuffer> all() {
        return List.copyOf(buffers.values());
    }

    /// {@return the packets dropped because their payload type is no negotiated audio codec, or because no thread
    /// could play it}
    long packetsDiscarded() {
        return packetsDiscarded;
    }

    /// Gives every buffer, and those created later, the sender's RTP to NTP mapping.
    synchronized void setSenderClock(NtpRtpMapping mapping) {
        senderClock = mapping;
        buffers.values().forEach(buffer -> buffer.setSenderClock(mapping));
    }

    /// Sets the jitter buffer target of every buffer and of those created later, or clears it when empty; under the
    /// lock buffers are created under, so a buffer created concurrently never keeps the previous target.
    synchronized void setJitterBufferTarget(Optional<Duration> value) {
        target = value;
        for (var buffer : buffers.values()) {
            value.ifPresentOrElse(buffer::setJitterBufferTarget, buffer::clearJitterBufferTarget);
        }
    }

    /// Gives every buffer, and those created later, an in-place frame transform; under the lock buffers are created
    /// under, so a buffer created concurrently never keeps the previous one.
    synchronized void setFrameTransform(FrameTransform transform) {
        frameTransform = transform;
        for (var buffer : buffers.values()) {
            buffer.setFrameTransform(transform);
        }
    }

    /// Closes every buffer; later packets are dropped.
    void close() {
        List<AudioPlayoutBuffer> all;
        synchronized (this) {
            closed = true;
            all = List.copyOf(buffers.values());
        }
        all.forEach(AudioPlayoutBuffer::close);
        synchronized (detector) {
            detector.notifyAll();
        }
    }
}
