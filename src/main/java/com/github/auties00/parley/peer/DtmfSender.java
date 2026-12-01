package com.github.auties00.parley.peer;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.diagnostics.LogContext;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.event.Subscription;
import com.github.auties00.parley.net.MonotonicClock;

import java.lang.System.Logger.Level;
import java.time.Duration;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ThreadFactory;
import java.util.function.Consumer;

/// Sends DTMF tones as RFC 4733 telephone events on an audio sender, the W3C `RTCDTMFSender`.
///
/// [#insertDtmf(String, Duration, Duration)] queues tones and returns at once; a thread of the connection's
/// configured factory plays them one by one, each for its duration followed by the gap, timed by the configured
/// clock, and raises a [ToneChange] as each starts and once the buffer is empty. A comma pauses for two seconds. A
/// tone whose event the peer's telephone-event `a=fmtp` list leaves out (a gateway that declares `0-11` takes no `A`
/// to `D`) is not sent, as RFC 4733 section 2.5.1.1 requires: its [ToneChange] is raised and its duration passes in
/// silence.
/// Calling it again replaces the tones not yet played; the tones left are dropped when the sender stops sending (its
/// transceiver stops, or a negotiation leaves its current direction without sending), when a renegotiation keeps it
/// sending but no longer agrees on telephone-event (which also raises the final [ToneChange]), or when the connection
/// closes. [#canInsertDtmf()] gates only the insertion: queued tones keep playing while the connection briefly leaves
/// `connected` or the track, or the first encoding's activity, changes.
///
/// {@snippet lang = java :
/// var dtmf = sender.dtmf().orElseThrow();
/// if (dtmf.canInsertDtmf()) {
///     dtmf.insertDtmf("1234#", Duration.ofMillis(100), Duration.ofMillis(70));
/// }
/// }
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
public final class DtmfSender {
    private static final System.Logger LOGGER = ContextLogger.of(DtmfSender.class);

    /// The diagnostic context of the sender, captured when it is created.
    private final LogContext logContext = LogContext.current().withComponent("dtmf");

    /// The shortest tone duration the W3C algorithm allows.
    public static final Duration MIN_DURATION = Duration.ofMillis(40);
    /// The longest tone duration the W3C algorithm allows.
    public static final Duration MAX_DURATION = Duration.ofMillis(6000);
    /// The shortest gap between tones the W3C algorithm allows.
    public static final Duration MIN_GAP = Duration.ofMillis(30);
    /// The longest gap between tones the W3C algorithm allows.
    public static final Duration MAX_GAP = Duration.ofMillis(6000);
    /// The pause a comma stands for.
    public static final Duration COMMA_PAUSE = Duration.ofSeconds(2);

    /// A tone starting, or the buffer running empty, the W3C `RTCDTMFToneChangeEvent`.
    ///
    /// @param tone the tone that starts, or an empty optional when every queued tone was played
    public record ToneChange(Optional<Character> tone) {
        /// Creates the event.
        ///
        /// @param tone the tone, or an empty optional
        public ToneChange {
            Objects.requireNonNull(tone, "tone cannot be null");
        }
    }

    /// Plays one tone on the wire, blocking for its duration.
    @FunctionalInterface
    interface ToneSink {
        /// Sends the RFC 4733 packets of one event for `duration` and returns after its end packets.
        ///
        /// The retransmissions of the end packet go out after `duration`; the time the call takes past `duration`
        /// counts toward the gap that follows, so the next tone starts once both have passed.
        void play(char tone, Duration duration) throws InterruptedException;
    }

    /// The sender this DTMF sender belongs to.
    private final RtpSender sender;
    /// The factory of the player thread.
    private final ThreadFactory threadFactory;
    /// The clock tones and gaps are timed with.
    private final MonotonicClock clock;
    /// Guards [#buffer], [#duration], [#gap], [#player] and the changes of [#sink]; a player waiting for the audio
    /// stream waits on it until a sink is installed or the buffer changes.
    private final Object lock = new Object();
    /// The tone events.
    private final EventSource<ToneChange> events = new EventSource<>();
    /// The tones not yet played.
    private String buffer = "";
    /// The duration of each tone.
    private Duration duration = Duration.ofMillis(100);
    /// The gap after each tone.
    private Duration gap = Duration.ofMillis(70);
    /// The thread playing the buffer, or `null`.
    private Thread player;
    /// The wire side, installed once the audio stream is wired; tones wait for it. Written under [#lock], read
    /// without it by the player once a tone is taken.
    private volatile ToneSink sink;

    /// Creates the DTMF sender of `sender`, whose player threads `threadFactory` creates and `clock` times.
    DtmfSender(RtpSender sender, ThreadFactory threadFactory, MonotonicClock clock) {
        this.sender = sender;
        this.threadFactory = Objects.requireNonNull(threadFactory);
        this.clock = Objects.requireNonNull(clock);
    }

    /// {@return whether tones can be queued: the connection is [PeerConnectionState#CONNECTED], a track is
    /// attached, the sender's first encoding is active, the transceiver's current direction sends and the
    /// negotiation agreed on telephone-event}
    ///
    /// It gates only [#insertDtmf(String, Duration, Duration)]: tones already queued keep playing while it is
    /// `false`, as the W3C playout task stops only for a stopping transceiver or one whose current direction does
    /// not send.
    ///
    /// @spec https://www.w3.org/TR/webrtc/#dom-rtcdtmfsender-caninsertdtmf WebRTC: Real-Time Communication in Browsers, canInsertDTMF
    public boolean canInsertDtmf() {
        return sender.connection().connectionState() == PeerConnectionState.CONNECTED && sender.track().isPresent() && sender.currentLayers().getFirst().encoding().active()
                && sender.connection().isSending(sender) && sender.connection().negotiatedTelephoneEvent(sender);
    }

    /// {@return the tones not yet played}
    public String toneBuffer() {
        synchronized (lock) {
            return buffer;
        }
    }

    /// {@return the gap the queued tones are played with, after the clamping of the last insertion}
    Duration interToneGap() {
        synchronized (lock) {
            return gap;
        }
    }

    /// Queues tones with the default duration of 100 ms and gap of 70 ms.
    ///
    /// @param tones the tones, as for [#insertDtmf(String, Duration, Duration)]
    /// @throws IllegalArgumentException as [#insertDtmf(String, Duration, Duration)] does
    /// @throws InvalidStateException    as [#insertDtmf(String, Duration, Duration)] does
    /// @throws OperationErrorException  as [#insertDtmf(String, Duration, Duration)] does
    public void insertDtmf(String tones) {
        insertDtmf(tones, Duration.ofMillis(100), Duration.ofMillis(70));
    }

    /// Replaces the queued tones with `tones` and starts playing them.
    ///
    /// The duration is clamped to 40 to 6000 ms and the gap to 30 to 6000 ms, as the W3C algorithm does. An empty
    /// string cancels the tones not yet played: while a tone plays, the final [ToneChange] follows once it ends; on an
    /// idle sender no playout starts and no [ToneChange] is raised, as the W3C algorithm aborts before scheduling one.
    /// The state is checked before the tones, so a sender that cannot send DTMF throws [InvalidStateException] even for
    /// tones holding another character.
    ///
    /// @param tones        the tones: digits, `A` to `D` in either case, `*`, `#`, and `,` for a two-second pause
    /// @param toneDuration the duration of each tone
    /// @param interToneGap the gap after each tone
    /// @throws IllegalArgumentException if `tones` holds another character
    /// @throws InvalidStateException    if [#canInsertDtmf()] is `false`: the connection is not connected, no track is
    ///                                  attached, the first encoding is inactive, the transceiver does not send or
    ///                                  telephone-event is not negotiated
    /// @throws OperationErrorException  if no tone was playing and the connection's configured thread factory refuses
    ///                                  to create the thread that plays them; no tone is then queued
    public void insertDtmf(String tones, Duration toneDuration, Duration interToneGap) {
        Objects.requireNonNull(tones, "tones cannot be null");
        Objects.requireNonNull(toneDuration, "toneDuration cannot be null");
        Objects.requireNonNull(interToneGap, "interToneGap cannot be null");
        if (!canInsertDtmf()) {
            throw new InvalidStateException("the sender cannot send DTMF now");
        }
        var normalized = tones.toUpperCase(Locale.ROOT);
        for (var index = 0; index < normalized.length(); index++) {
            if ("0123456789ABCD#*,".indexOf(normalized.charAt(index)) < 0) {
                throw new IllegalArgumentException("not a DTMF tone: '" + tones.charAt(index) + "'");
            }
        }
        synchronized (lock) {
            buffer = normalized;
            duration = clamp(toneDuration, MIN_DURATION, MAX_DURATION);
            gap = clamp(interToneGap, MIN_GAP, MAX_GAP);
            lock.notifyAll();
            if (player == null && !buffer.isEmpty()) {
                var thread = threadFactory.newThread(logContext.bind(this::play));
                if (thread == null) {
                    buffer = "";
                    throw new OperationErrorException("the thread factory refused to create the DTMF player");
                }
                player = thread;
                thread.start();
            }
        }
    }

    /// {@return a stream of the tone changes}
    ///
    /// The first stream opened also gets the changes raised since the sender was created; the streams end when the
    /// connection closes, or when the transceiver leaves the connection's transceivers once it stopped.
    public EventStream<ToneChange> events() {
        return events.open();
    }

    /// Calls `listener` with every tone change, in order, on a thread of the connection's configured factory; the
    /// first stream or listener of the sender also gets the changes raised before it.
    ///
    /// The listener queues at most [EventSource#DEFAULT_CAPACITY] changes it has not handled yet: one that
    /// falls further behind (blocked on a signaling write, a decoder or a lock) loses the oldest, which
    /// [Subscription#dropped()] counts.
    ///
    /// @param listener the listener; one that throws a [RuntimeException] is logged and keeps receiving the
    ///                 following changes
    /// @return the registration, which stops the listener when closed
    /// @throws IllegalStateException if the configured factory refuses to create the thread
    public Subscription addListener(Consumer<? super ToneChange> listener) {
        return events.addListener(listener, threadFactory);
    }

    /// Plays the buffer until it is empty, or until the transceiver stops or its current direction no longer sends,
    /// which ends the player and leaves the tones not yet played in the buffer without a final [ToneChange].
    private void play() {
        var self = Thread.currentThread();
        try {
            while (true) {
                char tone;
                Duration toneDuration;
                Duration toneGap;
                synchronized (lock) {
                    while (player == self && !buffer.isEmpty() && buffer.charAt(0) != ',' && sink == null) {
                        lock.wait();
                    }
                    if (player != self) {
                        return;
                    }
                }
                // Read without the lock: the connection holds its own lock while it cancels or withdraws the tones
                var sending = sender.connection().isSending(sender);
                synchronized (lock) {
                    if (player != self) {
                        return;
                    }
                    if (!sending) {
                        player = null;
                        return;
                    }
                    if (buffer.isEmpty()) {
                        player = null;
                        events.publish(new ToneChange(Optional.empty()));
                        return;
                    }
                    tone = buffer.charAt(0);
                    buffer = buffer.substring(1);
                    toneDuration = duration;
                    toneGap = gap;
                }
                events.publish(new ToneChange(Optional.of(tone)));
                if (tone == ',') {
                    sleep(clock, COMMA_PAUSE);
                    continue;
                }
                var current = sink;
                if (current == null) {
                    continue;
                }
                var played = clock.nanos();
                current.play(tone, toneDuration);
                var overrun = clock.nanos() - played - toneDuration.toNanos();
                sleep(clock, overrun > 0 ? toneGap.minusNanos(Math.min(overrun, toneGap.toNanos())) : toneGap);
            }
        } catch (InterruptedException exception) {
            release(self);
        } catch (RuntimeException exception) {
            LOGGER.log(Level.WARNING, "DTMF playout failed", exception);
            release(self);
        }
    }

    /// Forgets the player and its tones, unless another player replaced it.
    private void release(Thread self) {
        synchronized (lock) {
            if (player == self) {
                player = null;
                buffer = "";
            }
        }
    }

    /// Drops the tones not yet played and stops the player, as when the sender stops sending.
    void cancel() {
        synchronized (lock) {
            buffer = "";
            if (player != null) {
                player.interrupt();
                player = null;
            }
            lock.notifyAll();
        }
    }

    /// Removes the wire side and drops the tones not yet played, as when a renegotiation keeps the sender sending
    /// without telephone-event: a tone already on the wire ends, and the player then raises the final
    /// [ToneChange] and stops, so no stale tone plays if a later negotiation agrees on telephone-event again.
    void withdraw() {
        synchronized (lock) {
            sink = null;
            buffer = "";
            lock.notifyAll();
        }
    }

    /// Cancels the tones and ends the event streams, as when the connection closes.
    void close() {
        cancel();
        events.end();
    }

    /// Sleeps until `duration` has elapsed on `clock`, waking at most every 20 ms to read it again, so a clock
    /// other than the system's still paces the tones.
    static void sleep(MonotonicClock clock, Duration duration) throws InterruptedException {
        var deadline = clock.nanos() + duration.toNanos();
        while (true) {
            var left = deadline - clock.nanos();
            if (left <= 0) {
                return;
            }
            Thread.sleep(Duration.ofNanos(Math.min(left, 20_000_000L)));
        }
    }

    /// Installs or removes the wire side, waking a player whose tones wait for it.
    void setSink(ToneSink newSink) {
        synchronized (lock) {
            sink = newSink;
            lock.notifyAll();
        }
    }

    /// {@return `value` clamped to `min..max`}
    private static Duration clamp(Duration value, Duration min, Duration max) {
        return value.compareTo(min) < 0 ? min : value.compareTo(max) > 0 ? max : value;
    }

    /// {@return the media section of the sender the tones go out on and the tones still queued}
    @Override
    public String toString() {
        return "DtmfSender[mid=" + sender.transceiver.mid().orElse("none") + ", toneBuffer=" + toneBuffer() + "]";
    }
}
