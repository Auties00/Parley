package com.github.auties00.parley.peer;

import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.event.Subscription;
import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.RtpPacket;

import java.lang.ref.WeakReference;
import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;

/// The media a receiver gets from the peer, the counterpart of a W3C remote `MediaStreamTrack`: encoded frames the
/// application decodes, or raw RTP packets an SFU forwards.
///
/// The [mode][#mode()] decides what the track delivers:
///
/// - [RemoteTrackMode#JITTER_BUFFERED]: [#frames()] streams encoded frames in decode order after the jitter buffer
///   (video frames once complete and decodable, audio frames at their playout time); for audio, [#playout()] also
///   streams the gaps the application must conceal.
/// - [RemoteTrackMode#RAW_PACKETS]: [#packets()] streams each RTP packet as it arrives, after SRTP and retransmission
///   recovery, with the RTP stream id of its simulcast layer, its codec and its header extension map, ready for
///   [LocalForwardedTrack#write(RemoteTrack.Packet)]; the media stream's sequence numbers spent on FEC or padding
///   arrive in order among them as packets without [media][Packet#media()].
///
/// {@snippet lang = java :
/// var track = transceiver.receiver().track();
/// try (var frames = track.frames()) {
///     for (var frame : frames) {      // ends when the track ends
///         var started = System.nanoTime();
///         decoder.decode(frame);
///         track.reportDecoded(CodecReport.of(frame.keyFrame(), Duration.ofNanos(System.nanoTime() - started)));
///     }
/// }
/// }
///
/// The decode reports are optional: they fill the `framesDecoded`, `keyFramesDecoded`, `totalDecodeTime` and
/// `qpSum` members of the inbound statistics, which Parley cannot measure since it does not decode.
///
/// Each stream holds at most [EventSource#DEFAULT_CAPACITY] undelivered items; when the application reads too slowly
/// the oldest are dropped and counted in [EventStream#dropped()]. The first stream of each kind opened also gets
/// the last [#BACKLOG_CAPACITY] items the track received before it was opened: a track nobody reads (an audio-only
/// application's video, a layer an SFU never forwards) keeps only that many frames or packets, and a late reader
/// starts close to live media instead of seconds behind.
///
/// # Events
///
/// A track starts muted. [#events()] raises [RemoteTrackEvent.Unmuted] when RTP arrives while it is muted,
/// [RemoteTrackEvent.Muted] when the peer sends an RTCP BYE or a negotiation stops its sending direction, and
/// [RemoteTrackEvent.Ended] when its transceiver stops or the connection closes; every stream of the track ends
/// then. An audio track in `JITTER_BUFFERED` mode also raises [RemoteTrackEvent.ToneReceived] for each DTMF tone the
/// peer sends as an RFC 4733 telephone event.
///
/// # Threading
///
/// Every method is safe for concurrent use; each stream is meant for one reader.
///
/// @spec https://www.w3.org/TR/mediacapture-streams/ Media Capture and Streams
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.rfc-editor.org/rfc/rfc4733.html RFC 4733: RTP Payload for DTMF Digits, Telephony Tones, and Telephony Signals
public final class RemoteTrack {
    /// A received RTP packet, as [RemoteTrack#packets()] delivers it, or a sequence number of the media stream that
    /// carried no media.
    ///
    /// The peer spends numbers of its media stream on packets the receiver consumes itself: ULPFEC packets in RED,
    /// which repair lost media, and padding-only packets, which probe the bandwidth. Each arrives as a packet with
    /// [#media()] `false`, whose [#packet()] is a header with the stream's SSRC and the sequence number, the payload
    /// type of the last media packet, no payload and no [#codec()]; a reader that keeps media skips it. A forwarder
    /// passes it to [LocalForwardedTrack#write(RemoteTrack.Packet)] or [LocalForwardedTrack#drop(RemoteTrack.Packet)]
    /// like any other packet: both close the number on every sender, which never forwards it, so a subscriber sees no
    /// gap it would ask to retransmit.
    ///
    /// @param packet       a copy of the packet, which the reader owns
    /// @param rid          the RTP stream id of the simulcast layer it belongs to, or an empty optional
    /// @param arrivalNanos when it arrived, in the connection's monotonic clock
    /// @param codec        the codec its payload type was negotiated for, or an empty optional for a payload type
    ///                     the receiver did not negotiate and for a packet without media
    /// @param extensions   the header extension ids negotiated on the receiving section, mapped to their URIs, so a
    ///                     forwarder can renumber them for another peer
    /// @param media        whether the packet carries media; `false` for a sequence number spent on FEC or padding
    /// @spec https://www.rfc-editor.org/rfc/rfc5109.html RFC 5109: RTP Payload Format for Generic Forward Error Correction
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    public record Packet(RtpPacket packet, Optional<String> rid, long arrivalNanos, Optional<Codec> codec,
                         Map<Integer, URI> extensions, boolean media) {
        /// Creates the packet, copying the map.
        ///
        /// @param packet       the packet
        /// @param rid          the layer, or an empty optional
        /// @param arrivalNanos the arrival time
        /// @param codec        the codec, or an empty optional
        /// @param extensions   the extension map
        /// @param media        whether the packet carries media
        public Packet {
            Objects.requireNonNull(packet, "packet cannot be null");
            Objects.requireNonNull(rid, "rid cannot be null");
            Objects.requireNonNull(codec, "codec cannot be null");
            extensions = Map.copyOf(extensions);
        }
    }

    /// The track id: a random UUID, never the peer's `a=msid`, as webrtc-pc requires of a receiver's track.
    private final String id;
    /// The media kind.
    private final MediaKind kind;
    /// The delivery mode.
    private final RemoteTrackMode mode;
    /// The frames, in `JITTER_BUFFERED` mode; `null` otherwise.
    private final EventSource<EncodedFrame> frames;
    /// The audio playout outcomes, for an audio track in `JITTER_BUFFERED` mode; `null` otherwise.
    private final EventSource<AudioPlayout> playout;
    /// The packets, in `RAW_PACKETS` mode; `null` otherwise.
    private final EventSource<Packet> packets;
    /// The mute, unmute and end events.
    private final EventSource<RemoteTrackEvent> events = new EventSource<>();
    /// The factory of the listeners' threads, the connection's.
    private final ThreadFactory threadFactory;
    /// Asks the peer for a key frame on the track's streams.
    private final Runnable keyFrameRequest;
    /// Whether a stream of [#frames] was opened, so that the backlog is claimed.
    private final AtomicBoolean framesOpened = new AtomicBoolean();
    /// The open video frame streams with the drop count each had when last checked, so a stream whose reader fell
    /// behind and lost frames gets a key frame to resume from; the ended ones are pruned when a stream opens and
    /// when a frame is delivered.
    private final CopyOnWriteArrayList<WatchedStream> watchedFrames =
            new CopyOnWriteArrayList<>();
    /// When the last key frame was asked for after a frame stream overflowed, in [System#nanoTime()] nanoseconds;
    /// [Long#MIN_VALUE] before the first.
    private final AtomicLong lastOverflowRequest =
            new AtomicLong(Long.MIN_VALUE);
    /// Guards the transitions of [#muted] and [#ended].
    private final Object stateLock = new Object();
    /// The sums of the decoder's reports.
    private final CodecCounters decoder = new CodecCounters();
    /// Whether the track has received nothing since it was created or last muted.
    private volatile boolean muted = true;
    /// Whether the track has ended.
    private volatile boolean ended;
    /// Whether the applied descriptions let the peer send, so that a received packet unmutes the track; set by the
    /// negotiation.
    private volatile boolean mediaExpected = true;

    /// The most frames, playout outcomes or packets a track keeps for the first stream of each kind before it is
    /// opened: about two seconds of 30 fps video or one second of 20 ms audio.
    public static final int BACKLOG_CAPACITY = 64;

    /// The shortest time between two key frame requests made because a video frame stream overflowed, so a reader
    /// that keeps falling behind does not flood the peer with PLIs.
    static final Duration OVERFLOW_REQUEST_INTERVAL = Duration.ofSeconds(1);

    /// An open video frame stream with the drop count it had when last checked.
    ///
    /// The stream is held weakly: a closed stream is unregistered from its source, so the track must not keep it
    /// reachable until the next frame arrives, which may be never.
    ///
    /// @param stream  the stream, cleared once nothing else holds it
    /// @param checked the drop count last seen
    private record WatchedStream(WeakReference<EventStream<EncodedFrame>> stream, AtomicLong checked) {
        /// {@return whether the stream has ended or was collected}
        boolean isEnded() {
            var current = stream.get();
            return current == null || current.isEnded();
        }
    }

    /// Creates a track whose listeners run on threads of `threadFactory`.
    ///
    /// @param keyFrameRequest asks the peer for a key frame, run when a video frame stream opens part way through a
    ///                        group of pictures
    RemoteTrack(String id, MediaKind kind, RemoteTrackMode mode, ThreadFactory threadFactory,
                Runnable keyFrameRequest) {
        this.id = Objects.requireNonNull(id);
        this.kind = Objects.requireNonNull(kind);
        this.mode = Objects.requireNonNull(mode);
        this.threadFactory = Objects.requireNonNull(threadFactory);
        this.keyFrameRequest = Objects.requireNonNull(keyFrameRequest);
        var buffered = mode == RemoteTrackMode.JITTER_BUFFERED;
        this.frames = buffered ? media() : null;
        this.playout = buffered && kind == MediaKind.AUDIO ? media() : null;
        this.packets = buffered ? null : media();
    }

    /// {@return a source of media items whose backlog holds [#BACKLOG_CAPACITY] items}
    private static <T> EventSource<T> media() {
        return new EventSource<>(EventSource.DEFAULT_CAPACITY, BACKLOG_CAPACITY, ignored -> Optional.empty());
    }

    /// Reports what the application's decoder did with one frame, for the `framesDecoded`, `keyFramesDecoded`,
    /// `totalDecodeTime` and `qpSum` of the inbound statistics of the track's streams.
    ///
    /// @param report the frame's decode report; its RTP stream id is ignored
    public void reportDecoded(CodecReport report) {
        decoder.add(Objects.requireNonNull(report, "report cannot be null"));
    }

    /// Names the application's decoder, the `decoderImplementation` of the inbound statistics; the statistics of an
    /// audio track leave it out, as webrtc-stats requires.
    ///
    /// @param name the implementation name, such as `libdav1d`
    public void setDecoderImplementation(String name) {
        decoder.implementation(Objects.requireNonNull(name, "name cannot be null"));
    }

    /// {@return the sums of the decoder's reports}
    CodecCounters.Snapshot decoderStatistics() {
        return decoder.snapshot();
    }

    /// {@return the track id}
    public String id() {
        return id;
    }

    /// {@return the media kind}
    public MediaKind kind() {
        return kind;
    }

    /// {@return the delivery mode}
    public RemoteTrackMode mode() {
        return mode;
    }

    /// {@return whether the track is muted: nothing has arrived yet, or the peer stopped sending}
    public boolean isMuted() {
        return muted;
    }

    /// {@return whether the track has ended: its transceiver stopped or the connection closed}
    public boolean isEnded() {
        return ended;
    }

    /// Opens a stream of the encoded frames, in decode order, ending when the track ends.
    ///
    /// For audio, the gaps [#playout()] reports are skipped. A video stream that may start after a key frame it
    /// does not hold, because it is not the first one opened or because the backlog dropped frames before it was
    /// opened, asks the peer for a key frame, as [RtpReceiver#requestKeyFrame()] does, so its reader can start
    /// decoding without waiting for the peer's next periodic one. So does a video stream whose reader falls behind
    /// by more than [EventSource#DEFAULT_CAPACITY] frames and loses the oldest, at most once per second, so the
    /// reader can resume from a key frame instead of decoding delta frames whose references were dropped.
    ///
    /// @return the stream, which the caller should close when done
    /// @throws InvalidStateException if the mode is not `JITTER_BUFFERED`
    public EventStream<EncodedFrame> frames() {
        requireMode(RemoteTrackMode.JITTER_BUFFERED);
        var stream = frames.open();
        if (kind == MediaKind.VIDEO) {
            var dropped = stream.dropped();
            if (framesOpened.getAndSet(true) || dropped > 0) {
                keyFrameRequest.run();
            }
            watchedFrames.removeIf(WatchedStream::isEnded);
            watchedFrames.add(new WatchedStream(new WeakReference<>(stream), new AtomicLong(dropped)));
        }
        return stream;
    }

    /// Opens a stream of the playout outcomes of an audio track: a frame to decode, a gap to conceal, or silence
    /// while the peer sends no audio (DTX), one per packet time, ending when the track ends.
    ///
    /// @return the stream, which the caller should close when done
    /// @throws InvalidStateException if the track is not an audio track in `JITTER_BUFFERED` mode
    public EventStream<AudioPlayout> playout() {
        requireMode(RemoteTrackMode.JITTER_BUFFERED);
        if (playout == null) {
            throw new InvalidStateException("only an audio track has playout outcomes");
        }
        return playout.open();
    }

    /// Opens a stream of the RTP packets as they arrive, ending when the track ends.
    ///
    /// @return the stream, which the caller should close when done
    /// @throws InvalidStateException if the mode is not `RAW_PACKETS`
    public EventStream<Packet> packets() {
        requireMode(RemoteTrackMode.RAW_PACKETS);
        return packets.open();
    }

    /// {@return a stream of the track's mute, unmute and end events}
    ///
    /// The first stream opened also gets the events raised since the track was created.
    public EventStream<RemoteTrackEvent> events() {
        return events.open();
    }

    /// Calls `listener` with every event of [#events()], in order, on a thread of the connection's configured
    /// factory; the first stream or listener of the track also gets the events raised before it.
    ///
    /// The listener queues at most [EventSource#DEFAULT_CAPACITY] events it has not handled yet: one that
    /// falls further behind (blocked on a signaling write, a decoder or a lock) loses the oldest, which
    /// [Subscription#dropped()] counts.
    ///
    /// @param listener the listener; one that throws a [RuntimeException] is logged and keeps receiving the
    ///                 following events
    /// @return the registration, which stops the listener when closed
    /// @throws IllegalStateException if the configured factory refuses to create the thread
    public Subscription addListener(Consumer<? super RemoteTrackEvent> listener) {
        return events.addListener(listener, threadFactory);
    }

    /// Fails unless the track delivers in `expected` mode.
    private void requireMode(RemoteTrackMode expected) {
        if (mode != expected) {
            throw new InvalidStateException("the track delivers in " + mode + " mode");
        }
    }

    /// Delivers an assembled frame, in `JITTER_BUFFERED` mode.
    void deliverFrame(EncodedFrame frame) {
        if (frames != null) {
            frames.publish(frame);
            if (!watchedFrames.isEmpty()) {
                checkOverflow();
            }
        }
    }

    /// Asks the peer for a key frame, at most once per [#OVERFLOW_REQUEST_INTERVAL], when a video frame stream
    /// dropped frames since the last check: its reader then holds delta frames whose references are gone, and would
    /// otherwise wait for the peer's next periodic key frame. Forgets the streams that ended.
    private void checkOverflow() {
        var overflowed = false;
        var anyEnded = false;
        for (var watched : watchedFrames) {
            var stream = watched.stream().get();
            if (stream == null || stream.isEnded()) {
                anyEnded = true;
                continue;
            }
            var dropped = stream.dropped();
            if (dropped > watched.checked().getAndSet(dropped)) {
                overflowed = true;
            }
        }
        if (anyEnded) {
            watchedFrames.removeIf(WatchedStream::isEnded);
        }
        if (!overflowed) {
            return;
        }
        var now = System.nanoTime();
        var last = lastOverflowRequest.get();
        if ((last == Long.MIN_VALUE || now - last >= OVERFLOW_REQUEST_INTERVAL.toNanos())
                && lastOverflowRequest.compareAndSet(last, now)) {
            keyFrameRequest.run();
        }
    }

    /// Delivers an audio playout outcome; a frame outcome also reaches [#frames()].
    void deliverPlayout(AudioPlayout outcome) {
        if (playout != null) {
            playout.publish(outcome);
        }
        if (outcome instanceof AudioPlayout.Frame(var frame, var ignored)) {
            deliverFrame(frame);
        }
    }

    /// Delivers a packet, in `RAW_PACKETS` mode.
    void deliverPacket(Packet packet) {
        if (packets != null) {
            packets.publish(packet);
        }
    }

    /// Notes that RTP arrived, unmuting the track if it was muted; cheap when it is not.
    void received() {
        if (!muted || !mediaExpected) {
            return;
        }
        synchronized (stateLock) {
            if (!muted || ended) {
                return;
            }
            muted = false;
            events.publish(new RemoteTrackEvent.Unmuted());
        }
    }

    /// Sets whether the applied descriptions let the peer send on this track: while they do not, a received packet,
    /// one the peer sent before it applied the exchange that stopped it, leaves the track muted.
    void expectMedia(boolean expected) {
        mediaExpected = expected;
    }

    /// Raises a received DTMF tone, unless the track ended.
    void deliverTone(RemoteTrackEvent.ToneReceived tone) {
        synchronized (stateLock) {
            if (!ended) {
                events.publish(tone);
            }
        }
    }

    /// Mutes the track, as when the peer sends a BYE or stops sending.
    void mute() {
        synchronized (stateLock) {
            if (muted || ended) {
                return;
            }
            muted = true;
            events.publish(new RemoteTrackEvent.Muted());
        }
    }

    /// Ends the track: every stream delivers what it queued, then ends; idempotent.
    void end() {
        synchronized (stateLock) {
            if (ended) {
                return;
            }
            ended = true;
            muted = true;
            events.publish(new RemoteTrackEvent.Ended());
        }
        events.end();
        if (frames != null) {
            frames.end();
        }
        if (playout != null) {
            playout.end();
        }
        if (packets != null) {
            packets.end();
        }
    }

    /// {@return the kind and id of the track}
    @Override
    public String toString() {
        return "RemoteTrack[id=" + id + ", kind=" + kind + "]";
    }
}
