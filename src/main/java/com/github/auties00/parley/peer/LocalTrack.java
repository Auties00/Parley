package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.event.EventSource;
import com.github.auties00.parley.event.EventStream;
import com.github.auties00.parley.event.Subscription;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.net.ParleyRuntime;
import com.github.auties00.parley.net.ParleyThreadRole;
import com.github.auties00.parley.payload.PacketizerConfig;
import com.github.auties00.parley.timeout.Timeouts;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Function;

/// A source of encoded media the application writes into, the counterpart of a W3C `MediaStreamTrack` attached to a
/// sender.
///
/// Parley does not capture or encode: the application encodes frames with its own codec and writes them with
/// [LocalEncodedTrack#write(EncodedFrame)]; every sender the track is attached to packetizes and sends them. A
/// [forwarded track][#forwarded(String, MediaKind)] instead takes RTP packets received from another peer, as an SFU
/// does. In the other direction the track tells the encoder what the network asks for through its
/// [events][#events()]: a key frame after a picture loss indication or full intra request from the peer, the target
/// bitrate the congestion controller allocates, and the encoding parameters the application or the negotiation set.
///
/// {@snippet lang = java :
/// var video = LocalTrack.video("camera");
/// var events = video.events();            // opened first: it also gets what addTrack raises
/// peerConnection.addTrack(video, "stream-1");
/// Thread.ofVirtual().start(() -> {
///     try (events) {
///         for (var event : events) {
///             switch (event) {
///                 case LocalTrackEvent.KeyFrameRequested(var rid) -> encoder.forceKeyFrame(rid);
///                 case LocalTrackEvent.TargetBitrateChanged(var rid, var bps) -> encoder.setBitrate(rid, bps);
///                 case LocalTrackEvent.EncodingChanged(var rid, var encoding, var preference, var codec) ->
///                         encoder.configure(rid, codec, encoding, preference);
///                 case LocalTrackEvent.Ended() -> { }
///             }
///         }
///     }
/// });
/// while (capturing) {
///     var started = System.nanoTime();
///     var frame = encoder.encode(camera.grab()).withCodec(encoder.codec());
///     video.write(frame);
///     video.reportEncoded(CodecReport.of(frame.keyFrame(), Duration.ofNanos(System.nanoTime() - started)));
/// }
/// }
///
/// Each frame names the codec it was encoded with, so that the frames the encoder writes after a codec change, before
/// it follows the [LocalTrackEvent.EncodingChanged] event, are dropped rather than sent under the new codec's payload
/// type. The encode reports are optional: they fill the `totalEncodeTime` and `qpSum` members of the outbound
/// statistics. The track also measures what it is given for the `media-source` statistics: the audio level of
/// audio frames whose metadata states one, and the picture size and frame rate of video frames.
///
/// # Several senders
///
/// A track may feed senders of several connections, as an SFU fanning one encoder out does. The encoder makes one
/// stream of frames, so the track has every sender send the same codec: for each encoding, the codec of the first
/// attached sender that negotiated one. Only that sender's [LocalTrackEvent.EncodingChanged] events reach the
/// encoder, and a sender that negotiated another codec for the encoding (another payload format, or the same one at
/// another clock rate) takes none of the track's frames for it rather than sending them as a codec they are not,
/// which its peer could not decode; such a connection needs a track and encoder of its own. When the first sender is
/// detached, the next one's encoding is raised and its codec becomes the track's.
///
/// # Threading
///
/// Every method is safe for concurrent use. [LocalEncodedTrack#write(EncodedFrame)] packetizes on the calling thread
/// and hands the packets to the pacer without waiting for the network: writes start no thread. Each `addListener` call
/// starts one listener thread, from the thread factory it is given or, without one, a virtual thread.
///
/// @spec https://www.w3.org/TR/mediacapture-streams/ Media Capture and Streams
/// @spec https://www.w3.org/TR/webrtc-encoded-transform/ WebRTC Encoded Transform
public abstract sealed class LocalTrack implements AutoCloseable permits LocalEncodedTrack, LocalForwardedTrack {
    /// The track id, which `a=msid` carries.
    private final String id;
    /// The media kind.
    private final MediaKind kind;
    /// The senders the track feeds.
    private final CopyOnWriteArrayList<FrameSink> sinks = new CopyOnWriteArrayList<>();
    /// The track events; bitrate and encoding changes of one layer coalesce.
    private final EventSource<LocalTrackEvent> events = new EventSource<>(EventSource.DEFAULT_CAPACITY,
            LocalTrack::coalescingKey);
    /// The target bitrate per encoding, keyed by RTP stream id (`""` without simulcast): the lowest any sender's
    /// congestion controller allocated, so an encoder shared by several connections fits the most congested one.
    private final Map<String, Long> targets = new ConcurrentHashMap<>();
    /// The RTP stream ids of the encodings the senders send, in the order a sender first reported each, its encoding
    /// order; `""` without simulcast.
    private final List<String> encodingOrder = new CopyOnWriteArrayList<>();
    /// The target bitrate each sender allocated per encoding, keyed by the sender; guarded by [#targetLock].
    private final Map<Object, Map<String, Long>> senderTargets = new HashMap<>();
    /// Serializes the updates of [#senderTargets] with the recomputation of [#targets].
    private final Object targetLock = new Object();
    /// The last encoding change each attached sender raised, by RTP stream id (`""` without simulcast); guarded by
    /// [#encodingLock].
    private final Map<FrameSink, Map<String, LocalTrackEvent.EncodingChanged>> sinkEncodings = new HashMap<>();
    /// Serializes the updates of [#sinkEncodings] with the recomputation of [#mismatched].
    private final Object encodingLock = new Object();
    /// The senders that negotiated another codec than the track's for an encoding, by RTP stream id (`""` without
    /// simulcast), which take none of its frames for it; replaced whole under [#encodingLock], read by the writes.
    private volatile Map<String, Set<FrameSink>> mismatched = Map.of();
    /// The frames written.
    private final AtomicLong framesWritten = new AtomicLong();
    /// The frames of the source: those written, a picture written to several simulcast layers counted once.
    private final AtomicLong sourceFrames = new AtomicLong();
    /// The key frames written.
    private final AtomicLong keyFramesWritten = new AtomicLong();
    /// The frames or packets no sender took.
    private final AtomicLong framesDropped = new AtomicLong();
    /// The audio level, picture size and frame rate of the frames written.
    private final SourceMeter meter = new SourceMeter();
    /// The most layers whose encoder reports are kept, as many as a sender can have RTP stream ids.
    private static final int MAX_REPORTED_LAYERS = 16;
    /// The sums of the encoder's reports, by RTP stream id (`""` for the only or first layer).
    private final Map<String, CodecCounters> encoders = new ConcurrentHashMap<>();
    /// The encoder implementation name, or `null`.
    private volatile String encoderImplementation;
    /// The shortest time between two key frame requests the network raises for one encoding: 300 ms, the interval
    /// libwebrtc's senders keep, longer than the round trip a key frame needs on most paths.
    static final long NETWORK_KEY_FRAME_INTERVAL_NANOS = 300_000_000L;

    /// When the network last raised a key frame request, by encoding.
    private final ConcurrentHashMap<Optional<String>, Long> networkKeyFrames = new ConcurrentHashMap<>();

    /// The clock write times are measured on: that of the connection of the last sender the track was attached to.
    private volatile MonotonicClock clock = MonotonicClock.system();
    /// Whether frames are sent; changed through [#ENABLED], so only the call that enables a disabled track asks for
    /// key frames.
    private volatile boolean enabled = true;
    /// Whether the track has ended; set once, through [#ENDED].
    private volatile boolean ended;
    /// The handle [#stop()] sets [#ended] through, so concurrent calls end the track once.
    private static final VarHandle ENDED;
    /// The handle [#setEnabled(boolean)] changes [#enabled] through.
    private static final VarHandle ENABLED;

    static {
        try {
            ENDED = MethodHandles.lookup().findVarHandle(LocalTrack.class, "ended", boolean.class);
            ENABLED = MethodHandles.lookup().findVarHandle(LocalTrack.class, "enabled", boolean.class);
        } catch (ReflectiveOperationException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    /// Creates a track.
    LocalTrack(String id, MediaKind kind) {
        this.id = Objects.requireNonNull(id, "id cannot be null");
        this.kind = Objects.requireNonNull(kind, "kind cannot be null");
        if (!isMsidId(id)) {
            throw new IllegalArgumentException("a track id is 1 to 64 visible ASCII characters: " + id);
        }
    }

    /// {@return whether `id` can be an `a=msid` stream or track id: 1 to 64 visible ASCII characters}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8830.html RFC 8830: WebRTC MediaStream Identification in the Session Description Protocol
    static boolean isMsidId(String id) {
        if (id.isEmpty() || id.length() > 64) {
            return false;
        }
        for (var index = 0; index < id.length(); index++) {
            var c = id.charAt(index);
            if (c <= ' ' || c > '~') {
                return false;
            }
        }
        return true;
    }

    /// {@return a new audio track}
    ///
    /// @param id the track id, 1 to 64 visible ASCII characters, which the peer sees in `a=msid`; a connection sends
    ///           at most one track with a given id
    /// @throws IllegalArgumentException if `id` is not a valid track id
    public static LocalAudioTrack audio(String id) {
        return new LocalAudioTrack(id);
    }

    /// {@return a new video track}
    ///
    /// @param id the track id, 1 to 64 visible ASCII characters, which the peer sees in `a=msid`; a connection sends
    ///           at most one track with a given id
    /// @throws IllegalArgumentException if `id` is not a valid track id
    public static LocalVideoTrack video(String id) {
        return new LocalVideoTrack(id);
    }

    /// {@return a new track that forwards RTP packets received from another peer, as an SFU does}
    ///
    /// @param id   the track id, 1 to 64 visible ASCII characters, which the peer sees in `a=msid`; a connection
    ///             sends at most one track with a given id
    /// @param kind the media kind of the packets
    /// @throws IllegalArgumentException if `id` is not a valid track id
    public static LocalForwardedTrack forwarded(String id, MediaKind kind) {
        return new LocalForwardedTrack(id, kind);
    }

    /// {@return the track id}
    public String id() {
        return id;
    }

    /// {@return the media kind}
    public MediaKind kind() {
        return kind;
    }

    /// {@return whether written frames are sent}
    public boolean isEnabled() {
        return enabled;
    }

    /// Enables or disables the track; a disabled track drops the frames written to it, so an application whose peer
    /// must keep receiving media leaves the track enabled and writes silence or black frames instead of disabling it.
    ///
    /// The frames a disabled track drops never reach the peer, so the first video frame after it is enabled again
    /// would refer to pictures the peer never got: enabling a disabled video track raises a
    /// [LocalTrackEvent.KeyFrameRequested] for each of its encodings, as a peer's picture loss indication does. A
    /// forwarded track leaves out every packet while disabled, as [LocalForwardedTrack#drop(com.github.auties00.parley.rtp.RtpPacket)] does, so
    /// the subscriber sees no sequence gap to retransmit, and on enabling asks the source for a key frame and holds
    /// back its packets until one arrives.
    ///
    /// @param enabled whether written frames are sent
    public void setEnabled(boolean enabled) {
        var changed = ENABLED.compareAndSet(this, !enabled, enabled);
        if (changed) {
            for (var sink : sinks) {
                sink.trackEnabledChanged();
            }
        }
        var resumed = changed && enabled;
        if (resumed && kind == MediaKind.VIDEO) {
            for (var rid : encodingIds()) {
                requestKeyFrame(rid);
            }
        }
    }

    /// {@return the RTP stream ids of the encodings the attached senders send, an empty optional standing for the
    /// only one; a single empty optional when no sender has reported an encoding yet}
    private List<Optional<String>> encodingIds() {
        var rids = new java.util.TreeSet<String>();
        synchronized (encodingLock) {
            sinkEncodings.values().forEach(changes -> rids.addAll(changes.keySet()));
        }
        if (rids.isEmpty()) {
            return List.of(Optional.empty());
        }
        return rids.stream().map(rid -> rid.isEmpty() ? Optional.<String>empty() : Optional.of(rid)).toList();
    }

    /// {@return whether the track has ended}
    public boolean isEnded() {
        return ended;
    }

    /// {@return whether a frame written now may be sent: the track is enabled, not ended, and attached to a
    /// sender whose transceiver is negotiated to send and has an encoding that sends media (active, no cap of `0`);
    /// a frame is still dropped when its own layer is inactive or it is of another codec than the layer sends}
    public boolean isSending() {
        if (!enabled || ended) {
            return false;
        }
        for (var sink : sinks) {
            if (sink.isSending()) {
                return true;
            }
        }
        return false;
    }

    /// Ends the track: writes fail from now on, its senders send nothing more, and its event streams end after an
    /// [LocalTrackEvent.Ended] event. Idempotent.
    public void stop() {
        if (ENDED.compareAndSet(this, false, true)) {
            events.publish(new LocalTrackEvent.Ended());
            events.end();
            for (var sink : sinks) {
                sink.trackEnded();
            }
        }
    }

    /// Ends the track, as [#stop()] does, so a track that serves one scope, such as a relay forwarding one publisher
    /// to one subscriber, can be a try-with-resources resource. Closing the connections the track feeds does not end
    /// it: a track belongs to no connection. Idempotent.
    @Override
    public void close() {
        stop();
    }

    /// Writes a frame to one encoding, or to the first one when `rid` is empty.
    void writeFrame(EncodedFrame frame, Optional<String> rid) {
        Objects.requireNonNull(frame, "frame cannot be null");
        if (frame.kind() != kind) {
            throw new IllegalArgumentException("a " + kind + " track cannot carry a " + frame.kind() + " frame");
        }
        if (kind == MediaKind.AUDIO && frame.data().remaining() > PacketizerConfig.AUDIO_PAYLOAD_SIZE) {
            throw new IllegalArgumentException("an audio frame of " + frame.data().remaining()
                    + " bytes exceeds the largest RTP payload, " + PacketizerConfig.AUDIO_PAYLOAD_SIZE + " bytes");
        }
        checkNotEnded();
        if (meter.record(frame, clock.nanos(), clockRate())) {
            sourceFrames.incrementAndGet();
        }
        framesWritten.incrementAndGet();
        if (frame.keyFrame()) {
            keyFramesWritten.incrementAndGet();
        }
        var taken = false;
        if (enabled) {
            var excluded = mismatched;
            for (var sink : sinks) {
                if (excluded.isEmpty() || !excluded.getOrDefault(sink.encodingOf(rid), Set.of()).contains(sink)) {
                    taken |= sink.accept(frame, rid);
                }
            }
        }
        if (!taken) {
            framesDropped.incrementAndGet();
        }
    }

    /// Forwards a packet to every sender the track is attached to, counting it as dropped when none takes it; a
    /// disabled track leaves the packet out instead, closing its number as [#dropForwarded(FrameSink.Forwarded)]
    /// does, and holds the source back until a key frame once it is enabled again.
    void forward(FrameSink.Forwarded packet) {
        checkNotEnded();
        framesWritten.incrementAndGet();
        var taken = false;
        for (var sink : sinks) {
            if (enabled) {
                taken |= sink.forward(packet);
            } else {
                sink.pause(packet);
            }
        }
        if (!taken) {
            framesDropped.incrementAndGet();
        }
    }

    /// Leaves out a packet on every sender the track is attached to, closing its number in the stream of each.
    void dropForwarded(FrameSink.Forwarded packet) {
        checkNotEnded();
        for (var sink : sinks) {
            sink.drop(packet);
        }
    }

    /// Fails when the track has ended.
    private void checkNotEnded() {
        if (ended) {
            throw new IllegalStateException("the track has ended");
        }
    }

    /// {@return a stream of the track's events: key frame requests, target bitrates, encoding changes and the end}
    ///
    /// The first stream opened also gets every event raised since the track was created.
    public EventStream<LocalTrackEvent> events() {
        return events.open();
    }

    /// Calls `listener` with every event of [#events()], in order, on a thread of its own from the
    /// [ParleyThreadRole#LISTENER] role of [ParleyRuntime#defaults()], a virtual thread named `parley-listener-<n>`.
    ///
    /// A track belongs to no connection until it is added to one, so the listener's thread does not come from a
    /// connection's configured factory; [#addListener(Consumer, ParleyRuntime)] and
    /// [#addListener(Consumer, ThreadFactory)] name where it comes from. The first stream
    /// or listener of the track also gets the events raised before it.
    ///
    /// The listener queues at most [EventSource#DEFAULT_CAPACITY] events it has not handled yet: one that
    /// falls further behind (blocked on a signaling write, a decoder or a lock) loses the oldest, which
    /// [Subscription#dropped()] counts.
    ///
    /// @param listener the listener; one that throws a [RuntimeException] is logged and keeps receiving the
    ///                 following events
    /// @return the registration, which stops the listener when closed
    public Subscription addListener(Consumer<? super LocalTrackEvent> listener) {
        return addListener(listener, ParleyRuntime.defaults());
    }

    /// Calls `listener` with every event of [#events()], in order, on a thread of the [ParleyThreadRole#LISTENER]
    /// role of `runtime`; the first stream or listener of the track also gets the events raised before it.
    ///
    /// The listener queues at most [EventSource#DEFAULT_CAPACITY] events it has not handled yet: one that
    /// falls further behind (blocked on a signaling write, a decoder or a lock) loses the oldest, which
    /// [Subscription#dropped()] counts.
    ///
    /// @param listener the listener; one that throws a [RuntimeException] is logged and keeps receiving the
    ///                 following events
    /// @param runtime  the runtime the listener's thread comes from
    /// @return the registration, which stops the listener when closed
    /// @throws IllegalStateException if the runtime's factory refuses to create the thread
    public Subscription addListener(Consumer<? super LocalTrackEvent> listener, ParleyRuntime runtime) {
        Objects.requireNonNull(runtime, "runtime cannot be null");
        return addListener(listener, runtime.threads(ParleyThreadRole.LISTENER));
    }

    /// Calls `listener` with every event of [#events()], in order, on one thread `threads` creates; the first
    /// stream or listener of the track also gets the events raised before it.
    ///
    /// The listener queues at most [EventSource#DEFAULT_CAPACITY] events it has not handled yet: one that
    /// falls further behind (blocked on a signaling write, a decoder or a lock) loses the oldest, which
    /// [Subscription#dropped()] counts.
    ///
    /// @param listener the listener; one that throws a [RuntimeException] is logged and keeps receiving the
    ///                 following events
    /// @param threads  the factory of the listener's thread
    /// @return the registration, which stops the listener when closed
    /// @throws IllegalStateException if `threads` refuses to create the thread
    public Subscription addListener(Consumer<? super LocalTrackEvent> listener, ThreadFactory threads) {
        return events.addListener(listener, threads);
    }

    /// Waits for the next key frame request raised after this call.
    ///
    /// The wait does not consume the events raised before it: the first stream or listener the application opens
    /// still gets them. The end of the track follows the
    /// [end-of-stream contract][com.github.auties00.parley.event##end-of-stream-heading], so a loop that waits for
    /// requests stops when the track ends instead of returning at once on every call.
    ///
    /// @param timeout the longest time to wait
    /// @return the request, or an empty optional when the timeout elapsed first
    /// @throws InterruptedException   if the calling thread is interrupted while waiting
    /// @throws NoSuchElementException if the track ended, before the call or while it waited
    public Optional<LocalTrackEvent.KeyFrameRequested> awaitKeyFrameRequest(Duration timeout)
            throws InterruptedException {
        Objects.requireNonNull(timeout, "timeout cannot be null");
        var deadline = Timeouts.deadline(System.nanoTime(), timeout);
        var stream = events.openWithoutBacklog();
        try (stream) {
            while (true) {
                var event = stream.next(Duration.ofNanos(Math.max(0, deadline - System.nanoTime())));
                if (event.isEmpty()) {
                    return Optional.empty();
                }
                if (event.get() instanceof LocalTrackEvent.KeyFrameRequested request) {
                    return Optional.of(request);
                }
            }
        }
    }

    /// {@return the last target bitrate allocated to the track's only or first encoding, in bits per second, or an
    /// empty optional before the first estimate}
    ///
    /// The target is what the encoder may produce: the encoding's share of the congestion controller's estimate,
    /// less the RTP headers and extensions, retransmissions and FEC its stream sends on top of the encoded frames,
    /// measured from the stream's own traffic, and at most what the codec it sends lets the peer receive: for Opus the
    /// `maxaveragebitrate` of the peer's format, else 510 kbit/s (RFC 7587 section 7.1) for an encoding with a
    /// [maxBitrate][Encoding#maxBitrate()] and 32 kbit/s per channel for one without. The first encoding is the
    /// first of the sender's encodings, in the order of its send parameters, that has a target;
    /// [#targetBitrate(String)] reads the others.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7587.html RFC 7587: RTP Payload Format for the Opus Speech and Audio Codec
    public OptionalLong targetBitrate() {
        var value = targets.get("");
        for (var rid : encodingOrder) {
            if (value != null) {
                break;
            }
            value = targets.get(rid);
        }
        return value == null ? OptionalLong.empty() : OptionalLong.of(value);
    }

    /// {@return the last target bitrate allocated to the encoding named `rid`, or an empty optional before the first
    /// estimate}
    ///
    /// @param rid the RTP stream id
    public OptionalLong targetBitrate(String rid) {
        var value = targets.get(Objects.requireNonNull(rid, "rid cannot be null"));
        return value == null ? OptionalLong.empty() : OptionalLong.of(value);
    }

    /// Reports what the application's encoder did with one frame, for the `totalEncodeTime`, `qpSum` and
    /// `totalEncodedBytesTarget` of the outbound statistics of the report's layer.
    ///
    /// Reports for more than sixteen distinct layers are ignored, as no sender has more, and the statistics of an
    /// audio track leave these members out, as webrtc-stats requires.
    ///
    /// @param report the frame's encode report
    public void reportEncoded(CodecReport report) {
        Objects.requireNonNull(report, "report cannot be null");
        var key = report.rid().orElse("");
        var counters = encoders.get(key);
        if (counters == null) {
            if (encoders.size() >= MAX_REPORTED_LAYERS) {
                return;
            }
            counters = encoders.computeIfAbsent(key, ignored -> new CodecCounters());
        }
        counters.add(report);
    }

    /// Names the application's encoder, the `encoderImplementation` of the outbound statistics; the statistics of an
    /// audio track leave it out, as webrtc-stats requires.
    ///
    /// @param name the implementation name, such as `libvpx`
    public void setEncoderImplementation(String name) {
        encoderImplementation = Objects.requireNonNull(name, "name cannot be null");
    }

    /// {@return the encoder reports of the layer named `rid` (`""` for the only or first layer), with the
    /// implementation name}
    CodecCounters.Snapshot encoderStatistics(String rid) {
        return encoderStatistics(rid, written -> written.orElse(""));
    }

    /// {@return the encoder reports a sender files under its encoding named `encoding`, with the implementation
    /// name: those whose RTP stream id `encodingOf` maps to it, as the sender maps the frames written for that id}
    ///
    /// A report without an RTP stream id belongs to the first encoding, whatever its id, and once the peer refuses
    /// simulcast a report for the first encoding's former id belongs to the sole encoding, which has none.
    ///
    /// @param encodingOf the sender's mapping from the RTP stream id a frame is written for to its encoding's
    CodecCounters.Snapshot encoderStatistics(String encoding, Function<Optional<String>, String> encodingOf) {
        var snapshot = new CodecCounters.Snapshot(OptionalLong.empty(), OptionalLong.empty(), OptionalDouble.empty(),
                OptionalLong.empty(), Optional.ofNullable(encoderImplementation), OptionalLong.empty());
        for (var entry : encoders.entrySet()) {
            var rid = entry.getKey();
            if (encodingOf.apply(rid.isEmpty() ? Optional.empty() : Optional.of(rid)).equals(encoding)) {
                snapshot = snapshot.plus(entry.getValue().snapshot());
            }
        }
        return snapshot;
    }

    /// {@return the frames (or, for a forwarded track, media packets) written to the track, those
    /// [#framesDropped()] counts included}
    public long framesWritten() {
        return framesWritten.get();
    }

    /// {@return the frames the source produced, the `frames` of the W3C media source statistics: the frames written,
    /// with a picture written once per simulcast layer counted once}
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    long sourceFrames() {
        return sourceFrames.get();
    }

    /// {@return the key frames written to the track}
    long keyFramesWritten() {
        return keyFramesWritten.get();
    }

    /// {@return the frames (or, for a forwarded track, media packets) written that no sender took: the track was
    /// disabled, attached to no sender, its senders were not negotiated or not sending, the layer was inactive, or
    /// the frame was of another codec than the layer sends}
    public long framesDropped() {
        return framesDropped.get();
    }

    /// Attaches a sender, whose connection's clock times the writes from now on.
    void attach(FrameSink sink, MonotonicClock sinkClock) {
        clock = Objects.requireNonNull(sinkClock);
        sinks.addIfAbsent(sink);
    }

    /// {@return the RTP clock rate of the first attached sender that negotiated a codec}
    private OptionalInt clockRate() {
        for (var sink : sinks) {
            var rate = sink.clockRate();
            if (rate.isPresent()) {
                return rate;
            }
        }
        return OptionalInt.empty();
    }

    /// {@return the audio level, picture size and frame rate of the frames written, now}
    SourceMeter.Snapshot sourceStatistics() {
        return meter.snapshot(clock.nanos());
    }

    /// Detaches a sender; when it set the track's codec for an encoding, the next sender's encoding is raised.
    void detach(FrameSink sink) {
        synchronized (encodingLock) {
            var leaders = leaders(Set.copyOf(sinkEncodings.getOrDefault(sink, Map.of()).keySet()));
            var removed = sinkEncodings.remove(sink) != null;
            sinks.remove(sink);
            if (removed) {
                for (var entry : leaders.entrySet()) {
                    if (entry.getValue() == sink) {
                        var next = leader(entry.getKey());
                        if (next != null && !ended) {
                            events.publish(sinkEncodings.get(next).get(entry.getKey()));
                        }
                    }
                }
                recomputeMismatched();
            }
        }
    }

    /// {@return the sender that sets the track's codec for each of `rids`}; the caller holds [#encodingLock]
    private Map<String, FrameSink> leaders(Set<String> rids) {
        var result = new HashMap<String, FrameSink>();
        for (var rid : rids) {
            var leader = leader(rid);
            if (leader != null) {
                result.put(rid, leader);
            }
        }
        return result;
    }

    /// {@return the sender that sets the track's codec for encoding `rid`: the first attached that negotiated a
    /// codec for it, else the first that raised its encoding, or `null` when none did}; the caller holds
    /// [#encodingLock]
    private FrameSink leader(String rid) {
        FrameSink first = null;
        for (var sink : sinks) {
            var change = sinkEncodings.getOrDefault(sink, Map.of()).get(rid);
            if (change == null) {
                continue;
            }
            if (change.codec().isPresent()) {
                return sink;
            }
            if (first == null) {
                first = sink;
            }
        }
        return first;
    }

    /// Recomputes [#mismatched] from the codecs the senders negotiated; the caller holds [#encodingLock].
    private void recomputeMismatched() {
        var result = new HashMap<String, Set<FrameSink>>();
        var rids = new java.util.HashSet<String>();
        sinkEncodings.values().forEach(changes -> rids.addAll(changes.keySet()));
        for (var rid : rids) {
            var leader = leader(rid);
            var codec = leader == null ? Optional.<Codec>empty() : sinkEncodings.get(leader).get(rid).codec();
            if (codec.isEmpty()) {
                continue;
            }
            for (var entry : sinkEncodings.entrySet()) {
                var change = entry.getValue().get(rid);
                if (change != null && change.codec().isPresent() && !sameCodec(change.codec().get(), codec.get())) {
                    result.computeIfAbsent(rid, ignored -> new java.util.HashSet<>()).add(entry.getKey());
                }
            }
        }
        var copy = new HashMap<String, Set<FrameSink>>();
        result.forEach((rid, set) -> copy.put(rid, Set.copyOf(set)));
        mismatched = Map.copyOf(copy);
    }

    /// {@return whether two negotiated codecs make the same stream of frames: the same codec by
    /// [Codec#matches(Codec)], which includes the clock rate}
    private static boolean sameCodec(Codec a, Codec b) {
        return CodecCatalog.matches(a, b);
    }

    /// Raises a key frame request for an encoding.
    void requestKeyFrame(Optional<String> rid) {
        if (!ended) {
            events.publish(new LocalTrackEvent.KeyFrameRequested(rid));
        }
    }

    /// Raises a key frame request the network asked for (a peer's PLI or FIR, or a forwarded source waiting for a
    /// switch point), unless one for the same encoding was raised less than
    /// [#NETWORK_KEY_FRAME_INTERVAL_NANOS] ago: the key frame the earlier request brings answers this one too, and a
    /// peer repeating its request per packet would otherwise make the encoder send key frames back to back.
    void requestKeyFrameFromNetwork(Optional<String> rid) {
        var now = clock.nanos();
        var raise = new boolean[1];
        networkKeyFrames.compute(rid, (_, last) -> {
            if (last != null && now - last < NETWORK_KEY_FRAME_INTERVAL_NANOS) {
                return last;
            }
            raise[0] = true;
            return now;
        });
        if (raise[0]) {
            requestKeyFrame(rid);
        }
    }

    /// Records the target bitrate a sender's congestion controller allocated to an encoding, and raises the
    /// encoding's new target, the lowest of its senders' targets, when it changed.
    ///
    /// @param sender        the sender, one per connection the track is attached to
    /// @param rid           the encoding
    /// @param bitsPerSecond the target
    void updateTargetBitrate(Object sender, Optional<String> rid, long bitsPerSecond) {
        var key = rid.orElse("");
        synchronized (targetLock) {
            senderTargets.computeIfAbsent(sender, ignored -> new HashMap<>()).put(key, bitsPerSecond);
            recomputeTarget(key);
        }
    }

    /// Forgets the targets of a sender that no longer sends the track, so its last allocation stops holding the
    /// encoder down, and raises the targets that changed.
    void dropTargets(Object sender) {
        synchronized (targetLock) {
            var dropped = senderTargets.remove(sender);
            if (dropped != null) {
                dropped.keySet().forEach(this::recomputeTarget);
            }
        }
    }

    /// Forgets what a sender reported for the encodings it no longer sends after a negotiation pruned its layers: its
    /// targets, so the encoding's target falls back to the other senders' or disappears, and its encoding parameters,
    /// raising the next sender's for an encoding it set the codec of.
    ///
    /// @param sink   the sender's sink
    /// @param sender the sender, as it records its targets
    /// @param rids   the RTP stream ids the sender still sends, `""` without simulcast
    void retainEncodings(FrameSink sink, Object sender, Set<String> rids) {
        synchronized (targetLock) {
            var values = senderTargets.get(sender);
            if (values != null) {
                var removed = new java.util.ArrayList<String>();
                values.keySet().removeIf(rid -> !rids.contains(rid) && removed.add(rid));
                if (values.isEmpty()) {
                    senderTargets.remove(sender);
                }
                removed.forEach(this::recomputeTarget);
            }
        }
        synchronized (encodingLock) {
            var changes = sinkEncodings.get(sink);
            if (changes == null) {
                return;
            }
            var removed = new java.util.HashSet<String>(changes.keySet());
            removed.removeAll(rids);
            if (removed.isEmpty()) {
                return;
            }
            var leaders = leaders(removed);
            changes.keySet().removeAll(removed);
            for (var entry : leaders.entrySet()) {
                if (entry.getValue() == sink) {
                    var next = leader(entry.getKey());
                    if (next != null && !ended) {
                        events.publish(sinkEncodings.get(next).get(entry.getKey()));
                    }
                }
            }
            recomputeMismatched();
        }
    }

    /// {@return the target a sender allocated to an encoding, or an empty optional before its first estimate}
    ///
    /// @param sender the sender
    /// @param rid    the RTP stream id, `""` without simulcast
    OptionalLong senderTarget(Object sender, String rid) {
        synchronized (targetLock) {
            var value = senderTargets.getOrDefault(sender, Map.of()).get(rid);
            return value == null ? OptionalLong.empty() : OptionalLong.of(value);
        }
    }

    /// Sets the target of an encoding to the lowest its senders allocated and raises it when it changed; the caller
    /// holds [#targetLock].
    private void recomputeTarget(String rid) {
        var lowest = senderTargets.values().stream().map(values -> values.get(rid)).filter(Objects::nonNull)
                .min(Long::compare);
        if (lowest.isEmpty()) {
            targets.remove(rid);
            return;
        }
        var previous = targets.put(rid, lowest.get());
        if (!ended && (previous == null || !previous.equals(lowest.get()))) {
            events.publish(new LocalTrackEvent.TargetBitrateChanged(rid.isEmpty() ? Optional.empty()
                    : Optional.of(rid), lowest.get()));
        }
    }

    /// Records the parameters of an encoding a sender sends, with the codec it sends, and raises them when the sender
    /// sets the track's codec for the encoding (see the class documentation).
    void encodingChanged(FrameSink sink, Optional<String> rid, Encoding encoding,
                         Optional<DegradationPreference> preference, Optional<Codec> codec) {
        var change = new LocalTrackEvent.EncodingChanged(rid, encoding, preference, codec);
        var key = rid.orElse("");
        synchronized (encodingLock) {
            if (!sinks.contains(sink)) {
                return;
            }
            if (!encodingOrder.contains(key)) {
                encodingOrder.add(key);
            }
            var previousLeader = leader(key);
            sinkEncodings.computeIfAbsent(sink, ignored -> new HashMap<>()).put(key, change);
            var leader = leader(key);
            recomputeMismatched();
            if (ended) {
                return;
            }
            if (leader == sink) {
                events.publish(change);
            } else if (leader != previousLeader && leader != null) {
                events.publish(sinkEncodings.get(leader).get(key));
            }
        }
    }

    /// {@return the key under which an event replaces an undelivered one of the same layer}
    private static Optional<?> coalescingKey(LocalTrackEvent event) {
        return switch (event) {
            case LocalTrackEvent.TargetBitrateChanged(var rid, var ignored) -> Optional.of(List.of("bitrate", rid));
            case LocalTrackEvent.EncodingChanged(var rid, var _, var _, var _) -> Optional.of(List.of("encoding", rid));
            case LocalTrackEvent.KeyFrameRequested ignored -> Optional.empty();
            case LocalTrackEvent.Ended ignored -> Optional.empty();
        };
    }

    /// {@return the kind and id of the track}
    @Override
    public String toString() {
        return getClass().getSimpleName() + "[id=" + id + "]";
    }
}
