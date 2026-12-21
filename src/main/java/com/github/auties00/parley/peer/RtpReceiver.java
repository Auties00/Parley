package com.github.auties00.parley.peer;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.jitter.AudioPlayout;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.net.MonotonicClock;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.AudioLevel;
import com.github.auties00.parley.rtp.extension.VideoLayersAllocation;
import com.github.auties00.parley.rtp.session.FrameTransform;
import com.github.auties00.parley.stats.StatsReport;

import java.lang.System.Logger.Level;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/// The receiving half of a transceiver, the W3C `RTCRtpReceiver`: it receives the peer's RTP streams for one media
/// section and delivers them through its [RemoteTrack].
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.w3.org/TR/webrtc-extensions/ WebRTC Extensions
/// @spec https://www.w3.org/TR/webrtc-encoded-transform/ WebRTC Encoded Transform
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc5104.html RFC 5104: Codec Control Messages in the RTP Audio-Visual Profile with Feedback (AVPF)
public final class RtpReceiver {
    private static final System.Logger LOGGER = ContextLogger.of(RtpReceiver.class);
    /// How long a source stays listed after its last packet, as the W3C specification requires.
    private static final Duration SOURCE_LIFETIME = Duration.ofSeconds(10);
    /// The least time between two removals of expired sources, one second in nanoseconds.
    private static final long PRUNE_INTERVAL_NANOS = 1_000_000_000L;
    /// The most contributing sources the receiver lists: a mixer names at most fifteen per packet (RFC 3550), so a
    /// conference that rotates its speakers stays far below it, while a peer that lists new identifiers on every
    /// packet keeps evicting the least recently heard instead of growing the table with its packet rate.
    static final int MAX_CONTRIBUTING_SOURCES = 64;
    /// The most contributing sources one RTP packet lists, the 4-bit CSRC count of RFC 3550.
    private static final int MAX_PACKET_CSRCS = 15;
    /// The slots of the table of packets waiting for their frame, a power of two.
    private static final int STAGED_SLOTS = 256;

    /// The connection the receiver belongs to.
    private final PeerConnection connection;
    /// The track the receiver delivers to.
    private final RemoteTrack track;
    /// The last packet of each synchronization source, updated in place on every packet.
    private final Map<Long, SourceState> synchronizationSources = new ConcurrentHashMap<>();
    /// The last packet of each contributing source, updated in place on every packet that lists it.
    private final Map<Long, SourceState> contributingSources = new ConcurrentHashMap<>();
    /// The synchronization source of the last packet recorded, which the next one almost always repeats, or `null`.
    private volatile SourceState lastSynchronizationSource;
    /// The last video layers allocation a received packet carried, or `null` before the first.
    private volatile VideoLayersAllocation layersAllocation;
    /// The clock of the connection, which times the sources.
    private final MonotonicClock clock;
    /// The connection's origin, through which the source timestamps become instants.
    private final ClockAnchor clockAnchor;
    /// When expired sources were last removed, in nanoseconds of [#clock].
    private final AtomicLong lastPruneNanos = new AtomicLong();
    /// Guards [#staged].
    private final Object stagedLock = new Object();
    /// The sources of the packets whose frame a jitter buffer or frame assembler has not delivered yet, or `null`
    /// before the first one; guarded by [#stagedLock].
    private StagedSources staged;
    /// The frames dropped because the encoded transform threw.
    private final AtomicLong transformFailures = new AtomicLong();
    /// The encoded transform, or `null`.
    private volatile EncodedTransform transform;
    /// The in-place transform of the frames the receiver's jitter buffers assemble.
    private volatile FrameTransform frameTransform = FrameTransform.NONE;
    /// Makes the transform run for one frame at a time, as [EncodedTransform] promises, when several receive streams of
    /// the receiver (its simulcast layers) deliver frames on threads of their own.
    private final Object transformLock = new Object();
    /// The jitter buffer target the application asked for, or `null`.
    private volatile Duration jitterBufferTarget;
    /// The transceiver the receiver belongs to; set once by its constructor, before the receiver is published.
    RtpTransceiver transceiver;

    /// Creates a receiver whose track has `trackId`.
    RtpReceiver(PeerConnection connection, MediaKind kind, String trackId, RemoteTrackMode mode) {
        this.connection = connection;
        this.track = new RemoteTrack(trackId, kind, mode, connection.configuration().threadFactory(),
                this::requestKeyFrame);
        this.clock = connection.configuration().clock();
        this.clockAnchor = connection.clockAnchor();
        lastPruneNanos.set(clock.nanos());
    }

    /// {@return the track the receiver delivers to}
    public RemoteTrack track() {
        return track;
    }

    /// {@return the ids of the remote media streams the receiver's track belongs to, the W3C associated remote
    /// streams: those the last remote description that has the peer send names for the track, empty while the peer
    /// does not send on its section}
    ///
    /// [PeerConnectionEvent.Track] reports the streams of a track when it is announced, and
    /// [PeerConnectionEvent.TrackStreamsChanged] every later change.
    public List<String> streams() {
        synchronized (connection.lock()) {
            return transceiver.remoteStreams;
        }
    }

    /// {@return the DTLS transport the receiver's RTP arrives over, the W3C `RTCRtpReceiver.transport`, or an empty
    /// optional before a local description gives the receiver's media section one: from a local offer on, the transport
    /// it proposes, then the one the answer settles}
    ///
    /// After the connection closes, the transport stays, in its closed state.
    public Optional<PeerDtlsTransport> transport() {
        return connection.transportOf(this);
    }

    /// Asks the peer for a key frame on every stream the receiver gets, the W3C
    /// `RTCRtpScriptTransformer.sendKeyFrameRequest`: an RTCP picture loss indication, or a full intra request when
    /// the peer negotiated only that.
    ///
    /// Nothing is sent before the receiver's streams exist, or when the peer negotiated neither message; requests
    /// closer together than the receive stream allows are coalesced.
    public void requestKeyFrame() {
        connection.backend().requestKeyFrame(this, Optional.empty());
    }

    /// Asks the peer for a key frame on the simulcast layer named `rid`, as [#requestKeyFrame()] does.
    ///
    /// The layer must be one [#rids()] lists. Nothing is sent before the layer's stream exists, as for
    /// [#requestKeyFrame()].
    ///
    /// @apiNote The layers change with every answer the peer and this side exchange, so a caller that relays requests
    /// across a renegotiation, as an SFU does for its subscribers, catches the [IllegalArgumentException] of a layer
    /// the peer stopped negotiating.
    ///
    /// @param rid the RTP stream id of the layer
    /// @throws IllegalArgumentException if the last answer negotiated no layer named `rid`, which is always the case
    ///                                  when the peer sends one stream without simulcast
    public void requestKeyFrame(String rid) {
        Objects.requireNonNull(rid, "rid cannot be null");
        if (!connection.receiveRids(this).contains(rid)) {
            throw new IllegalArgumentException("no layer has rid " + rid);
        }
        connection.backend().requestKeyFrame(this, Optional.of(rid));
    }

    /// {@return the RTP stream ids of the simulcast layers the last answer has the peer send to this receiver, in the
    /// order the peer listed them; empty before an answer and when the peer sends one stream without simulcast}
    ///
    /// Only a receiver whose track is in [RemoteTrackMode#RAW_PACKETS] mode accepts simulcast: one that delivers
    /// frames receives a single stream, so it lists none. These are the layers [#requestKeyFrame(String)] names and [RemoteTrack.Packet#rid()] carries: an SFU picks the
    /// one it forwards from them. A layer listed here may still be paused, or not sent yet.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8853.html RFC 8853: Using Simulcast in Session Description Protocol (SDP) and RTP Sessions
    public List<String> rids() {
        return connection.receiveRids(this);
    }

    /// {@return the negotiated parameters}
    public RtpReceiveParameters getParameters() {
        return connection.receiveParameters(this);
    }

    /// {@return the sources that sent media in the last ten seconds, the most recently heard first, the W3C
    /// `getSynchronizationSources`}
    public List<SynchronizationSource> getSynchronizationSources() {
        var cutoff = clock.nanos() - SOURCE_LIFETIME.toNanos();
        var result = new ArrayList<SynchronizationSource>();
        for (var source : synchronizationSources.values()) {
            var nanos = source.nanos;
            if (nanos > cutoff) {
                result.add(new SynchronizationSource(source.id, instantOf(nanos), source.rtpTimestamp,
                        levelOf(source.level)));
            }
        }
        result.sort(Comparator.comparing(SynchronizationSource::timestamp).reversed());
        return List.copyOf(result);
    }

    /// {@return the contributing sources a mixer listed in the last ten seconds, the most recently heard first, the W3C
    /// `getContributingSources`}
    ///
    /// @implNote This implementation lists at most the 64 most recently heard sources: the specification sets no
    /// bound, so a peer that names new identifiers on every packet would otherwise make the list grow with its packet
    /// rate, while a mixer names at most fifteen per packet.
    public List<ContributingSource> getContributingSources() {
        var cutoff = clock.nanos() - SOURCE_LIFETIME.toNanos();
        var result = new ArrayList<ContributingSource>();
        for (var source : contributingSources.values()) {
            var nanos = source.nanos;
            if (nanos > cutoff) {
                result.add(new ContributingSource(source.id, instantOf(nanos), source.rtpTimestamp,
                        levelOf(source.level)));
            }
        }
        result.sort(Comparator.comparing(ContributingSource::timestamp).reversed());
        return List.copyOf(result);
    }

    /// {@return the wall-clock instant of a reading of the connection's clock}
    private Instant instantOf(long nanos) {
        return clockAnchor.instantOf(nanos);
    }

    /// {@return a stored level, `NaN` standing for none}
    private static OptionalDouble levelOf(double level) {
        return Double.isNaN(level) ? OptionalDouble.empty() : OptionalDouble.of(level);
    }

    /// {@return the layers the peer last declared active on the streams this receiver receives, through the video
    /// layers allocation header extension; empty before the first declaration, or when the extension was not
    /// negotiated}
    ///
    /// A simulcast or SVC sender writes the declaration on each of its RTP streams when a key frame starts and when
    /// its layers change, each copy naming in [VideoLayersAllocation#rtpStreamIndex()] the stream it came on, so a
    /// selective forwarding unit learns the target bitrate, resolution and frame rate of every layer, the ones it
    /// does not receive included, before it switches between them.
    ///
    /// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/video-layers-allocation00/README.md WebRTC: Video Layers Allocation
    public Optional<VideoLayersAllocation> videoLayersAllocation() {
        return Optional.ofNullable(layersAllocation);
    }

    /// Records the video layers allocation a received packet carries; a malformed one is ignored.
    ///
    /// @param id the negotiated id of the extension, or `-1` when it was not negotiated
    void recordLayersAllocation(RtpPacket packet, int id) {
        if (id < 0) {
            return;
        }
        var value = packet.extension(id);
        if (value.isEmpty()) {
            return;
        }
        try {
            layersAllocation = VideoLayersAllocation.parse(value.get());
        } catch (RtpFormatException exception) {
            LOGGER.log(Level.DEBUG, () -> "a malformed video layers allocation was ignored: " + exception);
        }
    }

    /// {@return the jitter buffer target the application set, or an empty optional when the jitter buffer adapts on
    /// its own}
    public Optional<Duration> jitterBufferTarget() {
        return Optional.ofNullable(jitterBufferTarget);
    }

    /// Sets the playout delay the jitter buffer aims for, the W3C `jitterBufferTarget`: for audio the delay the
    /// playout buffer targets, for video the least time a frame is held after its first packet arrived.
    ///
    /// @param target the target, `0` to 4000 ms
    /// @throws IllegalArgumentException if `target` is negative or above 4000 ms
    public void setJitterBufferTarget(Duration target) {
        Objects.requireNonNull(target, "target cannot be null");
        if (target.isNegative() || target.compareTo(Duration.ofMillis(4000)) > 0) {
            throw new IllegalArgumentException("jitterBufferTarget must be within 0..4000 ms");
        }
        jitterBufferTarget = target;
        connection.backend().updateJitterBufferTarget(this, Optional.of(target));
    }

    /// Lets the jitter buffer choose its delay again.
    public void clearJitterBufferTarget() {
        jitterBufferTarget = null;
        connection.backend().updateJitterBufferTarget(this, Optional.empty());
    }

    /// {@return the encoded transform, or an empty optional when frames are delivered as assembled}
    public Optional<EncodedTransform> transform() {
        return Optional.ofNullable(transform);
    }

    /// Installs an encoded transform that runs on every assembled frame before the application reads it.
    ///
    /// @param newTransform the transform
    public void setTransform(EncodedTransform newTransform) {
        transform = Objects.requireNonNull(newTransform, "newTransform cannot be null");
    }

    /// Removes the encoded transform.
    public void clearTransform() {
        transform = null;
    }

    /// Makes the receiver's jitter buffers transform each frame in place, replacing the previous transform;
    /// [FrameTransform#NONE] removes it: a video frame once it is assembled, an audio frame, which is one payload,
    /// as its packet arrives, before the payload format reads it.
    ///
    /// The receiver hands the transform to the
    /// [playout buffers][com.github.auties00.parley.jitter.AudioPlayoutBuffer#setFrameTransform(FrameTransform)] or
    /// [frame assemblers][com.github.auties00.parley.jitter.VideoFrameAssembler#setFrameTransform(FrameTransform)] of
    /// its streams, those of a later negotiation included, so it opens what a sender's
    /// [RtpSender#setFrameTransform(FrameTransform)] sealed; it runs before the
    /// [encoded transform][#setTransform(EncodedTransform)], if there is one. A frame it drops is counted as dropped by
    /// the jitter buffer and never reaches the track. A video frame is assembled, and told a key frame or not, from
    /// the bytes as they arrived, which is why a sender's transform leaves the bytes the payload format reads as the
    /// encoder wrote them ([the frame transform contract][FrameTransform##frames-and-payload-formats-heading] names
    /// them).
    ///
    /// @param newTransform the transform; it runs on the network thread that inserts a frame's last packet, so it
    ///                     must not block
    public void setFrameTransform(FrameTransform newTransform) {
        frameTransform = Objects.requireNonNull(newTransform, "newTransform cannot be null");
        connection.backend().updateFrameTransform(this, newTransform);
    }

    /// {@return the in-place transform of the receiver's frames, [FrameTransform#NONE] when there is none}
    public FrameTransform frameTransform() {
        return frameTransform;
    }

    /// {@return the frames dropped because the encoded transform threw}
    public long transformFailures() {
        return transformFailures.get();
    }

    /// {@return the statistics of this receiver: its inbound streams, their remote views, codecs and transport, the
    /// W3C receiver stats selection}
    public StatsReport getStats() {
        return connection.getStats(this);
    }

    /// {@return the codecs and header extensions a receiver of `kind` can negotiate by default: the library's
    /// defaults; [PeerConnection#getCapabilities(MediaKind)] gives a connection's own}
    ///
    /// @param kind the media kind
    public static RtpCapabilities getCapabilities(MediaKind kind) {
        return RtpSender.getCapabilities(kind);
    }

    /// Delivers an assembled frame through the transform to the track, recording the sources of its packets.
    void deliverFrame(EncodedFrame frame) {
        recordDelivered(frame.rtpTimestamp());
        var current = transform;
        if (current == null) {
            track.deliverFrame(frame);
            return;
        }
        try {
            synchronized (transformLock) {
                current.transform(frame, output -> track.deliverFrame(Objects.requireNonNull(output)));
            }
        } catch (RuntimeException exception) {
            transformFailures.incrementAndGet();
            LOGGER.log(Level.DEBUG, "an encoded transform threw; the frame is dropped", exception);
        }
    }

    /// Delivers an audio playout outcome to the track, running a frame outcome through the transform.
    void deliverPlayout(AudioPlayout outcome) {
        if (outcome instanceof AudioPlayout.Frame(var played, _)) {
            recordDelivered(played.rtpTimestamp());
        }
        var current = transform;
        if (current == null || !(outcome instanceof AudioPlayout.Frame(var frame, var delay))) {
            track.deliverPlayout(outcome);
            return;
        }
        try {
            synchronized (transformLock) {
                current.transform(frame, output -> track.deliverPlayout(new AudioPlayout.Frame(
                        Objects.requireNonNull(output), delay)));
            }
        } catch (RuntimeException exception) {
            transformFailures.incrementAndGet();
            LOGGER.log(Level.DEBUG, "an encoded transform threw; the frame is dropped", exception);
        }
    }

    /// Records the last packet of a synchronization source and of the contributing sources it lists.
    ///
    /// The `i`-th of `csrcLevels` is the level of the `i`-th contributing source, as RFC 6465 orders them; a source
    /// without one has no level. Sources silent for longer than their ten-second lifetime are removed at most once a
    /// second, so a peer that changes its contributing sources on every packet cannot grow the tables without bound.
    ///
    /// @param csrcLevels the linear levels of the contributing sources, in the order of `csrcs`, or empty
    /// @spec https://www.rfc-editor.org/rfc/rfc6465.html RFC 6465: A Real-time Transport Protocol (RTP) Header Extension for Mixer-to-Client Audio Level Indication
    void recordSources(long ssrc, long rtpTimestamp, OptionalDouble audioLevel, List<Long> csrcs,
                       List<Double> csrcLevels) {
        var nanos = clock.nanos();
        recordSynchronizationSource(ssrc, nanos, rtpTimestamp, audioLevel.orElse(Double.NaN));
        for (var index = 0; index < csrcs.size(); index++) {
            recordContributingSource(csrcs.get(index), nanos, rtpTimestamp,
                    index < csrcLevels.size() ? csrcLevels.get(index) : Double.NaN);
        }
        prune(nanos);
    }

    /// Records the sources of a received packet that is delivered as it arrives, with the RFC 6464 audio level of the
    /// sender and the RFC 6465 levels of the contributing sources when their extension ids are given; called for every
    /// packet, so it writes the latest values in place and allocates nothing for a source it already tracks.
    ///
    /// @param audioLevelId the id of the audio level extension, or `-1`
    /// @param csrcLevelId  the id of the contributing source audio level extension, or `-1`
    /// @spec https://www.rfc-editor.org/rfc/rfc6464.html RFC 6464: A Real-time Transport Protocol (RTP) Header Extension for Client-to-Mixer Audio Level Indication
    /// @spec https://www.rfc-editor.org/rfc/rfc6465.html RFC 6465: A Real-time Transport Protocol (RTP) Header Extension for Mixer-to-Client Audio Level Indication
    void recordPacket(RtpPacket packet, int audioLevelId, int csrcLevelId) {
        var nanos = clock.nanos();
        var rtpTimestamp = packet.timestamp();
        var level = audioLevelId < 0 ? -1 : packet.extensionByte(audioLevelId, 0);
        recordSynchronizationSource(packet.ssrc(), nanos, rtpTimestamp, level < 0 ? Double.NaN
                : AudioLevel.linear(level & 0x7F));
        for (var index = 0; index < packet.csrcCount(); index++) {
            var csrcLevel = csrcLevelId < 0 ? -1 : packet.extensionByte(csrcLevelId, index);
            recordContributingSource(packet.csrc(index), nanos, rtpTimestamp, csrcLevel < 0 ? Double.NaN
                    : AudioLevel.linear(csrcLevel & 0x7F));
        }
        prune(nanos);
    }

    /// Keeps the sources of a received packet until the frame with its RTP timestamp is delivered, for a track whose
    /// packets go through a jitter buffer or a frame assembler: the W3C source timestamps and levels describe the
    /// frames delivered to the track, which a packet the buffer drops as late or duplicate never is, so its sources
    /// are never recorded. Of the packets of one frame, the last one received is kept.
    ///
    /// @param audioLevelId the id of the audio level extension, or `-1`
    /// @param csrcLevelId  the id of the contributing source audio level extension, or `-1`
    /// @spec https://www.w3.org/TR/webrtc/#dom-rtcrtpcontributingsource WebRTC: Real-Time Communication in Browsers, RTCRtpContributingSource
    void stagePacket(RtpPacket packet, int audioLevelId, int csrcLevelId) {
        var rtpTimestamp = packet.timestamp();
        var slot = slotOf(rtpTimestamp);
        var level = audioLevelId < 0 ? -1 : packet.extensionByte(audioLevelId, 0);
        var count = Math.min(packet.csrcCount(), MAX_PACKET_CSRCS);
        synchronized (stagedLock) {
            var table = staged;
            if (table == null) {
                table = new StagedSources();
                staged = table;
            }
            table.timestamps[slot] = rtpTimestamp;
            table.ssrcs[slot] = packet.ssrc();
            table.levels[slot] = (byte) (level < 0 ? -1 : level & 0x7F);
            table.csrcCounts[slot] = (byte) count;
            if (count > 0) {
                if (table.csrcs == null) {
                    table.csrcs = new int[STAGED_SLOTS * MAX_PACKET_CSRCS];
                    table.csrcLevels = new byte[STAGED_SLOTS * MAX_PACKET_CSRCS];
                }
                var base = slot * MAX_PACKET_CSRCS;
                for (var index = 0; index < count; index++) {
                    var csrcLevel = csrcLevelId < 0 ? -1 : packet.extensionByte(csrcLevelId, index);
                    table.csrcs[base + index] = (int) packet.csrc(index);
                    table.csrcLevels[base + index] = (byte) (csrcLevel < 0 ? -1 : csrcLevel & 0x7F);
                }
            }
        }
    }

    /// Records the sources [#stagePacket(RtpPacket, int, int)] kept for the frame with `rtpTimestamp`, timed now,
    /// as the frame reaches the track; a frame no kept packet matches, such as one recovered from redundancy, records
    /// nothing.
    void recordDelivered(long rtpTimestamp) {
        var nanos = clock.nanos();
        var slot = slotOf(rtpTimestamp);
        synchronized (stagedLock) {
            var table = staged;
            if (table == null || table.timestamps[slot] != rtpTimestamp) {
                return;
            }
            table.timestamps[slot] = -1;
            var level = table.levels[slot];
            recordSynchronizationSource(table.ssrcs[slot], nanos, rtpTimestamp, level < 0 ? Double.NaN
                    : AudioLevel.linear(level));
            var base = slot * MAX_PACKET_CSRCS;
            for (var index = 0; index < table.csrcCounts[slot]; index++) {
                var csrcLevel = table.csrcLevels[base + index];
                recordContributingSource(Integer.toUnsignedLong(table.csrcs[base + index]), nanos, rtpTimestamp,
                        csrcLevel < 0 ? Double.NaN : AudioLevel.linear(csrcLevel));
            }
        }
        prune(nanos);
    }

    /// {@return the slot of the staged-packet table an RTP timestamp takes}; two frames waiting at once whose
    /// timestamps share a slot keep only the later one's sources, which the getters tolerate as they report a sample
    private static int slotOf(long rtpTimestamp) {
        return (int) ((rtpTimestamp * 0x9E3779B97F4A7C15L) >>> (Long.SIZE - Integer.numberOfTrailingZeros(STAGED_SLOTS)));
    }

    /// Updates the state of a synchronization source, creating it on its first packet.
    private void recordSynchronizationSource(long ssrc, long nanos, long rtpTimestamp, double level) {
        var state = lastSynchronizationSource;
        if (state == null || state.id != ssrc) {
            state = synchronizationSources.computeIfAbsent(ssrc, SourceState::new);
            lastSynchronizationSource = state;
        }
        state.update(nanos, rtpTimestamp, level);
    }

    /// Updates the state of a contributing source, creating it on its first packet and then evicting the least
    /// recently heard sources past [#MAX_CONTRIBUTING_SOURCES].
    private void recordContributingSource(long csrc, long nanos, long rtpTimestamp, double level) {
        var state = contributingSources.get(csrc);
        if (state == null) {
            state = contributingSources.computeIfAbsent(csrc, SourceState::new);
            state.update(nanos, rtpTimestamp, level);
            while (contributingSources.size() > MAX_CONTRIBUTING_SOURCES) {
                if (!evictOldestContributingSource(state)) {
                    break;
                }
            }
            return;
        }
        state.update(nanos, rtpTimestamp, level);
    }

    /// Removes the least recently heard contributing source other than `kept`.
    ///
    /// @return whether a source was removed
    private boolean evictOldestContributingSource(SourceState kept) {
        SourceState oldest = null;
        for (var candidate : contributingSources.values()) {
            if (candidate != kept && (oldest == null || candidate.nanos - oldest.nanos < 0)) {
                oldest = candidate;
            }
        }
        return oldest != null && contributingSources.remove(oldest.id, oldest);
    }

    /// Removes the sources silent for longer than their lifetime, at most once a second.
    private void prune(long nanos) {
        var last = lastPruneNanos.get();
        if (nanos - last >= PRUNE_INTERVAL_NANOS && lastPruneNanos.compareAndSet(last, nanos)) {
            var cutoff = nanos - SOURCE_LIFETIME.toNanos();
            synchronizationSources.values().removeIf(source -> source.nanos <= cutoff);
            contributingSources.values().removeIf(source -> source.nanos <= cutoff);
            var cached = lastSynchronizationSource;
            if (cached != null && cached.nanos <= cutoff) {
                lastSynchronizationSource = null;
            }
        }
    }

    /// The last packet of one source, written in place by the receive path and read by the source getters, which
    /// build the immutable records; a reader may see the fields of two consecutive packets mixed, which the
    /// W3C getters tolerate as they report a sample, not a transaction.
    private static final class SourceState {
        /// The source identifier.
        private final long id;
        /// When the last packet was recorded, on the connection's clock.
        private volatile long nanos;
        /// The RTP timestamp of the last packet.
        private volatile long rtpTimestamp;
        /// The linear audio level of the last packet, or `NaN` without one.
        private volatile double level = Double.NaN;

        SourceState(long id) {
            this.id = id;
        }

        /// Records a packet.
        void update(long nanos, long rtpTimestamp, double level) {
            this.rtpTimestamp = rtpTimestamp;
            this.level = level;
            this.nanos = nanos;
        }
    }

    /// The sources of the packets waiting for their frame, one slot per RTP timestamp; a timestamp of `-1` marks a
    /// free slot, and a level of `-1` a packet without one.
    private static final class StagedSources {
        /// The RTP timestamp of each slot's packet, or `-1`.
        private final long[] timestamps = new long[STAGED_SLOTS];
        /// The synchronization source of each slot's packet.
        private final long[] ssrcs = new long[STAGED_SLOTS];
        /// The RFC 6464 level of each slot's packet, `0..127`, or `-1`.
        private final byte[] levels = new byte[STAGED_SLOTS];
        /// How many contributing sources each slot's packet lists.
        private final byte[] csrcCounts = new byte[STAGED_SLOTS];
        /// The contributing sources, [#MAX_PACKET_CSRCS] per slot, or `null` until a packet lists one.
        private int[] csrcs;
        /// The RFC 6465 levels of [#csrcs], `0..127` or `-1`, or `null` with them.
        private byte[] csrcLevels;

        StagedSources() {
            Arrays.fill(timestamps, -1);
        }
    }

    /// {@return how many synchronization and contributing sources the receiver tracks, expired ones not yet removed
    /// included}
    int trackedSources() {
        return synchronizationSources.size() + contributingSources.size();
    }

    /// {@return the connection the receiver belongs to}
    PeerConnection connection() {
        return connection;
    }

    /// {@return the kind and media section of the receiver and the id of its track}
    @Override
    public String toString() {
        return "RtpReceiver[kind=" + track.kind() + ", mid=" + transceiver.mid().orElse("none") + ", track="
                + track.id() + "]";
    }
}
