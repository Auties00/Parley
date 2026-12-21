package com.github.auties00.parley.peer;

import com.github.auties00.parley.diagnostics.ContextLogger;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.session.FrameTransform;
import com.github.auties00.parley.sdp.SdpAttribute;
import com.github.auties00.parley.stats.StatsReport;

import java.lang.System.Logger.Level;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.UUID;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicLongArray;
import java.util.function.Function;

/// The sending half of a transceiver, the W3C `RTCRtpSender`: it sends the frames of its [LocalTrack] with the
/// negotiated codec, one RTP stream per encoding.
///
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.w3.org/TR/webrtc-extensions/ WebRTC Extensions
/// @spec https://www.w3.org/TR/webrtc-svc/ Scalable Video Coding (SVC) Extension for WebRTC
/// @spec https://www.w3.org/TR/webrtc-encoded-transform/ WebRTC Encoded Transform
public final class RtpSender {
    private static final System.Logger LOGGER = ContextLogger.of(RtpSender.class);
    /// The scalability modes the webrtc-svc mode table defines that use temporal layers only, which every video
    /// codec Parley negotiates can carry.
    private static final Set<String> TEMPORAL_MODES = Set.of("L1T1", "L1T2", "L1T3");
    /// The codecs whose payload formats carry spatial layers, and so every mode of the webrtc-svc table.
    private static final Set<String> SPATIAL_CODECS = Set.of("vp9", "av1");
    /// The sink a sender's frames go to before it is negotiated, or while it does not send.
    private static final FrameSink IDLE = new FrameSink() {
        @Override
        public boolean accept(EncodedFrame frame, Optional<String> rid) {
            return false;
        }

        @Override
        public boolean forward(Forwarded packet) {
            return false;
        }

        @Override
        public boolean isSending() {
            return false;
        }
    };

    /// The connection the sender belongs to.
    private final PeerConnection connection;
    /// The media kind.
    private final MediaKind kind;
    /// The track id `a=msid` announces, fixed the first time a track is attached or the id is written, whichever
    /// comes first, or `null` until then; guarded by the connection's lock.
    private String msidTrackId;
    /// The DTMF sender of an audio sender, `null` for video.
    private final DtmfSender dtmf;
    /// The frames a throwing transform dropped.
    private final AtomicLong transformFailures = new AtomicLong();
    /// The frames and key frames the application wrote that the sender took for each active encoding, by RTP stream
    /// id (`""` without simulcast), the `framesEncoded` and `keyFramesEncoded` of the outbound statistics; a frame a
    /// transform or the media path drops afterwards still counts.
    private final Map<String, AtomicLongArray> framesEncoded = new ConcurrentHashMap<>();
    /// The attached track, or `null`; written under the connection's lock, read without it.
    private volatile LocalTrack track;
    /// Counts the tracks attached, so a send stream's timeline sees a replaced track start a timeline of its own.
    private volatile long trackGeneration;
    /// The media stream ids; guarded by the connection's lock.
    private List<String> streams;
    /// The encodings with their sources, an immutable list; written under the connection's lock, read without it.
    private volatile List<Negotiated.SendLayer> layers;
    /// The RTP stream id the first encoding had before the peer refused simulcast and it went on alone without one,
    /// or an empty optional; frames a track still writes for it are that encoding's.
    private volatile Optional<String> soleRid = Optional.empty();
    /// The `a=rid recv` restrictions of the last applied answer, which narrow the encodings the media path sends
    /// without changing the application's own; written under the connection's lock, read without it.
    private volatile RidRestrictions ridRestrictions = RidRestrictions.NONE;
    /// The last result of [#currentLayers()] while restrictions apply, or `null`; read and written without the lock.
    private volatile RestrictedLayers restrictedLayers;
    /// The transaction id of the last `getParameters()`, or `null`.
    private String transactionId;
    /// The parameters the last `getParameters()` returned, whose read-only members `setParameters` must keep, or
    /// `null`; guarded by the connection's lock.
    private RtpSendParameters lastReturned;
    /// The transceiver the sender belongs to; set once by its constructor, before the sender is published.
    RtpTransceiver transceiver;
    /// Whether `addTransceiver` filled in the resolution divisors of the encodings, which a refused simulcast then
    /// drops; set once before the sender is published.
    boolean defaultScales;
    /// The degradation preference; written under the connection's lock, read without it.
    private volatile Optional<DegradationPreference> degradationPreference = Optional.empty();
    /// The encoded transform, or `null`.
    private volatile EncodedTransform transform;
    /// The in-place transform of the media of the sender's RTP streams.
    private volatile FrameTransform frameTransform = FrameTransform.NONE;
    /// Where frames go once the sender is negotiated to send; [#IDLE] before and after.
    private volatile FrameSink pipeline = IDLE;
    /// Orders [#stop()] with [#setPipeline(FrameSink, List, List)], so a pipeline installed concurrently with the stop
    /// never outlives it.
    private final Object pipelineLock = new Object();
    /// Whether the sender stopped for good; guarded by `pipelineLock`.
    private boolean stopped;
    /// Whether a sending pipeline was installed before; guarded by `pipelineLock`.
    private boolean wired;
    /// The media codecs the section negotiated, in order, the first the one an encoding without a `codec` member
    /// sends; empty before the section is negotiated.
    private volatile List<Codec> sendCodecs = List.of();
    /// Orders the targets [#updateTarget(LocalTrack, Optional, long)] records on a track with the moments the sender
    /// stops sending that track, each of which forgets them.
    private final Object targetLock = new Object();
    /// The sink the attached track writes into.
    private final FrameSink sink = new FrameSink() {
        @Override
        public boolean accept(EncodedFrame frame, Optional<String> rid) {
            return send(frame, rid);
        }

        @Override
        public String encodingOf(Optional<String> rid) {
            return RtpSender.this.encodingOf(rid);
        }

        @Override
        public boolean forward(Forwarded packet) {
            return pipeline.forward(packet);
        }

        @Override
        public boolean drop(Forwarded packet) {
            return pipeline.drop(packet);
        }

        @Override
        public void pause(Forwarded packet) {
            pipeline.pause(packet);
        }

        @Override
        public boolean isSending() {
            return pipeline.isSending() && sendsAnyLayer();
        }

        @Override
        public OptionalInt clockRate() {
            return pipeline.clockRate();
        }

        @Override
        public void trackEnded() {
            pipeline.trackEnded();
        }

        @Override
        public void trackEnabledChanged() {
            pipeline.trackEnabledChanged();
        }
    };

    /// Creates a sender with its initial encodings; the caller holds the connection's lock.
    RtpSender(PeerConnection connection, MediaKind kind, List<String> streams, List<Encoding> encodings) {
        this.connection = connection;
        this.kind = kind;
        this.streams = distinct(streams);
        var configuration = connection.configuration();
        this.dtmf = kind == MediaKind.AUDIO
                ? new DtmfSender(this, configuration.threadFactory(), configuration.clock()) : null;
        var initial = encodings.isEmpty() ? List.of(Encoding.defaults()) : encodings;
        var result = new ArrayList<Negotiated.SendLayer>();
        for (var encoding : initial) {
            result.add(connection.allocateLayer(encoding));
        }
        this.layers = List.copyOf(result);
    }

    /// {@return the media kind}
    public MediaKind kind() {
        return kind;
    }

    /// {@return the generation of the attached track, which changes each time a track is attached}
    long trackGeneration() {
        return trackGeneration;
    }

    /// {@return the attached track, or an empty optional when none is}
    public Optional<LocalTrack> track() {
        return Optional.ofNullable(track);
    }

    /// {@return the DTLS transport the sender's RTP goes over, the W3C `RTCRtpSender.transport`, or an empty
    /// optional before a local description gives the sender's media section one: from a local offer on, the transport
    /// it proposes, then the one the answer settles}
    ///
    /// After the connection closes, the transport stays, in its closed state.
    public Optional<PeerDtlsTransport> transport() {
        return connection.transportOf(this);
    }

    /// Attaches another track without renegotiation, the W3C `replaceTrack`.
    ///
    /// The new track must be of the sender's kind; frames written to the old track are no longer sent. A video track
    /// attached while the sender sends raises a [LocalTrackEvent.KeyFrameRequested] per encoding, since the peer
    /// never received the frames its encoder wrote before.
    ///
    /// @param newTrack the track
    /// @throws IllegalArgumentException if the track's kind differs from the sender's
    /// @throws InvalidStateException    if the connection is closed or the transceiver is stopping or stopped
    public void replaceTrack(LocalTrack newTrack) {
        Objects.requireNonNull(newTrack, "newTrack cannot be null");
        if (newTrack.kind() != kind) {
            throw new IllegalArgumentException("a " + kind + " sender cannot send a " + newTrack.kind() + " track");
        }
        synchronized (connection.lock()) {
            checkUsable();
            setTrack(newTrack);
        }
    }

    /// Fails unless the connection is open and the transceiver is neither stopping nor stopped; the caller holds the
    /// connection's lock.
    private void checkUsable() {
        connection.checkOpen();
        if (transceiver != null && (transceiver.stopping || transceiver.stopped)) {
            throw new InvalidStateException("the transceiver is stopped");
        }
    }

    /// Detaches the track without renegotiation, the W3C `replaceTrack(null)`; the sender sends nothing until a
    /// track is attached again.
    ///
    /// @throws InvalidStateException if the connection is closed or the transceiver is stopping or stopped
    public void clearTrack() {
        synchronized (connection.lock()) {
            checkUsable();
            setTrack(null);
        }
    }

    /// Swaps the track; the caller holds the lock.
    void setTrack(LocalTrack newTrack) {
        var old = track;
        if (old != null) {
            old.detach(sink);
        }
        synchronized (targetLock) {
            track = newTrack;
            if (old != null) {
                old.dropTargets(this);
            }
        }
        trackGeneration++;
        if (newTrack != null && msidTrackId == null) {
            msidTrackId = connection.isMsidTrackIdTaken(this, newTrack.id())
                    ? UUID.randomUUID().toString() : newTrack.id();
        }
        if (newTrack != null) {
            newTrack.attach(sink, connection.configuration().clock());
            var restrictions = ridRestrictions;
            for (var layer : layers) {
                var encoding = restricted(restrictions, layer);
                newTrack.encodingChanged(sink, layer.rid(), encoding, degradationPreference, sentCodec(encoding));
            }
            // The stream goes on with the same SSRC, sequence numbers and picture ids, so the peer sees no loss and
            // sends no PLI for the frames this encoder wrote before it was attached; a forwarded track asks for its
            // own key frame when it switches source.
            if (kind == MediaKind.VIDEO && !(newTrack instanceof LocalForwardedTrack) && pipeline.isSending()) {
                for (var layer : layers) {
                    newTrack.requestKeyFrame(layer.rid());
                }
            }
        }
        connection.refreshMediaSources();
    }

    /// {@return the ids of the media streams the track is announced in}
    public List<String> streams() {
        synchronized (connection.lock()) {
            return streams;
        }
    }

    /// Changes the media streams the track is announced in, the W3C `setStreams`; takes effect at the next
    /// negotiation. A stream id given more than once counts once, in the order it first appears.
    ///
    /// @param newStreams the stream ids, each 1 to 64 visible ASCII characters other than `-`, which `a=msid` writes
    ///                   for a track in no stream
    /// @throws IllegalArgumentException if a stream id is not a valid `a=msid` id
    /// @throws InvalidStateException    if the connection is closed
    public void setStreams(List<String> newStreams) {
        var copy = distinct(newStreams);
        synchronized (connection.lock()) {
            connection.checkOpen();
            streams = copy;
            connection.updateNegotiationNeeded();
        }
    }

    /// {@return the stream ids without repetitions, in the order they first appear, as webrtc-pc adds an id to the
    /// associated media streams only when it is not there already}
    ///
    /// @throws IllegalArgumentException if an id is not 1 to 64 visible ASCII characters or is `-`, the stream id
    ///                                  `a=msid` writes for a track in no stream
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    /// @spec https://www.rfc-editor.org/rfc/rfc8830.html RFC 8830: WebRTC MediaStream Identification in the Session Description Protocol
    static List<String> distinct(List<String> streams) {
        for (var stream : streams) {
            if (!LocalTrack.isMsidId(Objects.requireNonNull(stream, "streams cannot contain null"))
                    || stream.equals("-")) {
                throw new IllegalArgumentException("a stream id is 1 to 64 visible ASCII characters other than -: "
                        + stream);
            }
        }
        return List.copyOf(new LinkedHashSet<>(streams));
    }

    /// {@return the current parameters, with a fresh transaction id that [#setParameters(RtpSendParameters)]
    /// requires}
    public RtpSendParameters getParameters() {
        synchronized (connection.lock()) {
            transactionId = UUID.randomUUID().toString();
            lastReturned = connection.sendParameters(this, transactionId);
            return lastReturned;
        }
    }

    /// Changes the encoding parameters without renegotiation, the W3C `setParameters`.
    ///
    /// Only the degradation preference and, in each encoding, the activity, bitrate and frame rate caps, resolution
    /// divisor, priorities, scalability mode, codec and adaptive packetization time may change; an encoding with a
    /// codec sends it from then on. Each encoding that changes raises a [LocalTrackEvent.EncodingChanged] on the
    /// attached track, so the encoder can follow it, and a changed degradation preference raises one for every
    /// encoding; an inactive encoding's frames are dropped. The frames a video encoding drops while it is inactive or
    /// capped at `0` never reach the peer, which sees no loss, so an encoding that starts sending again also raises a
    /// [LocalTrackEvent.KeyFrameRequested], as enabling a disabled track does.
    ///
    /// The header extensions, the RTCP parameters and the codecs are read-only and must equal what the last
    /// `getParameters()` returned. On an audio sender, the video-only `scaleResolutionDownBy` and `maxFramerate`
    /// members are removed from every encoding before it is stored, as webrtc-pc requires, so a frame rate cap of
    /// zero never stops an audio sender.
    ///
    /// @param parameters the parameters a `getParameters()` call returned, edited
    /// @throws InvalidStateException        if no `getParameters()` call preceded this one, the connection is closed,
    ///                                      or the transceiver is stopping or stopped
    /// @throws InvalidModificationException if the transaction id, the number of encodings, an RTP stream id or a
    ///                                      read-only member differs from the last `getParameters()` result, an
    ///                                      encoding names a codec the sender cannot send (one the negotiation
    ///                                      left out or, before the first negotiation, one the transceiver's
    ///                                      [RtpTransceiver#codecPreferences()] leave out when it has any), or a
    ///                                      video encoding sets `adaptivePtime`, more than one encoding is active
    ///                                      and an active one has an S scalability mode, which cannot be combined
    ///                                      with simulcast, or a scalability mode is not one the webrtc-svc mode
    ///                                      table defines for the sender's codec (audio has none)
    public void setParameters(RtpSendParameters parameters) {
        Objects.requireNonNull(parameters, "parameters cannot be null");
        var preference = parameters.degradationPreference();
        synchronized (connection.lock()) {
            checkUsable();
            if (transactionId == null) {
                throw new InvalidStateException("setParameters needs a preceding getParameters");
            }
            if (!transactionId.equals(parameters.transactionId())) {
                throw new InvalidModificationException("stale transaction id");
            }
            if (!parameters.headerExtensions().equals(lastReturned.headerExtensions())
                    || !parameters.rtcp().equals(lastReturned.rtcp())
                    || !parameters.codecs().equals(lastReturned.codecs())) {
                throw new InvalidModificationException("the header extensions, RTCP parameters and codecs are "
                        + "read-only");
            }
            var encodings = kind == MediaKind.AUDIO
                    ? parameters.encodings().stream()
                    .map(encoding -> encoding.withoutScaleResolutionDownBy().withoutMaxFramerate())
                    .toList()
                    : parameters.encodings();
            if (encodings.size() != layers.size()) {
                throw new InvalidModificationException("the number of encodings cannot change");
            }
            if (combinesSModeWithSimulcast(encodings)) {
                throw new InvalidModificationException("an active encoding in an S scalability mode cannot be "
                        + "combined with other active encodings");
            }
            var codecs = connection.sendCodecNames(this);
            var sendCodecs = connection.sendCodecs(this);
            var updated = new ArrayList<Negotiated.SendLayer>();
            var changed = new ArrayList<Negotiated.SendLayer>();
            var resumed = new ArrayList<Optional<String>>();
            for (var index = 0; index < encodings.size(); index++) {
                var layer = layers.get(index);
                var encoding = encodings.get(index);
                if (!encoding.rid().equals(layer.rid())) {
                    throw new InvalidModificationException("an encoding's rid cannot change");
                }
                if (encoding.adaptivePtime() && kind != MediaKind.AUDIO) {
                    throw new InvalidModificationException("adaptivePtime applies to audio encodings only");
                }
                encoding.scalabilityMode()
                        .ifPresent(mode -> checkScalabilityMode(kind, mode, encoding.codec(), codecs,
                                InvalidModificationException::new));
                if (encoding.codec().isPresent() && sendCodecs.stream()
                        .noneMatch(codec -> CodecCatalog.matches(codec, encoding.codec().get()))) {
                    throw new InvalidModificationException("the sender cannot send " + encoding.codec().get());
                }
                var next = layer.withEncoding(encoding);
                updated.add(next);
                if (!encoding.equals(layer.encoding()) || !preference.equals(degradationPreference)) {
                    changed.add(next);
                }
                if (kind == MediaKind.VIDEO && !layer.encoding().sendsMedia() && encoding.sendsMedia()) {
                    resumed.add(layer.rid());
                }
            }
            layers = List.copyOf(updated);
            degradationPreference = preference;
            transactionId = null;
            lastReturned = null;
            connection.backend().updateEncodings(this, encodings);
            // raised under the lock, so concurrent calls announce their encodings in the order they stored them
            var current = track;
            if (current != null) {
                var restrictions = ridRestrictions;
                for (var layer : changed) {
                    var encoding = restricted(restrictions, layer);
                    current.encodingChanged(sink, layer.rid(), encoding, preference, sentCodec(encoding));
                }
                for (var rid : resumed) {
                    current.requestKeyFrame(rid);
                }
            }
        }
    }

    /// {@return the degradation preference the last `setParameters` set, or an empty optional when the encoder
    /// decides}
    Optional<DegradationPreference> degradationPreference() {
        return degradationPreference;
    }

    /// Fails unless `mode` is a webrtc-svc mode the encoding's codec can carry, or, for an encoding without a codec
    /// member, one of the sender's codecs can carry.
    ///
    /// @param codec  the encoding's codec member, or an empty optional when the encoder picks one of `codecs`
    /// @param codecs the lowercase names of the codecs the sender negotiated, or may negotiate before an exchange
    /// @param error  creates the failure from its message: webrtc-svc makes it an `InvalidModificationError` in
    ///               `setParameters` and an `OperationError` in `addTransceiver`
    static void checkScalabilityMode(MediaKind kind, String mode, Optional<Codec> codec, Set<String> codecs,
                                     Function<String, ? extends RuntimeException> error) {
        if (kind == MediaKind.AUDIO) {
            throw error.apply("an audio encoding has no scalability mode: " + mode);
        }
        if (TEMPORAL_MODES.contains(mode)) {
            return;
        }
        var candidates = codec.map(value -> Set.of(value.name().toLowerCase(Locale.ROOT))).orElse(codecs);
        if (isSpatialMode(mode) && candidates.stream().anyMatch(SPATIAL_CODECS::contains)) {
            return;
        }
        throw error.apply("unsupported scalability mode for " + candidates + ": " + mode);
    }

    /// {@return whether more than one encoding is active and an active one has an S scalability mode, which sends
    /// every spatial layer on one SSRC and so cannot be combined with simulcast; webrtc-svc rejects it in both
    /// `addTransceiver` and `setParameters`}
    ///
    /// @spec https://www.w3.org/TR/webrtc-svc/ Scalable Video Coding (SVC) Extension for WebRTC
    static boolean combinesSModeWithSimulcast(List<Encoding> encodings) {
        var active = 0;
        var sMode = false;
        for (var index = 0; index < encodings.size(); index++) {
            var encoding = encodings.get(index);
            if (encoding.active()) {
                active++;
                sMode |= encoding.scalabilityMode().filter(mode -> mode.startsWith("S")).isPresent();
            }
        }
        return active > 1 && sMode;
    }

    /// {@return whether `mode` is one of the spatial modes of the webrtc-svc table: `LxTy`, `LxTyh`, `SxTy`,
    /// `SxTyh` with x in 2..3 and y in 1..3, the `_KEY` and `_KEY_SHIFT` variants of `L2T2`, `L2T3`, `L3T2` and
    /// `L3T3`, and `L3T1_KEY`}
    private static boolean isSpatialMode(String mode) {
        if (mode.length() < 4) {
            return false;
        }
        var prefix = mode.charAt(0);
        var spatial = mode.charAt(1);
        var temporal = mode.charAt(3);
        if ((prefix != 'L' && prefix != 'S') || mode.charAt(2) != 'T' || spatial < '2' || spatial > '3'
                || temporal < '1' || temporal > '3') {
            return false;
        }
        var suffix = mode.substring(4);
        return switch (suffix) {
            case "", "h" -> true;
            case "_KEY" -> prefix == 'L' && (temporal >= '2' || spatial == '3');
            case "_KEY_SHIFT" -> prefix == 'L' && temporal >= '2';
            default -> false;
        };
    }

    /// Asks the attached track's encoder for a key frame on every active layer, the W3C `RTCRtpScriptTransformer`
    /// `generateKeyFrame`: the track raises a [LocalTrackEvent.KeyFrameRequested] per active layer.
    ///
    /// @throws InvalidStateException if the sender is an audio sender, no track is attached, the track has ended, or
    ///                               no layer is active
    public void generateKeyFrame() {
        var current = keyFrameTrack();
        List<Negotiated.SendLayer> snapshot;
        synchronized (connection.lock()) {
            snapshot = layers;
        }
        var requested = false;
        for (var layer : snapshot) {
            if (layer.encoding().sendsMedia()) {
                current.requestKeyFrame(layer.rid());
                requested = true;
            }
        }
        if (!requested) {
            throw new InvalidStateException("no layer is active");
        }
    }

    /// Asks the attached track's encoder for a key frame on the layer named `rid`.
    ///
    /// @param rid the RTP stream id of the layer
    /// @throws InvalidStateException    if the sender is an audio sender, no track is attached, the track has ended,
    ///                                  or the layer named `rid` is not active
    /// @throws IllegalArgumentException if the sender has no layer named `rid`
    public void generateKeyFrame(String rid) {
        Objects.requireNonNull(rid, "rid cannot be null");
        var current = keyFrameTrack();
        Negotiated.SendLayer match = null;
        synchronized (connection.lock()) {
            for (var layer : layers) {
                if (layer.rid().filter(rid::equals).isPresent()) {
                    match = layer;
                    break;
                }
            }
        }
        if (match == null) {
            throw new IllegalArgumentException("no encoding has rid " + rid);
        }
        if (!match.encoding().sendsMedia()) {
            throw new InvalidStateException("the encoding " + rid + " is not active");
        }
        current.requestKeyFrame(Optional.of(rid));
    }

    /// {@return the track a key frame request goes to}
    ///
    /// @throws InvalidStateException if the sender is an audio sender, no track is attached, or the track has ended
    private LocalTrack keyFrameTrack() {
        if (kind != MediaKind.VIDEO) {
            throw new InvalidStateException("an audio sender has no key frames");
        }
        var current = track;
        if (current == null) {
            throw new InvalidStateException("no track is attached");
        }
        if (current.isEnded()) {
            throw new InvalidStateException("the track has ended");
        }
        return current;
    }

    /// {@return the DTMF sender of an audio sender, or an empty optional for video}
    public Optional<DtmfSender> dtmf() {
        return Optional.ofNullable(dtmf);
    }

    /// {@return the encoded transform, or an empty optional when frames are sent as written}
    public Optional<EncodedTransform> transform() {
        return Optional.ofNullable(transform);
    }

    /// Installs an encoded transform that runs on every frame before packetization.
    ///
    /// @param newTransform the transform
    public void setTransform(EncodedTransform newTransform) {
        transform = Objects.requireNonNull(newTransform, "newTransform cannot be null");
    }

    /// Removes the encoded transform.
    public void clearTransform() {
        transform = null;
    }

    /// Makes the sender's RTP streams transform their media in place, replacing the previous transform;
    /// [FrameTransform#NONE] removes it.
    ///
    /// The sender hands the transform to the [RtpSendStream][com.github.auties00.parley.rtp.session.RtpSendStream] of
    /// each encoding when it next sends a frame: an audio stream runs it on each packet's payload
    /// ([com.github.auties00.parley.rtp.session.RtpSendStream#setPacketTransform(FrameTransform)]), which for audio is
    /// the frame, and a video stream on each frame before packetization
    /// ([com.github.auties00.parley.rtp.session.RtpSendStream#setFrameTransform(FrameTransform)]). It runs after the
    /// [encoded transform][#setTransform(EncodedTransform)], if there is one, on the thread that writes the frame;
    /// packets forwarded from a remote track and telephone events are not transformed. A receiver opens what it does
    /// with [RtpReceiver#setFrameTransform(FrameTransform)].
    ///
    /// The video payload format packetizes the transformed frame and the receiver's format reads it before it is
    /// opened, so a transform of a video sender leaves the bytes the codec's format reads as they were (the start of a
    /// VP8 frame, the start codes and NAL unit headers of H.264 and H.265, the OBU headers of AV1), as
    /// [FrameTransform] details.
    ///
    /// @param newTransform the transform
    public void setFrameTransform(FrameTransform newTransform) {
        frameTransform = Objects.requireNonNull(newTransform, "newTransform cannot be null");
    }

    /// {@return the in-place transform of the sender's media, [FrameTransform#NONE] when there is none}
    public FrameTransform frameTransform() {
        return frameTransform;
    }

    /// {@return the frames dropped because the encoded transform threw}
    public long transformFailures() {
        return transformFailures.get();
    }

    /// {@return the statistics of this sender: its outbound streams, their remote views, media source, codecs and
    /// transport, the W3C sender stats selection}
    public StatsReport getStats() {
        return connection.getStats(this);
    }

    /// {@return the codecs and header extensions a sender of `kind` can negotiate by default: the library's defaults,
    /// which a connection configured with other [Configuration#codecs()] or [Configuration#headerExtensions()] does
    /// not follow; [PeerConnection#getCapabilities(MediaKind)] gives a connection's own}
    ///
    /// @param kind the media kind
    public static RtpCapabilities getCapabilities(MediaKind kind) {
        Objects.requireNonNull(kind, "kind cannot be null");
        return new RtpCapabilities(CodecCatalog.ofKind(CodecCatalog.defaultCodecs(), kind),
                CodecCatalog.defaultHeaderExtensions().stream()
                        .filter(extension -> CodecCatalog.extensionApplies(extension.uri(), kind)).toList());
    }

    /// Runs the transform on a frame the track wrote and hands its output to the pipeline.
    ///
    /// @return whether the frame was taken: the sender sends, and the transform (if any) did not throw
    private boolean send(EncodedFrame frame, Optional<String> rid) {
        var target = pipeline;
        if (!target.isSending()) {
            return false;
        }
        var key = encodingOf(rid);
        if (isLayerActive(key)) {
            var counters = framesEncoded.computeIfAbsent(key, ignored -> new AtomicLongArray(2));
            counters.incrementAndGet(0);
            if (frame.keyFrame()) {
                counters.incrementAndGet(1);
            }
        }
        var generation = trackGeneration;
        var current = transform;
        if (current == null) {
            return target.accept(frame, rid, generation);
        }
        try {
            current.transform(frame, output -> pipeline.accept(Objects.requireNonNull(output), rid, generation));
            return true;
        } catch (RuntimeException exception) {
            transformFailures.incrementAndGet();
            LOGGER.log(Level.DEBUG, "an encoded transform threw; the frame is dropped", exception);
            return false;
        }
    }

    /// {@return the RTP stream id of the encoding a frame written for `rid` belongs to (`""` without simulcast): the
    /// first encoding's for a frame without one, or for one written with the RTP stream id the first encoding had
    /// before the peer refused simulcast, else `rid` itself}
    String encodingOf(Optional<String> rid) {
        var current = layers;
        var first = current.getFirst().rid().orElse("");
        if (rid.isEmpty()) {
            return first;
        }
        var written = rid.get();
        var sole = soleRid;
        if (sole.isEmpty() || !sole.get().equals(written)) {
            return written;
        }
        for (var layer : current) {
            if (layer.rid().isPresent() && layer.rid().get().equals(written)) {
                return written;
            }
        }
        return first;
    }

    /// {@return the track id `a=msid` announces; the caller holds the connection's lock}
    ///
    /// The id is fixed for the sender's life, as RFC 9429 sections 5.2.2 and 5.3.2 keep the `a=msid` lines of a
    /// transceiver whatever track it sends: the id of the first track attached, unless another sender of the
    /// connection already announces it, else a random one.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8830.html RFC 8830: WebRTC MediaStream Identification in the Session Description Protocol
    /// @spec https://www.rfc-editor.org/rfc/rfc9429.html RFC 9429: JavaScript Session Establishment Protocol (JSEP)
    String msidTrackId() {
        if (msidTrackId == null) {
            msidTrackId = UUID.randomUUID().toString();
        }
        return msidTrackId;
    }

    /// {@return the track id `a=msid` announces once fixed, or an empty optional before; the caller holds the
    /// connection's lock}
    Optional<String> fixedMsidTrackId() {
        return Optional.ofNullable(msidTrackId);
    }

    /// {@return the frames the application wrote that the sender took for the encoding named `rid` (`""` without
    /// simulcast)}
    long framesEncoded(String rid) {
        var counters = framesEncoded.get(rid);
        return counters == null ? 0 : counters.get(0);
    }

    /// {@return the key frames the application wrote that the sender took for the encoding named `rid`}
    long keyFramesEncoded(String rid) {
        var counters = framesEncoded.get(rid);
        return counters == null ? 0 : counters.get(1);
    }

    /// {@return the attached track, or `null`}
    LocalTrack trackOrNull() {
        return track;
    }

    /// Moves the layer that uses `oldSsrc`, as its media or retransmission source, to `newSsrc`; the caller holds the
    /// lock.
    void replaceSsrc(long oldSsrc, long newSsrc) {
        layers = layers.stream().map(layer -> layer.withReplacedSsrc(oldSsrc, newSsrc)).toList();
    }

    /// Keeps the encodings a final answer accepted, as W3C webrtc-pc section 4.4.1.6 prunes `[[SendEncodings]]`: the
    /// layers whose RTP stream id the answer's `a=simulcast` names, or the first alone, without its RTP stream id, when
    /// the answer accepted no simulcast; the caller holds the lock.
    ///
    /// A kept layer keeps the application's encoding: the peer's `a=rid` restrictions (a lower bitrate or frame rate
    /// cap, the codec its `pt=` list allows) replace those of the previous answer and narrow only what
    /// [#currentLayers()] hands the media path and what the track's encoder is told, so a later answer that lifts
    /// them lifts them.
    ///
    /// @param restrictions the answer's `a=rid recv` lines that narrowed `negotiatedLayers`, by RTP stream id
    /// @param mediaCodecs  the section's media codecs, in order
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    /// @spec https://www.rfc-editor.org/rfc/rfc8851.html RFC 8851: RTP Payload Format Restrictions
    void retainNegotiatedLayers(List<Negotiated.SendLayer> negotiatedLayers, Map<String, SdpAttribute.Rid> restrictions,
                                List<Negotiated.CodecEntry> mediaCodecs) {
        ridRestrictions = restrictions.isEmpty() ? RidRestrictions.NONE
                : new RidRestrictions(Map.copyOf(restrictions), List.copyOf(mediaCodecs));
        if (layers.size() <= 1 || negotiatedLayers.isEmpty()) {
            return;
        }
        var rids = new HashSet<String>();
        negotiatedLayers.forEach(layer -> layer.rid().ifPresent(rids::add));
        if (rids.isEmpty()) {
            var first = layers.getFirst();
            soleRid = first.rid();
            layers = List.of(new Negotiated.SendLayer(Optional.empty(), first.ssrc(), first.rtxSsrc(),
                    first.fecSsrc(), soleEncoding(first.encoding())));
        } else {
            layers = layers.stream().filter(layer -> layer.rid().filter(rids::contains).isPresent()).toList();
        }
        transactionId = null;
        var kept = new HashSet<String>();
        layers.forEach(layer -> kept.add(layer.rid().orElse("")));
        synchronized (targetLock) {
            var current = track;
            if (current != null) {
                current.retainEncodings(sink, this, kept);
            }
        }
    }

    /// Forgets the last `getParameters()` result, so a later [#setParameters(RtpSendParameters)] needs a fresh one; an
    /// applied answer or pranswer calls it, as webrtc-pc "set the description" sets `[[LastReturnedParameters]]` to
    /// `null` whatever the number of encodings. The caller holds the lock.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    void forgetReturnedParameters() {
        transactionId = null;
        lastReturned = null;
    }

    /// Removes the `codec` member of every encoding whose codec matches none of the codecs the final answer lets the
    /// sender send, as W3C webrtc-pc "set the description" does for `[[SendEncodings]]` once the connection is
    /// stable again; the media path already sends such an encoding with the first negotiated codec. The caller holds
    /// the lock.
    ///
    /// A spatial `scalabilityMode` that neither the encoding's remaining codec nor, when it names none, any negotiated
    /// codec can carry becomes the temporal mode `L1Ty` with the same number of temporal layers, the value the user
    /// agent selects under webrtc-svc section 4.2.3, so `getParameters()` never returns a mode
    /// [#setParameters(RtpSendParameters)] would refuse and the encoder is never told to produce one.
    ///
    /// @param sendCodecs the codecs the section negotiated, in order
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    /// @spec https://www.w3.org/TR/webrtc-svc/ Scalable Video Coding (SVC) Extension for WebRTC
    void dropUnnegotiatedCodecs(List<Codec> sendCodecs) {
        var updated = new ArrayList<Negotiated.SendLayer>(layers.size());
        var dropped = false;
        for (var layer : layers) {
            var encoding = layer.encoding();
            var codec = encoding.codec();
            if (codec.isPresent() && sendCodecs.stream().noneMatch(sent -> CodecCatalog.matches(sent, codec.get()))) {
                encoding = encoding.withoutCodec();
            }
            var mode = encoding.scalabilityMode();
            if (mode.isPresent() && isSpatialMode(mode.get()) && !carriesSpatialLayers(encoding.codec(), sendCodecs)) {
                encoding = encoding.withScalabilityMode("L1T" + mode.get().charAt(3));
            }
            if (encoding != layer.encoding()) {
                updated.add(layer.withEncoding(encoding));
                dropped = true;
            } else {
                updated.add(layer);
            }
        }
        if (dropped) {
            layers = List.copyOf(updated);
            transactionId = null;
        }
    }

    /// {@return whether `codec`, or one of `sendCodecs` when it is empty, carries spatial layers}
    private static boolean carriesSpatialLayers(Optional<Codec> codec, List<Codec> sendCodecs) {
        if (codec.isPresent()) {
            return SPATIAL_CODECS.contains(codec.get().name().toLowerCase(Locale.ROOT));
        }
        for (var sent : sendCodecs) {
            if (SPATIAL_CODECS.contains(sent.name().toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    /// {@return the encoding that sends alone once the peer refused simulcast: `first` without its RTP stream id, at
    /// full resolution when its divisor was a default `addTransceiver` filled in}
    ///
    /// @param first the first encoding
    Encoding soleEncoding(Encoding first) {
        var sole = first.withoutRid();
        return defaultScales ? sole.withScaleResolutionDownBy(1) : sole;
    }

    /// Replaces the sender's sole encoding, when it has no RTP stream id (the application set no `sendEncodings`), by
    /// one encoding per RTP stream id a remote offer asks to receive as simulcast, in its order, encoding `i` of `n`
    /// scaled down by `2^(n - i - 1)`, as W3C webrtc-pc has a remote offer propose `[[SendEncodings]]`; does nothing
    /// for fewer than two ids, or an id that is not a valid RTP stream id. The first encoding keeps the sources the
    /// sole one had; the caller holds the lock.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    void proposeSimulcast(List<String> rids) {
        if (layers.size() != 1 || layers.getFirst().rid().isPresent() || rids.size() < 2) {
            return;
        }
        var proposed = new ArrayList<Encoding>(rids.size());
        try {
            for (var index = 0; index < rids.size(); index++) {
                proposed.add(Encoding.ofRid(rids.get(index))
                        .withScaleResolutionDownBy(Math.scalb(1.0, rids.size() - index - 1)));
            }
        } catch (IllegalArgumentException exception) {
            return;
        }
        var first = layers.getFirst();
        var result = new ArrayList<Negotiated.SendLayer>(proposed.size());
        result.add(new Negotiated.SendLayer(proposed.getFirst().rid(), first.ssrc(), first.rtxSsrc(),
                first.fecSsrc(), proposed.getFirst()));
        for (var encoding : proposed.subList(1, proposed.size())) {
            result.add(connection.allocateLayer(encoding));
        }
        layers = List.copyOf(result);
        defaultScales = true;
        transactionId = null;
    }

    /// The encodings of a sender and whether their resolution divisors are defaults, which a rollback restores when a
    /// remote offer replaced them.
    ///
    /// @param layers        the encodings with their sources
    /// @param defaultScales whether the divisors were filled in rather than set by the application
    record LayerState(List<Negotiated.SendLayer> layers, boolean defaultScales) {
    }

    /// {@return the encodings and whether their divisors are defaults; the caller holds the lock}
    LayerState layerState() {
        return new LayerState(layers, defaultScales);
    }

    /// Restores the encodings [#layerState()] returned when they had no RTP stream id and the encodings have one now,
    /// which is what [#proposeSimulcast(List)] did for the remote offer being rolled back; the caller holds the lock.
    ///
    /// The restored encoding keeps the sources the first encoding uses now, since an RFC 3550 collision may have moved
    /// it to another SSRC while the offer was pending, and the sources of the other encodings are released.
    ///
    /// Any other encodings are the application's own, which the webrtc-pc rollback never touches: what
    /// [#setParameters(RtpSendParameters)] set while an offer was pending stays set.
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    /// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
    void restoreLayerState(LayerState state) {
        if (state.layers() != layers && state.layers().getFirst().rid().isEmpty()
                && layers.getFirst().rid().isPresent()) {
            var current = layers.getFirst();
            var sole = state.layers().getFirst();
            for (var layer : layers.subList(1, layers.size())) {
                connection.releaseLayer(layer);
            }
            layers = List.of(new Negotiated.SendLayer(sole.rid(), current.ssrc(), current.rtxSsrc(), current.fecSsrc(),
                    sole.encoding()));
            defaultScales = state.defaultScales();
            transactionId = null;
        }
    }

    /// {@return the encodings with their sources; the caller holds the lock}
    List<Negotiated.SendLayer> layers() {
        return layers;
    }

    /// {@return the RTP stream id the first encoding had before the peer refused simulcast, if it did}
    Optional<String> soleRid() {
        return soleRid;
    }

    /// {@return the encodings with their sources as the last applied answer's `a=rid recv` restrictions narrow them,
    /// read without the lock, for the media path}
    List<Negotiated.SendLayer> currentLayers() {
        var source = layers;
        var restrictions = ridRestrictions;
        if (restrictions == RidRestrictions.NONE) {
            return source;
        }
        var cached = restrictedLayers;
        if (cached != null && cached.source() == source && cached.restrictions() == restrictions) {
            return cached.layers();
        }
        var result = new ArrayList<Negotiated.SendLayer>(source.size());
        for (var layer : source) {
            result.add(layer.withEncoding(restricted(restrictions, layer)));
        }
        var narrowed = List.copyOf(result);
        restrictedLayers = new RestrictedLayers(source, restrictions, narrowed);
        return narrowed;
    }

    /// {@return the encoding of `layer` as `restrictions` narrow it, or its own when no line names its RTP stream id
    /// or the line cannot be met}
    private static Encoding restricted(RidRestrictions restrictions, Negotiated.SendLayer layer) {
        return restricted(restrictions, layer.rid(), layer.encoding());
    }

    /// {@return `encoding`, held for the RTP stream id `rid`, as `restrictions` narrow it, or `encoding` itself when no
    /// line names `rid` or the line cannot be met}
    private static Encoding restricted(RidRestrictions restrictions, Optional<String> rid, Encoding encoding) {
        var line = rid.map(restrictions.lines()::get).orElse(null);
        return line == null ? encoding
                : JsepEngine.restrictedEncoding(encoding, line, restrictions.mediaCodecs()).orElse(encoding);
    }

    /// The `a=rid recv` lines of an answer that narrow the encodings, with the section's media codecs.
    ///
    /// @param lines       the lines by RTP stream id
    /// @param mediaCodecs the section's media codecs, in order
    private record RidRestrictions(Map<String, SdpAttribute.Rid> lines, List<Negotiated.CodecEntry> mediaCodecs) {
        /// No restriction.
        private static final RidRestrictions NONE = new RidRestrictions(Map.of(), List.of());
    }

    /// The encodings [#currentLayers()] narrowed, kept while neither the encodings nor the restrictions change.
    ///
    /// @param source       the application's encodings
    /// @param restrictions the restrictions applied
    /// @param layers       the narrowed encodings
    private record RestrictedLayers(List<Negotiated.SendLayer> source, RidRestrictions restrictions,
                                    List<Negotiated.SendLayer> layers) {
    }

    /// {@return whether the encoding named `rid` (`""` without simulcast) sends media: it is active and no cap is `0`;
    /// an unknown one does}
    boolean isLayerActive(String rid) {
        for (var layer : layers) {
            if (layer.rid().orElse("").equals(rid)) {
                return layer.encoding().sendsMedia();
            }
        }
        return true;
    }

    /// {@return whether an encoding sends media, which none does while `setParameters` holds every one inactive or
    /// capped at `0`}
    private boolean sendsAnyLayer() {
        for (var layer : layers) {
            if (layer.encoding().sendsMedia()) {
                return true;
            }
        }
        return false;
    }

    /// Installs where negotiated frames go, for a section whose codecs are not known here.
    void setPipeline(FrameSink newPipeline, List<Negotiated.SendLayer> negotiatedLayers) {
        setPipeline(newPipeline, negotiatedLayers, List.of());
    }

    /// Installs where negotiated frames go, and tells the track the negotiated encodings with the codec each sends;
    /// does nothing once the sender stopped for good ([#stop()]).
    ///
    /// Each negotiated encoding is announced as the sender holds it now, narrowed by the last applied answer's
    /// `a=rid recv` restrictions as the media path sends it, so a `setParameters` made after the negotiation, which
    /// announces its own change, is never followed by the encoding it replaced.
    ///
    /// A video sender that sends again after it stopped sending (a resume after a hold, a rewiring after a DTLS
    /// restart) asks its track for a key frame per encoding that sends media: the stream goes on with the same SSRC
    /// and sequence numbers, so the peer sees no loss and sends no PLI for the frames dropped meanwhile.
    ///
    /// @param codecs the media codecs the section negotiated, in order, the first the one an encoding without a
    ///               `codec` member sends
    void setPipeline(FrameSink newPipeline, List<Negotiated.SendLayer> negotiatedLayers, List<Codec> codecs) {
        Objects.requireNonNull(newPipeline);
        boolean resumed;
        synchronized (pipelineLock) {
            if (stopped) {
                return;
            }
            sendCodecs = List.copyOf(codecs);
            resumed = pipeline == IDLE && wired && newPipeline.isSending();
            wired = true;
            pipeline = newPipeline;
        }
        var current = track;
        if (current == null) {
            return;
        }
        // setParameters writes the layers and the preference before it announces them: reading them again after
        // announcing, until they hold still, leaves the last announcement of each encoding a current one
        List<Negotiated.SendLayer> announced;
        Optional<DegradationPreference> preference;
        RidRestrictions restrictions;
        do {
            announced = layers;
            preference = degradationPreference;
            restrictions = ridRestrictions;
            for (var layer : negotiatedLayers) {
                var encoding = restricted(restrictions, layer.rid(), currentEncoding(announced, layer));
                current.encodingChanged(sink, layer.rid(), encoding, preference, sentCodec(encoding));
            }
        } while (announced != layers || preference != degradationPreference || restrictions != ridRestrictions);
        if (resumed && kind == MediaKind.VIDEO) {
            for (var layer : negotiatedLayers) {
                if (isLayerActive(layer.rid().orElse(""))) {
                    current.requestKeyFrame(layer.rid());
                }
            }
        }
    }

    /// {@return the encoding `layers` holds for the RTP stream id of the negotiated `layer`, or the negotiated one
    /// when `layers` has none}
    private static Encoding currentEncoding(List<Negotiated.SendLayer> layers, Negotiated.SendLayer layer) {
        for (var held : layers) {
            if (held.rid().equals(layer.rid())) {
                return held.encoding();
            }
        }
        return layer.encoding();
    }

    /// {@return the negotiated codec an encoding sends: the one its `codec` member names, else the first the
    /// section negotiated; an empty optional before the section is negotiated}
    private Optional<Codec> sentCodec(Encoding encoding) {
        var codecs = sendCodecs;
        if (codecs.isEmpty()) {
            return Optional.empty();
        }
        if (encoding.codec().isPresent()) {
            var wanted = encoding.codec().get();
            for (var codec : codecs) {
                if (CodecCatalog.matches(codec, wanted)) {
                    return Optional.of(codec);
                }
            }
        }
        return Optional.of(codecs.getFirst());
    }

    /// Stops sending for good, as when the transceiver stops: no later negotiation or DTLS restart installs a
    /// pipeline again, and the track stops feeding the sender while [#track()] keeps naming it.
    void stop() {
        synchronized (pipelineLock) {
            stopped = true;
            pipeline = IDLE;
        }
        stopSending();
        detachTrack();
    }

    /// Stops sending, as when the transceiver stops or a negotiation drops the sending direction; cancels the DTMF
    /// tones not yet played.
    void stopSending() {
        synchronized (targetLock) {
            pipeline = IDLE;
            var current = track;
            if (current != null) {
                current.dropTargets(this);
            }
        }
        if (dtmf != null) {
            dtmf.cancel();
        }
    }

    /// Records on `allocated` the target bitrate the congestion controller gave an encoding, unless the sender
    /// stopped sending that track, or that encoding, since the allocation read it: a sender that stopped, closed or
    /// took another track forgot its targets, as one whose layers a negotiation pruned forgot those of the dropped
    /// layers, and an allocation computed before must not bring one back, which would hold the encoder of a track
    /// shared with other connections down for good.
    ///
    /// @param allocated     the track the allocation read from [#track()]
    /// @param rid           the encoding
    /// @param bitsPerSecond the target
    void updateTarget(LocalTrack allocated, Optional<String> rid, long bitsPerSecond) {
        synchronized (targetLock) {
            if (pipeline != IDLE && track == allocated && hasLayer(rid)) {
                allocated.updateTargetBitrate(this, rid, bitsPerSecond);
            }
        }
    }

    /// {@return whether the sender may still send the encoding named `rid`: an allocation computed before a
    /// negotiation pruned the layers may name one the sender dropped; the encoding without an RTP stream id is the
    /// one that sends alone, whatever its layer's RTP stream id}
    private boolean hasLayer(Optional<String> rid) {
        if (rid.isEmpty()) {
            return true;
        }
        for (var layer : layers) {
            if (layer.rid().equals(rid)) {
                return true;
            }
        }
        return false;
    }

    /// Stops sending for good, as when the connection closes: the track stops feeding the sender while [#track()]
    /// keeps naming it, and the DTMF sender's events end.
    void close() {
        stopSending();
        detachTrack();
        if (dtmf != null) {
            dtmf.close();
        }
    }

    /// Detaches the sender from its track for good, so a track shared with other connections neither keeps this
    /// sender reachable nor lets its negotiated codec decide the track's encoding for the senders still live.
    private void detachTrack() {
        var current = track;
        if (current != null) {
            current.detach(sink);
        }
    }

    /// {@return the connection the sender belongs to}
    PeerConnection connection() {
        return connection;
    }

    /// {@return the kind and media section of the sender and the id of its track}
    @Override
    public String toString() {
        var current = track;
        return "RtpSender[kind=" + kind() + ", mid=" + transceiver.mid().orElse("none") + ", track="
                + (current == null ? "none" : current.id()) + "]";
    }
}
