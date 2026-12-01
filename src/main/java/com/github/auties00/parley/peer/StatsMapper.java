package com.github.auties00.parley.peer;

import com.github.auties00.parley.cc.CongestionControlFeedbackGenerator;
import com.github.auties00.parley.cc.CongestionController;
import com.github.auties00.parley.cc.RembGenerator;
import com.github.auties00.parley.cc.ReportedLoss;
import com.github.auties00.parley.datachannel.DataChannelStatistics;
import com.github.auties00.parley.dtls.DtlsCertificate;
import com.github.auties00.parley.dtls.DtlsState;
import com.github.auties00.parley.dtls.DtlsTransport;
import com.github.auties00.parley.dtls.DtlsVersion;
import com.github.auties00.parley.dtls.SrtpProfile;
import com.github.auties00.parley.ice.IceCandidate;
import com.github.auties00.parley.ice.IceCandidateType;
import com.github.auties00.parley.ice.IceProtocol;
import com.github.auties00.parley.ice.IceRole;
import com.github.auties00.parley.ice.IceTransport;
import com.github.auties00.parley.ice.IceTransportState;
import com.github.auties00.parley.jitter.AudioPlayoutStatistics;
import com.github.auties00.parley.jitter.VideoAssemblerStatistics;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.rtp.session.RtpReceiveStream;
import com.github.auties00.parley.rtp.session.RtpSendStream;
import com.github.auties00.parley.rtp.session.SendStreamStatistics;
import com.github.auties00.parley.stats.AudioPlayoutStats;
import com.github.auties00.parley.stats.CertificateStats;
import com.github.auties00.parley.stats.CodecStats;
import com.github.auties00.parley.stats.DataChannelStats;
import com.github.auties00.parley.stats.IceCandidatePairStats;
import com.github.auties00.parley.stats.IceCandidateStats;
import com.github.auties00.parley.stats.InboundRtpStreamStats;
import com.github.auties00.parley.stats.MediaSourceStats;
import com.github.auties00.parley.stats.OutboundRtpStreamStats;
import com.github.auties00.parley.stats.QualityLimitationReason;
import com.github.auties00.parley.stats.RemoteInboundRtpStreamStats;
import com.github.auties00.parley.stats.RemoteOutboundRtpStreamStats;
import com.github.auties00.parley.stats.RtcStats;
import com.github.auties00.parley.stats.TransportStats;

import java.net.URI;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import java.util.WeakHashMap;

/// Maps the statistics records of the lower layers to the W3C statistics objects.
///
/// Ids are stable across reports: `T<transport>` for a transport, `CP<transport>-<generation>-<local>-<remote>` for
/// a pair, `IL<transport>_<ufrag>_<foundation>_<protocol>_<address>_<port>` for a local candidate and `IR...` for a
/// remote one,
/// `CO<transport>_<pt>` for a codec (and `CI<transport>_<pt>` for its decode entry, when this side receives the
/// payload type with other format parameters than it sends it with; a payload type a renegotiation maps to another
/// codec names it `CO<transport>_<pt>-<n>`, see [CodecIds]), `OT<ssrc>`, `IT<mid>_<ssrc>`,
/// `RI<ssrc>`, `RO<mid>_<ssrc>` for the RTP streams, `MS<track>_<n>` for a media source (the `n`-th attachment
/// of a track with that id to the connection, see [MediaSources]), `AP<mid>` for an audio playout, `D<n>` for a data
/// channel (the number the connection gave the channel when it recorded it, so channels sharing a label differ) and
/// `CF<fingerprint>` for a certificate. An RTP stream's id names its SSRC,
/// so a source that moves to another SSRC reports under a new id with counters that start afresh, as webrtc-stats
/// ties an RTP stream statistics object to one SSRC; a received stream's id names its section rather than its
/// transport, so a section that moves into a BUNDLE group keeps its ids and counters.
///
/// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
final class StatsMapper {
    /// The quality limitation history of each send stream, kept between reports; the streams are weak keys, so a
    /// removed stream's history goes with it.
    private static final Map<RtpSendStream, QualityLimitation> LIMITATIONS =
            java.util.Collections.synchronizedMap(new WeakHashMap<>());

    /// The quality limitation history of one send stream.
    static final class QualityLimitation {
        /// The seconds spent under each reason.
        private final EnumMap<QualityLimitationReason, Double> durations = new EnumMap<>(QualityLimitationReason.class);
        /// The reason at the previous report.
        private QualityLimitationReason reason = QualityLimitationReason.NONE;
        /// When the previous report was made, in nanoseconds of the connection's clock, or `Long.MIN_VALUE`.
        private long since = Long.MIN_VALUE;
        /// The frame size changes made while the reason was other than `NONE`.
        private long resolutionChanges;
        /// The stream's [RtpSendStream#frameSizeChanges()] at the previous report, or `-1` before the first.
        private long sizeChanges = -1;
        /// Whether the encoding has media to send and congestion control's latest allocation to it is below its
        /// ceiling.
        private boolean constrained;
        /// The latest encoder target congestion control set, in bits per second, or `-1` before the first.
        private long targetBps = -1;
        /// The stream's media payload bytes at the start of the current rate window.
        private long sampledBytes;
        /// When the current rate window started, in nanoseconds of the connection's clock, or `Long.MIN_VALUE`.
        private long sampledNanos = Long.MIN_VALUE;
        /// The media payload rate of the latest complete window, in bits per second, or `-1` before the first.
        private double rateBps = -1;

        /// The history as one report reads it.
        ///
        /// @param reason            the reason current after the advance
        /// @param durations         the seconds spent under each reason
        /// @param resolutionChanges the frame size changes made while the reason was other than `NONE`
        record Snapshot(QualityLimitationReason reason, Map<QualityLimitationReason, Double> durations,
                        long resolutionChanges) {
        }

        /// Records the allocation and the encoder target congestion control gave the encoding.
        ///
        /// @param sending          whether the encoding has media to send: an inactive encoding, or one whose track
        ///                         is missing, disabled or ended, is held back by the application, never by the
        ///                         allocation
        /// @param allocationBps    the allocation, in the bits per second the controller paces
        /// @param ceilingBps       the most the encoding may be allocated, in the same terms
        /// @param encoderTargetBps the part of the allocation the encoder may spend on media, in bits per second
        synchronized void target(boolean sending, long allocationBps, long ceilingBps, long encoderTargetBps) {
            constrained = sending && allocationBps < ceilingBps;
            targetBps = encoderTargetBps;
        }

        /// Measures the stream's media payload rate and advances to the reason it and the latest target give, as
        /// [#limitation(boolean, long, double)] decides it.
        ///
        /// The rate is the payload sent over the latest window of at least [#RATE_WINDOW_NANOS], so frames of
        /// different sizes, key frames among them, average out. A reading below the window's byte count, as the
        /// first reading of a stream that continues another one gives, starts a new window.
        ///
        /// @param payloadBytes     the stream's [RtpSendStream.SendVolume#mediaPayloadBytes()] now
        /// @param frameSizeChanges the stream's [RtpSendStream#frameSizeChanges()] now
        synchronized Snapshot observe(long payloadBytes, long frameSizeChanges, long nowNanos) {
            if (sampledNanos == Long.MIN_VALUE || payloadBytes < sampledBytes) {
                sampledBytes = payloadBytes;
                sampledNanos = nowNanos;
            } else if (nowNanos - sampledNanos >= RATE_WINDOW_NANOS) {
                rateBps = (payloadBytes - sampledBytes) * 8e9 / (nowNanos - sampledNanos);
                sampledBytes = payloadBytes;
                sampledNanos = nowNanos;
            }
            return advance(limitation(constrained, targetBps, rateBps), frameSizeChanges, nowNanos);
        }

        /// Attributes the time and the frame size changes since the previous report to the previous reason and
        /// switches to `current`.
        ///
        /// The reason changes only here, at each target congestion control sets and at each statistics call, so a
        /// size change between two calls was made under the reason the earlier one set. A caller whose `nowNanos`
        /// is older than the latest one, as a statistics call that read the clock before a congestion control update
        /// recorded its own, changes nothing: the counts never decrease and the newer reason stays current.
        ///
        /// @param frameSizeChanges the stream's [RtpSendStream#frameSizeChanges()] now
        synchronized Snapshot advance(QualityLimitationReason current, long frameSizeChanges, long nowNanos) {
            if (since != Long.MIN_VALUE && nowNanos < since) {
                return new Snapshot(reason, Map.copyOf(durations), resolutionChanges);
            }
            if (since != Long.MIN_VALUE) {
                durations.merge(reason, (nowNanos - since) / 1e9, Double::sum);
            } else {
                for (var value : QualityLimitationReason.values()) {
                    durations.put(value, 0.0);
                }
            }
            if (sizeChanges >= 0 && reason != QualityLimitationReason.NONE && frameSizeChanges > sizeChanges) {
                resolutionChanges += frameSizeChanges - sizeChanges;
            }
            sizeChanges = frameSizeChanges;
            reason = current;
            since = nowNanos;
            return new Snapshot(reason, Map.copyOf(durations), resolutionChanges);
        }
    }

    /// The shortest span over which the media payload rate of a send stream is measured, in nanoseconds: a second,
    /// some 30 frames at a typical frame rate, so a key frame among them does not decide the rate alone.
    static final long RATE_WINDOW_NANOS = 1_000_000_000L;

    /// The share of its encoder target a stream must send for its quality to count as limited by bandwidth: the
    /// pacer sends in bursts and an encoder's frames miss its target both ways, so a stream that wants more than its
    /// target sends close to it rather than exactly at it.
    static final double DEMAND_SHARE = 0.8;

    /// Records the allocation congestion control gave a video send stream, so the time it spends limited by
    /// bandwidth is counted from the moment the allocation changes rather than from the next statistics call.
    ///
    /// @param stream           the stream
    /// @param sending          whether the stream's encoding has media to send: active, with an enabled track that
    ///                         has not ended, so a stream the application paused is never limited by bandwidth
    /// @param allocationBps    the allocation, in the bits per second the controller paces
    /// @param ceilingBps       the most the stream's encoding may be allocated, in the same terms
    /// @param encoderTargetBps the part of the allocation its encoder may spend on media, in bits per second
    /// @param nowNanos         when the allocation was made, in nanoseconds of the connection's clock
    static void noteTarget(RtpSendStream stream, boolean sending, long allocationBps, long ceilingBps,
                           long encoderTargetBps, long nowNanos) {
        var history = LIMITATIONS.computeIfAbsent(stream, ignored -> new QualityLimitation());
        history.target(sending, allocationBps, ceilingBps, encoderTargetBps);
        history.observe(stream.sentVolume().mediaPayloadBytes(), stream.frameSizeChanges(), nowNanos);
    }

    /// Hands the quality limitation history of `previous` to `next`, a stream that continues the same source under
    /// the same statistics id, so its `qualityLimitationDurations` keep growing rather than restart at zero.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    static void continueLimitation(RtpSendStream previous, RtpSendStream next) {
        var history = LIMITATIONS.get(previous);
        if (history != null) {
            LIMITATIONS.put(next, history);
        }
    }

    /// {@return `BANDWIDTH` when congestion control allocates the encoding less than its ceiling and the stream
    /// sends at least [#DEMAND_SHARE] of its encoder target, so the target is what holds its media back; `NONE`
    /// otherwise}
    ///
    /// A stream that sends well below its target is limited by its source, not by the estimate. Congestion control
    /// never raises an estimate far above the throughput it sees acknowledged, so such a stream's allocation stays
    /// below the ceiling however good the path is, and the allocation alone would blame bandwidth for all of every
    /// call.
    ///
    /// @param constrained whether the encoding has media to send and its allocation is below its ceiling
    /// @param targetBps   the encoder target, in bits per second, or a negative value before the first
    /// @param rateBps     the media payload rate the stream sends, in bits per second, or a negative value before it
    ///                    was measured
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    static QualityLimitationReason limitation(boolean constrained, long targetBps, double rateBps) {
        return constrained && targetBps >= 0 && rateBps >= 0 && rateBps >= DEMAND_SHARE * targetBps
                ? QualityLimitationReason.BANDWIDTH : QualityLimitationReason.NONE;
    }

    /// What the mapper reads from one transport.
    ///
    /// @param id         the transport id
    /// @param ice        the ICE agent
    /// @param dtls       the DTLS transport
    /// @param congestion the congestion controller, when media is negotiated
    /// @param remb       the receiver-side bandwidth estimator, when REMB is the negotiated feedback
    /// @param servers    the STUN or TURN server of each server-reflexive or relayed local candidate, by candidate id
    /// @param ccfbMessagesSent     the RFC 8888 feedback messages sent, or an empty optional when that feedback is not
    ///                             negotiated on the transport
    /// @param ccfbMessagesReceived the RFC 8888 feedback messages received, or an empty optional when that feedback is
    ///                             not negotiated on the transport
    record TransportView(String id, IceTransport ice, DtlsTransport dtls, Optional<CongestionController> congestion,
                         Optional<RembGenerator> remb, Map<String, URI> servers, OptionalLong ccfbMessagesSent,
                         OptionalLong ccfbMessagesReceived) {
    }

    /// What the mapper reads from one send stream.
    ///
    /// @param mid           the section
    /// @param transportId   the transport
    /// @param kind          the media kind
    /// @param payloadType   the payload type of the last frame sent, the first negotiated one before any
    /// @param stream        the stream, or `null` for a layer the negotiation configured whose transport has not
    ///                      wired it yet
    /// @param statistics    the statistics of the stream, read before `framesEncoded` and `keyFramesEncoded`, so
    ///                      its frames sent are never more than the frames encoded
    /// @param track         the track feeding it
    /// @param sourceId      the id of the media source statistics of the track, or an empty optional when the
    ///                      connection reports none for it
    /// @param encodingIndex the index of its encoding
    /// @param encoding      the current parameters of its encoding
    /// @param ceilingBps    the most the encoding may send, in bits per second: its `maxBitrate`, else the configured
    ///                      maximum, at most the section's bandwidth line
    /// @param targetBps     the target this connection's congestion controller allocated to the encoding, or an
    ///                      empty optional before its first estimate
    /// @param framesEncoded    the frames the application wrote for the encoding, or an empty optional for audio and
    ///                         for a forwarded track, which encodes nothing
    /// @param keyFramesEncoded the key frames among them, or an empty optional when `framesEncoded` is empty
    /// @param encoder       the encoder reports of the encoding, or [CodecCounters.Snapshot#NONE] without a track
    /// @param reportedLoss  the losses the peer's RFC 8888 feedback reported, or an empty optional when that feedback
    ///                      was not negotiated
    record SendView(String mid, String transportId, MediaKind kind, int payloadType, RtpSendStream stream,
                    SendStreamStatistics statistics, Optional<LocalTrack> track, Optional<String> sourceId, int encodingIndex, Encoding encoding, long ceilingBps,
                    OptionalLong targetBps, OptionalLong framesEncoded, OptionalLong keyFramesEncoded,
                    CodecCounters.Snapshot encoder, Optional<ReportedLossCounter> reportedLoss) {
    }

    /// What the mapper reads from one receive stream.
    ///
    /// @param mid         the section
    /// @param transportId the transport
    /// @param kind        the media kind
    /// @param payloadType the payload type of the last media packet received, the first negotiated one before any
    /// @param stream      the stream
    /// @param track       the track it feeds
    /// @param playout     the statistics of the audio playout, every buffer the stream used summed, if any
    /// @param assembler   the statistics of the video assembly, every assembler the stream used summed, if any
    /// @param discarded   the packets the stream's jitter buffers dropped before any buffer took them: of a payload
    ///                    type no buffer plays, or whose buffer could get no thread
    /// @param baseline    the counters of the playout path when the stream's media SSRC last changed, which the
    ///                    statistics of the new SSRC leave out, or an empty optional before any change
    /// @param feedback    the RFC 8888 feedback generator of the stream's transport, or an empty optional when that
    ///                    feedback was not negotiated
    record ReceiveView(String mid, String transportId, MediaKind kind, int payloadType, RtpReceiveStream stream,
                       RemoteTrack track, Optional<AudioPlayoutStatistics> playout,
                       Optional<VideoAssemblerStatistics> assembler, long discarded, Optional<InboundBaseline> baseline,
                       Optional<CongestionControlFeedbackGenerator> feedback) {
    }

    /// The counters of a receive stream's playout path at the moment its media SSRC changed: the inbound-rtp object
    /// of the new SSRC counts from there, while the jitter buffers, the decoder and the audio playout object keep
    /// counting for the track.
    ///
    /// @param ssrc      the new media SSRC, whose statistics leave these counters out
    /// @param playout   the statistics of the audio buffer that played, if any
    /// @param assembler the statistics of the video assembler that assembled, if any
    /// @param decoder   the decoder counters of the track
    /// @param discarded the packets the jitter buffers had dropped before any buffer took them
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    record InboundBaseline(long ssrc, Optional<AudioPlayoutStatistics> playout,
                           Optional<VideoAssemblerStatistics> assembler, CodecCounters.Snapshot decoder,
                           long discarded) {
    }

    /// The counters of a data channel with the number its statistics id carries: read when the statistics are
    /// gathered for an open channel, and kept from its close for a closed one.
    ///
    /// @param statistics the channel's counters
    /// @param number     the number, unique among the channels of the connection
    record ChannelView(DataChannelStatistics statistics, long number) {
    }

    /// The ids a connection gave its codec statistics objects, so an id names one codec for the connection's
    /// lifetime.
    ///
    /// webrtc-stats never reuses the id of an object for another object, and revives a codec object under its id
    /// only when the same codec is used again. A renegotiation may map a payload type to another codec, or give it
    /// other format parameters: the first codec of a payload type takes `CO<transport>_<pt>` (`CI...` for a decode
    /// entry), each later one `CO<transport>_<pt>-<n>`, and a codec that returns to the payload type takes its
    /// earlier id again. A base id ends in `_` and the payload type, a later one in `-` and its number, so the two
    /// never collide.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    static final class CodecIds {
        /// The codec identities each base id was given ids for, in the order they appeared; guarded by `this`.
        private final Map<String, List<String>> identities = new HashMap<>();

        /// {@return the id of the codec object of `codec` on payload type `payloadType` of a transport}
        ///
        /// @param prefix `CO` for an encode entry, `CI` for a decode entry
        synchronized String id(String prefix, String transportId, int payloadType, Codec codec) {
            var base = prefix + transportId + "_" + payloadType;
            var identity = codec.mimeType().toLowerCase(Locale.ROOT) + "/" + codec.clockRate() + "/"
                    + codec.channels() + "/" + CodecCatalog.fmtpLine(codec);
            var known = identities.computeIfAbsent(base, ignored -> new ArrayList<>());
            var index = known.indexOf(identity);
            if (index < 0) {
                index = known.size();
                known.add(identity);
            }
            return index == 0 ? base : base + "-" + index;
        }
    }

    private StatsMapper() {
    }

    /// {@return the statistics objects of the transports, streams, codecs, channels and certificates}
    ///
    /// @param now      the time of the report, `nowNanos` converted through `anchor`
    /// @param nowNanos the same moment on the connection's clock, the clock the ICE agents and RTP sessions stamp
    ///                 their packet times with, so those times convert to instants on the report's base
    /// @param anchor   the connection's fixed origin, through which the arrival times of the RTCP reports convert, so
    ///                 a remote statistics object keeps its timestamp until a new report replaces it
    /// @param closed   the final statistics of the transports the connection closed, from [#closedTransport], which
    ///                 webrtc-stats keeps in every report made after they closed
    /// @param codecIds the ids the connection gave its codec objects in earlier reports
    static List<RtcStats> map(Instant now, long nowNanos, ClockAnchor anchor, List<TransportView> transports, List<RtcStats> closed,
                              List<SendView> sends, List<ReceiveView> receives, Optional<Negotiated> negotiated,
                              List<ChannelView> channels, List<DtlsCertificate> certificates, CodecIds codecIds) {
        var result = new ArrayList<RtcStats>();
        var reported = new HashSet<String>();
        for (var certificate : certificates) {
            try {
                var stats = certificateStats(now, certificate.certificate().getEncoded());
                if (reported.add(stats.id())) {
                    result.add(stats);
                }
            } catch (CertificateEncodingException exception) {
                // a certificate that cannot be encoded has no fingerprint to report
            }
        }
        for (var view : transports) {
            result.addAll(transport(now, nowNanos, view, reported));
        }
        for (var stats : closed) {
            if (!(stats instanceof CertificateStats) || reported.add(stats.id())) {
                result.add(stats);
            }
        }
        var encoding = negotiated.map(outcome -> encodeCodecIds(outcome, codecIds)).orElse(Map.of());
        var decoding = negotiated.map(outcome -> decodeCodecIds(outcome, encoding, codecIds)).orElse(Map.of());
        var codecs = negotiated.map(outcome -> codecs(now, outcome, encoding, decoding)).orElse(List.of());
        // A stream on hold keeps the payload type it last used, which a renegotiation may have dropped: it then names
        // no codec, as an id names an object of the same report
        var available = new HashSet<String>();
        for (var codec : codecs) {
            available.add(codec.id());
        }
        var streams = new ArrayList<RtcStats>();
        for (var view : sends) {
            streams.addAll(outbound(now, nowNanos, anchor, view, encoding, available));
        }
        for (var view : receives) {
            streams.addAll(inbound(now, nowNanos, anchor, view, encoding, decoding, available));
        }
        // A codec object exists while an RTP stream object names it, so the codecs are those of the streams reported
        var referenced = new HashSet<String>();
        for (var stats : streams) {
            switch (stats) {
                case OutboundRtpStreamStats outbound -> outbound.codecId().ifPresent(referenced::add);
                case InboundRtpStreamStats inbound -> inbound.codecId().ifPresent(referenced::add);
                default -> {
                }
            }
        }
        for (var codec : codecs) {
            if (referenced.contains(codec.id())) {
                result.add(codec);
            }
        }
        result.addAll(streams);
        for (var view : channels) {
            var statistics = view.statistics();
            result.add(new DataChannelStats("D" + view.number(), now,
                    statistics.label(), statistics.protocol(), statistics.id(), statistics.state(),
                    statistics.messagesSent(), statistics.bytesSent(), statistics.messagesReceived(),
                    statistics.bytesReceived()));
        }
        return result;
    }

    /// {@return the final statistics of a transport the connection is about to close: those [#transport] reports,
    /// read while the agent still knows its selected pair, with the transport in the `closed` ICE and DTLS states
    /// the close leaves it in}
    ///
    /// The objects keep the timestamp of this call, the moment their counters were read.
    ///
    /// @param reported the ids of the certificate statistics already gathered, to which a new one is added
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    static List<RtcStats> closedTransport(Instant now, long nowNanos, TransportView view, Set<String> reported) {
        return transport(now, nowNanos, view, reported).stream()
                .map(stats -> stats instanceof TransportStats live ? new TransportStats(live.id(), live.timestamp(),
                        live.packetsSent(), live.packetsReceived(), live.bytesSent(), live.bytesReceived(),
                        live.iceRole(), live.iceLocalUsernameFragment(), IceTransportState.CLOSED, DtlsState.CLOSED,
                        live.selectedCandidatePairId(), live.selectedCandidatePairChanges(),
                        live.localCertificateId(), live.remoteCertificateId(), live.tlsVersion(), live.dtlsCipher(),
                        live.dtlsRole(), live.srtpCipher(), live.ccfbMessagesSent(), live.ccfbMessagesReceived())
                        : stats)
                .toList();
    }

    /// {@return the statistics of one transport: the transport, its pairs and its candidates}
    ///
    /// The local certificate is the one the transport's DTLS handshake presented, which with several configured
    /// certificates need not be the first, and none before a handshake completed or when it presented none.
    ///
    /// @param reported the ids of the certificate statistics already in the report, to which a new one is added
    private static List<RtcStats> transport(Instant now, long nowNanos, TransportView view, Set<String> reported) {
        var result = new ArrayList<RtcStats>();
        var transportId = "T" + view.id();
        var ice = view.ice().statistics();
        var candidates = new HashSet<String>();
        for (var candidate : ice.localCandidates()) {
            if (candidates.add(candidateId(view.id(), candidate, false))) {
                result.add(candidate(now, view.id(), transportId, view.servers(), candidate, false));
            }
        }
        for (var candidate : ice.remoteCandidates()) {
            if (candidates.add(candidateId(view.id(), candidate, true))) {
                result.add(candidate(now, view.id(), transportId, view.servers(), candidate, true));
            }
        }
        String selectedPair = null;
        for (var pair : ice.pairs()) {
            var localId = candidateId(view.id(), pair.pair().local(), false);
            var remoteId = candidateId(view.id(), pair.pair().remote(), true);
            if (candidates.add(localId)) {
                result.add(candidate(now, view.id(), transportId, view.servers(), pair.pair().local(), false));
            }
            if (candidates.add(remoteId)) {
                result.add(candidate(now, view.id(), transportId, view.servers(), pair.pair().remote(), true));
            }
            var pairId = "CP" + view.id() + "-" + pair.generation() + "-" + localId + "-" + remoteId;
            if (pair.selected()) {
                selectedPair = pairId;
            }
            var outgoing = pair.selected() ? view.congestion().map(controller -> OptionalDouble.of(
                    controller.currentTarget().bitsPerSecond())).orElse(OptionalDouble.empty()) : OptionalDouble.empty();
            var incoming = pair.selected() ? view.remb().map(remb -> remb.currentEstimate())
                    .filter(java.util.OptionalLong::isPresent)
                    .map(estimate -> OptionalDouble.of(estimate.getAsLong())).orElse(OptionalDouble.empty())
                    : OptionalDouble.empty();
            result.add(new IceCandidatePairStats(pairId, now, transportId, localId, remoteId, pair.state(),
                    pair.nominated(), pair.packetsSent(), pair.packetsReceived(), pair.bytesSent(),
                    pair.bytesReceived(), instant(now, nowNanos, pair.lastPacketSentNanos()),
                    instant(now, nowNanos, pair.lastPacketReceivedNanos()), seconds(pair.totalRoundTripTime()),
                    pair.currentRoundTripTime().map(rtt -> OptionalDouble.of(seconds(rtt)))
                            .orElse(OptionalDouble.empty()),
                    outgoing, pair.requestsSent(), pair.requestsReceived(), pair.responsesSent(),
                    pair.responsesReceived(), pair.consentRequestsSent(), incoming, pair.packetsDiscardedOnSend(),
                    pair.bytesDiscardedOnSend()));
        }
        var dtls = view.dtls().statistics();
        var localCertificate = view.dtls().localCertificate().flatMap(certificate -> {
            try {
                var stats = certificateStats(now, certificate.getEncoded());
                if (reported.add(stats.id())) {
                    result.add(stats);
                }
                return Optional.of(stats.id());
            } catch (CertificateEncodingException exception) {
                return Optional.empty();
            }
        });
        var remoteCertificate = remoteChainStats(now, view.dtls().remoteCertificates(), reported, result);
        result.add(new TransportStats(transportId, now, ice.packetsSent(), ice.packetsReceived(), ice.bytesSent(),
                ice.bytesReceived(), ice.role() == IceRole.CONTROLLING ? TransportStats.IceRole.CONTROLLING
                : TransportStats.IceRole.CONTROLLED,
                Optional.of(view.ice().localParameters().usernameFragment()), ice.state(),
                dtls.state(), Optional.ofNullable(selectedPair), ice.selectedCandidatePairChanges(),
                localCertificate, remoteCertificate,
                dtls.version().map(version -> version == DtlsVersion.DTLS_1_3 ? "FEFC" : "FEFD"),
                dtls.cipherSuite(),
                dtls.role(),
                dtls.srtpProfile().map(SrtpProfile::ianaName),
                view.ccfbMessagesSent(), view.ccfbMessagesReceived()));
        return result;
    }

    /// {@return the codec statistics of the negotiated codecs, of which a report keeps those an RTP stream statistics
    /// object names, the only ones webrtc-stats exposes}
    ///
    /// A payload type has one object, `CO<transport>_<pt>`, with the format parameters of the remote description
    /// this side sends with, and a second one for decoding, `CI<transport>_<pt>`, with those of the local
    /// description when the two differ: webrtc-stats asks for an encode and a decode entry when `sdpFmtpLine`
    /// differs per direction. The ids are those [CodecIds] gives the codecs.
    ///
    /// @param encoding the encode codec ids by payload type key, from [#encodeCodecIds(Negotiated, CodecIds)]
    /// @param decoding the decode codec ids by payload type key, from [#decodeCodecIds(Negotiated, Map, CodecIds)]
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    private static List<RtcStats> codecs(Instant now, Negotiated negotiated, Map<String, String> encoding,
                                         Map<String, String> decoding) {
        var result = new ArrayList<RtcStats>();
        var seen = new HashSet<String>();
        for (var media : negotiated.media()) {
            for (var entry : media.codecs()) {
                var id = encoding.get(codecId(media.transportId(), entry.payloadType()));
                if (seen.add(id)) {
                    result.add(codecStats(now, id, media.transportId(), entry));
                }
            }
            for (var entry : media.receiveFormats()) {
                var id = decoding.get(codecId(media.transportId(), entry.payloadType()));
                if (id != null && id.startsWith("CI") && seen.add(id)) {
                    result.add(codecStats(now, id, media.transportId(), entry));
                }
            }
        }
        return result;
    }

    /// {@return the codec statistics object `id` of one negotiated format}
    private static CodecStats codecStats(Instant now, String id, String transportId, Negotiated.CodecEntry entry) {
        var codec = entry.codec();
        return new CodecStats(id, now, entry.payloadType(), "T" + transportId, codec.mimeType(),
                OptionalLong.of(codec.clockRate()), codec.channels(), CodecCatalog.fmtpLine(codec));
    }

    /// {@return the id of the encode codec object of each payload type a transport sends, by payload type key: that
    /// of the first codec a section of the transport maps the payload type to}
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    private static Map<String, String> encodeCodecIds(Negotiated negotiated, CodecIds codecIds) {
        var result = new HashMap<String, String>();
        for (var media : negotiated.media()) {
            for (var entry : media.codecs()) {
                var key = codecId(media.transportId(), entry.payloadType());
                if (!result.containsKey(key)) {
                    result.put(key, codecIds.id("CO", media.transportId(), entry.payloadType(), entry.codec()));
                }
            }
        }
        return Map.copyOf(result);
    }

    /// {@return the id of the codec object each inbound stream names, by payload type key: the encode object
    /// `CO<transport>_<pt>` when this side receives the payload type with the format the remote description gives
    /// it, else the decode object `CI<transport>_<pt>`, which carries the local description's format parameters}
    ///
    /// @param encoding the encode codec ids by payload type key, from [#encodeCodecIds(Negotiated, CodecIds)]
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    private static Map<String, String> decodeCodecIds(Negotiated negotiated, Map<String, String> encoding,
                                                      CodecIds codecIds) {
        var result = new HashMap<String, String>();
        for (var media : negotiated.media()) {
            var sending = new HashMap<Integer, Codec>();
            for (var entry : media.codecs()) {
                sending.putIfAbsent(entry.payloadType(), entry.codec());
            }
            for (var entry : media.receiveFormats()) {
                var key = codecId(media.transportId(), entry.payloadType());
                if (result.containsKey(key)) {
                    continue;
                }
                var sent = sending.get(entry.payloadType());
                var same = sent != null && sent.mimeType().equalsIgnoreCase(entry.codec().mimeType())
                        && sent.clockRate() == entry.codec().clockRate()
                        && sent.channels().equals(entry.codec().channels())
                        && CodecCatalog.fmtpLine(sent).equals(CodecCatalog.fmtpLine(entry.codec()));
                result.put(key, same ? encoding.get(key)
                        : codecIds.id("CI", media.transportId(), entry.payloadType(), entry.codec()));
            }
        }
        return Map.copyOf(result);
    }

    /// {@return the outbound and remote inbound statistics of one send stream}
    ///
    /// @param encodeIds the encode codec ids by payload type key, from [#encodeCodecIds(Negotiated, CodecIds)]
    /// @param codecs    the ids of the codec objects the negotiation has
    private static List<RtcStats> outbound(Instant now, long nowNanos, ClockAnchor anchor, SendView view,
                                           Map<String, String> encodeIds, Set<String> codecs) {
        var result = new ArrayList<RtcStats>();
        var statistics = view.statistics();
        var ssrc = statistics.ssrc();
        var outboundId = "OT" + ssrc;
        var transportId = "T" + view.transportId();
        var kind = view.kind();
        var video = kind == MediaKind.VIDEO;
        // A stream that has sent nothing uses no codec yet, although its payload type is already the configured one
        var codecId = statistics.packetsSent() == 0 ? Optional.<String>empty()
                : Optional.ofNullable(encodeIds.get(codecId(view.transportId(), view.payloadType())))
                        .filter(codecs::contains);
        var remote = statistics.remote();
        var remoteId = remote.map(ignored -> "RI" + ssrc);
        var sourceId = view.sourceId();
        var frames = statistics.framesSent();
        var target = boxed(view.targetBps());
        var encoding = view.encoding();
        var encoder = view.encoder();
        var limitation = Optional.<QualityLimitationReason>empty();
        Map<QualityLimitationReason, Double> durations = Map.of();
        var resolutionChanges = OptionalLong.empty();
        if (video) {
            // A layer whose transport is not wired yet has sent nothing and has no history
            var history = view.stream() == null ? new QualityLimitation().observe(0, 0, nowNanos)
                    : LIMITATIONS.computeIfAbsent(view.stream(), ignored -> new QualityLimitation())
                    .observe(view.stream().sentVolume().mediaPayloadBytes(), statistics.frameSizeChanges(),
                            nowNanos);
            limitation = Optional.of(history.reason());
            durations = history.durations();
            resolutionChanges = OptionalLong.of(history.resolutionChanges());
        }
        result.add(new OutboundRtpStreamStats(outboundId, now, ssrc, kind, transportId, codecId,
                Optional.of(view.mid()), sourceId, remoteId, statistics.rid(),
                video ? OptionalInt.of(view.encodingIndex()) : OptionalInt.empty(),
                statistics.packetsSent(), statistics.bytesSent(), statistics.headerBytesSent(),
                statistics.retransmittedPacketsSent(), statistics.retransmittedBytesSent(), statistics.rtxSsrc(),
                target.map(OptionalLong::of).orElse(OptionalLong.empty()),
                seconds(statistics.totalPacketSendDelay()),
                view.framesEncoded(), view.keyFramesEncoded(),
                video ? OptionalLong.of(frames) : OptionalLong.empty(),
                video ? statistics.frameWidth() : OptionalInt.empty(),
                video ? statistics.frameHeight() : OptionalInt.empty(),
                video ? statistics.framesPerSecond() : OptionalDouble.empty(), statistics.nackCount(),
                video ? OptionalLong.of(statistics.firCount()) : OptionalLong.empty(),
                video ? OptionalLong.of(statistics.pliCount()) : OptionalLong.empty(), encoding.active(),
                encoding.scalabilityMode(),
                limitation, durations, resolutionChanges,
                video ? OptionalLong.of(statistics.hugeFramesSent()) : OptionalLong.empty(),
                video ? encoder.encodedBytesTarget() : OptionalLong.empty(),
                video ? encoder.totalTime() : OptionalDouble.empty(), video ? encoder.qpSum() : OptionalLong.empty(),
                video ? encoder.implementation() : Optional.empty()));
        var reported = view.reportedLoss().map(counter -> counter.reportedLoss(ssrc));
        remote.ifPresent(reception -> result.add(new RemoteInboundRtpStreamStats("RI" + ssrc,
                arrival(now, anchor, reception.receivedNanos()), ssrc, kind,
                transportId, codecId, outboundId, reception.packetsReceived(), reception.packetsLost(),
                seconds(reception.jitter()), reception.fractionLost() / 256.0,
                reception.roundTripTime().map(rtt -> OptionalDouble.of(seconds(rtt))).orElse(OptionalDouble.empty()),
                seconds(reception.totalRoundTripTime()), reception.roundTripTimeMeasurements(),
                lost(reported), recovered(reported))));
        return result;
    }

    /// {@return the media source statistics of one attachment of a local track, whose counters start at the
    /// attachment}
    ///
    /// A forwarded track carries packets, not frames, so its video source reports no frame count or rate. The frame
    /// rate of a video source is absent for the first second after the attachment, as webrtc-stats requires, since a
    /// count of the last second's frames over a shorter life would understate the rate.
    static MediaSourceStats mediaSource(Instant now, long nowNanos, MediaSources.Source attachment) {
        var track = attachment.track();
        var source = track.sourceStatistics();
        var audio = track.kind() == MediaKind.AUDIO;
        var frames = !audio && !(track instanceof LocalForwardedTrack);
        return new MediaSourceStats(attachment.id(), now, track.id(), track.kind(),
                audio ? source.audioLevel() : OptionalDouble.empty(),
                audio ? source.totalAudioEnergy().stream()
                        .map(energy -> Math.max(0, energy - attachment.energy())).findFirst()
                        : OptionalDouble.empty(),
                audio ? OptionalDouble.of(Math.max(0, source.totalSamplesDuration().orElse(0) - attachment.duration()))
                        : OptionalDouble.empty(),
                audio ? OptionalInt.empty() : source.width(), audio ? OptionalInt.empty() : source.height(),
                frames ? OptionalLong.of(Math.max(0, track.sourceFrames() - attachment.frames()))
                        : OptionalLong.empty(),
                frames && nowNanos - attachment.attachedNanos() >= RATE_WINDOW_NANOS
                        ? OptionalDouble.of(source.framesPerSecond().orElse(0)) : OptionalDouble.empty());
    }

    /// {@return the inbound, remote outbound and playout statistics of one receive stream, or none before its first
    /// packet}
    ///
    /// @param encoding the encode codec ids by payload type key, from [#encodeCodecIds(Negotiated, CodecIds)]
    /// @param decoding the decode codec ids by payload type key, from [#decodeCodecIds(Negotiated, Map, CodecIds)]
    /// @param codecs   the ids of the codec objects the negotiation has
    private static List<RtcStats> inbound(Instant now, long nowNanos, ClockAnchor anchor, ReceiveView view,
                                          Map<String, String> encoding, Map<String, String> decoding,
                                          Set<String> codecs) {
        var result = new ArrayList<RtcStats>();
        var statistics = view.stream().statistics(nowNanos);
        if (statistics.ssrc().isEmpty() || statistics.packetsReceived() == 0) {
            // An inbound-rtp object exists from the first packet of its SSRC on, and so the objects it references.
            return result;
        }
        var ssrc = statistics.ssrc().getAsLong();
        // Keyed by the section, not the transport: a section a later offer bundles keeps its stream, and so its ids
        var key = view.mid() + "_" + ssrc;
        var inboundId = "IT" + key;
        var transportId = "T" + view.transportId();
        var kind = view.kind();
        var audio = kind == MediaKind.AUDIO;
        var payloadKey = codecId(view.transportId(), view.payloadType());
        var codecId = Optional.ofNullable(decoding.getOrDefault(payloadKey, encoding.get(payloadKey)))
                .filter(codecs::contains);
        var remoteId = statistics.remoteSender().map(ignored -> "RO" + key);
        var played = view.playout();
        var baseline = view.baseline().filter(value -> value.ssrc() == ssrc);
        var playout = played.map(value -> baseline.flatMap(InboundBaseline::playout)
                .map(base -> since(value, base)).orElse(value));
        var assembler = view.assembler().map(value -> baseline
                .flatMap(InboundBaseline::assembler).map(base -> since(value, base)).orElse(value));
        var discarded = view.discarded() - baseline.map(InboundBaseline::discarded).orElse(0L);
        var jitterBufferDelay = playout.map(value -> seconds(value.jitterBufferDelay()))
                .or(() -> assembler.map(value -> seconds(value.jitterBufferDelay()))).orElse(0.0);
        var emitted = playout.map(value -> value.jitterBufferEmittedCount())
                .or(() -> assembler.map(value -> value.jitterBufferEmittedCount())).orElse(0L);
        var estimatedPlayout = playout.flatMap(value -> value.estimatedPlayoutTimestamp())
                .or(() -> assembler.flatMap(value -> value.estimatedPlayoutTimestamp()));
        var playoutId = playout.map(ignored -> "AP" + view.mid());
        var reported = view.feedback().map(generator -> generator.reportedLoss(ssrc)
                .orElseGet(() -> new ReportedLoss(0, 0)));
        var decoder = baseline.map(base -> since(view.track().decoderStatistics(), base.decoder()))
                .orElseGet(() -> view.track().decoderStatistics());
        result.add(new InboundRtpStreamStats(inboundId, now, ssrc, kind, transportId, codecId,
                Optional.of(view.track().id()), Optional.of(view.mid()), remoteId, statistics.packetsReceived(),
                statistics.packetsLost(), seconds(statistics.jitter()), statistics.bytesReceived(),
                statistics.headerBytesReceived(), statistics.packetsDiscarded()
                + playout.map(value -> value.packetsDiscarded()).orElse(0L) + Math.max(0, discarded),
                lost(reported), recovered(reported),
                statistics.fecPacketsReceived(), statistics.fecPacketsDiscarded(), statistics.fecBytesReceived(),
                statistics.retransmittedPacketsReceived(), statistics.retransmittedBytesReceived(),
                statistics.rtxSsrc(), statistics.fecSsrc(),
                statistics.nackCount(), audio ? OptionalLong.empty() : OptionalLong.of(statistics.firCount()),
                audio ? OptionalLong.empty() : OptionalLong.of(statistics.pliCount()),
                audio ? OptionalLong.empty() : OptionalLong.of(assembler.map(value -> value.framesReceived()).orElse(0L)),
                audio ? OptionalLong.empty()
                        : OptionalLong.of(assembler.map(value -> value.keyFramesReleased()).orElse(0L)),
                audio ? OptionalLong.empty() : OptionalLong.of(assembler.map(value -> value.framesDropped()).orElse(0L)),
                assembler.map(value -> value.frameWidth()).orElse(OptionalInt.empty()),
                assembler.map(value -> value.frameHeight()).orElse(OptionalInt.empty()),
                assembler.map(value -> value.framesPerSecond()).orElse(OptionalDouble.empty()),
                instant(now, nowNanos, statistics.lastPacketReceivedNanos()), estimatedPlayout,
                jitterBufferDelay, playout.map(value -> seconds(value.jitterBufferTargetDelay()))
                        .or(() -> assembler.map(value -> seconds(value.jitterBufferTargetDelay()))).orElse(0.0),
                playout.map(value -> seconds(value.jitterBufferMinimumDelay()))
                        .or(() -> assembler.map(value -> seconds(value.jitterBufferMinimumDelay()))).orElse(0.0),
                emitted,
                optionalLong(playout.map(value -> value.totalSamplesReceived())),
                optionalLong(playout.map(value -> value.concealedSamples())),
                optionalLong(playout.map(value -> value.silentConcealedSamples())),
                optionalLong(playout.map(value -> value.concealmentEvents())),
                optionalLong(playout.map(value -> value.insertedSamplesForDeceleration())),
                optionalLong(playout.map(value -> value.removedSamplesForAcceleration())),
                playout.map(value -> value.audioLevel()).orElse(OptionalDouble.empty()),
                playout.filter(value -> value.audioLevel().isPresent())
                        .map(value -> OptionalDouble.of(value.totalAudioEnergy())).orElse(OptionalDouble.empty()),
                playout.map(value -> OptionalDouble.of(seconds(value.totalSamplesDuration())))
                        .orElse(OptionalDouble.empty()),
                playoutId,
                audio ? OptionalLong.empty() : decoder.frames(),
                audio ? OptionalLong.empty() : decoder.keyFrames(),
                audio ? OptionalDouble.empty() : decoder.totalTime(),
                audio ? OptionalLong.empty() : decoder.qpSum(),
                audio ? Optional.empty() : decoder.implementation(),
                assembler.map(value -> OptionalLong.of(value.framesAssembledFromMultiplePackets()))
                        .orElse(OptionalLong.empty()),
                assembler.map(value -> OptionalDouble.of(seconds(value.totalAssemblyTime())))
                        .orElse(OptionalDouble.empty()),
                assembler.map(value -> OptionalDouble.of(seconds(value.totalInterFrameDelay())))
                        .orElse(OptionalDouble.empty()),
                assembler.map(value -> OptionalDouble.of(value.totalSquaredInterFrameDelay()))
                        .orElse(OptionalDouble.empty()),
                assembler.map(value -> OptionalLong.of(value.freezeCount())).orElse(OptionalLong.empty()),
                assembler.map(value -> OptionalDouble.of(seconds(value.totalFreezesDuration())))
                        .orElse(OptionalDouble.empty()),
                assembler.map(value -> OptionalLong.of(value.pauseCount())).orElse(OptionalLong.empty()),
                assembler.map(value -> OptionalDouble.of(seconds(value.totalPausesDuration())))
                        .orElse(OptionalDouble.empty())));
        statistics.remoteSender().ifPresent(sender -> result.add(new RemoteOutboundRtpStreamStats("RO" + key,
                arrival(now, anchor, sender.receivedNanos()),
                statistics.ssrc().getAsLong(), kind, transportId, codecId, inboundId, sender.packetsSent(),
                sender.bytesSent(), sender.remoteTimestamp(), sender.reportsReceived(),
                statistics.roundTripTime().map(rtt -> OptionalDouble.of(seconds(rtt))).orElse(OptionalDouble.empty()),
                seconds(statistics.totalRoundTripTime()), statistics.roundTripTimeMeasurements())));
        played.ifPresent(value -> result.add(new AudioPlayoutStats("AP" + view.mid(), now, MediaKind.AUDIO,
                (double) value.concealedSamples() / value.sampleRate(), value.concealmentEvents(),
                seconds(value.totalSamplesDuration()), seconds(value.totalPlayoutDelay()),
                value.totalSamplesReceived())));
        return result;
    }

    /// {@return the audio playout counters accumulated since `base`, with the current values of the gauges}
    ///
    /// A counter below its base counts from zero, so no counter is ever reported negative.
    private static AudioPlayoutStatistics since(AudioPlayoutStatistics value, AudioPlayoutStatistics unscaled) {
        var base = PlayoutTotals.scale(unscaled, Math.max(value.sampleRate(), unscaled.sampleRate()));
        return new AudioPlayoutStatistics(since(value.packetsReceived(), base.packetsReceived()),
                since(value.packetsLate(), base.packetsLate()),
                since(value.packetsDiscarded(), base.packetsDiscarded()), value.jitter(),
                since(value.jitterBufferDelay(), base.jitterBufferDelay()),
                since(value.jitterBufferTargetDelay(), base.jitterBufferTargetDelay()),
                since(value.jitterBufferMinimumDelay(), base.jitterBufferMinimumDelay()),
                since(value.jitterBufferEmittedCount(), base.jitterBufferEmittedCount()),
                since(value.totalSamplesReceived(), base.totalSamplesReceived()),
                since(value.totalPlayoutDelay(), base.totalPlayoutDelay()),
                since(value.concealedSamples(), base.concealedSamples()),
                since(value.silentConcealedSamples(), base.silentConcealedSamples()),
                since(value.concealmentEvents(), base.concealmentEvents()),
                since(value.insertedSamplesForDeceleration(), base.insertedSamplesForDeceleration()),
                since(value.removedSamplesForAcceleration(), base.removedSamplesForAcceleration()),
                value.targetDelay(), value.sampleRate(), value.estimatedPlayoutTimestamp(), value.audioLevel(),
                Math.max(0, value.totalAudioEnergy() - base.totalAudioEnergy()), value.synchronizationDelay());
    }

    /// {@return the video assembly counters accumulated since `base`, with the current values of the gauges}
    private static VideoAssemblerStatistics since(VideoAssemblerStatistics value, VideoAssemblerStatistics base) {
        return new VideoAssemblerStatistics(since(value.packetsReceived(), base.packetsReceived()),
                since(value.packetsDiscarded(), base.packetsDiscarded()),
                since(value.packetsRecovered(), base.packetsRecovered()),
                since(value.packetsLost(), base.packetsLost()), since(value.nackCount(), base.nackCount()),
                since(value.keyFrameRequests(), base.keyFrameRequests()),
                since(value.framesReceived(), base.framesReceived()),
                since(value.framesDropped(), base.framesDropped()),
                since(value.keyFramesReleased(), base.keyFramesReleased()),
                since(value.jitterBufferDelay(), base.jitterBufferDelay()),
                since(value.jitterBufferTargetDelay(), base.jitterBufferTargetDelay()),
                since(value.jitterBufferMinimumDelay(), base.jitterBufferMinimumDelay()),
                since(value.jitterBufferEmittedCount(), base.jitterBufferEmittedCount()),
                since(value.freezeCount(), base.freezeCount()),
                since(value.totalFreezesDuration(), base.totalFreezesDuration()), value.frameWidth(),
                value.frameHeight(), value.framesPerSecond(), value.estimatedPlayoutTimestamp(),
                value.synchronizationDelay(),
                since(value.framesAssembledFromMultiplePackets(), base.framesAssembledFromMultiplePackets()),
                since(value.totalAssemblyTime(), base.totalAssemblyTime()),
                since(value.totalInterFrameDelay(), base.totalInterFrameDelay()),
                Math.max(0, value.totalSquaredInterFrameDelay() - base.totalSquaredInterFrameDelay()),
                since(value.pauseCount(), base.pauseCount()),
                since(value.totalPausesDuration(), base.totalPausesDuration()));
    }

    /// {@return the decoder counters accumulated since `base`, with the current implementation}
    private static CodecCounters.Snapshot since(CodecCounters.Snapshot value, CodecCounters.Snapshot base) {
        return new CodecCounters.Snapshot(since(value.frames(), base.frames()),
                since(value.keyFrames(), base.keyFrames()),
                value.totalTime().isPresent() ? OptionalDouble.of(Math.max(0, value.totalTime().getAsDouble()
                        - base.totalTime().orElse(0))) : OptionalDouble.empty(),
                since(value.qpSum(), base.qpSum()), value.implementation(), value.encodedBytesTarget());
    }

    /// {@return how much a counter grew since `base`, at least zero}
    private static long since(long value, long base) {
        return Math.max(0, value - base);
    }

    /// {@return how much a duration counter grew since `base`, at least zero}
    private static Duration since(Duration value, Duration base) {
        var grown = value.minus(base);
        return grown.isNegative() ? Duration.ZERO : grown;
    }

    /// {@return how much an optional counter grew since `base`, empty when the counter is}
    private static OptionalLong since(OptionalLong value, OptionalLong base) {
        return value.isPresent() ? OptionalLong.of(since(value.getAsLong(), base.orElse(0))) : value;
    }

    /// {@return the packets RFC 8888 feedback reported lost, or an empty optional when it was not negotiated}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
    private static OptionalLong lost(Optional<ReportedLoss> reported) {
        return reported.map(loss -> OptionalLong.of(loss.packetsReportedAsLost())).orElse(OptionalLong.empty());
    }

    /// {@return the packets RFC 8888 feedback reported lost and later received, or an empty optional when it was not
    /// negotiated}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
    private static OptionalLong recovered(Optional<ReportedLoss> reported) {
        return reported.map(loss -> OptionalLong.of(loss.packetsReportedAsLostButRecovered()))
                .orElse(OptionalLong.empty());
    }

    /// {@return a boxed optional long as an `OptionalLong`}
    private static OptionalLong optionalLong(Optional<Long> value) {
        return value.map(OptionalLong::of).orElse(OptionalLong.empty());
    }

    /// {@return an optional long boxed into an optional, for chaining}
    private static Optional<Long> boxed(OptionalLong value) {
        return value.isPresent() ? Optional.of(value.getAsLong()) : Optional.empty();
    }

    /// {@return the key of a payload type on a transport, which is also the id [CodecIds] gives its first codec}
    private static String codecId(String transportId, int payloadType) {
        return "CO" + transportId + "_" + payloadType;
    }

    /// {@return when an RTCP report that arrived at `arrivalNanos` on the session's clock arrived, at most `now`: the
    /// timestamp of the statistics it carries, since webrtc-stats stamps remote information with its arrival, not with
    /// the time of the call}
    ///
    /// The conversion goes through the connection's fixed `anchor`, never through the pair of the call, so a report
    /// keeps one timestamp across calls and a changed timestamp means a new report. The report's own `now` converts
    /// through the same anchor, so the remote objects share the base of every other object of the report. A report
    /// that arrives while the report is built is stamped at `now`, never after the report's own timestamp.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    static Instant arrival(Instant now, ClockAnchor anchor, long arrivalNanos) {
        var arrival = anchor.instantOf(arrivalNanos);
        return arrival.isAfter(now) ? now : arrival;
    }

    /// {@return the wall-clock time of a monotonic instant, at most `now`, or an empty optional}
    ///
    /// The live counters are read after `nowNanos`, so a packet that arrives while the report is built carries a later
    /// stamp; it is reported at `now`, never after the report's own timestamp.
    private static Optional<Instant> instant(Instant now, long nowNanos, OptionalLong nanos) {
        return nanos.isPresent() ? Optional.of(now.minusNanos(Math.max(0, nowNanos - nanos.getAsLong())))
                : Optional.empty();
    }

    /// {@return the statistics of a candidate, with the server and the TURN protocol of a local one}
    private static IceCandidateStats candidate(Instant now, String transport, String transportId,
                                               Map<String, URI> servers, IceCandidate candidate, boolean remote) {
        var id = candidateId(transport, candidate, remote);
        var url = remote ? Optional.<String>empty() : Optional.ofNullable(servers.get(id)).map(URI::toString);
        var relayProtocol = remote || candidate.type() != IceCandidateType.RELAY ? Optional.<IceProtocol>empty()
                : candidate.relayProtocol();
        return new IceCandidateStats(id, now, remote, transportId,
                withheld(candidate, remote) ? Optional.empty() : Optional.of(candidate.address()), candidate.port(),
                candidate.protocol(), candidate.type(),
                candidate.priority(), url, relayProtocol, candidate.foundation(),
                candidate.relatedAddress().map(address -> address.getHostString()),
                candidate.relatedAddress().map(address -> OptionalInt.of(address.getPort()))
                        .orElse(OptionalInt.empty()),
                candidate.usernameFragment(),
                candidate.tcpType());
    }

    /// {@return the stable id of a candidate: local and remote candidates, candidates of different transports, ICE
    /// generations (username fragments) and protocols never share one, even with the same foundation, address and
    /// port}
    ///
    /// Each field is followed by a separator no foundation, which is ICE characters only, can hold, so two
    /// candidates whose fields merely concatenate alike keep distinct ids.
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    static String candidateId(String transport, IceCandidate candidate, boolean remote) {
        var address = withheld(candidate, remote)
                ? "h" + Integer.toHexString(candidate.address().hashCode())
                : candidate.address().replace(':', '.');
        return "I" + (remote ? "R" : "L") + transport + "_" + candidate.usernameFragment().orElse("") + "_"
                + candidate.foundation() + "_" + candidate.protocol().value() + "_" + address + "_"
                + candidate.port();
    }

    /// {@return what the [id][#candidateId(String, IceCandidate, boolean)] of every local candidate of one ICE
    /// generation of a transport starts with, and that of no other generation of that transport: a username
    /// fragment is ICE characters only, so the separator after it ends it}
    static String localCandidateIdPrefix(String transport, String usernameFragment) {
        return "IL" + transport + "_" + usernameFragment + "_";
    }

    /// {@return whether the statistics withhold a candidate's address: a remote peer-reflexive candidate's, which the
    /// application never signalled; its id then carries a hash of the address instead}
    ///
    /// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
    private static boolean withheld(IceCandidate candidate, boolean remote) {
        return remote && candidate.type() == IceCandidateType.PEER_REFLEXIVE;
    }

    /// {@return the statistics of a DER-encoded certificate}
    private static CertificateStats certificateStats(Instant now, byte[] encoded) {
        return certificateStats(now, encoded, Optional.empty());
    }

    /// {@return the id of the statistics of a certificate chain's leaf, which it adds to `result` with one for every
    /// certificate after it, each naming the next as its `issuerCertificateId`; empty for an empty chain or a leaf
    /// that does not encode}
    ///
    /// The chain ends at the first certificate that does not encode, so every issuer an object names is reported.
    ///
    /// @param chain    the certificates, leaf first
    /// @param reported the ids already in `result`, which are not added again
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    static Optional<String> remoteChainStats(Instant now, List<X509Certificate> chain, Set<String> reported,
                                             List<RtcStats> result) {
        var encoded = new ArrayList<byte[]>(chain.size());
        for (var certificate : chain) {
            try {
                encoded.add(certificate.getEncoded());
            } catch (CertificateEncodingException exception) {
                break;
            }
        }
        var issuer = Optional.<String>empty();
        for (var index = encoded.size() - 1; index >= 0; index--) {
            var stats = certificateStats(now, encoded.get(index), issuer);
            if (reported.add(stats.id())) {
                result.add(stats);
            }
            issuer = Optional.of(stats.id());
        }
        return issuer;
    }

    /// {@return the statistics of a DER certificate, identified by its SHA-256 fingerprint}
    ///
    /// @param issuer the id of the statistics of the certificate that issued it, or an empty optional for none
    private static CertificateStats certificateStats(Instant now, byte[] encoded, Optional<String> issuer) {
        try {
            var digest = MessageDigest.getInstance("SHA-256").digest(encoded);
            var fingerprint = HexFormat.ofDelimiter(":").withUpperCase().formatHex(digest);
            return new CertificateStats("CF" + fingerprint, now, fingerprint, "sha-256",
                    Base64.getEncoder().encodeToString(encoded), issuer);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is unavailable", exception);
        }
    }

    /// {@return a duration in seconds}
    private static double seconds(Duration duration) {
        return duration.toNanos() / 1e9;
    }
}
