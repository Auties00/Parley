package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;

/// The negotiated parameters of one incoming RTP stream: one encoding of one m-section, so an SFU receiving
/// simulcast creates one per RID.
///
/// A stream is found by the session's demultiplexer through its MID and RID, its SSRCs, or its payload types (see
/// [RtpDemuxer]); a stream signaled without SSRC learns it from the first packet routed to it.
///
/// # Without SDP
///
/// A stream bound by its SSRC alone ([#bySsrc(long, int, int)]) needs no MID or RID: every packet of the SSRC whose
/// payload type is one of the stream's reaches it, whatever header extensions it carries, so an application whose
/// own signaling or protocol fixes the SSRCs and payload types (an SFU client told them by its server, a gateway, an
/// embedded peer) receives without an offer and an answer. Further payload types, each with its clock rate, are added
/// with [Builder#payloadType(int, int)].
///
/// @param mid             the MID of the m-section, if any
/// @param rid             the RID of the encoding, if any
/// @param ssrc            the media SSRC, if signaled
/// @param rtxSsrc         the RTX SSRC, if signaled; otherwise learned from RTX packets that carry the repaired RID
///                        or route by MID
/// @param payloadTypes    the media payload types and their clock rates in hertz, at least one; the iteration order
///                        is kept, and the first is the stream's clock until a packet of another one arrives
/// @param rtxPayloadTypes each RTX payload type and the payload type it repairs (`apt`)
/// @param redPayloadType  the RED payload type, for RED audio or ULPFEC video
/// @param fec             forward error correction, if negotiated; its protection rate is ignored
/// @param extensions      the negotiated header extension ids and roles; the framing of the stream's packets is the
///                        session's ([RtpSession.Builder#extensions(HeaderExtensionMap)]), so this map's
///                        [layout][HeaderExtensionMap#layout()] is not read
/// @param feedback        the negotiated feedback mechanisms: [FeedbackMechanism#NACK] enables NACK generation,
///                        [FeedbackMechanism#PLI] the key frame fallback (never a FIR, which is not sent in
///                        reaction to a loss)
/// @param reorderDelay    how long a packet after a gap is held for the missing ones before being delivered out of
///                        a gap, at most one day; zero delivers every packet as it arrives (recovered packets then
///                        arrive late)
/// @param nackPolicy      how the stream asks for missing packets when [FeedbackMechanism#NACK] is negotiated,
///                        [NackPolicy#DEFAULT] by default
/// @param keyFrameEscalation when the stream gives retransmission up for a key frame request, and how often it asks,
///                        [KeyFrameEscalationPolicy#DEFAULT] by default; its interval also coalesces the requests of
///                        [RtpReceiveStream#requestKeyFrame()]
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
public record ReceiveStreamConfig(Optional<String> mid, Optional<String> rid, OptionalLong ssrc,
                                  OptionalLong rtxSsrc, Map<Integer, Integer> payloadTypes,
                                  Map<Integer, Integer> rtxPayloadTypes, OptionalInt redPayloadType,
                                  Optional<FecConfig> fec, HeaderExtensionMap extensions,
                                  Set<FeedbackMechanism> feedback, Duration reorderDelay, NackPolicy nackPolicy,
                                  KeyFrameEscalationPolicy keyFrameEscalation) {
    /// Validates the fields and copies the collections.
    ///
    /// @throws IllegalArgumentException if a field is out of range, no payload type is given, or `reorderDelay` is
    ///                                  negative
    public ReceiveStreamConfig {
        Objects.requireNonNull(mid, "mid cannot be null");
        Objects.requireNonNull(rid, "rid cannot be null");
        Objects.requireNonNull(ssrc, "ssrc cannot be null");
        ssrc.ifPresent(value -> SessionChecks.ssrc(value, "ssrc"));
        Objects.requireNonNull(rtxSsrc, "rtxSsrc cannot be null");
        rtxSsrc.ifPresent(value -> SessionChecks.ssrc(value, "rtxSsrc"));
        payloadTypes = Collections.unmodifiableMap(new LinkedHashMap<>(payloadTypes));
        if (payloadTypes.isEmpty()) {
            throw new IllegalArgumentException("at least one payload type is required");
        }
        payloadTypes.forEach((payloadType, clockRate) -> {
            SessionChecks.payloadType(Objects.requireNonNull(payloadType, "payloadType cannot be null"),
                    "payloadType");
            SessionChecks.clockRate(Objects.requireNonNull(clockRate, "clockRate cannot be null"));
        });
        rtxPayloadTypes = Map.copyOf(rtxPayloadTypes);
        rtxPayloadTypes.forEach((rtx, apt) -> {
            SessionChecks.payloadType(rtx, "rtxPayloadType");
            SessionChecks.payloadType(apt, "apt");
        });
        Objects.requireNonNull(redPayloadType, "redPayloadType cannot be null");
        redPayloadType.ifPresent(value -> SessionChecks.payloadType(value, "redPayloadType"));
        Objects.requireNonNull(fec, "fec cannot be null");
        Objects.requireNonNull(extensions, "extensions cannot be null");
        feedback = feedback.isEmpty() ? Set.of() : Set.copyOf(EnumSet.copyOf(feedback));
        Objects.requireNonNull(reorderDelay, "reorderDelay cannot be null");
        if (reorderDelay.isNegative()) {
            throw new IllegalArgumentException("reorderDelay cannot be negative: " + reorderDelay);
        }
        Timeouts.checkSetting(reorderDelay, "reorderDelay");
        Objects.requireNonNull(nackPolicy, "nackPolicy cannot be null");
        Objects.requireNonNull(keyFrameEscalation, "keyFrameEscalation cannot be null");
    }

    /// {@return a builder for a stream with one media payload type}
    ///
    /// @param payloadType the media payload type
    /// @param clockRate   its clock rate in hertz
    public static Builder builder(int payloadType, int clockRate) {
        return new Builder(payloadType, clockRate);
    }

    /// {@return a builder for a stream bound by its SSRC alone, without MID or RID, with one media payload type}
    ///
    /// @param ssrc        the media SSRC the sender uses
    /// @param payloadType the media payload type
    /// @param clockRate   its clock rate in hertz
    public static Builder bySsrc(long ssrc, int payloadType, int clockRate) {
        return new Builder(payloadType, clockRate).ssrc(ssrc);
    }

    /// {@return the clock rate of the first media payload type, the stream's clock before its first media packet}
    int defaultClockRate() {
        return payloadTypes.values().iterator().next();
    }

    /// Builds a [ReceiveStreamConfig] field by field.
    public static final class Builder {
        private Optional<String> mid = Optional.empty();
        private Optional<String> rid = Optional.empty();
        private OptionalLong ssrc = OptionalLong.empty();
        private OptionalLong rtxSsrc = OptionalLong.empty();
        private final Map<Integer, Integer> payloadTypes = new LinkedHashMap<>();
        private final Map<Integer, Integer> rtxPayloadTypes = new LinkedHashMap<>();
        private OptionalInt redPayloadType = OptionalInt.empty();
        private Optional<FecConfig> fec = Optional.empty();
        private HeaderExtensionMap extensions = HeaderExtensionMap.empty();
        private Set<FeedbackMechanism> feedback = Set.of();
        private Duration reorderDelay = Duration.ZERO;
        private NackPolicy nackPolicy = NackPolicy.DEFAULT;
        private KeyFrameEscalationPolicy keyFrameEscalation = KeyFrameEscalationPolicy.DEFAULT;

        private Builder(int payloadType, int clockRate) {
            payloadTypes.put(payloadType, clockRate);
        }

        /// Sets the MID.
        ///
        /// @param mid the MID
        /// @return this builder
        public Builder mid(String mid) {
            this.mid = Optional.of(mid);
            return this;
        }

        /// Sets the RID.
        ///
        /// @param rid the RID
        /// @return this builder
        public Builder rid(String rid) {
            this.rid = Optional.of(rid);
            return this;
        }

        /// Sets the signaled media SSRC.
        ///
        /// @param ssrc the SSRC
        /// @return this builder
        public Builder ssrc(long ssrc) {
            this.ssrc = OptionalLong.of(ssrc);
            return this;
        }

        /// Sets the signaled RTX SSRC.
        ///
        /// @param rtxSsrc the RTX SSRC
        /// @return this builder
        public Builder rtxSsrc(long rtxSsrc) {
            this.rtxSsrc = OptionalLong.of(rtxSsrc);
            return this;
        }

        /// Adds a media payload type.
        ///
        /// @param payloadType the payload type
        /// @param clockRate   its clock rate in hertz
        /// @return this builder
        public Builder payloadType(int payloadType, int clockRate) {
            payloadTypes.put(payloadType, clockRate);
            return this;
        }

        /// Adds an RTX payload type.
        ///
        /// @param rtxPayloadType the RTX payload type
        /// @param apt            the payload type it repairs
        /// @return this builder
        public Builder rtxPayloadType(int rtxPayloadType, int apt) {
            rtxPayloadTypes.put(rtxPayloadType, apt);
            return this;
        }

        /// Sets the RED payload type.
        ///
        /// @param redPayloadType the payload type
        /// @return this builder
        public Builder redPayloadType(int redPayloadType) {
            this.redPayloadType = OptionalInt.of(redPayloadType);
            return this;
        }

        /// Sets the forward error correction.
        ///
        /// @param fec the FEC parameters
        /// @return this builder
        public Builder fec(FecConfig fec) {
            this.fec = Optional.of(fec);
            return this;
        }

        /// Sets the negotiated header extensions: the ids and roles the stream reads. The packets of the stream,
        /// those it rebuilds from RTX, FEC or its packet transform included, are framed as the session frames every
        /// packet it receives, by [RtpSession.Builder#extensions(HeaderExtensionMap)], whatever the layout of this map.
        ///
        /// @param extensions the extension ids
        /// @return this builder
        public Builder extensions(HeaderExtensionMap extensions) {
            this.extensions = Objects.requireNonNull(extensions, "extensions cannot be null");
            return this;
        }

        /// Sets the negotiated feedback mechanisms.
        ///
        /// @param feedback the mechanisms
        /// @return this builder
        public Builder feedback(Set<FeedbackMechanism> feedback) {
            this.feedback = Objects.requireNonNull(feedback, "feedback cannot be null");
            return this;
        }

        /// Sets the reorder delay.
        ///
        /// @param reorderDelay the delay
        /// @return this builder
        public Builder reorderDelay(Duration reorderDelay) {
            this.reorderDelay = Objects.requireNonNull(reorderDelay, "reorderDelay cannot be null");
            return this;
        }

        /// Sets how the stream asks for missing packets.
        ///
        /// @param nackPolicy the policy
        /// @return this builder
        public Builder nackPolicy(NackPolicy nackPolicy) {
            this.nackPolicy = Objects.requireNonNull(nackPolicy, "nackPolicy cannot be null");
            return this;
        }

        /// Sets when the stream asks for a key frame instead of retransmissions, and how often at most.
        ///
        /// @param keyFrameEscalation the policy
        /// @return this builder
        public Builder keyFrameEscalation(KeyFrameEscalationPolicy keyFrameEscalation) {
            this.keyFrameEscalation = Objects.requireNonNull(keyFrameEscalation,
                    "keyFrameEscalation cannot be null");
            return this;
        }

        /// {@return the configuration}
        ///
        /// @throws IllegalArgumentException if a field is out of range, as [ReceiveStreamConfig] checks
        public ReceiveStreamConfig build() {
            return new ReceiveStreamConfig(mid, rid, ssrc, rtxSsrc, payloadTypes, rtxPayloadTypes, redPayloadType,
                    fec, extensions, feedback, reorderDelay, nackPolicy, keyFrameEscalation);
        }
    }
}
