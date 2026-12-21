package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.extension.HeaderExtensionMap;
import com.github.auties00.parley.rtp.extension.HeaderExtensionUris;
import com.github.auties00.parley.timeout.Timeouts;

import java.time.Duration;
import java.util.EnumSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;
import java.util.Set;
import java.util.function.Consumer;

/// The negotiated parameters of one outgoing RTP stream: one encoding of one m-section, so a simulcast sender has
/// one per RID.
///
/// # Without SDP
///
/// Nothing here needs an offer and an answer: an application whose own signaling, or whose protocol, fixes the SSRCs,
/// payload types and extension ids builds the configuration from them ([#bySsrc(long, int, int)]). The SSRC is the
/// caller's, so a stream keeps it as long as the session's [CollisionPolicy] does; several payload types share the
/// stream's sequence numbers through [alternatives][Builder#alternative(int, int)]; and without a MID the stream is
/// told apart by its SSRC alone, as a receiver bound by SSRC ([ReceiveStreamConfig#bySsrc(long, int, int)]) expects.
///
/// @param mid            the MID of the m-section, written in the MID header extension when negotiated; empty for
///                       a stream of no m-section, which then cannot negotiate the MID extension
/// @param rid            the RID of the encoding, written in the RID header extension when negotiated; empty without
///                       simulcast
/// @param ssrc           the media SSRC, an unsigned 32-bit value
/// @param rtxSsrc        the RTX SSRC (`a=ssrc-group:FID`), present exactly when `rtxPayloadType` is
/// @param payloadType    the media payload type, `0..127`
/// @param rtxPayloadType the RTX payload type whose `apt` is the media (or, with ULPFEC, the RED) payload type
/// @param clockRate      the RTP clock rate of the payload type, in hertz
/// @param extensions     the negotiated header extension ids
/// @param feedback       the negotiated feedback mechanisms; without [FeedbackMechanism#NACK] no history is kept
/// @param red            redundant audio, if negotiated and wanted; exclusive with [FecConfig.Ulpfec]
/// @param fec            forward error correction, if negotiated and wanted
/// @param historyLength  how long sent packets stay available for retransmission (`rtx-time`), positive, at most
///                       one day; the stream keeps them for three round trips of the path instead when that is longer
/// @param keyFrameRequestListener told of every PLI and new FIR the peer sends about the stream, on the transport's
///                       RTCP reader thread; it must not block
/// @param alternatives   the other negotiated payload types the stream may send frames with, keyed by payload type,
///                       as an encoding that selects another codec needs: they share the source, its sequence numbers
///                       and its retransmission history
/// @param stamper        writes the element of the extensions' [stamped URI][HeaderExtensionMap#stampedUri()] in
///                       each packet as it leaves; [SendTimeStamper#NONE] by default, which writes none
/// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
/// @spec https://www.rfc-editor.org/rfc/rfc8853.html RFC 8853: Using Simulcast in Session Description Protocol (SDP) and RTP Sessions
public record SendStreamConfig(String mid, Optional<String> rid, long ssrc, OptionalLong rtxSsrc, int payloadType,
                               OptionalInt rtxPayloadType, int clockRate, HeaderExtensionMap extensions,
                               Set<FeedbackMechanism> feedback, Optional<RedConfig> red, Optional<FecConfig> fec,
                               Duration historyLength, Consumer<? super KeyFrameRequest> keyFrameRequestListener,
                               Map<Integer, Alternative> alternatives, SendTimeStamper stamper) {
    /// Another payload type a stream may send its frames with.
    ///
    /// @param clockRate      the RTP clock rate of the payload type, in hertz
    /// @param rtxPayloadType the RTX payload type whose `apt` is this payload type; empty when it has none, and its
    ///                       packets are then not retransmitted over RTX
    public record Alternative(int clockRate, OptionalInt rtxPayloadType) {
        /// Validates the fields.
        ///
        /// @throws IllegalArgumentException if a field is out of range
        public Alternative {
            SessionChecks.clockRate(clockRate);
            Objects.requireNonNull(rtxPayloadType, "rtxPayloadType cannot be null");
            rtxPayloadType.ifPresent(value -> SessionChecks.payloadType(value, "rtxPayloadType"));
        }
    }

    /// The default history length, the `rtx-time` RFC 4588 suggests for interactive video; like a browser's, the
    /// history is stretched to three round trips on a path whose round trip is longer than a third of it.
    public static final Duration DEFAULT_HISTORY_LENGTH = Duration.ofSeconds(1);

    /// Validates the fields and copies `feedback`.
    ///
    /// @throws IllegalArgumentException if a field is out of range, only one of `rtxSsrc` and `rtxPayloadType` is
    ///                                  present, RED and ULPFEC are both configured, `historyLength` is not
    ///                                  positive, an alternative is the media payload type, `mid` is empty while
    ///                                  the MID extension is negotiated, or a stamper is given while the extensions
    ///                                  name no stamped URI, do not negotiate it, or carry a constant extension
    ///                                  ([HeaderExtensionMap#withConstantExtension(java.nio.ByteBuffer)]), which
    ///                                  replaces every element the stream would write
    public SendStreamConfig {
        Objects.requireNonNull(mid, "mid cannot be null");
        Objects.requireNonNull(rid, "rid cannot be null");
        SessionChecks.ssrc(ssrc, "ssrc");
        Objects.requireNonNull(rtxSsrc, "rtxSsrc cannot be null");
        rtxSsrc.ifPresent(value -> SessionChecks.ssrc(value, "rtxSsrc"));
        SessionChecks.payloadType(payloadType, "payloadType");
        Objects.requireNonNull(rtxPayloadType, "rtxPayloadType cannot be null");
        rtxPayloadType.ifPresent(value -> SessionChecks.payloadType(value, "rtxPayloadType"));
        if (rtxSsrc.isPresent() != rtxPayloadType.isPresent()) {
            throw new IllegalArgumentException("rtxSsrc and rtxPayloadType go together");
        }
        SessionChecks.clockRate(clockRate);
        Objects.requireNonNull(extensions, "extensions cannot be null");
        feedback = feedback.isEmpty() ? Set.of() : Set.copyOf(EnumSet.copyOf(feedback));
        Objects.requireNonNull(red, "red cannot be null");
        Objects.requireNonNull(fec, "fec cannot be null");
        if (red.isPresent() && fec.isPresent() && fec.get() instanceof FecConfig.Ulpfec) {
            throw new IllegalArgumentException("RED audio and ULPFEC cannot be combined");
        }
        Objects.requireNonNull(historyLength, "historyLength cannot be null");
        if (historyLength.isNegative() || historyLength.isZero()) {
            throw new IllegalArgumentException("historyLength must be positive: " + historyLength);
        }
        Timeouts.checkSetting(historyLength, "historyLength");
        Objects.requireNonNull(keyFrameRequestListener, "keyFrameRequestListener cannot be null");
        alternatives = Map.copyOf(alternatives);
        alternatives.keySet().forEach(value -> SessionChecks.payloadType(value, "alternative payload type"));
        if (alternatives.containsKey(payloadType)) {
            throw new IllegalArgumentException("an alternative cannot be the media payload type " + payloadType);
        }
        if (mid.isEmpty() && extensions.contains(HeaderExtensionUris.MID)) {
            throw new IllegalArgumentException("a stream without a MID cannot negotiate the MID extension");
        }
        Objects.requireNonNull(stamper, "stamper cannot be null");
        if (stamper != SendTimeStamper.NONE) {
            var uri = extensions.stampedUri().orElseThrow(
                    () -> new IllegalArgumentException("a stamper needs the extensions to name a stamped URI"));
            if (!extensions.contains(uri)) {
                throw new IllegalArgumentException("the stamped URI is not negotiated: " + uri);
            }
            if (extensions.constantExtension().isPresent()) {
                throw new IllegalArgumentException("a stream that writes a constant extension writes no element to "
                        + "stamp");
            }
        }
    }

    /// {@return the clock rate of `payloadType`, the media one or an alternative, or `-1` when the stream does not
    /// send it}
    int clockRateOf(int payloadType) {
        if (payloadType == this.payloadType) {
            return clockRate;
        }
        var alternative = alternatives.get(payloadType);
        return alternative == null ? -1 : alternative.clockRate();
    }

    /// {@return a copy with one SSRC (media, RTX or FlexFEC) replaced, after an SSRC change}
    SendStreamConfig withReplacedSsrc(long oldSsrc, long newSsrc) {
        var media = ssrc == oldSsrc ? newSsrc : ssrc;
        var rtx = rtxSsrc.isPresent() && rtxSsrc.getAsLong() == oldSsrc ? OptionalLong.of(newSsrc) : rtxSsrc;
        var repair = fec.map(value -> value instanceof FecConfig.Flexfec flexfec && flexfec.ssrc() == oldSsrc
                ? new FecConfig.Flexfec(flexfec.payloadType(), newSsrc, flexfec.draft03(),
                flexfec.protectionPercent(), flexfec.scheme()) : value);
        return new SendStreamConfig(mid, rid, media, rtx, payloadType, rtxPayloadType, clockRate, extensions, feedback,
                red, repair, historyLength, keyFrameRequestListener, alternatives, stamper);
    }

    /// {@return a builder with the required fields set and the rest empty or default}
    ///
    /// @param mid         the MID of the m-section
    /// @param ssrc        the media SSRC
    /// @param payloadType the media payload type
    /// @param clockRate   the RTP clock rate in hertz
    public static Builder builder(String mid, long ssrc, int payloadType, int clockRate) {
        return new Builder(mid, ssrc, payloadType, clockRate);
    }

    /// {@return a builder for a stream of no m-section, identified by its SSRC alone: its MID is empty, and the rest
    /// is empty or default}
    ///
    /// @param ssrc        the media SSRC, the caller's
    /// @param payloadType the media payload type
    /// @param clockRate   the RTP clock rate in hertz
    public static Builder bySsrc(long ssrc, int payloadType, int clockRate) {
        return new Builder("", ssrc, payloadType, clockRate);
    }

    /// Builds a [SendStreamConfig] field by field.
    public static final class Builder {
        private final String mid;
        private final long ssrc;
        private final int payloadType;
        private final int clockRate;
        private Optional<String> rid = Optional.empty();
        private OptionalLong rtxSsrc = OptionalLong.empty();
        private OptionalInt rtxPayloadType = OptionalInt.empty();
        private HeaderExtensionMap extensions = HeaderExtensionMap.empty();
        private Set<FeedbackMechanism> feedback = Set.of();
        private Optional<RedConfig> red = Optional.empty();
        private Optional<FecConfig> fec = Optional.empty();
        private Duration historyLength = DEFAULT_HISTORY_LENGTH;
        private Consumer<? super KeyFrameRequest> keyFrameRequestListener = _ -> {
        };
        private final Map<Integer, Alternative> alternatives = new java.util.LinkedHashMap<>();
        private SendTimeStamper stamper = SendTimeStamper.NONE;

        private Builder(String mid, long ssrc, int payloadType, int clockRate) {
            this.mid = mid;
            this.ssrc = ssrc;
            this.payloadType = payloadType;
            this.clockRate = clockRate;
        }

        /// Sets the RID of a simulcast encoding.
        ///
        /// @param rid the RID
        /// @return this builder
        public Builder rid(String rid) {
            this.rid = Optional.of(rid);
            return this;
        }

        /// Enables RTX.
        ///
        /// @param rtxSsrc        the RTX SSRC
        /// @param rtxPayloadType the RTX payload type
        /// @return this builder
        public Builder rtx(long rtxSsrc, int rtxPayloadType) {
            this.rtxSsrc = OptionalLong.of(rtxSsrc);
            this.rtxPayloadType = OptionalInt.of(rtxPayloadType);
            return this;
        }

        /// Sets the negotiated header extensions.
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

        /// Enables redundant audio.
        ///
        /// @param red the RED parameters
        /// @return this builder
        public Builder red(RedConfig red) {
            this.red = Optional.of(red);
            return this;
        }

        /// Enables forward error correction.
        ///
        /// @param fec the FEC parameters
        /// @return this builder
        public Builder fec(FecConfig fec) {
            this.fec = Optional.of(fec);
            return this;
        }

        /// Sets the retransmission history length, the shortest time sent packets are kept for; a path whose three
        /// round trips last longer keeps them that long instead.
        ///
        /// @param historyLength the history length
        /// @return this builder
        public Builder historyLength(Duration historyLength) {
            this.historyLength = Objects.requireNonNull(historyLength, "historyLength cannot be null");
            return this;
        }

        /// Sets the listener told of PLI and FIR requests from the peer; a FIR retransmitted with an unchanged
        /// command sequence number is reported once. None by default.
        ///
        /// @param listener the listener, called on the transport's RTCP reader thread; it must not block
        /// @return this builder
        public Builder keyFrameRequestListener(Consumer<? super KeyFrameRequest> listener) {
            this.keyFrameRequestListener = Objects.requireNonNull(listener, "listener cannot be null");
            return this;
        }

        /// Adds another payload type the stream may send frames with, retransmitted without RTX.
        ///
        /// @param payloadType the payload type
        /// @param clockRate   its RTP clock rate in hertz
        /// @return this builder
        /// @see #alternative(int, int, int)
        public Builder alternative(int payloadType, int clockRate) {
            alternatives.put(payloadType, new Alternative(clockRate, OptionalInt.empty()));
            return this;
        }

        /// Adds another payload type the stream may send frames with, and the RTX payload type that retransmits it.
        ///
        /// @param payloadType    the payload type
        /// @param clockRate      its RTP clock rate in hertz
        /// @param rtxPayloadType the RTX payload type whose `apt` it is
        /// @return this builder
        public Builder alternative(int payloadType, int clockRate, int rtxPayloadType) {
            alternatives.put(payloadType, new Alternative(clockRate, OptionalInt.of(rtxPayloadType)));
            return this;
        }

        /// Has `stamper` write the element of the extensions' [stamped URI][HeaderExtensionMap#stampedUri()] in every
        /// packet as it leaves.
        ///
        /// @param stamper the stamper
        /// @return this builder
        public Builder stamper(SendTimeStamper stamper) {
            this.stamper = Objects.requireNonNull(stamper, "stamper cannot be null");
            return this;
        }

        /// {@return the configuration}
        ///
        /// @throws IllegalArgumentException if the fields are inconsistent, as [SendStreamConfig] checks
        public SendStreamConfig build() {
            return new SendStreamConfig(mid, rid, ssrc, rtxSsrc, payloadType, rtxPayloadType, clockRate, extensions,
                    feedback, red, fec, historyLength, keyFrameRequestListener, alternatives, stamper);
        }
    }
}
