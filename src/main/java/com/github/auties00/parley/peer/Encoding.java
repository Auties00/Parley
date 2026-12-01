package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.Priority;
import com.github.auties00.parley.sdp.SdpAttribute;

import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.OptionalLong;

/// The parameters of one encoding of a sender, the W3C `RTCRtpEncodingParameters`; a simulcast sender has one per
/// layer, each named by its RTP stream id.
///
/// The record is immutable; every `withX` method returns a copy with that component changed:
///
/// {@snippet lang = java :
/// var layers = List.of(
///         Encoding.ofRid("h").withMaxBitrate(2_500_000),
///         Encoding.ofRid("m").withScaleResolutionDownBy(2).withMaxBitrate(800_000),
///         Encoding.ofRid("l").withScaleResolutionDownBy(4).withMaxBitrate(250_000));
/// }
///
/// @param rid                   the RTP stream id of the layer, or an empty optional for a sender with one encoding
/// @param active                whether the encoding is sent; an inactive one stays negotiated but sends nothing
/// @param maxBitrate            the bitrate cap in bits per second, or an empty optional for none; `0` sends nothing.
///                              An Opus encoding without one is allocated 32 kbit/s per channel (two channels when
///                              the peer's format asks for `stereo`) unless the peer's format names a
///                              `maxaveragebitrate`, so a microphone does not take a camera's share of the estimate;
///                              with one it is allocated up to the cap, at most 510 kbit/s
/// @param maxFramerate          the frame rate cap in frames per second, or an empty optional for none; `0` sends no
///                              frames
/// @param scaleResolutionDownBy the factor the application should divide the resolution by for this layer, at least
///                              `1`, or an empty optional for `1` (`4`, `2`, `1` by default for three layers)
/// @param priority              the share of the bitrate the encoding gets relative to the others
/// @param networkPriority       the priority whose RFC 8837 DSCP marking the encoding's packets carry
/// @param scalabilityMode       the SVC scalability mode, such as `L1T3`, or an empty optional
/// @param codec                 the negotiated codec this encoding sends, or an empty optional for the first codec
///                              the section negotiated; `setParameters` rejects a codec that was not negotiated
/// @param adaptivePtime         whether the audio encoder may change its packetization time (the duration of audio
///                              in each packet) to follow the available bandwidth, the webrtc-extensions
///                              `adaptivePtime`; only audio encodings may set it
/// @spec https://www.w3.org/TR/webrtc/ WebRTC: Real-Time Communication in Browsers
/// @spec https://www.w3.org/TR/webrtc-svc/ Scalable Video Coding (SVC) Extension for WebRTC
/// @spec https://www.rfc-editor.org/rfc/rfc8851.html RFC 8851: RTP Payload Format Restrictions
/// @spec https://www.rfc-editor.org/rfc/rfc8837.html RFC 8837: Differentiated Services Code Point (DSCP) Packet Markings for WebRTC QoS
/// @spec https://www.w3.org/TR/webrtc-extensions/ WebRTC Extensions
public record Encoding(Optional<String> rid, boolean active, OptionalLong maxBitrate, OptionalDouble maxFramerate,
                       OptionalDouble scaleResolutionDownBy, Priority priority, Priority networkPriority,
                       Optional<String> scalabilityMode, Optional<Codec> codec, boolean adaptivePtime) {
    /// Creates an encoding.
    ///
    /// @param rid                   the RTP stream id, or an empty optional
    /// @param active                whether the encoding is sent
    /// @param maxBitrate            the bitrate cap, or an empty optional
    /// @param maxFramerate          the frame rate cap, or an empty optional
    /// @param scaleResolutionDownBy the resolution divisor, or an empty optional
    /// @param priority              the bitrate priority
    /// @param networkPriority       the network priority
    /// @param scalabilityMode       the scalability mode, or an empty optional
    /// @param codec                 the codec to send, or an empty optional
    /// @param adaptivePtime         whether the audio packetization time may adapt
    /// @throws IllegalArgumentException if `rid` is not a valid RTP stream id, `maxBitrate` is negative,
    ///                                  `maxFramerate` is negative or not finite, `scaleResolutionDownBy` is below
    ///                                  `1` or not finite, or `scalabilityMode` is blank
    public Encoding {
        Objects.requireNonNull(rid, "rid cannot be null");
        Objects.requireNonNull(maxBitrate, "maxBitrate cannot be null");
        Objects.requireNonNull(maxFramerate, "maxFramerate cannot be null");
        Objects.requireNonNull(scaleResolutionDownBy, "scaleResolutionDownBy cannot be null");
        Objects.requireNonNull(priority, "priority cannot be null");
        Objects.requireNonNull(networkPriority, "networkPriority cannot be null");
        Objects.requireNonNull(scalabilityMode, "scalabilityMode cannot be null");
        Objects.requireNonNull(codec, "codec cannot be null");
        if (rid.isPresent() && (!SdpAttribute.Rid.isValidId(rid.get()) || rid.get().length() > 16)) {
            throw new IllegalArgumentException("invalid rid: " + rid.get());
        }
        if (maxBitrate.isPresent() && maxBitrate.getAsLong() < 0) {
            throw new IllegalArgumentException("maxBitrate cannot be negative");
        }
        // both are WebIDL `double` in webrtc-pc, not `unrestricted double`: an infinite value is a TypeError there
        if (maxFramerate.isPresent() && !(maxFramerate.getAsDouble() >= 0
                && Double.isFinite(maxFramerate.getAsDouble()))) {
            throw new IllegalArgumentException("maxFramerate must be finite and not negative");
        }
        if (scaleResolutionDownBy.isPresent() && !(scaleResolutionDownBy.getAsDouble() >= 1
                && Double.isFinite(scaleResolutionDownBy.getAsDouble()))) {
            throw new IllegalArgumentException("scaleResolutionDownBy must be finite and at least 1");
        }
        if (scalabilityMode.isPresent() && scalabilityMode.get().isBlank()) {
            throw new IllegalArgumentException("scalabilityMode cannot be blank");
        }
    }

    /// {@return whether the encoding sends media: it is active and neither cap is `0`}
    boolean sendsMedia() {
        return active && (maxBitrate.isEmpty() || maxBitrate.getAsLong() > 0)
                && (maxFramerate.isEmpty() || maxFramerate.getAsDouble() > 0);
    }

    /// {@return an active encoding without an RTP stream id, caps, scalability mode or codec, at low priority}
    public static Encoding defaults() {
        return new Encoding(Optional.empty(), true, OptionalLong.empty(), OptionalDouble.empty(),
                OptionalDouble.empty(), Priority.LOW, Priority.LOW, Optional.empty(), Optional.empty(), false);
    }

    /// {@return an active simulcast layer named `rid`, otherwise as [#defaults()]}
    ///
    /// @param rid the RTP stream id, letters, digits, `-` and `_`, at most 16 characters
    /// @throws IllegalArgumentException if `rid` is not a valid RTP stream id
    public static Encoding ofRid(String rid) {
        return defaults().withRid(rid);
    }

    /// {@return a copy with another RTP stream id}
    ///
    /// @param newRid the RTP stream id
    /// @throws IllegalArgumentException if `newRid` is not a valid RTP stream id
    public Encoding withRid(String newRid) {
        return new Encoding(Optional.of(newRid), active, maxBitrate, maxFramerate, scaleResolutionDownBy, priority,
                networkPriority, scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy without an RTP stream id, the form of the one encoding left when the peer does not accept
    /// simulcast}
    public Encoding withoutRid() {
        return rid.isEmpty() ? this : new Encoding(Optional.empty(), active, maxBitrate, maxFramerate,
                scaleResolutionDownBy, priority, networkPriority, scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy that is active or not}
    ///
    /// @param newActive whether the encoding is sent
    public Encoding withActive(boolean newActive) {
        return new Encoding(rid, newActive, maxBitrate, maxFramerate, scaleResolutionDownBy, priority,
                networkPriority, scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy with a bitrate cap}
    ///
    /// @param bitsPerSecond the cap, `0` to send nothing
    /// @throws IllegalArgumentException if `bitsPerSecond` is negative
    public Encoding withMaxBitrate(long bitsPerSecond) {
        return new Encoding(rid, active, OptionalLong.of(bitsPerSecond), maxFramerate, scaleResolutionDownBy,
                priority, networkPriority, scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy without a bitrate cap, the W3C `delete encoding.maxBitrate`: the encoding sends what the
    /// congestion controller and the configured maximum allow}
    public Encoding withoutMaxBitrate() {
        return new Encoding(rid, active, OptionalLong.empty(), maxFramerate, scaleResolutionDownBy, priority,
                networkPriority, scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy with a frame rate cap}
    ///
    /// @param framesPerSecond the cap, `0` to send no frames
    /// @throws IllegalArgumentException if `framesPerSecond` is negative or not finite
    public Encoding withMaxFramerate(double framesPerSecond) {
        return new Encoding(rid, active, maxBitrate, OptionalDouble.of(framesPerSecond), scaleResolutionDownBy,
                priority, networkPriority, scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy without a frame rate cap}
    public Encoding withoutMaxFramerate() {
        return new Encoding(rid, active, maxBitrate, OptionalDouble.empty(), scaleResolutionDownBy, priority,
                networkPriority, scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy whose resolution is divided by `factor`}
    ///
    /// @param factor the divisor, at least `1`
    /// @throws IllegalArgumentException if `factor` is below `1` or not finite
    public Encoding withScaleResolutionDownBy(double factor) {
        return new Encoding(rid, active, maxBitrate, maxFramerate, OptionalDouble.of(factor), priority,
                networkPriority, scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy without a resolution divisor, which counts as a divisor of `1`: the full resolution}
    ///
    /// [PeerConnection#addTransceiver(LocalTrack, TransceiverInit)] gives video encodings that all lack one the
    /// divisors of its simulcast default instead.
    public Encoding withoutScaleResolutionDownBy() {
        return new Encoding(rid, active, maxBitrate, maxFramerate, OptionalDouble.empty(), priority, networkPriority,
                scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy with another bitrate priority}
    ///
    /// @param newPriority the priority
    public Encoding withPriority(Priority newPriority) {
        return new Encoding(rid, active, maxBitrate, maxFramerate, scaleResolutionDownBy, newPriority,
                networkPriority, scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy with another network priority}
    ///
    /// @param newPriority the priority
    public Encoding withNetworkPriority(Priority newPriority) {
        return new Encoding(rid, active, maxBitrate, maxFramerate, scaleResolutionDownBy, priority, newPriority,
                scalabilityMode, codec, adaptivePtime);
    }

    /// {@return a copy with an SVC scalability mode}
    ///
    /// @param mode the scalability mode, such as `L1T3`
    /// @throws IllegalArgumentException if `mode` is blank
    public Encoding withScalabilityMode(String mode) {
        return new Encoding(rid, active, maxBitrate, maxFramerate, scaleResolutionDownBy, priority, networkPriority,
                Optional.of(mode), codec, adaptivePtime);
    }

    /// {@return a copy without an SVC scalability mode, which leaves the encoder's default}
    public Encoding withoutScalabilityMode() {
        return new Encoding(rid, active, maxBitrate, maxFramerate, scaleResolutionDownBy, priority, networkPriority,
                Optional.empty(), codec, adaptivePtime);
    }

    /// {@return a copy that sends `newCodec`, which must be one of the codecs the section negotiated}
    ///
    /// @param newCodec the codec
    public Encoding withCodec(Codec newCodec) {
        return new Encoding(rid, active, maxBitrate, maxFramerate, scaleResolutionDownBy, priority, networkPriority,
                scalabilityMode, Optional.of(newCodec), adaptivePtime);
    }

    /// {@return a copy that sends the first codec the section negotiated, as an encoding without a `codec` member
    /// does}
    public Encoding withoutCodec() {
        return new Encoding(rid, active, maxBitrate, maxFramerate, scaleResolutionDownBy, priority, networkPriority,
                scalabilityMode, Optional.empty(), adaptivePtime);
    }

    /// {@return a copy whose audio packetization time may adapt to the available bandwidth, or not}
    ///
    /// [RtpSender#setParameters(RtpSendParameters)] and [PeerConnection#addTransceiver(LocalTrack, TransceiverInit)]
    /// reject `true` on a video encoding.
    ///
    /// @param newAdaptivePtime whether the encoder may change its packetization time
    public Encoding withAdaptivePtime(boolean newAdaptivePtime) {
        return new Encoding(rid, active, maxBitrate, maxFramerate, scaleResolutionDownBy, priority, networkPriority,
                scalabilityMode, codec, newAdaptivePtime);
    }
}
