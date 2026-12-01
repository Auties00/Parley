package com.github.auties00.parley.peer;

import com.github.auties00.parley.media.Codec;

import java.util.Objects;
import java.util.Optional;

/// An event a [LocalTrack] raises towards the encoder that feeds it.
///
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
/// @spec https://www.rfc-editor.org/rfc/rfc5104.html RFC 5104: Codec Control Messages in the RTP Audio-Visual Profile with Feedback (AVPF)
/// @spec https://www.w3.org/TR/webrtc-encoded-transform/ WebRTC Encoded Transform
/// @spec https://www.w3.org/TR/webrtc-extensions/ WebRTC Extensions
public sealed interface LocalTrackEvent {
    /// The peer asked for a key frame (a picture loss indication or a full intra request), a new receiver joined, or
    /// the application called [RtpSender#generateKeyFrame()].
    ///
    /// @param rid the RTP stream id of the layer that needs the key frame, or an empty optional without simulcast
    record KeyFrameRequested(Optional<String> rid) implements LocalTrackEvent {
        /// Creates the event.
        ///
        /// @param rid the layer, or an empty optional
        public KeyFrameRequested {
            Objects.requireNonNull(rid, "rid cannot be null");
        }
    }

    /// The target of an encoding's encoder changed; the encoder should aim for it as it is, with no overhead taken
    /// off.
    ///
    /// The target is the value [LocalTrack#targetBitrate(String)] returns: the encoding's share of the congestion
    /// controller's estimate, less the RTP headers and extensions, retransmissions and FEC its stream sends on top of
    /// the encoded frames, and at most the peer's Opus `maxaveragebitrate` on an Opus encoding (when it names none,
    /// 510 kbit/s for an encoding with a [maxBitrate][Encoding#maxBitrate()] and 32 kbit/s per channel for one
    /// without). A stream keeps only the latest undelivered change of each layer, so a slow reader sees the
    /// current target rather than every intermediate one.
    ///
    /// @param rid           the RTP stream id of the layer, or an empty optional without simulcast
    /// @param bitsPerSecond the target, in bits per second, of the encoded frames alone: RTP headers and extensions,
    ///                      retransmissions and FEC are already taken off
    record TargetBitrateChanged(Optional<String> rid, long bitsPerSecond) implements LocalTrackEvent {
        /// Creates the event.
        ///
        /// @param rid           the layer, or an empty optional
        /// @param bitsPerSecond the target bitrate
        public TargetBitrateChanged {
            Objects.requireNonNull(rid, "rid cannot be null");
        }
    }

    /// The parameters of an encoding the track feeds were negotiated or changed through
    /// [RtpSender#setParameters(RtpSendParameters)]; the encoder should follow them: stop producing an inactive
    /// layer, scale its resolution down by `scaleResolutionDownBy`, cap its frame rate at `maxFramerate`, use its
    /// scalability mode, adapt its audio packetization time when `adaptivePtime` allows it, and give up what the
    /// degradation preference names first when it cannot keep both frame rate and resolution.
    ///
    /// The codec is the one the encoder must produce: Parley is codec-agnostic and packetizes a written frame as
    /// that codec, under its payload type, at its clock rate. A negotiation that changes the first codec of the
    /// section, or a `setParameters` that names another one, raises this event as the change takes effect. The
    /// sender drops the frames of the old codec the encoder writes before it follows the event when they
    /// [name their codec][com.github.auties00.parley.media.EncodedFrame#codec()] or carry the metadata of its payload
    /// format, and asks for a key frame when the first frame of the new codec is not one (see
    /// [LocalEncodedTrack#write(com.github.auties00.parley.media.EncodedFrame)]).
    ///
    /// A stream keeps only the latest undelivered change of each layer.
    ///
    /// @param rid                   the RTP stream id of the layer, or an empty optional without simulcast
    /// @param encoding              the encoding's parameters
    /// @param degradationPreference the sender's degradation preference, or an empty optional when the encoder
    ///                              decides
    /// @param codec                 the negotiated codec the layer sends, with its clock rate and format parameters:
    ///                              the one the encoding's `codec` member names, else the first the section
    ///                              negotiated; an empty optional before the section is negotiated
    record EncodingChanged(Optional<String> rid, Encoding encoding,
                           Optional<DegradationPreference> degradationPreference, Optional<Codec> codec)
            implements LocalTrackEvent {
        /// Creates the event.
        ///
        /// @param rid                   the layer, or an empty optional
        /// @param encoding              the parameters
        /// @param degradationPreference the degradation preference, or an empty optional
        /// @param codec                 the codec sent, or an empty optional
        public EncodingChanged {
            Objects.requireNonNull(rid, "rid cannot be null");
            Objects.requireNonNull(encoding, "encoding cannot be null");
            Objects.requireNonNull(degradationPreference, "degradationPreference cannot be null");
            Objects.requireNonNull(codec, "codec cannot be null");
        }

    }

    /// The track ended; no event follows.
    record Ended() implements LocalTrackEvent {
    }
}
