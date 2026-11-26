package com.github.auties00.parley.payload;

import java.util.Objects;
import java.util.OptionalInt;

/// The settings of a [Depacketizer] and of the jitter buffers that drive one: the header extensions they read, by the
/// ids the session negotiated for them.
///
/// @param audioLevelExtensionId           the id of `urn:ietf:params:rtp-hdrext:ssrc-audio-level`, `1..255`, or an
///                                        empty optional when not negotiated; an audio depacketizer reads the level
///                                        and voice activity of each frame from it
/// @param dependencyDescriptorExtensionId the id of the AV1 dependency descriptor extension, `1..255`, or an empty
///                                        optional when not negotiated; a video depacketizer takes frame boundaries,
///                                        frame numbers and dependencies from it
/// @param absCaptureTimeExtensionId       the id of the `abs-capture-time` extension, `1..255`, or an empty optional
///                                        when not negotiated; the jitter buffers take the capture time of a frame
///                                        from it before falling back to the sender report clock mapping
/// @param playoutDelayExtensionId         the id of the `playout-delay` extension, `1..255`, or an empty optional when
///                                        not negotiated; the jitter buffers keep their delay within the bounds it
///                                        carries
/// @param videoOrientationExtensionId     the id of `urn:3gpp:video-orientation`, `1..255`, or an empty optional when
///                                        not negotiated; a video depacketizer reads the orientation of each frame's
///                                        [presentation][com.github.auties00.parley.media.VideoPresentation] from it
/// @param colorSpaceExtensionId           the id of the `color-space` extension, `1..255`, or an empty optional when
///                                        not negotiated; a video depacketizer reads the color space of each frame's
///                                        presentation from it
/// @param videoContentTypeExtensionId     the id of the `video-content-type` extension, `1..255`, or an empty optional
///                                        when not negotiated; a video depacketizer reads the content type of each
///                                        frame's presentation from it
/// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
/// @spec https://www.rfc-editor.org/rfc/rfc6464.html RFC 6464: A Real-time Transport Protocol (RTP) Header Extension for Client-to-Mixer Audio Level Indication
/// @spec https://aomediacodec.github.io/av1-rtp-spec/ RTP Payload Format For AV1 (v1.0.0)
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/abs-capture-time/README.md WebRTC: Absolute Capture Time
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/playout-delay/README.md WebRTC: Playout Delay
/// @spec https://www.3gpp.org/ftp/Specs/archive/26_series/26.114/ 3GPP TS 26.114: IP Multimedia Subsystem (IMS); Multimedia telephony; Media handling and interaction
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/color-space/README.md WebRTC: Color Space
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/video-content-type/README.md WebRTC: Video Content Type
public record DepacketizerConfig(OptionalInt audioLevelExtensionId, OptionalInt dependencyDescriptorExtensionId,
                                 OptionalInt absCaptureTimeExtensionId, OptionalInt playoutDelayExtensionId,
                                 OptionalInt videoOrientationExtensionId, OptionalInt colorSpaceExtensionId,
                                 OptionalInt videoContentTypeExtensionId) {
    /// Settings that read no header extension.
    private static final DepacketizerConfig NONE = new DepacketizerConfig(OptionalInt.empty(), OptionalInt.empty(),
            OptionalInt.empty(), OptionalInt.empty(), OptionalInt.empty(), OptionalInt.empty(), OptionalInt.empty());

    /// Creates settings.
    ///
    /// @param audioLevelExtensionId           the audio level extension id
    /// @param dependencyDescriptorExtensionId the dependency descriptor extension id
    /// @param absCaptureTimeExtensionId       the absolute capture time extension id
    /// @param playoutDelayExtensionId         the playout delay extension id
    /// @param videoOrientationExtensionId     the video orientation extension id
    /// @param colorSpaceExtensionId           the color space extension id
    /// @param videoContentTypeExtensionId     the video content type extension id
    /// @throws IllegalArgumentException if an id is outside `1..255`
    public DepacketizerConfig {
        checkId(audioLevelExtensionId);
        checkId(dependencyDescriptorExtensionId);
        checkId(absCaptureTimeExtensionId);
        checkId(playoutDelayExtensionId);
        checkId(videoOrientationExtensionId);
        checkId(colorSpaceExtensionId);
        checkId(videoContentTypeExtensionId);
    }

    /// {@return settings that read no header extension}
    public static DepacketizerConfig none() {
        return NONE;
    }

    /// {@return a copy that reads the audio level from the extension with an id}
    ///
    /// @param id the negotiated id, `1..255`
    /// @throws IllegalArgumentException if `id` is outside `1..255`
    public DepacketizerConfig withAudioLevelExtensionId(int id) {
        return new DepacketizerConfig(OptionalInt.of(id), dependencyDescriptorExtensionId, absCaptureTimeExtensionId,
                playoutDelayExtensionId, videoOrientationExtensionId, colorSpaceExtensionId,
                videoContentTypeExtensionId);
    }

    /// {@return a copy that reads the dependency descriptor from the extension with an id}
    ///
    /// @param id the negotiated id, `1..255`
    /// @throws IllegalArgumentException if `id` is outside `1..255`
    public DepacketizerConfig withDependencyDescriptorExtensionId(int id) {
        return new DepacketizerConfig(audioLevelExtensionId, OptionalInt.of(id), absCaptureTimeExtensionId,
                playoutDelayExtensionId, videoOrientationExtensionId, colorSpaceExtensionId,
                videoContentTypeExtensionId);
    }

    /// {@return a copy that reads the capture time from the `abs-capture-time` extension with an id}
    ///
    /// @param id the negotiated id, `1..255`
    /// @throws IllegalArgumentException if `id` is outside `1..255`
    public DepacketizerConfig withAbsCaptureTimeExtensionId(int id) {
        return new DepacketizerConfig(audioLevelExtensionId, dependencyDescriptorExtensionId, OptionalInt.of(id),
                playoutDelayExtensionId, videoOrientationExtensionId, colorSpaceExtensionId,
                videoContentTypeExtensionId);
    }

    /// {@return a copy that reads the playout delay bounds from the `playout-delay` extension with an id}
    ///
    /// @param id the negotiated id, `1..255`
    /// @throws IllegalArgumentException if `id` is outside `1..255`
    public DepacketizerConfig withPlayoutDelayExtensionId(int id) {
        return new DepacketizerConfig(audioLevelExtensionId, dependencyDescriptorExtensionId,
                absCaptureTimeExtensionId, OptionalInt.of(id), videoOrientationExtensionId, colorSpaceExtensionId,
                videoContentTypeExtensionId);
    }

    /// {@return a copy that reads the orientation of each video frame from the `video-orientation` extension with an
    /// id}
    ///
    /// @param id the negotiated id, `1..255`
    /// @throws IllegalArgumentException if `id` is outside `1..255`
    public DepacketizerConfig withVideoOrientationExtensionId(int id) {
        return new DepacketizerConfig(audioLevelExtensionId, dependencyDescriptorExtensionId,
                absCaptureTimeExtensionId, playoutDelayExtensionId, OptionalInt.of(id), colorSpaceExtensionId,
                videoContentTypeExtensionId);
    }

    /// {@return a copy that reads the color space of each video frame from the `color-space` extension with an id}
    ///
    /// @param id the negotiated id, `1..255`
    /// @throws IllegalArgumentException if `id` is outside `1..255`
    public DepacketizerConfig withColorSpaceExtensionId(int id) {
        return new DepacketizerConfig(audioLevelExtensionId, dependencyDescriptorExtensionId,
                absCaptureTimeExtensionId, playoutDelayExtensionId, videoOrientationExtensionId, OptionalInt.of(id),
                videoContentTypeExtensionId);
    }

    /// {@return a copy that reads the content type of each video frame from the `video-content-type` extension with
    /// an id}
    ///
    /// @param id the negotiated id, `1..255`
    /// @throws IllegalArgumentException if `id` is outside `1..255`
    public DepacketizerConfig withVideoContentTypeExtensionId(int id) {
        return new DepacketizerConfig(audioLevelExtensionId, dependencyDescriptorExtensionId,
                absCaptureTimeExtensionId, playoutDelayExtensionId, videoOrientationExtensionId,
                colorSpaceExtensionId, OptionalInt.of(id));
    }

    /// {@return whether the settings read any part of a video frame's presentation}
    boolean readsPresentation() {
        return videoOrientationExtensionId.isPresent() || colorSpaceExtensionId.isPresent()
                || videoContentTypeExtensionId.isPresent();
    }

    /// Checks an extension id.
    private static void checkId(OptionalInt id) {
        Objects.requireNonNull(id, "id cannot be null");
        if (id.isPresent() && (id.getAsInt() < 1 || id.getAsInt() > 255)) {
            throw new IllegalArgumentException("header extension id out of range: " + id.getAsInt());
        }
    }
}
