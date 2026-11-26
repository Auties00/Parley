package com.github.auties00.parley.media;

import com.github.auties00.parley.rtp.extension.ColorSpace;
import com.github.auties00.parley.rtp.extension.VideoContentType;
import com.github.auties00.parley.rtp.extension.VideoOrientation;

import java.util.Objects;
import java.util.Optional;

/// How a decoded video picture is to be shown, as the sender's RTP header extensions describe it: the rotation and
/// flip to apply, the color space of its samples and whether it is a screen share.
///
/// A sender that negotiated coordination of video orientation (`urn:3gpp:video-orientation`) stops rotating the
/// pictures it encodes and signals the rotation instead, as libwebrtc does for a phone held in portrait: a receiver
/// that ignores [#orientation()] shows such video sideways. On the send side the application sets what its capturer
/// knows, and Parley writes each value into the last packet of the frame when the peer negotiated its extension (once
/// a layer signaled an orientation or a content type, a frame that sets none signals no rotation and unspecified
/// content, while a color space stays as last signaled); on the receive side the depacketizer reads them back, each
/// value staying in force for the frames that follow until the sender signals another one, since a sender writes some
/// of them only on key frames or when they change.
///
/// {@snippet lang = java :
/// var upright = frame.presentation().orientation()
///         .map(VideoOrientation::rotationDegrees).orElse(0);
/// renderer.show(decoder.decode(frame), upright);
/// }
///
/// @param orientation the rotation and horizontal flip the receiver applies to the decoded picture, or an empty
///                    optional when the sender signals none (show it as decoded)
/// @param colorSpace  the color space of the samples, with the HDR metadata of HDR content, or an empty optional
///                    when the sender signals none (the bitstream's own, or BT.709)
/// @param contentType whether the video is a screen share or camera video, or an empty optional when the sender
///                    signals none
/// @spec https://www.3gpp.org/ftp/Specs/archive/26_series/26.114/ 3GPP TS 26.114: IP Multimedia Subsystem (IMS); Multimedia telephony; Media handling and interaction
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/color-space/README.md WebRTC: Color Space
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/video-content-type/README.md WebRTC: Video Content Type
public record VideoPresentation(Optional<VideoOrientation> orientation, Optional<ColorSpace> colorSpace,
                                Optional<VideoContentType> contentType) {
    /// The presentation that signals nothing.
    private static final VideoPresentation NONE = new VideoPresentation(Optional.empty(), Optional.empty(),
            Optional.empty());

    /// Creates a presentation.
    ///
    /// @param orientation the orientation, or an empty optional
    /// @param colorSpace  the color space, or an empty optional
    /// @param contentType the content type, or an empty optional
    public VideoPresentation {
        Objects.requireNonNull(orientation, "orientation cannot be null");
        Objects.requireNonNull(colorSpace, "colorSpace cannot be null");
        Objects.requireNonNull(contentType, "contentType cannot be null");
    }

    /// {@return the presentation that signals nothing, that of every audio frame}
    public static VideoPresentation none() {
        return NONE;
    }

    /// {@return whether the presentation signals nothing}
    public boolean isEmpty() {
        return orientation.isEmpty() && colorSpace.isEmpty() && contentType.isEmpty();
    }

    /// {@return a copy with an orientation}
    ///
    /// @param newOrientation the orientation
    public VideoPresentation withOrientation(VideoOrientation newOrientation) {
        return new VideoPresentation(Optional.of(newOrientation), colorSpace, contentType);
    }

    /// {@return a copy with a color space}
    ///
    /// @param newColorSpace the color space
    public VideoPresentation withColorSpace(ColorSpace newColorSpace) {
        return new VideoPresentation(orientation, Optional.of(newColorSpace), contentType);
    }

    /// {@return a copy with a content type}
    ///
    /// @param newContentType the content type
    public VideoPresentation withContentType(VideoContentType newContentType) {
        return new VideoPresentation(orientation, colorSpace, Optional.of(newContentType));
    }
}
