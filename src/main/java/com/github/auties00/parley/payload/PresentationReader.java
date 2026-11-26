package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.VideoPresentation;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.ColorSpace;
import com.github.auties00.parley.rtp.extension.VideoContentType;
import com.github.auties00.parley.rtp.extension.VideoOrientation;

import java.util.Optional;

/// Reads the presentation of the video frames of one stream from the orientation, color space and content type header
/// extensions, keeping each value until the sender signals another one.
///
/// A sender writes these values into the last packet of a frame, and libwebrtc writes some only when they change or on
/// key frames, so a frame whose packets carry none is shown as the last one that did. Each value follows the stream's
/// sequence order, not the order packets are observed in: a packet up to [#MAX_REORDER] numbers older than the one
/// that last signalled a value (a retransmission, a frame completed late) leaves that value in force, and only its
/// own frame is shown with what it carries. A color space that does not parse is ignored and the previous one kept.
/// Not thread-safe: the depacketizer or deinterleaver of the stream owns it.
///
/// @spec https://www.3gpp.org/ftp/Specs/archive/26_series/26.114/ 3GPP TS 26.114: IP Multimedia Subsystem (IMS); Multimedia telephony; Media handling and interaction
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/color-space/README.md WebRTC: Color Space
/// @spec https://webrtc.googlesource.com/src/+/refs/heads/main/docs/native-code/rtp-hdrext/video-content-type/README.md WebRTC: Video Content Type
final class PresentationReader {
    /// The most sequence numbers a packet may fall behind the packet that last signalled a value and still be a late
    /// packet of the stream; farther behind, the sender restarted its numbers lower. The jitter buffer takes a packet
    /// as many numbers away as a restart.
    private static final int MAX_REORDER = 1000;
    /// The negotiated id of the orientation extension, or `0` when it is not read.
    private final int orientationId;
    /// The negotiated id of the color space extension, or `0` when it is not read.
    private final int colorSpaceId;
    /// The negotiated id of the content type extension, or `0` when it is not read.
    private final int contentTypeId;
    /// The presentation the stream's frames have now.
    private VideoPresentation current = VideoPresentation.none();
    /// The low four bits of the last orientation byte read, or `-1` before the first.
    private int orientationByte = -1;
    /// The last content type byte read, or `-1` before the first.
    private int contentTypeByte = -1;
    /// The sequence number of the newest packet that signalled the orientation, or `-1` before the first.
    private int orientationSequence = -1;
    /// The sequence number of the newest packet that signalled the content type, or `-1` before the first.
    private int contentTypeSequence = -1;
    /// The sequence number of the newest packet that signalled the color space, or `-1` before the first.
    private int colorSpaceSequence = -1;

    /// Creates a reader of the extensions `config` names.
    private PresentationReader(DepacketizerConfig config) {
        this.orientationId = config.videoOrientationExtensionId().orElse(0);
        this.colorSpaceId = config.colorSpaceExtensionId().orElse(0);
        this.contentTypeId = config.videoContentTypeExtensionId().orElse(0);
    }

    /// {@return a reader of the extensions `config` names, or an empty optional when it names none}
    static Optional<PresentationReader> of(DepacketizerConfig config) {
        return config.readsPresentation() ? Optional.of(new PresentationReader(config)) : Optional.empty();
    }

    /// Takes the values a packet carries; reading one that did not change allocates nothing.
    ///
    /// @return the presentation of the frame whose last packet `packet` is: the stream's current one, with the values
    ///         `packet` carries in place of the newer ones in force when it is a late packet
    VideoPresentation observe(RtpPacket packet) {
        if (packet.extensionCount() == 0) {
            return current;
        }
        var sequence = packet.sequence();
        VideoOrientation lateOrientation = null;
        VideoContentType lateContentType = null;
        ColorSpace lateColorSpace = null;
        if (orientationId != 0) {
            var value = packet.extensionByte(orientationId, 0);
            if (value >= 0) {
                if (isLate(sequence, orientationSequence)) {
                    lateOrientation = orientationOf(value);
                } else {
                    orientationSequence = sequence;
                    if ((value & 0x0F) != orientationByte) {
                        orientationByte = value & 0x0F;
                        current = current.withOrientation(orientationOf(value));
                    }
                }
            }
        }
        if (contentTypeId != 0) {
            var value = packet.extensionByte(contentTypeId, 0);
            if (value >= 0) {
                if (isLate(sequence, contentTypeSequence)) {
                    lateContentType = new VideoContentType(value);
                } else {
                    contentTypeSequence = sequence;
                    if (value != contentTypeByte) {
                        contentTypeByte = value;
                        current = current.withContentType(new VideoContentType(value));
                    }
                }
            }
        }
        if (colorSpaceId != 0) {
            var value = packet.extension(colorSpaceId);
            if (value.isPresent()) {
                try {
                    var colorSpace = ColorSpace.parse(value.get());
                    if (isLate(sequence, colorSpaceSequence)) {
                        lateColorSpace = colorSpace;
                    } else {
                        colorSpaceSequence = sequence;
                        if (!current.colorSpace().filter(colorSpace::equals).isPresent()) {
                            current = current.withColorSpace(colorSpace);
                        }
                    }
                } catch (RtpFormatException | IllegalArgumentException exception) {
                    // a malformed value leaves the previous color space in force
                }
            }
        }
        var shown = current;
        if (lateOrientation != null) {
            shown = shown.withOrientation(lateOrientation);
        }
        if (lateContentType != null) {
            shown = shown.withContentType(lateContentType);
        }
        if (lateColorSpace != null) {
            shown = shown.withColorSpace(lateColorSpace);
        }
        return shown;
    }

    /// {@return the orientation an orientation extension byte signals}
    private static VideoOrientation orientationOf(int value) {
        return new VideoOrientation((value & 0x08) != 0, (value & 0x04) != 0, (value & 0x03) * 90);
    }

    /// {@return whether a packet is up to [#MAX_REORDER] numbers older than the packet with sequence number `newest`,
    /// `-1` for none}
    private static boolean isLate(int sequence, int newest) {
        if (newest < 0) {
            return false;
        }
        var behind = (newest - sequence) & 0xFFFF;
        return behind > 0 && behind <= MAX_REORDER;
    }

    /// {@return `frame` with the stream's current presentation; `frame` itself when it is audio or nothing is known}
    EncodedFrame apply(EncodedFrame frame) {
        return apply(frame, current);
    }

    /// {@return `frame` with `presentation`, the one [#observe(RtpPacket)] gave for it; `frame` itself when it is audio
    /// or nothing is known}
    EncodedFrame apply(EncodedFrame frame, VideoPresentation presentation) {
        if (frame.kind() != MediaKind.VIDEO || presentation.isEmpty() || frame.presentation() == presentation) {
            return frame;
        }
        return frame.withPresentation(presentation);
    }
}
