package com.github.auties00.parley.jitter;

import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.session.FrameTransform;

import java.nio.ByteBuffer;

/// Runs a [FrameTransform] on an assembled frame or on a packet's payload, for the receive-side transforms of the
/// frame assembler and the playout buffer.
final class FrameTransforms {
    /// Not instantiable.
    private FrameTransforms() {
    }

    /// {@return the frame with its bytes transformed, over a new array the frame owns, or `null` when the transform
    /// dropped it, threw, or returned a range outside the room it declared}
    ///
    /// @param ssrc the synchronization source the frame's packets came from
    static EncodedFrame apply(FrameTransform transform, long ssrc, EncodedFrame frame) {
        try {
            var headroom = transform.headroom();
            var tailroom = transform.tailroom();
            var data = frame.data();
            var length = data.remaining();
            if (headroom < 0 || tailroom < 0 || (long) headroom + length + tailroom > Integer.MAX_VALUE - 8) {
                return null;
            }
            var array = new byte[headroom + length + tailroom];
            data.get(data.position(), array, headroom, length);
            var range = transform.transform(ssrc, frame.rtpTimestamp(), ByteBuffer.wrap(array), headroom, length);
            if (!FrameTransform.isWithin(range, headroom, length, headroom, tailroom)) {
                return null;
            }
            return frame.withData(ByteBuffer.wrap(array, FrameTransform.offsetOf(range),
                    FrameTransform.lengthOf(range)));
        } catch (RuntimeException exception) {
            return null;
        }
    }

    /// {@return the packet with its payload transformed, over a new array the packet owns, with the same header and
    /// no padding, or `null` when the transform dropped it, threw, or returned a range outside the room it declared}
    ///
    /// The header extension is read as the packet's was, through [#layoutOf(RtpPacket)], so elements under a private
    /// profile stay readable.
    static RtpPacket apply(FrameTransform transform, RtpPacket packet) {
        try {
            var headroom = transform.headroom();
            var tailroom = transform.tailroom();
            var source = packet.backingBuffer();
            var at = packet.offset();
            var headerLength = packet.headerLength();
            var payloadLength = packet.payloadLength();
            if (headroom < 0 || tailroom < 0
                    || (long) headerLength + headroom + payloadLength + tailroom > Integer.MAX_VALUE - 8) {
                return null;
            }
            var array = new byte[headerLength + headroom + payloadLength + tailroom];
            var start = headerLength + headroom;
            source.get(at, array, 0, headerLength);
            source.get(at + headerLength, array, start, payloadLength);
            var range = transform.transform(packet.ssrc(), packet.timestamp(), ByteBuffer.wrap(array), start,
                    payloadLength);
            if (!FrameTransform.isWithin(range, start, payloadLength, headroom, tailroom)) {
                return null;
            }
            var headerStart = FrameTransform.offsetOf(range) - headerLength;
            System.arraycopy(array, 0, array, headerStart, headerLength);
            array[headerStart] &= (byte) ~0x20;
            return RtpPacket.parse(ByteBuffer.wrap(array, headerStart, headerLength + FrameTransform.lengthOf(range)),
                    layoutOf(packet));
        } catch (RtpFormatException | RuntimeException exception) {
            return null;
        }
    }

    /// {@return a layout that reads the header extension of a copy of `packet` as `packet`'s was read: the RFC 8285
    /// one, unless its elements sit under a profile only an alias reads, which the layout then reads too}
    ///
    /// A packet's buffer does not keep the layout it was parsed with, only the form its elements took, so the alias
    /// is rebuilt from the profile word; that allocates only for a private profile.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc8285.html RFC 8285: A General Mechanism for RTP Header Extensions
    static ExtensionLayout layoutOf(RtpPacket packet) {
        if (!packet.hasExtensionElements()) {
            return ExtensionLayout.RFC8285;
        }
        var profile = packet.extensionProfile();
        if (packet.hasTwoByteExtensions()) {
            return (profile & 0xFFF0) == RtpPacket.TWO_BYTE_PROFILE ? ExtensionLayout.RFC8285
                    : ExtensionLayout.RFC8285.withTwoByteProfile(profile);
        }
        return profile == RtpPacket.ONE_BYTE_PROFILE ? ExtensionLayout.RFC8285
                : ExtensionLayout.RFC8285.withOneByteProfile(profile);
    }
}
