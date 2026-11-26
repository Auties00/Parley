package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.media.VideoPresentation;
import com.github.auties00.parley.media.Vp8FrameMetadata;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

/// The VP8 depacketizer of RFC 7741.
///
/// A frame starts at a packet with the `S` bit in partition `0` and ends at the marker bit. A key frame is recognised
/// from the inverse key frame flag of the VP8 frame tag, and its size read from the key frame header.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7741.html RFC 7741: RTP Payload Format for VP8 Video
/// @spec https://www.rfc-editor.org/rfc/rfc6386.html RFC 6386: VP8 Data Format and Decoding Guide
final class Vp8Depacketizer implements FrameDepacketizer {
    /// The codec of the format, which every frame names.
    private final Optional<Codec> codec;

    /// Creates a depacketizer.
    Vp8Depacketizer(Codec codec) {
        this.codec = Optional.of(codec);
    }

    @Override
    public ParsedPacket parse(RtpPacket packet, Optional<DependencyDescriptor> dependencyDescriptor)
            throws PayloadFormatException {
        var payload = packet.payload();
        var descriptor = Vp8Descriptor.parse(payload);
        var start = descriptor.startOfPartition() && descriptor.partitionIndex() == 0;
        var keyFrame = start && (payload.get(payload.position() + descriptor.size()) & 0x01) == 0;
        return ParsedPacket.of(packet, start, packet.marker(), true, keyFrame, 0, Math.max(descriptor.temporalId(), 0),
                dependencyDescriptor, descriptor);
    }

    @Override
    public EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException {
        Payloads.checkRun(packetsOfOneFrame);
        var count = packetsOfOneFrame.size();
        var payloads = new ByteBuffer[count];
        var skips = new int[count];
        var total = 0L;
        Vp8Descriptor first = null;
        for (var index = 0; index < count; index++) {
            var parsed = packetsOfOneFrame.get(index);
            var descriptor = Payloads.header(parsed, Vp8Descriptor.class);
            if (first == null) {
                if (!descriptor.startOfPartition() || descriptor.partitionIndex() != 0) {
                    throw new PayloadFormatException("VP8 frame does not start at partition 0");
                }
                first = descriptor;
            }
            var payload = parsed.packet().payload();
            payloads[index] = payload;
            skips[index] = descriptor.size();
            total += payload.remaining() - descriptor.size();
        }
        if (total > Integer.MAX_VALUE - 8) {
            throw new PayloadFormatException("VP8 frame too large");
        }
        var data = Payloads.join(payloads, skips, (int) total);
        var keyFrame = (data[0] & 0x01) == 0;
        var resolution = keyFrame ? keyFrameResolution(data) : Optional.<Resolution>empty();
        var metadata = new Vp8FrameMetadata(Vp8Descriptor.present(first.pictureId()), first.longPictureId() ? 15 : 7,
                Vp8Descriptor.present(first.tl0PicIndex()), Vp8Descriptor.present(first.temporalId()),
                first.layerSync(), Vp8Descriptor.present(first.keyIndex()), first.nonReference(), resolution,
                OptionalLong.empty(), List.of());
        return new EncodedFrame(MediaKind.VIDEO, ByteBuffer.wrap(data),
                packetsOfOneFrame.getFirst().packet().timestamp(), keyFrame, Optional.empty(), metadata, codec,
                VideoPresentation.none());
    }

    /// {@return the size in a VP8 key frame header, after the three-byte frame tag and the `9d 01 2a` start code}
    static Optional<Resolution> keyFrameResolution(byte[] data) {
        if (data.length < 10 || (data[3] & 0xFF) != 0x9D || (data[4] & 0xFF) != 0x01 || (data[5] & 0xFF) != 0x2A) {
            return Optional.empty();
        }
        var width = ((data[7] & 0xFF) << 8 | (data[6] & 0xFF)) & 0x3FFF;
        var height = ((data[9] & 0xFF) << 8 | (data[8] & 0xFF)) & 0x3FFF;
        return NalUnits.resolution(width, height);
    }
}
