package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.MediaKind;
import com.github.auties00.parley.media.Resolution;
import com.github.auties00.parley.media.VideoPresentation;
import com.github.auties00.parley.media.Vp9FrameMetadata;
import com.github.auties00.parley.media.Vp9ScalabilityStructure;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.OptionalLong;

/// The VP9 depacketizer of RFC 9628.
///
/// A frame is one layer frame, from the packet with the `B` bit to the one with the `E` bit. It is a key frame when it
/// is neither inter-picture nor inter-layer predicted. Its resolution comes from the scalability structure (the
/// latest one the stream carried, for the frame's spatial layer) or, for a key frame, from the VP9 uncompressed
/// header.
///
/// @spec https://www.rfc-editor.org/rfc/rfc9628.html RFC 9628: RTP Payload Format for VP9 Video
/// @spec https://storage.googleapis.com/downloads.webmproject.org/docs/vp9/vp9-bitstream-specification-v0.6-20160331-draft.pdf VP9 Bitstream and Decoding Process Specification
final class Vp9Depacketizer implements FrameDepacketizer {
    /// The codec of the format, which every frame names.
    private final Optional<Codec> codec;

    /// Creates a depacketizer.
    Vp9Depacketizer(Codec codec) {
        this.codec = Optional.of(codec);
    }

    /// The latest scalability structure of the stream.
    private Optional<Vp9ScalabilityStructure> structure = Optional.empty();

    @Override
    public ParsedPacket parse(RtpPacket packet, Optional<DependencyDescriptor> dependencyDescriptor)
            throws PayloadFormatException {
        var descriptor = Vp9Descriptor.parse(packet.payload());
        var keyFrame = descriptor.begin() && !descriptor.interPicturePredicted() && !descriptor.interLayerPredicted();
        return ParsedPacket.of(packet, descriptor.begin(), descriptor.end(), true, keyFrame, descriptor.spatialId(),
                descriptor.temporalId(), dependencyDescriptor, descriptor);
    }

    @Override
    public EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException {
        Payloads.checkRun(packetsOfOneFrame);
        var count = packetsOfOneFrame.size();
        var payloads = new ByteBuffer[count];
        var skips = new int[count];
        var total = 0L;
        Vp9Descriptor first = null;
        Vp9Descriptor last = null;
        for (var index = 0; index < count; index++) {
            var parsed = packetsOfOneFrame.get(index);
            var descriptor = Payloads.header(parsed, Vp9Descriptor.class);
            if (first == null) {
                if (!descriptor.begin()) {
                    throw new PayloadFormatException("VP9 layer frame without its beginning");
                }
                first = descriptor;
            }
            last = descriptor;
            var payload = parsed.packet().payload();
            payloads[index] = payload;
            skips[index] = descriptor.size();
            total += payload.remaining() - descriptor.size();
        }
        if (!last.end()) {
            throw new PayloadFormatException("VP9 layer frame without its end");
        }
        if (total > Integer.MAX_VALUE - 8) {
            throw new PayloadFormatException("VP9 frame too large");
        }
        if (first.structure().isPresent()) {
            structure = first.structure();
        }
        var data = Payloads.join(payloads, skips, (int) total);
        var keyFrame = !first.interPicturePredicted() && !first.interLayerPredicted();
        var spatialId = first.spatialId();
        var resolution = structure
                .filter(value -> value.resolutions().size() > spatialId)
                .map(value -> value.resolutions().get(spatialId));
        if (resolution.isEmpty() && !first.interPicturePredicted()) {
            resolution = keyFrameResolution(data);
        }
        var layered = first.layered();
        var metadata = new Vp9FrameMetadata(Vp9Descriptor.present(first.pictureId()), first.longPictureId() ? 15 : 7,
                Vp9Descriptor.present(first.tl0PicIndex()),
                layered ? OptionalInt.of(first.spatialId()) : OptionalInt.empty(),
                layered ? OptionalInt.of(first.temporalId()) : OptionalInt.empty(), first.switchingUpPoint(),
                first.interLayerPredicted(), first.interPicturePredicted(), first.notUpperReference(),
                first.flexible(), first.flexible() ? first.referenceDiffs() : List.of(), first.structure(),
                packetsOfOneFrame.getLast().packet().marker(), resolution, OptionalLong.empty(), List.of());
        return new EncodedFrame(MediaKind.VIDEO, ByteBuffer.wrap(data),
                packetsOfOneFrame.getFirst().packet().timestamp(), keyFrame, Optional.empty(), metadata, codec,
                VideoPresentation.none());
    }

    /// {@return the frame size of a VP9 key frame's uncompressed header, or empty for any other frame}
    static Optional<Resolution> keyFrameResolution(byte[] data) {
        try {
            var reader = new BitReader(data, 0, data.length);
            if (reader.bits(2) != 2) {
                return Optional.empty();
            }
            var low = reader.bit();
            var profile = reader.bit() << 1 | low;
            if (profile == 3) {
                reader.skip(1);
            }
            if (reader.flag() || reader.flag()) {
                return Optional.empty();
            }
            reader.skip(2);
            if (reader.bits(24) != 0x498342) {
                return Optional.empty();
            }
            if (profile >= 2) {
                reader.skip(1);
            }
            var colorSpace = reader.bits(3);
            if (colorSpace != 7) {
                reader.skip(1);
                if (profile == 1 || profile == 3) {
                    reader.skip(3);
                }
            } else if (profile == 1 || profile == 3) {
                reader.skip(1);
            }
            var width = reader.bits(16) + 1;
            var height = reader.bits(16) + 1;
            return NalUnits.resolution(width, height);
        } catch (IndexOutOfBoundsException exception) {
            return Optional.empty();
        }
    }
}
