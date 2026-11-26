package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.media.GenericFrameMetadata;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.extension.DependencyDescriptor;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;

/// The depacketizer of [GenericFormat]: every payload is media without a header, the marker bit ends a frame, and
/// nothing in the payload tells where a frame starts or whether it is a key frame.
final class GenericDepacketizer implements FrameDepacketizer {
    /// The codec of the format, which every frame names.
    private final Codec codec;

    /// The header of every packet this depacketizer parses.
    private final RawPayload header;

    /// Creates a depacketizer.
    GenericDepacketizer(Codec codec) {
        this.codec = codec;
        this.header = new RawPayload(codec);
    }

    @Override
    public ParsedPacket parse(RtpPacket packet, Optional<DependencyDescriptor> descriptor)
            throws PayloadFormatException {
        if (packet.payloadLength() == 0) {
            throw new PayloadFormatException("empty payload");
        }
        return ParsedPacket.of(packet, false, packet.marker(), false, false, 0, 0, descriptor, header);
    }

    @Override
    public EncodedFrame assemble(List<ParsedPacket> packetsOfOneFrame) throws PayloadFormatException {
        Payloads.checkRun(packetsOfOneFrame);
        var count = packetsOfOneFrame.size();
        var payloads = new ByteBuffer[count];
        var skips = new int[count];
        var total = 0L;
        for (var index = 0; index < count; index++) {
            var parsed = packetsOfOneFrame.get(index);
            header.check(parsed);
            payloads[index] = parsed.packet().payload();
            total += payloads[index].remaining();
        }
        if (total > Integer.MAX_VALUE - 8) {
            throw new PayloadFormatException("frame too large");
        }
        var kind = codec.kind();
        return EncodedFrame.of(kind, ByteBuffer.wrap(Payloads.join(payloads, skips, (int) total)),
                        packetsOfOneFrame.getFirst().packet().timestamp(), false)
                .withMetadata(GenericFrameMetadata.none(kind)).withCodec(codec);
    }
}
