package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.FrameMetadata;
import com.github.auties00.parley.media.H264FrameMetadata;
import com.github.auties00.parley.media.Resolution;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

/// The H.264 depacketizer of RFC 6184: single NAL unit packets, STAP-A and FU-A. The interleaved mode's STAP-B, MTAP
/// and FU-B are rejected. NAL units of the unspecified types `0`, `30` and `31` are ignored, whether they are a packet
/// of their own, aggregated in a STAP-A or fragmented in FU-A packets: such a packet is valid and carries no NAL unit,
/// so it still fills its place in the sequence and its frame completes.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6184.html RFC 6184: RTP Payload Format for H.264 Video
/// @spec https://www.rfc-editor.org/rfc/rfc6184.html#section-5.4 RFC 6184 section 5.4: Packetization Modes
final class H264Depacketizer extends NalDepacketizer {
    /// Creates a depacketizer.
    H264Depacketizer(Codec codec, List<ByteBuffer> initialSets) {
        super(codec, NalSyntax.H264, initialSets);
    }

    @Override
    void walk(ByteBuffer payload, UnitVisitor visitor) throws PayloadFormatException {
        if (!payload.hasRemaining()) {
            throw new PayloadFormatException("empty H.264 payload");
        }
        var start = payload.position();
        var header = Payloads.u8(payload, start);
        var type = header & 0x1F;
        if (type >= 1 && type <= 23) {
            visitor.whole(payload, start, payload.remaining(), NO_DON);
            return;
        }
        if (isIgnored(type)) {
            return;
        }
        switch (type) {
            case H264Packetizer.STAP_A -> {
                var offset = start + 1;
                if (offset >= payload.limit()) {
                    throw new PayloadFormatException("empty STAP-A");
                }
                while (offset < payload.limit()) {
                    if (offset + 2 > payload.limit()) {
                        throw new PayloadFormatException("truncated STAP-A size");
                    }
                    var size = Payloads.u16(payload, offset);
                    offset += 2;
                    if (size == 0 || offset + size > payload.limit()) {
                        throw new PayloadFormatException("invalid STAP-A NAL unit size");
                    }
                    if (!isIgnored(Payloads.u8(payload, offset) & 0x1F)) {
                        visitor.whole(payload, offset, size, NO_DON);
                    }
                    offset += size;
                }
            }
            case H264Packetizer.FU_A -> {
                if (payload.remaining() < 2) {
                    throw new PayloadFormatException("truncated FU-A");
                }
                var fuHeader = Payloads.u8(payload, start + 1);
                var first = (fuHeader & 0x80) != 0;
                var last = (fuHeader & 0x40) != 0;
                if (first && last) {
                    throw new PayloadFormatException("FU-A with both start and end bits");
                }
                if (isIgnored(fuHeader & 0x1F)) {
                    return;
                }
                visitor.fragment((header & 0xE0) | (fuHeader & 0x1F), first, last, payload, start + 2,
                        payload.remaining() - 2, NO_DON);
            }
            default -> throw new PayloadFormatException("unsupported H.264 packet type " + type);
        }
    }

    /// {@return whether a NAL unit type is one a receiver ignores: `0`, `30` and `31`, which H.264 leaves
    /// unspecified and RFC 6184 Table 3 marks "ig" in every packetization mode}
    private static boolean isIgnored(int type) {
        return type == 0 || type >= 30;
    }

    @Override
    int type(int header) {
        return header & 0x1F;
    }

    @Override
    int headerSize() {
        return 1;
    }

    @Override
    int spsType() {
        return 7;
    }

    @Override
    boolean isRandomAccess(int type) {
        return type == 5;
    }

    /// {@return whether a NAL unit begins an access unit: an access unit delimiter, SEI or parameter set, or a slice
    /// whose `first_mb_in_slice` is zero}
    @Override
    boolean startsAccessUnit(int header, int next) {
        return switch (type(header)) {
            case 6, 7, 8, 9, 14, 15 -> true;
            case 1, 5 -> next >= 0 && (next & 0x80) != 0;
            default -> false;
        };
    }

    @Override
    Optional<Resolution> resolution(ByteBuffer sps) {
        return NalUnits.h264Resolution(sps);
    }

    @Override
    int temporalId(int header) {
        return 0;
    }

    @Override
    FrameMetadata metadata(boolean randomAccess, int temporalId, List<Integer> types,
                           Optional<Resolution> resolution) {
        return new H264FrameMetadata(randomAccess, types, resolution, OptionalLong.empty(), List.of());
    }
}
