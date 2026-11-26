package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.FrameMetadata;
import com.github.auties00.parley.media.H265FrameMetadata;
import com.github.auties00.parley.media.Resolution;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

/// The H.265 depacketizer of RFC 7798: single NAL unit packets, aggregation packets, fragmentation units and PACI
/// packets, with or without decoding order numbers.
///
/// With decoding order numbers (a stream whose `sprop-max-don-diff` is above zero) every NAL unit carries its
/// `DONL`, or in an aggregation packet a `DOND` after the first, and the NAL units of an access unit are put back in
/// decoding order. A PACI packet's payload header extension is skipped and its payload parsed as the packet it wraps.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7798.html RFC 7798: RTP Payload Format for High Efficiency Video Coding (HEVC)
final class H265Depacketizer extends NalDepacketizer {
    /// The packet type of a PACI packet.
    static final int PACI = 50;

    /// Whether every NAL unit carries a decoding order number.
    private final boolean decodingOrderNumbers;

    /// Creates a depacketizer.
    ///
    /// @param initialSets          the parameter sets the format parameters declare
    /// @param decodingOrderNumbers whether the stream carries decoding order numbers
    H265Depacketizer(Codec codec, List<ByteBuffer> initialSets, boolean decodingOrderNumbers) {
        super(codec, NalSyntax.H265, initialSets);
        this.decodingOrderNumbers = decodingOrderNumbers;
    }

    @Override
    void walk(ByteBuffer payload, UnitVisitor visitor) throws PayloadFormatException {
        if (payload.remaining() < 2) {
            throw new PayloadFormatException("truncated H.265 payload");
        }
        var start = payload.position();
        var header = Payloads.u16(payload, start);
        checkForbidden(header);
        if (type(header) == PACI) {
            paci(payload, start, header, visitor);
        } else {
            walk(payload, start, header, start + 2, visitor);
        }
    }

    /// Walks the units of a payload whose payload header is `header` and whose bytes after that header start at
    /// `body`: the payload's own header right before them, or the header a PACI packet wraps, apart from them.
    ///
    /// @param start the offset of the payload's own header
    private void walk(ByteBuffer payload, int start, int header, int body, UnitVisitor visitor)
            throws PayloadFormatException {
        var limit = payload.limit();
        var type = type(header);
        if (type < H265Packetizer.AP) {
            // Only an end of sequence or end of bitstream NAL unit, whose RBSP is empty, may be its header alone
            var rest = limit - body - (headerOnly(type) ? 0 : 1);
            if (!decodingOrderNumbers) {
                if (rest < 0) {
                    throw new PayloadFormatException("truncated H.265 payload");
                }
                if (body == start + 2) {
                    visitor.whole(payload, start, limit - start, NO_DON);
                } else {
                    visitor.detached(header, payload, body, limit - body, NO_DON);
                }
                return;
            }
            if (rest < 2) {
                throw new PayloadFormatException("truncated H.265 DONL");
            }
            // The DONL sits between the NAL unit header and the rest of the unit
            visitor.detached(header, payload, body + 2, limit - body - 2, Payloads.u16(payload, body));
            return;
        }
        switch (type) {
            case H265Packetizer.AP -> aggregation(payload, body, visitor);
            case H265Packetizer.FU -> {
                if (body >= limit) {
                    throw new PayloadFormatException("truncated H.265 fragmentation unit header");
                }
                var fuHeader = Payloads.u8(payload, body);
                if ((fuHeader & 0x3F) >= H265Packetizer.AP) {
                    throw new PayloadFormatException("H.265 fragmentation unit of payload structure type "
                            + (fuHeader & 0x3F));
                }
                var first = (fuHeader & 0x80) != 0;
                var last = (fuHeader & 0x40) != 0;
                if (first && last) {
                    throw new PayloadFormatException("fragmentation unit with both start and end bits");
                }
                var dataOffset = body + 1;
                var don = NO_DON;
                if (decodingOrderNumbers && first) {
                    if (limit - body < 3) {
                        throw new PayloadFormatException("truncated H.265 DONL");
                    }
                    don = Payloads.u16(payload, dataOffset);
                    dataOffset += 2;
                }
                if (dataOffset >= limit) {
                    throw new PayloadFormatException("empty fragmentation unit");
                }
                var nalHeader = (header & 0x81FF) | (fuHeader & 0x3F) << 9;
                visitor.fragment(nalHeader, first, last, payload, dataOffset, limit - dataOffset, don);
            }
            default -> throw new PayloadFormatException("unsupported H.265 packet type " + type);
        }
    }

    /// {@return whether a NAL unit of a type has an empty RBSP, so it is its two-byte header alone: an end of sequence
    /// or an end of bitstream}
    private static boolean headerOnly(int type) {
        return type == 36 || type == 37;
    }

    /// Fails on a payload header with the forbidden bit set.
    private static void checkForbidden(int header) throws PayloadFormatException {
        if ((header & 0x8000) != 0) {
            throw new PayloadFormatException("H.265 forbidden bit set");
        }
    }

    /// Walks the units of the packet a PACI packet wraps: its payload header has the `F` bit from `A` and the type
    /// from `cType`, and its bytes are the PACI payload after the payload header extension, which stay in place.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7798.html#section-4.4.4 RFC 7798 section 4.4.4: PACI Packets
    private void paci(ByteBuffer payload, int start, int header, UnitVisitor visitor) throws PayloadFormatException {
        if (payload.remaining() < 4) {
            throw new PayloadFormatException("truncated H.265 PACI header");
        }
        var fields = Payloads.u16(payload, start + 2);
        var a = fields >>> 15;
        var cType = (fields >>> 9) & 0x3F;
        var extensionSize = (fields >>> 4) & 0x1F;
        if (cType == PACI) {
            throw new PayloadFormatException("nested H.265 PACI packet");
        }
        var body = start + 4 + extensionSize;
        if (body > payload.limit()) {
            throw new PayloadFormatException("truncated H.265 PACI header extension");
        }
        var wrapped = a << 15 | cType << 9 | header & 0x01FF;
        checkForbidden(wrapped);
        walk(payload, start, wrapped, body, visitor);
    }

    /// Walks the NAL units of an aggregation packet, which must hold at least two, none of them of a payload
    /// structure type (48 to 63), which RFC 7798 section 6 forbids passing to the decoder.
    ///
    /// @param body the offset of the first byte after the payload header
    private void aggregation(ByteBuffer payload, int body, UnitVisitor visitor) throws PayloadFormatException {
        var count = 0;
        var offset = body;
        var don = -1;
        while (offset < payload.limit()) {
            if (decodingOrderNumbers) {
                if (don < 0) {
                    if (offset + 2 > payload.limit()) {
                        throw new PayloadFormatException("truncated aggregation packet DONL");
                    }
                    don = Payloads.u16(payload, offset);
                    offset += 2;
                } else {
                    if (offset + 1 > payload.limit()) {
                        throw new PayloadFormatException("truncated aggregation packet DOND");
                    }
                    don = (don + Payloads.u8(payload, offset) + 1) & 0xFFFF;
                    offset++;
                }
            }
            if (offset + 2 > payload.limit()) {
                throw new PayloadFormatException("truncated aggregation packet size");
            }
            var size = Payloads.u16(payload, offset);
            offset += 2;
            if (size < 2 || offset + size > payload.limit()) {
                throw new PayloadFormatException("invalid aggregation packet NAL unit size");
            }
            var unitType = type(Payloads.u16(payload, offset));
            if (unitType >= H265Packetizer.AP) {
                throw new PayloadFormatException("H.265 aggregation unit of payload structure type " + unitType);
            }
            visitor.whole(payload, offset, size, decodingOrderNumbers ? don : NO_DON);
            offset += size;
            count++;
        }
        if (count < 2) {
            throw new PayloadFormatException("aggregation packet with fewer than two NAL units");
        }
    }

    @Override
    int type(int header) {
        return (header >>> 9) & 0x3F;
    }

    @Override
    int headerSize() {
        return 2;
    }

    @Override
    int spsType() {
        return 33;
    }

    @Override
    boolean isRandomAccess(int type) {
        return type >= 16 && type <= 23;
    }

    /// {@return whether a NAL unit begins an access unit: a parameter set, an access unit delimiter or a prefix SEI,
    /// or a slice segment with `first_slice_segment_in_pic_flag` set}
    @Override
    boolean startsAccessUnit(int header, int next) {
        var type = type(header);
        if (type == 32 || type == 33 || type == 34 || type == 35 || type == 39) {
            return true;
        }
        return type <= 31 && next >= 0 && (next & 0x80) != 0;
    }

    @Override
    Optional<Resolution> resolution(ByteBuffer sps) {
        return NalUnits.h265Resolution(sps);
    }

    @Override
    int temporalId(int header) {
        return Math.max(0, (header & 0x07) - 1);
    }

    @Override
    FrameMetadata metadata(boolean randomAccess, int temporalId, List<Integer> types,
                           Optional<Resolution> resolution) {
        return new H265FrameMetadata(randomAccess, Math.min(temporalId, 6), types, resolution, OptionalLong.empty(),
                List.of());
    }
}
