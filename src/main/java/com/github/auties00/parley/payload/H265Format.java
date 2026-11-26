package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalInt;

/// The H.265 (HEVC) payload format of RFC 7798.
///
/// A frame is one access unit in Annex B byte-stream format, in and out. The packetizer sends single NAL unit
/// packets, aggregation packets (AP) for small NAL units and fragmentation units (FU) for large ones, never decoding
/// order numbers or PACI packets. The depacketizer accepts all four packet types, and decoding order numbers when
/// `sprop-max-don-diff` is above zero, reordering the NAL units of each access unit by them.
///
/// A sender that interleaves the NAL units of several access units declares `sprop-max-don-diff` and
/// `sprop-depack-buf-nalus` above zero (and optionally `sprop-depack-buf-bytes`); for such a stream
/// [#deinterleaver(DepacketizerConfig)] gives the de-packetization buffer of RFC 7798 section 6, which puts the NAL
/// units of every access unit back in decoding order across packets.
///
/// The parameter sets of `sprop-vps`, `sprop-sps` and `sprop-pps` seed both directions, as `sprop-parameter-sets`
/// does for [H264Format].
///
/// @param codec the codec, `video/H265`
/// @spec https://www.rfc-editor.org/rfc/rfc7798.html RFC 7798: RTP Payload Format for High Efficiency Video Coding (HEVC)
public record H265Format(Codec codec) implements PayloadFormat {
    /// The largest `sprop-max-don-diff` RFC 7798 section 7.1 allows.
    static final int MAX_DON_DIFF = 32767;

    /// The largest `sprop-depack-buf-nalus` RFC 7798 section 7.1 allows.
    static final int MAX_DEPACK_BUF_NALUS = 32767;

    /// Creates the format.
    ///
    /// @param codec the codec
    /// @throws IllegalArgumentException if the codec is not `video/H265`
    public H265Format {
        Objects.requireNonNull(codec, "codec cannot be null");
        if (!codec.mimeType().equalsIgnoreCase("video/H265")) {
            throw new IllegalArgumentException("not video/H265: " + codec);
        }
    }

    /// {@return the `profile-id`, `1` (Main) when absent or malformed}
    public int profileId() {
        return number("profile-id", 1);
    }

    /// {@return the `tier-flag`, `0` (Main tier) when absent or malformed}
    public int tierFlag() {
        return number("tier-flag", 0);
    }

    /// {@return the `level-id`, `93` (level 3.1) when absent or malformed}
    public int levelId() {
        return number("level-id", 93);
    }

    /// {@return the NAL units of `sprop-vps`, `sprop-sps` and `sprop-pps`, in that order, each read-only}
    public List<ByteBuffer> spropParameterSets() {
        var result = new ArrayList<ByteBuffer>();
        for (var name : List.of("sprop-vps", "sprop-sps", "sprop-pps")) {
            codec.formatParameter(name).map(NalUnits::decodeParameterSets).ifPresent(result::addAll);
        }
        return List.copyOf(result);
    }

    /// {@inheritDoc}
    ///
    /// @throws IllegalArgumentException if `sprop-max-don-diff` is above zero: the packetizer does not write decoding
    ///                                  order numbers
    @Override
    public Packetizer packetizer(PacketizerConfig config) {
        Objects.requireNonNull(config, "config cannot be null");
        checkNoDecodingOrderNumbers();
        return new H265Packetizer(config, spropParameterSets());
    }

    /// {@inheritDoc}
    ///
    /// The depacketizer reads decoding order numbers when `sprop-max-don-diff` is above zero.
    @Override
    public Depacketizer depacketizer(DepacketizerConfig config) {
        Objects.requireNonNull(config, "config cannot be null");
        return VideoDepacketizer.of(new H265Depacketizer(codec, spropParameterSets(),
                hasDecodingOrderNumbers()), config);
    }

    /// {@inheritDoc}
    ///
    /// A stream whose `sprop-max-don-diff` and `sprop-depack-buf-nalus` are both above zero has one, bounded by
    /// those two and by `sprop-depack-buf-bytes` when it is above zero; a malformed value, or one outside the range
    /// RFC 7798 section 7.1 allows (`0..32767` for the first two), counts as absent. The buffer never holds more than
    /// a fixed ceiling of bytes, whatever `sprop-depack-buf-bytes` says.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7798.html#section-6 RFC 7798 section 6: Packetization Rules
    /// @spec https://www.rfc-editor.org/rfc/rfc7798.html#section-7.1 RFC 7798 section 7.1: Media Type Registration
    @Override
    public Optional<Deinterleaver> deinterleaver(DepacketizerConfig config) {
        Objects.requireNonNull(config, "config cannot be null");
        var maxDonDiff = maxDonDiff();
        var bufferUnits = number("sprop-depack-buf-nalus", 0, MAX_DEPACK_BUF_NALUS);
        if (maxDonDiff <= 0 || bufferUnits <= 0) {
            return Optional.empty();
        }
        var bufferBytes = Math.max(0, longNumber("sprop-depack-buf-bytes", 0));
        return Optional.of(new H265Deinterleaver(codec, spropParameterSets(), maxDonDiff, bufferUnits, bufferBytes,
                config));
    }

    /// {@return whether the payload carries an IRAP slice or a sequence parameter set (NAL unit types `16..23` and
    /// `33`), the units a key frame starts with: as a single NAL unit, any unit of an aggregation packet, any fragment
    /// of a fragmentation unit, or the packet a PACI packet wraps; a malformed payload is not a key frame}
    ///
    /// The payload headers are read in place, so the check allocates nothing: an SFU makes it for every packet it
    /// forwards to every subscriber.
    ///
    /// @param payload the payload
    @Override
    public boolean isKeyFrame(ByteBuffer payload) {
        var start = payload.position();
        var limit = payload.limit();
        if (limit - start < 3) {
            return false;
        }
        var header = Payloads.u16(payload, start);
        if ((header & 0x8000) != 0) {
            return false;
        }
        var body = start + 2;
        if (type(header) == H265Depacketizer.PACI) {
            if (limit - start < 4) {
                return false;
            }
            var fields = Payloads.u16(payload, start + 2);
            var cType = (fields >>> 9) & 0x3F;
            body = start + 4 + ((fields >>> 4) & 0x1F);
            if (cType == H265Depacketizer.PACI || body >= limit || (fields & 0x8000) != 0) {
                return false;
            }
            header = cType << 9 | header & 0x01FF;
        }
        var type = type(header);
        if (type < H265Packetizer.AP) {
            // A DONL, when the stream carries them, sits after the header and must be followed by data
            return isIrap(type) && (limit - body >= 3 || !hasDecodingOrderNumbers());
        }
        return switch (type) {
            case H265Packetizer.AP -> aggregationHasIrap(payload, body, limit);
            case H265Packetizer.FU -> {
                var fuHeader = payload.get(body) & 0xFF;
                var first = (fuHeader & 0x80) != 0;
                if (!isIrap(fuHeader & 0x3F) || first && (fuHeader & 0x40) != 0) {
                    yield false;
                }
                var dataOffset = body + 1;
                if (first && hasDecodingOrderNumbers()) {
                    if (limit - body < 3) {
                        yield false;
                    }
                    dataOffset += 2;
                }
                yield dataOffset < limit;
            }
            default -> false;
        };
    }

    /// {@return whether the payload is the first packet of a key frame: an IRAP slice with
    /// `first_slice_segment_in_pic_flag` set or a video or sequence parameter set (NAL unit types `16..23`, `32` and
    /// `33`), as a single NAL unit, the first fragment of a fragmentation unit, or the packet a PACI packet wraps; or
    /// an aggregation packet that holds such a slice, or a parameter set and no slice; a malformed payload starts
    /// none}
    ///
    /// The payload headers are read in place, so the check allocates nothing: an SFU makes it for every packet it
    /// forwards to every subscriber.
    ///
    /// @param payload the payload
    @Override
    public boolean startsKeyFrame(ByteBuffer payload) {
        var start = payload.position();
        var limit = payload.limit();
        if (limit - start < 3) {
            return false;
        }
        var header = Payloads.u16(payload, start);
        if ((header & 0x8000) != 0) {
            return false;
        }
        var body = start + 2;
        if (type(header) == H265Depacketizer.PACI) {
            if (limit - start < 4) {
                return false;
            }
            var fields = Payloads.u16(payload, start + 2);
            var cType = (fields >>> 9) & 0x3F;
            body = start + 4 + ((fields >>> 4) & 0x1F);
            if (cType == H265Depacketizer.PACI || body >= limit || (fields & 0x8000) != 0) {
                return false;
            }
            header = cType << 9 | header & 0x01FF;
        }
        var type = type(header);
        var decodingOrderNumbers = hasDecodingOrderNumbers();
        if (type < H265Packetizer.AP) {
            return startsKeyFrame(type, payload, decodingOrderNumbers ? body + 2 : body);
        }
        return switch (type) {
            case H265Packetizer.AP -> aggregationStartsKeyFrame(payload, body, limit, decodingOrderNumbers);
            case H265Packetizer.FU -> {
                var fuHeader = payload.get(body) & 0xFF;
                if ((fuHeader & 0xC0) != 0x80) {
                    yield false;
                }
                yield startsKeyFrame(fuHeader & 0x3F, payload, decodingOrderNumbers ? body + 3 : body + 1);
            }
            default -> false;
        };
    }

    /// {@return whether an aggregation packet whose units start at `body` is well formed, holds at least two NAL
    /// units and none of a payload structure type, and holds an IRAP slice that starts its picture, or a video or
    /// sequence parameter set and no slice}
    private static boolean aggregationStartsKeyFrame(ByteBuffer payload, int body, int limit,
                                                     boolean decodingOrderNumbers) {
        var count = 0;
        var firstSlice = false;
        var parameterSet = false;
        var slice = false;
        var offset = body;
        while (offset < limit) {
            if (decodingOrderNumbers) {
                offset += count == 0 ? 2 : 1;
                if (offset > limit) {
                    return false;
                }
            }
            if (offset + 2 > limit) {
                return false;
            }
            var size = Payloads.u16(payload, offset);
            offset += 2;
            if (size < 2 || offset + size > limit) {
                return false;
            }
            var unit = type(Payloads.u16(payload, offset));
            if (unit >= H265Packetizer.AP) {
                return false;
            }
            firstSlice |= unit >= 16 && unit <= 23 && size > 2 && (payload.get(offset + 2) & 0x80) != 0;
            parameterSet |= unit == 32 || unit == 33;
            slice |= unit < 32;
            offset += size;
            count++;
        }
        return count >= 2 && (firstSlice || parameterSet && !slice);
    }

    /// {@return whether a NAL unit of a type whose data starts at `data` starts a key frame: a video or sequence
    /// parameter set, or an IRAP slice whose `first_slice_segment_in_pic_flag`, its first bit, is set; `false` when
    /// no data follows, which the depacketizer rejects}
    private static boolean startsKeyFrame(int type, ByteBuffer payload, int data) {
        return data < payload.limit()
                && (type == 32 || type == 33 || type >= 16 && type <= 23 && (payload.get(data) & 0x80) != 0);
    }

    /// {@return whether an aggregation packet whose units start at `body` is well formed, holds at least two NAL
    /// units and none of a payload structure type, and one of them is an IRAP slice or a sequence parameter set}
    private boolean aggregationHasIrap(ByteBuffer payload, int body, int limit) {
        var decodingOrderNumbers = hasDecodingOrderNumbers();
        var count = 0;
        var irap = false;
        var offset = body;
        while (offset < limit) {
            if (decodingOrderNumbers) {
                // A DONL before the first unit, a DOND before each later one
                offset += count == 0 ? 2 : 1;
                if (offset > limit) {
                    return false;
                }
            }
            if (offset + 2 > limit) {
                return false;
            }
            var size = Payloads.u16(payload, offset);
            offset += 2;
            if (size < 2 || offset + size > limit) {
                return false;
            }
            var unitType = type(Payloads.u16(payload, offset));
            if (unitType >= H265Packetizer.AP) {
                return false;
            }
            irap |= isIrap(unitType);
            offset += size;
            count++;
        }
        return count >= 2 && irap;
    }

    /// {@return the NAL unit type of a two-byte NAL unit or payload header}
    private static int type(int header) {
        return (header >>> 9) & 0x3F;
    }

    /// {@return an empty optional: video payloads span no timestamp range}
    ///
    /// @param payload the payload
    @Override
    public OptionalInt timestampDuration(ByteBuffer payload) {
        Objects.requireNonNull(payload, "payload cannot be null");
        return OptionalInt.empty();
    }

    /// {@return whether a type is an IRAP picture's slice or a sequence parameter set}
    private static boolean isIrap(int type) {
        return type >= 16 && type <= 23 || type == 33;
    }

    /// {@return `sprop-max-don-diff`, or `0` when absent, malformed or out of range}
    private int maxDonDiff() {
        return number("sprop-max-don-diff", 0, MAX_DON_DIFF);
    }

    /// {@return whether every NAL unit of the stream carries a decoding order number: `sprop-max-don-diff` is above
    /// zero}
    private boolean hasDecodingOrderNumbers() {
        return maxDonDiff() > 0;
    }

    /// {@return a numeric format parameter, or a default when it is absent or malformed}
    private int number(String name, int fallback) {
        return number(name, fallback, Integer.MAX_VALUE);
    }

    /// {@return a numeric format parameter in `0..max`, or a default when it is absent, malformed or out of range}
    ///
    /// An absent parameter, or a well-formed one, is read without allocating: [#isKeyFrame(ByteBuffer)] reads
    /// `sprop-max-don-diff` for every aggregation packet.
    ///
    /// @param name the parameter name, in lower case
    private int number(String name, int fallback, int max) {
        var text = codec.formatParameters().get(name);
        if (text == null) {
            return fallback;
        }
        try {
            var value = Integer.parseInt(text.strip());
            return value < 0 || value > max ? fallback : value;
        } catch (NumberFormatException exception) {
            return fallback;
        }
    }

    /// {@return a numeric format parameter as a `long`, or a default when it is absent or malformed}
    ///
    /// @param name the parameter name, in lower case
    private long longNumber(String name, long fallback) {
        var text = codec.formatParameters().get(name);
        if (text == null) {
            return fallback;
        }
        try {
            return Long.parseLong(text.strip());
        } catch (NumberFormatException exception) {
            return fallback;
        }
    }

    /// Rejects a stream with decoding order numbers.
    private void checkNoDecodingOrderNumbers() {
        if (hasDecodingOrderNumbers()) {
            throw new IllegalArgumentException("H.265 decoding order numbers (sprop-max-don-diff) are not supported");
        }
    }
}
