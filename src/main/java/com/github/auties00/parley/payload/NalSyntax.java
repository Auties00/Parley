package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Resolution;

import java.nio.ByteBuffer;
import java.util.Optional;

/// The parts of the H.264 and H.265 syntax that tie a random access picture to its parameter sets: the NAL unit
/// header, the parameter set types and their ids, and the picture parameter set a slice names.
///
/// Every id is an Exp-Golomb or fixed-width field near the start of its unit, read from the raw byte sequence payload
/// (emulation prevention removed). An id outside the range its standard allows makes the unit malformed.
///
/// @spec https://www.itu.int/rec/T-REC-H.264 ITU-T H.264: Advanced video coding for generic audiovisual services
/// @spec https://www.itu.int/rec/T-REC-H.265 ITU-T H.265: High efficiency video coding
enum NalSyntax {
    /// H.264: a sequence parameter set (`7`, ids `0..31`) and picture parameter sets (`8`, ids `0..255`) naming it.
    H264(1, new int[]{7, 8}) {
        @Override
        int type(int header) {
            return header & 0x1F;
        }

        @Override
        boolean isRandomAccess(int type) {
            return type == 5;
        }

        @Override
        SetIds ids(int type, BitReader reader) {
            if (type == 7) {
                // profile_idc, the constraint flags and level_idc precede seq_parameter_set_id
                reader.skip(24);
                return SetIds.of(reader.ue(), 31, NO_REFERENCE, Integer.MAX_VALUE);
            }
            var id = reader.ue();
            return SetIds.of(id, 255, reader.ue(), 31);
        }

        @Override
        long slicePictureParameterSetId(int type, BitReader reader) {
            // first_mb_in_slice and slice_type precede pic_parameter_set_id
            reader.ue();
            reader.ue();
            var id = reader.ue();
            return id <= 255 ? id : -1;
        }

        @Override
        Optional<Resolution> resolution(ByteBuffer sps) {
            return NalUnits.h264Resolution(sps);
        }
    },

    /// H.265: a video parameter set (`32`, ids `0..15`), sequence parameter sets (`33`, ids `0..15`) naming it, and
    /// picture parameter sets (`34`, ids `0..63`) naming one of those.
    H265(2, new int[]{32, 33, 34}) {
        @Override
        int type(int header) {
            return (header >>> 9) & 0x3F;
        }

        @Override
        boolean isRandomAccess(int type) {
            return type >= 16 && type <= 23;
        }

        @Override
        SetIds ids(int type, BitReader reader) {
            return switch (type) {
                case 32 -> SetIds.of(reader.bits(4), 15, NO_REFERENCE, Integer.MAX_VALUE);
                case 33 -> {
                    var vps = reader.bits(4);
                    var maxSubLayersMinus1 = reader.bitsInt(3);
                    reader.skip(1);
                    skipProfileTierLevel(reader, maxSubLayersMinus1);
                    yield SetIds.of(reader.ue(), 15, vps, 15);
                }
                default -> {
                    var id = reader.ue();
                    yield SetIds.of(id, 63, reader.ue(), 15);
                }
            };
        }

        @Override
        long slicePictureParameterSetId(int type, BitReader reader) {
            // first_slice_segment_in_pic_flag, then no_output_of_prior_pics_flag in an IRAP picture
            reader.skip(1);
            if (type >= 16 && type <= 23) {
                reader.skip(1);
            }
            var id = reader.ue();
            return id <= 63 ? id : -1;
        }

        @Override
        Optional<Resolution> resolution(ByteBuffer sps) {
            return NalUnits.h265Resolution(sps);
        }

        /// Skips the `profile_tier_level` structure of a sequence parameter set.
        private static void skipProfileTierLevel(BitReader reader, int maxSubLayersMinus1) {
            reader.skip(96);
            var profilePresent = new boolean[maxSubLayersMinus1];
            var levelPresent = new boolean[maxSubLayersMinus1];
            for (var i = 0; i < maxSubLayersMinus1; i++) {
                profilePresent[i] = reader.flag();
                levelPresent[i] = reader.flag();
            }
            if (maxSubLayersMinus1 > 0) {
                reader.skip(2L * (8 - maxSubLayersMinus1));
            }
            for (var i = 0; i < maxSubLayersMinus1; i++) {
                if (profilePresent[i]) {
                    reader.skip(88);
                }
                if (levelPresent[i]) {
                    reader.skip(8);
                }
            }
        }
    };

    /// The reference of a parameter set that names no other set: a video parameter set, or an H.264 sequence
    /// parameter set.
    static final int NO_REFERENCE = -1;

    /// The NAL unit header size in bytes.
    private final int headerSize;

    /// The parameter set types, each naming a set of the type before it, in the order they precede a random access
    /// picture.
    private final int[] parameterSetTypes;

    NalSyntax(int headerSize, int[] parameterSetTypes) {
        this.headerSize = headerSize;
        this.parameterSetTypes = parameterSetTypes;
    }

    /// The ids a parameter set carries.
    ///
    /// @param id        its own id
    /// @param reference the id of the set of the preceding type it names, or [#NO_REFERENCE]
    record SetIds(int id, int reference) {
        /// {@return the ids, or `null` when one is above its largest value}
        static SetIds of(long id, int maxId, long reference, int maxReference) {
            if (id > maxId || reference > maxReference) {
                return null;
            }
            return new SetIds((int) id, (int) reference);
        }
    }

    /// {@return the NAL unit header size in bytes}
    final int headerSize() {
        return headerSize;
    }

    /// {@return the number of parameter set types}
    final int parameterSetTypeCount() {
        return parameterSetTypes.length;
    }

    /// {@return the parameter set type at an index of the order they precede a random access picture}
    final int parameterSetType(int index) {
        return parameterSetTypes[index];
    }

    /// {@return the index of a parameter set type in the order they precede a random access picture, or `-1` when the
    /// type is not a parameter set}
    final int parameterSetIndex(int type) {
        for (var index = 0; index < parameterSetTypes.length; index++) {
            if (parameterSetTypes[index] == type) {
                return index;
            }
        }
        return -1;
    }

    /// {@return the sequence parameter set type}
    final int spsType() {
        return parameterSetTypes[parameterSetTypes.length - 2];
    }

    /// {@return the NAL unit type of a NAL unit header, big-endian in the low [#headerSize()] bytes}
    abstract int type(int header);

    /// {@return whether a NAL unit type is a random access picture's slice}
    abstract boolean isRandomAccess(int type);

    /// Reads the ids of a parameter set.
    ///
    /// @param type   the parameter set type
    /// @param reader the raw byte sequence payload, after the NAL unit header
    /// @return the ids, or `null` when one is out of its range
    /// @throws IndexOutOfBoundsException if the unit ends before its ids
    abstract SetIds ids(int type, BitReader reader);

    /// Reads the picture parameter set id of a slice.
    ///
    /// @param type   the slice's NAL unit type
    /// @param reader the raw byte sequence payload, after the NAL unit header
    /// @return the id, or `-1` when it is out of its range
    /// @throws IndexOutOfBoundsException if the slice ends before the id
    abstract long slicePictureParameterSetId(int type, BitReader reader);

    /// {@return the picture size a sequence parameter set declares, empty when it does not parse}
    abstract Optional<Resolution> resolution(ByteBuffer sps);
}
