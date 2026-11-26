package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.nio.ByteBuffer;
import java.util.HexFormat;

import static org.junit.jupiter.api.Assertions.assertEquals;

/// Checks that [PayloadFormat#startsKeyFrame(ByteBuffer)] of H.264 and H.265 holds only for the packet a decoder can
/// start on: the parameter sets of a key frame or the first fragment of the first slice of its intra picture, never a
/// later fragment or slice, nor parameter sets aggregated with a predicted slice.
@DisplayName("H.264 and H.265 key frame starts")
class NalKeyFrameStartTest {
    @ParameterizedTest(name = "H.264 {0}: {1}")
    @CsvSource({
            "7c8588, true",
            "7c0588, false",
            "7c4588, false",
            "7c8508, false",
            "6588, true",
            "6508, false",
            "6742, true",
            "68ce, false",
            "419a, false",
            "7800026742000268ce, true",
            "7800026742000268ce00026588, true",
            "7800026742000268ce0002419a, false",
            "7cc588, false"
    })
    void h264(String hex, boolean expected) {
        var format = new H264Format(Codec.h264());
        assertEquals(expected, format.startsKeyFrame(ByteBuffer.wrap(HexFormat.of().parseHex(hex))));
    }

    @ParameterizedTest(name = "H.265 {0}: {1}")
    @CsvSource({
            "62019380, true",
            "62011380, false",
            "62015380, false",
            "62019300, false",
            "260180, true",
            "260100, false",
            "420101, true",
            "400101, true",
            "020180, false",
            "600100034001, false",
            "600100034001010003420101, true",
            "600100034201010003260180, true",
            "600100034201010003020180, false"
    })
    void h265(String hex, boolean expected) {
        var format = new H265Format(Codec.h265());
        assertEquals(expected, format.startsKeyFrame(ByteBuffer.wrap(HexFormat.of().parseHex(hex))));
    }
}
