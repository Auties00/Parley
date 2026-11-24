package com.github.auties00.parley.rtp.extension;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.extension.VideoLayersAllocation.Resolution;
import com.github.auties00.parley.rtp.extension.VideoLayersAllocation.SpatialLayer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the video layers allocation extension: the layouts of the WebRTC description (one bitmask for every
/// stream or one per stream, temporal layer counts, LEB128 bitrates, optional resolutions, the one-byte empty
/// allocation), the malformed values a parser refuses, and a fuzz pass that re-encodes what it parses.
@DisplayName("video layers allocation")
class VideoLayersAllocationTest {
    private static final HexFormat HEX = HexFormat.of();

    private static SpatialLayer layer(int stream, int spatial, List<Long> kbps, Resolution resolution) {
        return new SpatialLayer(stream, spatial, kbps, Optional.ofNullable(resolution));
    }

    private static String hex(HeaderExtension extension) {
        var buffer = extension.encode();
        assertEquals(extension.encodedLength(), buffer.remaining());
        var bytes = new byte[buffer.remaining()];
        buffer.get(bytes);
        return HEX.formatHex(bytes);
    }

    private static VideoLayersAllocation parse(String hex) throws RtpFormatException {
        var value = ByteBuffer.wrap(HEX.parseHex(hex));
        var parsed = VideoLayersAllocation.parse(value);
        assertEquals(0, value.remaining(), "bytes left unread");
        return parsed;
    }

    @Test
    @DisplayName("encodes one stream of one layer with the shared bitmask and a two-byte LEB128 bitrate")
    void single() throws RtpFormatException {
        var allocation = new VideoLayersAllocation(0, List.of(layer(0, 0, List.of(500L), null)));
        assertEquals("0100f403", hex(allocation));
        assertEquals(allocation, parse("0100f403"));
    }

    @Test
    @DisplayName("encodes three simulcast streams of three temporal layers with their resolutions")
    void simulcast() throws RtpFormatException {
        var allocation = new VideoLayersAllocation(1, List.of(
                layer(0, 0, List.of(60L, 90L, 150L), new Resolution(320, 180, 30)),
                layer(1, 0, List.of(240L, 360L, 500L), new Resolution(640, 360, 30)),
                layer(2, 0, List.of(900L, 1350L, 1700L), new Resolution(1280, 720, 30))));
        var expected = "61a8" + "3c5a9601" + "f001e802f403" + "8407c60aa40d"
                + "013f00b31e" + "027f01671e" + "04ff02cf1e";
        assertEquals(expected, hex(allocation));
        assertEquals(allocation, parse(expected));
    }

    @Test
    @DisplayName("writes one bitmask per stream when the streams have different spatial layers")
    void perStreamMasks() throws RtpFormatException {
        var allocation = new VideoLayersAllocation(0, List.of(layer(0, 0, List.of(100L, 200L), null),
                layer(1, 0, List.of(300L), null), layer(1, 1, List.of(1000L), null)));
        assertEquals("10134064c801ac02e807", hex(allocation));
        assertEquals(allocation, parse("10134064c801ac02e807"));
        // Three or four streams take a second bitmask byte
        var four = new VideoLayersAllocation(3, List.of(layer(0, 0, List.of(1L), null),
                layer(3, 2, List.of(2L), null)));
        assertEquals("f0" + "10" + "04" + "00" + "0102", hex(four));
        assertEquals(four, parse("f010040001" + "02"));
    }

    @Test
    @DisplayName("encodes an allocation without active layers as one zero byte")
    void empty() throws RtpFormatException {
        var empty = new VideoLayersAllocation(0, List.of());
        assertEquals("00", hex(empty));
        assertEquals(empty, parse("00"));
        assertThrows(IllegalArgumentException.class, () -> new VideoLayersAllocation(1, List.of()));
    }

    @Test
    @DisplayName("is found by its URI")
    void byUri() throws RtpFormatException {
        var parsed = HeaderExtension.parse(HeaderExtensionUris.VIDEO_LAYERS_ALLOCATION,
                ByteBuffer.wrap(HEX.parseHex("0100f403")));
        assertEquals(Optional.of(new VideoLayersAllocation(0, List.of(layer(0, 0, List.of(500L), null)))), parsed);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "",                 // no value
            "01",               // no temporal layer counts
            "0100",             // no bitrate
            "0100f4",           // a bitrate that ends in its continuation
            "01008080808080808080808001", // a bitrate longer than ten bytes
            "010080808080808080808001", // a bitrate whose last byte lands past bit 63
            "0100c1843d",       // more than 1,000,000 kbps
            "010001aabbcc",     // three bytes after the bitrates, not five per layer
            "00ff",             // the empty form with a trailing byte
            "10",               // per-stream bitmasks missing
            "1000",             // per-stream bitmasks naming no layer
            "41" + "00" + "01", // sent on stream 1 of a single stream
            "0100010000"        // two bytes after the bitrates
    })
    @DisplayName("refuses a malformed value")
    void malformed(String hex) {
        assertThrows(RtpFormatException.class, () -> parse(hex));
    }

    @Test
    @DisplayName("rejects layers out of order and resolutions on some layers only")
    void invalid() {
        assertThrows(IllegalArgumentException.class, () -> new VideoLayersAllocation(0,
                List.of(layer(1, 0, List.of(1L), null), layer(0, 0, List.of(1L), null))));
        assertThrows(IllegalArgumentException.class, () -> new VideoLayersAllocation(0,
                List.of(layer(0, 0, List.of(1L), new Resolution(2, 2, 2)), layer(1, 0, List.of(1L), null))));
        assertThrows(IllegalArgumentException.class, () -> new VideoLayersAllocation(2,
                List.of(layer(0, 0, List.of(1L), null))));
        assertThrows(IllegalArgumentException.class, () -> layer(0, 0, List.of(1L, 2L, 3L, 4L, 5L), null));
    }

    @Test
    @DisplayName("re-encodes random allocations and parses random values without other failures")
    void fuzz() throws RtpFormatException {
        var random = FuzzInputs.random(0xA110C);
        for (var round = 0; round < FuzzInputs.iterations(20_000); round++) {
            var layers = new ArrayList<SpatialLayer>();
            var resolved = random.nextBoolean();
            for (var stream = 0; stream < 4; stream++) {
                for (var spatial = 0; spatial < 4; spatial++) {
                    if (random.nextInt(3) == 0) {
                        var kbps = new ArrayList<Long>();
                        for (var temporal = random.nextInt(1, 5); temporal > 0; temporal--) {
                            kbps.add(random.nextLong(VideoLayersAllocation.MAX_BITRATE_KBPS + 1));
                        }
                        layers.add(layer(stream, spatial, kbps, resolved ? new Resolution(random.nextInt(1, 0x10001),
                                random.nextInt(1, 0x10001), random.nextInt(256)) : null));
                    }
                }
            }
            var index = layers.isEmpty() ? 0 : random.nextInt(layers.getLast().rtpStreamIndex() + 1);
            var allocation = new VideoLayersAllocation(index, layers);
            var encoded = allocation.encode();
            assertEquals(allocation, VideoLayersAllocation.parse(encoded.duplicate()));
            var bytes = new byte[encoded.remaining()];
            encoded.get(bytes);
            if (random.nextBoolean()) {
                bytes[random.nextInt(bytes.length)] = (byte) random.nextInt();
            } else {
                bytes = java.util.Arrays.copyOf(bytes, random.nextInt(bytes.length + 2));
            }
            try {
                var parsed = VideoLayersAllocation.parse(ByteBuffer.wrap(bytes));
                var again = parsed.encode();
                var reparsed = VideoLayersAllocation.parse(again.duplicate());
                assertEquals(parsed, reparsed);
                assertArrayEquals(again.array(), reparsed.encode().array());
            } catch (RtpFormatException expected) {
                // malformed input is refused, never anything else
            }
        }
    }
}
