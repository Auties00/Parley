package com.github.auties00.parley.payload;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.rtp.RtpPacket;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.lang.management.ManagementFactory;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Parsing a video packet, which the frame assembler does once for every packet it receives: it must read the
/// headers in place, recording only offsets, so that [Depacketizer#assemble(List)] cuts the media out without
/// reading them again.
@DisplayName("parsing a video packet")
class VideoParseTest {
    private static byte[] bytes(int... values) {
        var out = new byte[values.length];
        for (var index = 0; index < values.length; index++) {
            out[index] = (byte) values[index];
        }
        return out;
    }

    private static byte[] concat(byte[] head, byte[] tail) {
        var out = new byte[head.length + tail.length];
        System.arraycopy(head, 0, out, 0, head.length);
        System.arraycopy(tail, 0, out, head.length, tail.length);
        return out;
    }

    private static RtpPacket packet(byte[] payload) {
        return TestPackets.packet(96, false, 7, 3000, ByteBuffer.wrap(payload));
    }

    private static Depacketizer depacketizer(String codec) {
        return PayloadFormat.of(switch (codec) {
            case "h264" -> Codec.h264();
            case "h265" -> Codec.h265();
            case "vp8" -> Codec.vp8();
            case "vp9" -> Codec.vp9();
            default -> throw new IllegalArgumentException(codec);
        }).depacketizer();
    }

    /// {@return the packets of each shape, with the most bytes parsing one may allocate}
    static Stream<Arguments> packets() {
        var data = new byte[1100];
        Arrays.fill(data, (byte) 0x5A);
        return Stream.of(
                // FU-A start of an IDR slice
                Arguments.of("h264", "FU-A", concat(bytes(0x7C, 0x85), data), 136),
                // STAP-A holding an SPS, a PPS and an IDR slice
                Arguments.of("h264", "STAP-A", bytes(0x78, 0x00, 0x04, 0x67, 0x42, 0xE0, 0x1F, 0x00, 0x02, 0x68, 0xCE,
                        0x00, 0x03, 0x65, 0x88, 0x84), 176),
                // an aggregation packet holding a VPS and an SPS
                Arguments.of("h265", "AP", bytes(0x60, 0x01, 0x00, 0x03, 0x40, 0x01, 0x0C, 0x00, 0x03, 0x42, 0x01,
                        0x01), 160),
                // the start of a fragmented IDR_W_RADL slice
                Arguments.of("h265", "FU", concat(bytes(0x62, 0x01, 0x93), data), 136),
                // a VP8 descriptor with a 15-bit picture id, TL0PICIDX and TID, then a key frame tag
                Arguments.of("vp8", "full descriptor", concat(bytes(0x90, 0xE0, 0x92, 0x34, 0x05, 0x40), data), 136),
                // a VP9 descriptor with a 15-bit picture id, layer indices and TL0PICIDX
                Arguments.of("vp9", "non-flexible", concat(bytes(0xAC, 0x81, 0x01, 0x20, 0x07), data), 176));
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("packets")
    @DisplayName("allocates no more than the parsed packet, its header and the payload view")
    void allocation(String codec, String shape, byte[] payload, int budget) {
        var depacketizer = depacketizer(codec);
        var packet = packet(payload);
        assertTrue(TestPackets.valid(depacketizer, packet), shape);
        var threads = (com.sun.management.ThreadMXBean) ManagementFactory.getThreadMXBean();
        var sink = 0;
        for (var i = 0; i < 50_000; i++) {
            sink += TestPackets.parse(depacketizer, packet).temporalId() + 1;
        }
        // The least of five rounds is the steady cost: a round can also count a one-off allocation of the runtime
        // (64 bytes over 10,000 calls put the STAP-A case, whose parse takes its budget exactly, over it)
        var perCall = Double.MAX_VALUE;
        for (var round = 0; round < 5; round++) {
            var before = threads.getCurrentThreadAllocatedBytes();
            for (var i = 0; i < 10_000; i++) {
                sink += TestPackets.parse(depacketizer, packet).temporalId() + 1;
            }
            perCall = Math.min(perCall, (threads.getCurrentThreadAllocatedBytes() - before) / 10_000.0);
        }
        assertTrue(sink > 0);
        // Without scalar replacement the parsed packet and the payload view take 104 bytes, and the parsed header
        // (a NAL unit record, the bounds of an aggregation, a VP8 or VP9 descriptor with VP9's cursor) 32 to 80
        // more; the boundaries record, the payload view and the descriptors of the inspect this replaced came to 88
        // to 168, and assembly then parsed every header again, unit lists and slices included
        assertTrue(perCall <= budget, codec + " " + shape + " parse allocated " + perCall + " bytes per call");
    }

    /// What a NAL payload says about its frame.
    ///
    /// @param start    whether it starts an access unit
    /// @param keyFrame whether it holds a random access slice or a sequence parameter set
    /// @param temporal the temporal layer of its last unit
    /// @param units    its units
    private record Boundaries(boolean start, boolean keyFrame, int temporal, List<NalDepacketizer.Unit> units) {
    }

    /// {@return the boundaries of a packet as its unit list describes them, the reference for the in-place read;
    /// empty when the payload does not parse}
    private static Optional<Boundaries> reference(NalDepacketizer depacketizer, RtpPacket packet) {
        List<NalDepacketizer.Unit> units;
        try {
            units = depacketizer.units(packet.payload());
        } catch (PayloadFormatException exception) {
            return Optional.empty();
        }
        var start = false;
        var keyFrame = false;
        var temporal = 0;
        for (var i = 0; i < units.size(); i++) {
            int header;
            int next;
            var starts = true;
            switch (units.get(i)) {
                case NalDepacketizer.Unit.Whole whole -> {
                    var nal = whole.nal();
                    header = depacketizer.header(nal);
                    next = nal.remaining() > depacketizer.headerSize()
                            ? nal.get(nal.position() + depacketizer.headerSize()) & 0xFF : -1;
                }
                case NalDepacketizer.Unit.Fragment fragment -> {
                    var data = fragment.data();
                    header = fragment.header();
                    next = data.hasRemaining() ? data.get(data.position()) & 0xFF : -1;
                    starts = fragment.start();
                }
            }
            var type = depacketizer.type(header);
            keyFrame |= depacketizer.isRandomAccess(type) || type == depacketizer.spsType();
            temporal = depacketizer.temporalId(header);
            if (i == 0) {
                start = starts && depacketizer.startsAccessUnit(header, next);
            }
        }
        return Optional.of(new Boundaries(start, keyFrame, temporal, units));
    }

    /// {@return the boundaries a parse reads and the units it records; empty when the payload does not parse}
    private static Optional<Boundaries> parsed(NalDepacketizer depacketizer, RtpPacket packet) {
        ParsedPacket parsed;
        try {
            parsed = depacketizer.parse(packet, Optional.empty());
        } catch (PayloadFormatException exception) {
            return Optional.empty();
        }
        assertEquals(packet.marker(), parsed.frameEnd());
        assertFalse(parsed.explicitStart());
        try {
            return Optional.of(new Boundaries(parsed.frameStart(), parsed.keyFrame(), parsed.temporalId(),
                    depacketizer.units(parsed)));
        } catch (PayloadFormatException exception) {
            throw new AssertionError(exception);
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"h264", "h265", "h265-don"})
    @DisplayName("reads the boundaries and records the units the unit list of random NAL payloads holds")
    void fuzzNal(String codec) {
        NalDepacketizer depacketizer = switch (codec) {
            case "h264" -> new H264Depacketizer(Codec.h264(), List.of());
            case "h265" -> new H265Depacketizer(Codec.h265(), List.of(), false);
            default -> new H265Depacketizer(Codec.h265(), List.of(), true);
        };
        var random = FuzzInputs.random(codec.hashCode());
        var h264Types = new int[]{1, 5, 7, 8, 24, 28, 25, 0};
        var h265Types = new int[]{1, 19, 32, 33, 48, 49, 50, 40, 21};
        var valid = 0;
        for (var i = 0; i < FuzzInputs.iterations(200_000); i++) {
            var payload = new byte[random.nextInt(24)];
            random.nextBytes(payload);
            if (payload.length > 0 && random.nextInt(8) != 0) {
                if (codec.equals("h264")) {
                    payload[0] = (byte) (payload[0] & 0xE0 | h264Types[random.nextInt(h264Types.length)]);
                } else if (payload.length > 1) {
                    payload[0] = (byte) (h265Types[random.nextInt(h265Types.length)] << 1 | payload[0] & 0x01
                            | (random.nextInt(16) == 0 ? 0x80 : 0));
                    payload[1] = (byte) (payload[1] & 0xF8 | random.nextInt(3));
                }
            }
            var h264 = codec.equals("h264");
            if (payload.length > 4 && random.nextBoolean()) {
                // Small aggregation sizes, so that some aggregation packets parse
                payload[h264 ? 1 : 2] = 0;
                payload[h264 ? 2 : 3] = (byte) random.nextInt(6);
            }
            var packet = packet(payload);
            var expected = reference(depacketizer, packet);
            valid += expected.isPresent() ? 1 : 0;
            assertEquals(expected, parsed(depacketizer, packet), () -> codec + " " + HexFormat.of().formatHex(payload));
        }
        assertTrue(valid > 10_000, "only " + valid + " payloads parsed");
    }
}
