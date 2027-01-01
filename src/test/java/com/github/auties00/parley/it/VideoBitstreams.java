package com.github.auties00.parley.it;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/// Reads and writes the video bitstreams of the codec interop tests independently of Parley's own parsers: IVF files,
/// H.264 Annex B streams cut into NAL units and access units, AV1 temporal units cut into OBUs, and the key frame flag
/// of each codec's bitstream.
final class VideoBitstreams {
    /// The NAL unit types of H.264 the tests name (ITU-T H.264 table 7-1).
    static final int NAL_NON_IDR_SLICE = 1;
    static final int NAL_IDR_SLICE = 5;
    static final int NAL_SEI = 6;
    static final int NAL_SPS = 7;
    static final int NAL_PPS = 8;
    static final int NAL_AUD = 9;

    /// The OBU types of AV1 the tests name (AV1 bitstream section 6.2.2).
    static final int OBU_SEQUENCE_HEADER = 1;
    static final int OBU_TEMPORAL_DELIMITER = 2;
    static final int OBU_FRAME_HEADER = 3;
    static final int OBU_FRAME = 6;
    static final int OBU_PADDING = 15;

    private VideoBitstreams() {
    }

    /// One frame of an IVF file.
    ///
    /// @param data the frame's bytes, the caller's own copy
    /// @param pts  its presentation time, in the file's time base
    record IvfFrame(byte[] data, long pts) {
    }

    /// {@return the frames of an IVF file}
    static List<IvfFrame> readIvf(Path path) throws IOException {
        var buffer = ByteBuffer.wrap(Files.readAllBytes(path)).order(ByteOrder.LITTLE_ENDIAN);
        if (buffer.remaining() < 32 || buffer.getInt(0) != 0x46494B44) {
            throw new IOException("not an IVF file: " + path);
        }
        buffer.position(buffer.getShort(6) & 0xFFFF);
        var frames = new ArrayList<IvfFrame>();
        while (buffer.remaining() >= 12) {
            var size = buffer.getInt();
            var pts = buffer.getLong();
            var frame = new byte[size];
            buffer.get(frame);
            frames.add(new IvfFrame(frame, pts));
        }
        return frames;
    }

    /// Writes frames to an IVF file at 30 frames per second, numbering their presentation times from zero.
    ///
    /// @param fourcc the codec's four-character code, such as `VP90`
    static void writeIvf(Path path, String fourcc, int width, int height, List<byte[]> frames) throws IOException {
        var size = 32;
        for (var frame : frames) {
            size += 12 + frame.length;
        }
        var buffer = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN);
        buffer.put("DKIF".getBytes(StandardCharsets.US_ASCII)).putShort((short) 0).putShort((short) 32)
                .put(fourcc.getBytes(StandardCharsets.US_ASCII)).putShort((short) width).putShort((short) height)
                .putInt(30).putInt(1).putInt(frames.size()).putInt(0);
        for (var index = 0; index < frames.size(); index++) {
            buffer.putInt(frames.get(index).length).putLong(index).put(frames.get(index));
        }
        Files.write(path, buffer.array());
    }

    /// {@return the NAL units of an Annex B stream, without start codes or the zero bytes before them}
    static List<byte[]> nalUnits(byte[] stream) {
        var units = new ArrayList<byte[]>();
        var start = -1;
        var index = 0;
        while (index + 2 < stream.length) {
            if (stream[index] == 0 && stream[index + 1] == 0 && stream[index + 2] == 1) {
                if (start >= 0) {
                    units.add(trimTrailingZeros(stream, start, index));
                }
                index += 3;
                start = index;
            } else {
                index++;
            }
        }
        if (start >= 0 && start < stream.length) {
            units.add(trimTrailingZeros(stream, start, stream.length));
        }
        return units;
    }

    /// {@return the bytes from `from` to `to`, without the zero bytes at the end, which belong to the next start code
    /// or are trailing zero bytes of the stream}
    private static byte[] trimTrailingZeros(byte[] stream, int from, int to) {
        while (to > from && stream[to - 1] == 0) {
            to--;
        }
        return Arrays.copyOfRange(stream, from, to);
    }

    /// {@return the H.264 NAL unit type of a NAL unit}
    static int nalType(byte[] nal) {
        return nal[0] & 0x1F;
    }

    /// Cuts an H.264 Annex B stream into access units (ITU-T H.264 section 7.4.1.2.3): an access unit delimiter, an
    /// SEI or a parameter set after a slice starts the next one, and so does a slice whose `first_mb_in_slice` is
    /// zero after a slice.
    ///
    /// @return the NAL units of each access unit
    static List<List<byte[]>> accessUnits(byte[] stream) {
        var units = new ArrayList<List<byte[]>>();
        List<byte[]> current = new ArrayList<>();
        var currentHasSlice = false;
        for (var nal : nalUnits(stream)) {
            var type = nalType(nal);
            var slice = type == NAL_NON_IDR_SLICE || type == NAL_IDR_SLICE;
            var startsUnit = currentHasSlice && (type == NAL_AUD || type == NAL_SEI || type == NAL_SPS
                    || type == NAL_PPS || (slice && nal.length > 1 && (nal[1] & 0x80) != 0));
            if (startsUnit) {
                units.add(current);
                current = new ArrayList<>();
                currentHasSlice = false;
            }
            current.add(nal);
            currentHasSlice |= slice;
        }
        if (!current.isEmpty()) {
            units.add(current);
        }
        return units;
    }

    /// {@return NAL units written as an Annex B stream with four-byte start codes}
    static byte[] annexB(List<byte[]> nals) {
        var out = new ByteArrayOutputStream();
        for (var nal : nals) {
            out.writeBytes(new byte[]{0, 0, 0, 1});
            out.writeBytes(nal);
        }
        return out.toByteArray();
    }

    /// {@return whether an H.264 access unit holds an IDR slice}
    static boolean h264KeyFrame(List<byte[]> nals) {
        return nals.stream().anyMatch(nal -> nalType(nal) == NAL_IDR_SLICE);
    }

    /// {@return whether a VP8 frame is a key frame, from the frame tag (RFC 6386 section 9.1)}
    static boolean vp8KeyFrame(byte[] frame) {
        return (frame[0] & 0x01) == 0;
    }

    /// Which reference buffers decoding a VP8 frame writes, read from its frame header (RFC 6386 sections 9.7, 9.8 and
    /// 19.2). A key frame writes all three. The probability updates a frame keeps for the frames after it
    /// (`refresh_entropy_probs`) are not judged: telling whether a frame carries any needs the token probability
    /// updates that follow the header.
    ///
    /// @param keyFrame         whether the frame is a key frame
    /// @param refreshGolden    `refresh_golden_frame`
    /// @param refreshAlternate `refresh_alternate_frame`
    /// @param copyToGolden     `copy_buffer_to_golden`, `0` for no copy
    /// @param copyToAlternate  `copy_buffer_to_alternate`, `0` for no copy
    /// @param refreshLast      `refresh_last`
    record Vp8References(boolean keyFrame, boolean refreshGolden, boolean refreshAlternate, int copyToGolden,
                         int copyToAlternate, boolean refreshLast) {
        /// {@return whether decoding the frame leaves every reference buffer as it was, so no later frame can depend on
        /// it through one}
        boolean writesNoBuffer() {
            return !keyFrame && !refreshGolden && !refreshAlternate && copyToGolden == 0 && copyToAlternate == 0
                    && !refreshLast;
        }
    }

    /// {@return the reference buffers a VP8 frame writes, read from the frame header in its first partition through
    /// the boolean decoder of RFC 6386 section 7}
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc6386.html#section-19.2 RFC 6386 section 19.2: Frame Header
    static Vp8References vp8References(byte[] frame) {
        var keyFrame = vp8KeyFrame(frame);
        var header = new BoolDecoder(frame, keyFrame ? 10 : 3);
        if (keyFrame) {
            header.literal(1);
            header.literal(1);
        }
        if (header.flag()) {
            var updateMap = header.flag();
            if (header.flag()) {
                header.literal(1);
                for (var segment = 0; segment < 4; segment++) {
                    header.optionalSigned(7);
                }
                for (var segment = 0; segment < 4; segment++) {
                    header.optionalSigned(6);
                }
            }
            if (updateMap) {
                for (var probability = 0; probability < 3; probability++) {
                    if (header.flag()) {
                        header.literal(8);
                    }
                }
            }
        }
        header.literal(1);
        header.literal(6);
        header.literal(3);
        if (header.flag() && header.flag()) {
            for (var delta = 0; delta < 8; delta++) {
                header.optionalSigned(6);
            }
        }
        header.literal(2);
        header.literal(7);
        for (var delta = 0; delta < 5; delta++) {
            header.optionalSigned(4);
        }
        if (keyFrame) {
            return new Vp8References(true, true, true, 0, 0, true);
        }
        var refreshGolden = header.flag();
        var refreshAlternate = header.flag();
        var copyToGolden = refreshGolden ? 0 : header.literal(2);
        var copyToAlternate = refreshAlternate ? 0 : header.literal(2);
        header.literal(1);
        header.literal(1);
        header.literal(1);
        return new Vp8References(false, refreshGolden, refreshAlternate, copyToGolden, copyToAlternate,
                header.flag());
    }

    /// The boolean entropy decoder of VP8 (RFC 6386 section 7.3), reading zeros past the end.
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc6386.html#section-7.3 RFC 6386 section 7.3: Actual Implementation
    private static final class BoolDecoder {
        private final byte[] data;
        private int position;
        private int value;
        private int range = 255;
        private int bitCount;

        BoolDecoder(byte[] data, int offset) {
            this.data = data;
            this.value = next(offset) << 8 | next(offset + 1);
            this.position = offset + 2;
        }

        private int next(int index) {
            return index < data.length ? data[index] & 0xFF : 0;
        }

        boolean bool(int probability) {
            var split = 1 + (((range - 1) * probability) >> 8);
            var bigSplit = split << 8;
            boolean bit;
            if (value >= bigSplit) {
                bit = true;
                range -= split;
                value -= bigSplit;
            } else {
                bit = false;
                range = split;
            }
            while (range < 128) {
                value = (value << 1) & 0xFFFF;
                range <<= 1;
                if (++bitCount == 8) {
                    bitCount = 0;
                    value |= next(position++);
                }
            }
            return bit;
        }

        /// {@return `L(1)`, a one-bit flag at probability one half}
        boolean flag() {
            return bool(128);
        }

        /// {@return `L(n)`, an unsigned number of `bits` bits at probability one half, most significant bit first}
        int literal(int bits) {
            var result = 0;
            for (var bit = 0; bit < bits; bit++) {
                result = result << 1 | (flag() ? 1 : 0);
            }
            return result;
        }

        /// Reads a flag and, when it is set, a magnitude of `bits` bits and a sign.
        void optionalSigned(int bits) {
            if (flag()) {
                literal(bits);
                literal(1);
            }
        }
    }

    /// {@return whether a VP9 frame, or the first frame of a superframe, is a key frame, from its uncompressed header
    /// (VP9 bitstream section 6.2)}
    static boolean vp9KeyFrame(byte[] frame) {
        var bits = new Bits(frame, 0);
        if (bits.read(2) != 2) {
            return false;
        }
        var profile = bits.read(1) | bits.read(1) << 1;
        if (profile == 3) {
            bits.read(1);
        }
        if (bits.read(1) == 1) {
            return false;
        }
        return bits.read(1) == 0;
    }

    /// {@return whether a VP9 frame is a superframe, ending with a superframe index whose first and last bytes are its
    /// marker (VP9 bitstream annex B)}
    static boolean vp9Superframe(byte[] frame) {
        var marker = frame[frame.length - 1] & 0xFF;
        if ((marker & 0xE0) != 0xC0) {
            return false;
        }
        var indexSize = 2 + ((marker >>> 3 & 0x03) + 1) * ((marker & 0x07) + 1);
        return frame.length >= indexSize && (frame[frame.length - indexSize] & 0xFF) == marker;
    }

    /// {@return how many frame and frame header OBUs an AV1 temporal unit holds}
    static int av1Frames(byte[] temporalUnit) {
        var frames = 0;
        for (var obu : obus(temporalUnit)) {
            if (obu.type() == OBU_FRAME || obu.type() == OBU_FRAME_HEADER) {
                frames++;
            }
        }
        return frames;
    }

    /// {@return whether an AV1 temporal unit starts a coded video sequence: it carries a sequence header and its first
    /// frame header is a key frame (AV1 bitstream sections 5.5 and 5.9)}
    static boolean av1KeyFrame(byte[] temporalUnit) {
        var reducedStillPicture = false;
        var sequenceHeader = false;
        for (var obu : obus(temporalUnit)) {
            if (obu.type() == OBU_SEQUENCE_HEADER) {
                sequenceHeader = true;
                var bits = new Bits(obu.payload(), 0);
                bits.read(3);
                bits.read(1);
                reducedStillPicture = bits.read(1) == 1;
            } else if (obu.type() == OBU_FRAME || obu.type() == OBU_FRAME_HEADER) {
                if (!sequenceHeader) {
                    return false;
                }
                if (reducedStillPicture) {
                    return true;
                }
                var bits = new Bits(obu.payload(), 0);
                return bits.read(1) == 0 && bits.read(2) == 0;
            }
        }
        return false;
    }

    /// One OBU of a temporal unit.
    ///
    /// @param header  its header bytes, with `obu_has_size_field` cleared, so an OBU compares equal whether or not
    ///                it was written with a size
    /// @param payload its payload
    record Obu(byte[] header, byte[] payload) {
        /// {@return the OBU type}
        int type() {
            return header[0] >>> 3 & 0x0F;
        }

        /// {@return the OBU as one element: its header then its payload}
        byte[] element() {
            var out = Arrays.copyOf(header, header.length + payload.length);
            System.arraycopy(payload, 0, out, header.length, payload.length);
            return out;
        }
    }

    /// {@return the OBUs of a temporal unit in low-overhead bitstream format}
    ///
    /// @throws IllegalArgumentException if the bytes do not parse as OBUs
    static List<Obu> obus(byte[] temporalUnit) {
        var obus = new ArrayList<Obu>();
        var offset = 0;
        while (offset < temporalUnit.length) {
            var first = temporalUnit[offset] & 0xFF;
            var extension = (first & 0x04) != 0;
            var hasSize = (first & 0x02) != 0;
            var headerLength = extension ? 2 : 1;
            if (offset + headerLength > temporalUnit.length) {
                throw new IllegalArgumentException("truncated OBU header at " + offset);
            }
            var header = Arrays.copyOfRange(temporalUnit, offset, offset + headerLength);
            header[0] &= (byte) ~0x02;
            offset += headerLength;
            long size;
            if (hasSize) {
                size = 0;
                var shift = 0;
                while (true) {
                    if (offset >= temporalUnit.length || shift > 56) {
                        throw new IllegalArgumentException("malformed OBU size at " + offset);
                    }
                    var b = temporalUnit[offset++] & 0xFF;
                    size |= (long) (b & 0x7F) << shift;
                    shift += 7;
                    if ((b & 0x80) == 0) {
                        break;
                    }
                }
            } else {
                size = temporalUnit.length - offset;
            }
            if (size > temporalUnit.length - offset) {
                throw new IllegalArgumentException("OBU of " + size + " bytes past the end at " + offset);
            }
            obus.add(new Obu(header, Arrays.copyOfRange(temporalUnit, offset, offset + (int) size)));
            offset += (int) size;
        }
        return obus;
    }

    /// {@return the OBUs of a temporal unit that carry decoding information, as elements: without the temporal
    /// delimiter and the padding OBUs, which the RTP payload format drops (AV1 RTP section 5)}
    static List<byte[]> av1Elements(byte[] temporalUnit) {
        var elements = new ArrayList<byte[]>();
        for (var obu : obus(temporalUnit)) {
            if (obu.type() != OBU_TEMPORAL_DELIMITER && obu.type() != OBU_PADDING) {
                elements.add(obu.element());
            }
        }
        return elements;
    }

    /// A most-significant-bit-first reader over bytes, reading zeros past the end.
    private static final class Bits {
        private final byte[] data;
        private int position;

        Bits(byte[] data, int position) {
            this.data = data;
            this.position = position;
        }

        int read(int count) {
            var value = 0;
            for (var i = 0; i < count; i++) {
                var index = position >>> 3;
                var bit = index < data.length ? data[index] >>> (7 - (position & 7)) & 1 : 0;
                value = value << 1 | bit;
                position++;
            }
            return value;
        }
    }
}
