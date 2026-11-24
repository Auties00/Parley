package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.bytes.ByteKernels;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.OptionalLong;

/// The XOR parity shared by ULPFEC and FlexFEC, and the FEC header of each format.
///
/// Every packet the codec reads is a heap buffer with an accessible array (a packet the sender wrote, or a copy the
/// decoder owns), so every XOR takes the array path of the byte kernels: a parsed [RtpPacket] is a read-only view,
/// whose array the kernels could reach only through a copy or a memory segment per call.
///
/// @spec https://www.rfc-editor.org/rfc/rfc5109.html RFC 5109: RTP Payload Format for Generic Forward Error Correction
/// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
final class FecCodec {
    /// The kernels that XOR the parity bodies.
    private static final ByteKernels KERNELS = ByteKernels.get();

    private FecCodec() {
        throw new AssertionError("FecCodec cannot be instantiated");
    }

    /// The protected fields of a set of packets, XOR-ed together, as a repair payload carries them.
    ///
    /// @param bits0     the padding, extension and CSRC count bits, the low six bits of the first header byte
    /// @param bits1     the marker and payload type, the second header byte
    /// @param timestamp the timestamp
    /// @param length    the packet length after the 12-byte fixed header
    /// @param body      the bytes after the fixed header, as long as the longest packet's
    record Parity(int bits0, int bits1, long timestamp, int length, byte[] body) {
    }

    /// A parity built packet by packet, XOR-ed in place: the row or column parity of the RFC 8627 fixed scheme. Its
    /// body grows only when a longer packet arrives and is reused after [#reset()].
    static final class ParityAccumulator {
        private int bits0;
        private int bits1;
        private long timestamp;
        private int length;
        private byte[] body = new byte[0];
        /// The bytes of [#body] in use: the longest packet body added since the last reset.
        private int used;

        /// XORs a packet in.
        ///
        /// @param packet a heap buffer with an accessible array holding the packet from its position to its limit
        void add(ByteBuffer packet) {
            var start = packet.position();
            var size = packet.remaining() - RtpPacket.FIXED_HEADER_LENGTH;
            if (size > body.length) {
                body = Arrays.copyOf(body, Math.max(size, body.length * 2));
            }
            KERNELS.xor(body, 0, packet.array(), packet.arrayOffset() + start + RtpPacket.FIXED_HEADER_LENGTH, size);
            used = Math.max(used, size);
            bits0 ^= packet.get(start) & 0x3F;
            bits1 ^= packet.get(start + 1) & 0xFF;
            timestamp ^= packet.getInt(start + 4) & 0xFFFFFFFFL;
            length ^= size;
        }

        /// Clears the parity for the next row or column, keeping the body's capacity.
        void reset() {
            Arrays.fill(body, 0, used, (byte) 0);
            used = 0;
            bits0 = 0;
            bits1 = 0;
            timestamp = 0;
            length = 0;
        }

        /// Writes an RFC 8627 repair payload with fixed columns and rows (`R=0, F=1`) into a new heap buffer, between
        /// `headroom` spare bytes and `tailroom` spare bytes.
        ///
        /// @param base    the lowest protected sequence number, `SN base`
        /// @param columns `L`, `1..255`
        /// @param rows    `D`, `0..255`
        ByteBuffer encodeFixed(int base, int columns, int rows, int headroom, int tailroom) {
            var out = ByteBuffer.allocate(headroom + 12 + used + tailroom).position(headroom);
            out.put((byte) (0x40 | bits0));
            out.put((byte) bits1);
            out.putShort((short) length);
            out.putInt((int) timestamp);
            out.putShort((short) base);
            out.put((byte) columns);
            out.put((byte) rows);
            out.put(body, 0, used);
            return out.limit(out.position()).position(headroom);
        }
    }

    /// A parsed FEC packet payload.
    ///
    /// @param parity             the recovery fields and the XOR body
    /// @param protectedSsrc      the SSRC the header names (FlexFEC draft 03), if any
    /// @param protectedSequences the sequence numbers the packet protects, ascending from the first modulo 65536
    record Parsed(Parity parity, OptionalLong protectedSsrc, int[] protectedSequences) {
    }

    /// The headers of an FEC payload, read by [#parseHeader(FecFormat,ByteBuffer,Header)] without copying its parity
    /// body, so a decoder that holds every packet the payload protects drops it without allocating. A decoder keeps
    /// one and reuses it for every payload; a parse replaces the previous one. Not thread-safe.
    static final class Header {
        /// The most sequence numbers a payload protects: the 255 columns or rows of the RFC 8627 fixed scheme.
        private static final int MAX_PROTECTED = 255;

        /// The padding, extension and CSRC count bits.
        int bits0;
        /// The marker and payload type.
        int bits1;
        /// The timestamp recovery field.
        long timestamp;
        /// The length recovery field.
        int length;
        /// The SSRC the header names (FlexFEC draft 03), or `-1` for none.
        long protectedSsrc;
        /// The sequence numbers the payload protects in their first [#count] entries, ascending from the first modulo
        /// 65536.
        final int[] sequences = new int[MAX_PROTECTED];
        /// The number of protected sequence numbers.
        int count;
        /// The absolute index of the parity body in the parsed buffer.
        int bodyStart;
        /// The length of the parity body.
        int bodyLength;

        /// {@return the protected sequence numbers, a new array}
        int[] protectedSequences() {
            return Arrays.copyOf(sequences, count);
        }

        /// {@return the recovery fields and a copy of the parity body}
        ///
        /// @param buffer the buffer the header was parsed from, unchanged since
        Parity parity(ByteBuffer buffer) {
            var body = new byte[bodyLength];
            buffer.get(bodyStart, body);
            return new Parity(bits0, bits1, timestamp, length, body);
        }

        /// Sets the recovery fields read from the FEC header.
        private void recovery(int bits0, int bits1, long timestamp, int length) {
            this.bits0 = bits0;
            this.bits1 = bits1;
            this.timestamp = timestamp;
            this.length = length;
        }
    }

    /// {@return a heap copy of a packet, with an accessible array, for an encoder or decoder to own}
    ///
    /// @param packet the packet
    static ByteBuffer heapCopy(RtpPacket packet) {
        var bytes = new byte[packet.length()];
        packet.buffer().get(0, bytes);
        return ByteBuffer.wrap(bytes);
    }

    /// Writes an RFC 8627 retransmission repair payload (`R=1`): the source packet with its version bits replaced by
    /// `R=1, F=0`, into a new heap buffer.
    ///
    /// @param packet the source packet, from its position to its limit
    static ByteBuffer encodeRetransmission(ByteBuffer packet) {
        var out = ByteBuffer.allocate(packet.remaining());
        out.put(packet.duplicate());
        out.put(0, (byte) (0x80 | (out.get(0) & 0x3F)));
        return out.flip();
    }

    /// {@return whether an RFC 8627 repair payload is a retransmission (`R=1`)}
    ///
    /// @param payload the payload
    static boolean isRetransmission(ByteBuffer payload) {
        return payload.hasRemaining() && (payload.get(payload.position()) & 0xC0) == 0x80;
    }

    /// Rebuilds the source packet of an RFC 8627 retransmission repair payload (`R=1`).
    ///
    /// @param payload the payload
    /// @return the source packet's bytes, a new array
    /// @throws RtpFormatException if the payload is shorter than an RTP header
    static byte[] decodeRetransmission(ByteBuffer payload) throws RtpFormatException {
        if (payload.remaining() < RtpPacket.FIXED_HEADER_LENGTH) {
            throw new RtpFormatException("FlexFEC retransmission shorter than an RTP header");
        }
        var out = new byte[payload.remaining()];
        payload.get(payload.position(), out);
        out[0] = (byte) (0x80 | (out[0] & 0x3F));
        return out;
    }

    /// Writes an FEC payload protecting `packets` into a new heap buffer.
    ///
    /// @param packets heap buffers with accessible arrays, each holding a packet from its position to its limit, in
    ///                any order
    static ByteBuffer encode(FecFormat format, long protectedSsrc, List<ByteBuffer> packets) {
        return encode(format, protectedSsrc, packets, null, 0, 0);
    }

    /// Writes an FEC payload protecting `packets`, some of them carried in RED, into a new heap buffer, between
    /// `headroom` spare bytes and `tailroom` spare bytes, so a sender can write the packet around it in place.
    ///
    /// A packet carried in RED (RFC 2198) with a primary block only is protected as the packet it wraps, which is
    /// what ULPFEC protects (RFC 5109 section 10): its payload type is the one the RED header names, and its bytes
    /// after the fixed header skip the 1-byte RED header. The parity of such a packet is read from the RED packet in
    /// place, so a sender writes each media packet once.
    ///
    /// @param packets    heap buffers with accessible arrays, each holding a packet from its position to its limit,
    ///                   in any order
    /// @param redOffsets for each packet, the offset from its position of its RED header byte, or `-1` for a packet
    ///                   not carried in RED; `null` when none is
    /// @param headroom   the spare bytes before the payload, the buffer's position
    /// @param tailroom   the spare bytes after the payload, between the buffer's limit and its capacity
    /// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
    static ByteBuffer encode(FecFormat format, long protectedSsrc, List<ByteBuffer> packets, int[] redOffsets,
                             int headroom, int tailroom) {
        var count = packets.size();
        var bits0 = 0;
        var bits1 = 0;
        var timestamp = 0L;
        var length = 0;
        var longest = 0;
        // RFC 5109 and RFC 8627 make SN base the lowest protected sequence number, in wrap order, which need not be
        // the first packet's when the source reordered the packets
        var base = sequenceOf(packets.getFirst());
        for (var index = 1; index < count; index++) {
            var sequence = sequenceOf(packets.get(index));
            var behind = (base - sequence) & 0xFFFF;
            if (behind != 0 && behind < 0x8000) {
                base = sequence;
            }
        }
        var maxOffset = 0;
        for (var index = 0; index < count; index++) {
            var packet = packets.get(index);
            var start = packet.position();
            var red = redOffsets == null ? -1 : redOffsets[index];
            var size = packet.remaining() - RtpPacket.FIXED_HEADER_LENGTH - (red < 0 ? 0 : 1);
            bits0 ^= packet.get(start) & 0x3F;
            bits1 ^= red < 0 ? packet.get(start + 1) & 0xFF
                    : packet.get(start + 1) & 0x80 | packet.get(start + red) & 0x7F;
            timestamp ^= packet.getInt(start + 4) & 0xFFFFFFFFL;
            length ^= size;
            longest = Math.max(longest, size);
            var offset = (sequenceOf(packet) - base) & 0xFFFF;
            if (offset >= format.maxProtected()) {
                throw new IllegalArgumentException("packets span more than " + format.maxProtected() + " sequences");
            }
            maxOffset = Math.max(maxOffset, offset);
        }
        var out = switch (format) {
            case ULPFEC -> {
                var longMask = maxOffset >= 16;
                var maskBytes = longMask ? 6 : 2;
                var buffer = ByteBuffer.allocate(headroom + 10 + 4 + maskBytes + longest + tailroom)
                        .position(headroom);
                buffer.put((byte) ((longMask ? 0x40 : 0) | bits0));
                buffer.put((byte) bits1);
                buffer.putShort((short) base);
                buffer.putInt((int) timestamp);
                buffer.putShort((short) length);
                buffer.putShort((short) longest);
                var maskStart = buffer.position();
                for (var index = 0; index < count; index++) {
                    var offset = (sequenceOf(packets.get(index)) - base) & 0xFFFF;
                    var at = maskStart + offset / 8;
                    buffer.put(at, (byte) (buffer.get(at) | (0x80 >>> (offset % 8))));
                }
                yield buffer.position(maskStart + maskBytes);
            }
            case FLEXFEC, FLEXFEC_03 -> {
                var maskBytes = maxOffset < 15 ? 2 : maxOffset < 46 ? 6 : 14;
                var headerBytes = format == FecFormat.FLEXFEC_03 ? 18 : 10;
                var buffer = ByteBuffer.allocate(headroom + headerBytes + maskBytes + longest + tailroom)
                        .position(headroom);
                buffer.put((byte) bits0);
                buffer.put((byte) bits1);
                buffer.putShort((short) length);
                buffer.putInt((int) timestamp);
                if (format == FecFormat.FLEXFEC_03) {
                    buffer.putInt(1 << 24);
                    buffer.putInt((int) protectedSsrc);
                }
                buffer.putShort((short) base);
                var maskStart = buffer.position();
                for (var index = 0; index < count; index++) {
                    var bit = flexMaskBit(format, (sequenceOf(packets.get(index)) - base) & 0xFFFF);
                    var at = maskStart + bit / 8;
                    buffer.put(at, (byte) (buffer.get(at) | (0x80 >>> (bit % 8))));
                }
                if (format == FecFormat.FLEXFEC) {
                    // RFC 8627: k=1 on every block another block follows, k=0 on the last; the 64-bit third block
                    // has no k bit
                    if (maskBytes > 2) {
                        buffer.put(maskStart, (byte) (buffer.get(maskStart) | 0x80));
                    }
                    if (maskBytes > 6) {
                        buffer.put(maskStart + 2, (byte) (buffer.get(maskStart + 2) | 0x80));
                    }
                } else {
                    // Draft 03: k=1 marks the last block, the third block included
                    var lastK = maskStart + (maskBytes == 2 ? 0 : maskBytes == 6 ? 2 : 6);
                    buffer.put(lastK, (byte) (buffer.get(lastK) | 0x80));
                }
                yield buffer.position(maskStart + maskBytes);
            }
        };
        // The parity body is XORed straight into the payload, which starts zeroed
        var bodyStart = out.position();
        var array = out.array();
        for (var index = 0; index < count; index++) {
            var packet = packets.get(index);
            var start = packet.arrayOffset() + packet.position();
            var red = redOffsets == null ? -1 : redOffsets[index];
            if (red < 0) {
                KERNELS.xor(array, bodyStart, packet.array(), start + RtpPacket.FIXED_HEADER_LENGTH,
                        packet.remaining() - RtpPacket.FIXED_HEADER_LENGTH);
            } else {
                // The CSRCs and extensions before the RED header, then the payload after it
                var headerTail = red - RtpPacket.FIXED_HEADER_LENGTH;
                KERNELS.xor(array, bodyStart, packet.array(), start + RtpPacket.FIXED_HEADER_LENGTH, headerTail);
                KERNELS.xor(array, bodyStart + headerTail, packet.array(), start + red + 1,
                        packet.remaining() - red - 1);
            }
        }
        return out.limit(bodyStart + longest).position(headroom);
    }

    /// {@return the sequence number of a packet held from a buffer's position}
    static int sequenceOf(ByteBuffer packet) {
        return packet.getShort(packet.position() + 2) & 0xFFFF;
    }

    /// {@return the bit of the flexible mask, counted from the most significant bit of its first byte, that marks the
    /// packet `offset` sequences after the base}
    ///
    /// The first two blocks start with a k bit in both formats. The third block of RFC 8627 is 64 bits of mask with
    /// no k bit (offsets 46 to 109); the third block of draft 03 starts with a k bit (offsets 46 to 108).
    ///
    /// @param offset `0` to the [FecFormat#maxProtected()] of `format`, exclusive
    private static int flexMaskBit(FecFormat format, int offset) {
        if (offset < 15) {
            return 1 + offset;
        }
        if (offset < 46) {
            return 17 + (offset - 15);
        }
        return (format == FecFormat.FLEXFEC ? 48 : 49) + (offset - 46);
    }

    /// Parses an FEC payload, copying its parity body.
    static Parsed parse(FecFormat format, ByteBuffer payload) throws RtpFormatException {
        var header = new Header();
        parseHeader(format, payload, header);
        return new Parsed(header.parity(payload),
                header.protectedSsrc < 0 ? OptionalLong.empty() : OptionalLong.of(header.protectedSsrc),
                header.protectedSequences());
    }

    /// Reads the headers of an FEC payload into `header`, leaving its parity body in place.
    ///
    /// @param buffer the payload, from its position to its limit; neither its content nor its position is changed
    /// @param header the header the fields are written to
    /// @throws RtpFormatException if the payload is malformed or uses an unsupported FlexFEC variant; `header` is then
    ///                            left in an unspecified state
    static void parseHeader(FecFormat format, ByteBuffer buffer, Header header) throws RtpFormatException {
        header.protectedSsrc = -1;
        header.count = 0;
        switch (format) {
            case ULPFEC -> {
                if (buffer.remaining() < 14) {
                    throw new RtpFormatException("ULPFEC payload shorter than its headers");
                }
                var start = buffer.position();
                var first = buffer.get(start) & 0xFF;
                if ((first & 0x80) != 0) {
                    throw new RtpFormatException("ULPFEC extension flag set");
                }
                var longMask = (first & 0x40) != 0;
                var bits1 = buffer.get(start + 1) & 0xFF;
                var base = buffer.getShort(start + 2) & 0xFFFF;
                var timestamp = buffer.getInt(start + 4) & 0xFFFFFFFFL;
                var length = buffer.getShort(start + 8) & 0xFFFF;
                var protectionLength = buffer.getShort(start + 10) & 0xFFFF;
                var maskBytes = longMask ? 6 : 2;
                var bodyStart = start + 12 + maskBytes;
                if (bodyStart + protectionLength > buffer.limit()) {
                    throw new RtpFormatException("ULPFEC protection length overruns the payload");
                }
                var sequences = header.sequences;
                var count = 0;
                for (var bit = 0; bit < maskBytes * 8; bit++) {
                    if ((buffer.get(start + 12 + bit / 8) & (0x80 >>> (bit % 8))) != 0) {
                        sequences[count++] = (base + bit) & 0xFFFF;
                    }
                }
                header.count = count;
                header.recovery(first & 0x3F, bits1, timestamp, length);
                header.bodyStart = bodyStart;
                header.bodyLength = protectionLength;
            }
            case FLEXFEC, FLEXFEC_03 -> {
                var headerBytes = format == FecFormat.FLEXFEC_03 ? 18 : 10;
                if (buffer.remaining() < headerBytes + 2) {
                    throw new RtpFormatException("FlexFEC payload shorter than its header");
                }
                var start = buffer.position();
                var first = buffer.get(start) & 0xFF;
                if ((first & 0x80) != 0) {
                    throw new RtpFormatException("a FlexFEC retransmission is not a parity payload");
                }
                if ((first & 0x40) != 0) {
                    if (format == FecFormat.FLEXFEC_03) {
                        throw new RtpFormatException("flexfec-03 fixed (row and column) masks are not supported");
                    }
                    parseFixed(buffer, start, first, header);
                    return;
                }
                var bits1 = buffer.get(start + 1) & 0xFF;
                var length = buffer.getShort(start + 2) & 0xFFFF;
                var timestamp = buffer.getInt(start + 4) & 0xFFFFFFFFL;
                if (format == FecFormat.FLEXFEC_03) {
                    var ssrcCount = buffer.get(start + 8) & 0xFF;
                    if (ssrcCount != 1) {
                        throw new RtpFormatException("FlexFEC packets protecting " + ssrcCount
                                + " SSRCs are not supported");
                    }
                    header.protectedSsrc = buffer.getInt(start + 12) & 0xFFFFFFFFL;
                }
                var base = buffer.getShort(start + headerBytes - 2) & 0xFFFF;
                var maskStart = start + headerBytes;
                var maskBytes = format == FecFormat.FLEXFEC
                        ? rfc8627MaskBytes(buffer, maskStart, headerBytes)
                        : draft03MaskBytes(buffer, maskStart, headerBytes);
                var offsets = maskBytes == 2 ? 15 : maskBytes == 6 ? 46 : format.maxProtected();
                var sequences = header.sequences;
                var count = 0;
                for (var offset = 0; offset < offsets; offset++) {
                    var bit = flexMaskBit(format, offset);
                    if ((buffer.get(maskStart + bit / 8) & (0x80 >>> (bit % 8))) != 0) {
                        sequences[count++] = (base + offset) & 0xFFFF;
                    }
                }
                header.count = count;
                header.recovery(first & 0x3F, bits1, timestamp, length);
                header.bodyStart = maskStart + maskBytes;
                header.bodyLength = buffer.limit() - maskStart - maskBytes;
            }
        }
    }

    /// {@return the length of an RFC 8627 flexible mask: 2, 6 or 14 bytes}
    ///
    /// A k bit of 1 means another block follows and 0 that the block is the last; the third block has no k bit.
    ///
    /// @throws RtpFormatException if the payload ends inside the mask
    private static int rfc8627MaskBytes(ByteBuffer buffer, int maskStart, int headerBytes) throws RtpFormatException {
        if ((buffer.get(maskStart) & 0x80) == 0) {
            return 2;
        }
        if (buffer.remaining() < headerBytes + 6) {
            throw new RtpFormatException("FlexFEC payload ends inside its second mask block");
        }
        if ((buffer.get(maskStart + 2) & 0x80) == 0) {
            return 6;
        }
        if (buffer.remaining() < headerBytes + 14) {
            throw new RtpFormatException("FlexFEC payload ends inside its third mask block");
        }
        return 14;
    }

    /// {@return the length of a draft 03 flexible mask: 2, 6 or 14 bytes}
    ///
    /// A k bit of 1 marks the last block, the third block included.
    ///
    /// @throws RtpFormatException if the payload ends before a block with its k bit set
    private static int draft03MaskBytes(ByteBuffer buffer, int maskStart, int headerBytes) throws RtpFormatException {
        if ((buffer.get(maskStart) & 0x80) != 0) {
            return 2;
        }
        if (buffer.remaining() >= headerBytes + 6 && (buffer.get(maskStart + 2) & 0x80) != 0) {
            return 6;
        }
        if (buffer.remaining() >= headerBytes + 14 && (buffer.get(maskStart + 6) & 0x80) != 0) {
            return 14;
        }
        throw new RtpFormatException("FlexFEC mask without a final k bit");
    }

    /// Parses an RFC 8627 repair payload with fixed columns and rows (`R=0, F=1`, Figure 14).
    private static void parseFixed(ByteBuffer buffer, int start, int first, Header header)
            throws RtpFormatException {
        if (buffer.limit() - start < 12) {
            throw new RtpFormatException("FlexFEC fixed header shorter than 12 bytes");
        }
        var bits1 = buffer.get(start + 1) & 0xFF;
        var length = buffer.getShort(start + 2) & 0xFFFF;
        var timestamp = buffer.getInt(start + 4) & 0xFFFFFFFFL;
        var base = buffer.getShort(start + 8) & 0xFFFF;
        var columns = buffer.get(start + 10) & 0xFF;
        var rows = buffer.get(start + 11) & 0xFF;
        var sequences = header.sequences;
        if (columns == 0) {
            header.count = 0;
        } else if (rows <= 1) {
            for (var i = 0; i < columns; i++) {
                sequences[i] = (base + i) & 0xFFFF;
            }
            header.count = columns;
        } else {
            for (var i = 0; i < rows; i++) {
                sequences[i] = (base + i * columns) & 0xFFFF;
            }
            header.count = rows;
        }
        header.recovery(first & 0x3F, bits1, timestamp, length);
        header.bodyStart = start + 12;
        header.bodyLength = buffer.limit() - start - 12;
    }

    /// Rebuilds the one packet a parity block misses from the others it protects.
    ///
    /// @param present  the bytes of the other packets, each array holding one whole packet
    /// @param zeroed   for each packet of `present`, the byte ranges read as zero (pairs of offset and length), or
    ///                 `null` for none
    /// @param count    the packets of `present` to use
    /// @param sequence the sequence number of the missing packet
    /// @param ssrc     the SSRC of the protected stream
    /// @return the missing packet's bytes, a new array
    /// @throws RtpFormatException if the recovered length exceeds what the parity protects
    static byte[] recover(Parity fec, byte[][] present, int[][] zeroed, int count, int sequence, long ssrc)
            throws RtpFormatException {
        var bits0 = fec.bits0();
        var bits1 = fec.bits1();
        var timestamp = fec.timestamp();
        var length = fec.length();
        for (var index = 0; index < count; index++) {
            var packet = present[index];
            bits0 ^= packet[0] & 0x3F;
            bits1 ^= packet[1] & 0xFF;
            timestamp ^= (packet[4] & 0xFFL) << 24 | (packet[5] & 0xFFL) << 16 | (packet[6] & 0xFFL) << 8
                    | packet[7] & 0xFFL;
            length ^= packet.length - RtpPacket.FIXED_HEADER_LENGTH;
        }
        var body = fec.body();
        if (length > body.length) {
            throw new RtpFormatException("recovered length " + length + " exceeds the protected length");
        }
        // Only the first `length` bytes of the parity survive, so only they are XORed, in the packet itself
        var out = new byte[RtpPacket.FIXED_HEADER_LENGTH + length];
        System.arraycopy(body, 0, out, RtpPacket.FIXED_HEADER_LENGTH, length);
        for (var index = 0; index < count; index++) {
            var size = Math.min(length, present[index].length - RtpPacket.FIXED_HEADER_LENGTH);
            KERNELS.xor(out, RtpPacket.FIXED_HEADER_LENGTH, present[index], RtpPacket.FIXED_HEADER_LENGTH, size);
            var ranges = zeroed[index];
            if (ranges != null) {
                // XORing a range a second time cancels it, as if the packet held zeros there
                for (var range = 0; range < ranges.length; range += 2) {
                    var from = Math.max(ranges[range], RtpPacket.FIXED_HEADER_LENGTH);
                    var to = Math.min(ranges[range] + ranges[range + 1], RtpPacket.FIXED_HEADER_LENGTH + size);
                    if (from < to) {
                        KERNELS.xor(out, from, present[index], from, to - from);
                    }
                }
            }
        }
        var header = ByteBuffer.wrap(out);
        header.put((byte) (0x80 | bits0 & 0x3F));
        header.put((byte) bits1);
        header.putShort((short) sequence);
        header.putInt((int) timestamp);
        header.putInt((int) ssrc);
        return out;
    }
}
