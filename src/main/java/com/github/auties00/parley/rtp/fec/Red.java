package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.rtp.RtpFormatException;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/// The RTP payload format for redundant audio data (RED): one primary encoding preceded by redundant copies of
/// earlier payloads, each described by a header block.
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |F|   block PT  |  timestamp offset         |   block length    |  (F = 1, redundant block)
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |0|   block PT  |                                                  (F = 0, primary block)
/// +-+-+-+-+-+-+-+-+
/// ```
///
/// The same format carries ULPFEC for video (one primary block, the media or the FEC payload, no redundancy).
///
/// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
public final class Red {
    /// The largest timestamp offset a redundant block can carry.
    public static final int MAX_TIMESTAMP_OFFSET = (1 << 14) - 1;
    /// The largest length a redundant block can carry.
    public static final int MAX_BLOCK_LENGTH = (1 << 10) - 1;

    private Red() {
        throw new AssertionError("Red cannot be instantiated");
    }

    /// One block of a RED payload.
    ///
    /// @param payloadType the block's payload type, `0..127`
    /// @param timestamp   the block's RTP timestamp: the packet's timestamp minus the block's offset
    /// @param data        the block's data, a slice of the RED payload
    /// @param primary     whether the block is the primary encoding
    public record Block(int payloadType, long timestamp, ByteBuffer data, boolean primary) {
    }

    /// A redundant block to encode, older than the primary.
    ///
    /// @param payloadType     the block's payload type, `0..127`: the header's high bit is the F flag
    /// @param timestampOffset the primary timestamp minus the block's, `0..16383`
    /// @param data            the block's data, at most 1023 bytes when encoded
    public record Redundant(int payloadType, int timestampOffset, ByteBuffer data) {
        /// Checks the payload type and the timestamp offset against their header fields.
        ///
        /// @throws IllegalArgumentException if `payloadType` is not in `0..127` or `timestampOffset` not in
        ///                                  `0..16383`
        public Redundant {
            checkPayloadType(payloadType);
            if (timestampOffset < 0 || timestampOffset > MAX_TIMESTAMP_OFFSET) {
                throw new IllegalArgumentException("timestamp offset does not fit 14 bits: " + timestampOffset);
            }
            Objects.requireNonNull(data, "data");
        }
    }

    /// {@return `payloadType`, checked to fit the 7-bit block payload type of a RED header}
    ///
    /// @throws IllegalArgumentException if `payloadType` is not in `0..127`
    static int checkPayloadType(int payloadType) {
        if (payloadType < 0 || payloadType > 127) {
            throw new IllegalArgumentException("payload type does not fit 7 bits: " + payloadType);
        }
        return payloadType;
    }

    /// Splits a RED payload into its blocks, oldest first and primary last.
    ///
    /// @param payload   the RED payload; it is not modified
    /// @param timestamp the RTP timestamp of the RED packet
    /// @return the blocks, whose data are slices of `payload`
    /// @throws RtpFormatException if the headers or block lengths overrun the payload
    public static List<Block> decode(ByteBuffer payload, long timestamp) throws RtpFormatException {
        var layout = new Layout();
        var count = layout.parse(payload, payload.position(), payload.limit());
        var blocks = new Block[count];
        for (var i = 0; i < count; i++) {
            blocks[i] = new Block(layout.payloadType(i), layout.timestamp(i, timestamp),
                    payload.slice(layout.start(i), layout.length(i)), i == count - 1);
        }
        return List.of(blocks);
    }

    /// The block layout of one RED payload: each block's payload type, timestamp offset and the place of its data,
    /// read without copying the data or creating an object per block.
    ///
    /// A receive stream keeps one and parses every RED packet into it, so the packets of a RED stream, among them
    /// every media and FEC packet of ULPFEC in RED, leave no garbage behind the parse. A parse replaces the previous
    /// one. Not thread-safe.
    public static final class Layout {
        /// The payload type of each block, oldest first.
        private int[] payloadTypes = new int[2];
        /// The timestamp offset of each block from the packet's; zero for the primary.
        private int[] timestampOffsets = new int[2];
        /// The absolute index of each block's data in the parsed buffer.
        private int[] starts = new int[2];
        /// The length of each block's data; `-1` for the primary while the headers are read.
        private int[] lengths = new int[2];
        /// The number of blocks of the last successful parse, `0` before one or after a failed one.
        private int count;

        /// Creates an empty layout.
        public Layout() {
        }

        /// Reads the block headers of the RED payload between two absolute indices of `buffer`.
        ///
        /// @param buffer the buffer holding the payload; neither its content nor its position is changed
        /// @param from   the absolute index of the payload's first byte
        /// @param to     the absolute index past the payload's last byte
        /// @return the number of blocks, at least one; the primary is the last
        /// @throws RtpFormatException if the headers or block lengths overrun the payload; the layout is then empty
        public int parse(ByteBuffer buffer, int from, int to) throws RtpFormatException {
            count = 0;
            if (from >= to) {
                throw new RtpFormatException("RED header list without a primary block");
            }
            var first = buffer.get(from) & 0xFF;
            if ((first & 0x80) == 0) {
                // A lone primary block: every packet of ULPFEC in RED, and RED audio without redundancy
                payloadTypes[0] = first;
                timestampOffsets[0] = 0;
                starts[0] = from + 1;
                lengths[0] = to - from - 1;
                count = 1;
                return 1;
            }
            var cursor = from;
            var blocks = 0;
            while (true) {
                if (cursor >= to) {
                    throw new RtpFormatException("RED header list without a primary block");
                }
                var header = buffer.get(cursor) & 0xFF;
                ensureCapacity(blocks + 1);
                if ((header & 0x80) == 0) {
                    payloadTypes[blocks] = header;
                    timestampOffsets[blocks] = 0;
                    lengths[blocks] = -1;
                    blocks++;
                    cursor++;
                    break;
                }
                if (to - cursor < 4) {
                    throw new RtpFormatException("truncated RED block header");
                }
                var rest = (buffer.get(cursor + 1) & 0xFF) << 16 | (buffer.get(cursor + 2) & 0xFF) << 8
                        | buffer.get(cursor + 3) & 0xFF;
                payloadTypes[blocks] = header & 0x7F;
                timestampOffsets[blocks] = rest >>> 10;
                lengths[blocks] = rest & 0x3FF;
                blocks++;
                cursor += 4;
            }
            for (var i = 0; i < blocks; i++) {
                var length = i == blocks - 1 ? to - cursor : lengths[i];
                if (length > to - cursor) {
                    throw new RtpFormatException("RED block overruns the payload");
                }
                starts[i] = cursor;
                lengths[i] = length;
                cursor += length;
            }
            count = blocks;
            return blocks;
        }

        /// Grows the arrays to hold `blocks` blocks; a payload of `n` bytes has at most `n / 4 + 1` of them.
        private void ensureCapacity(int blocks) {
            if (blocks > payloadTypes.length) {
                var capacity = Math.max(blocks, payloadTypes.length * 2);
                payloadTypes = Arrays.copyOf(payloadTypes, capacity);
                timestampOffsets = Arrays.copyOf(timestampOffsets, capacity);
                starts = Arrays.copyOf(starts, capacity);
                lengths = Arrays.copyOf(lengths, capacity);
            }
        }

        /// {@return the number of blocks of the last parse, `0` after a failed one; the primary is the last}
        public int count() {
            return count;
        }

        /// {@return the payload type of a block, `0..127`}
        ///
        /// @param index the block, `0` for the oldest
        /// @throws IndexOutOfBoundsException if `index` is not below [#count()]
        public int payloadType(int index) {
            return payloadTypes[Objects.checkIndex(index, count)];
        }

        /// {@return the RTP timestamp of a block: the packet's minus the block's offset}
        ///
        /// @param index     the block, `0` for the oldest
        /// @param timestamp the RTP timestamp of the RED packet
        /// @throws IndexOutOfBoundsException if `index` is not below [#count()]
        public long timestamp(int index, long timestamp) {
            return (timestamp - timestampOffsets[Objects.checkIndex(index, count)]) & 0xFFFF_FFFFL;
        }

        /// {@return the absolute index of a block's data in the parsed buffer}
        ///
        /// @param index the block, `0` for the oldest
        /// @throws IndexOutOfBoundsException if `index` is not below [#count()]
        public int start(int index) {
            return starts[Objects.checkIndex(index, count)];
        }

        /// {@return the length of a block's data in bytes}
        ///
        /// @param index the block, `0` for the oldest
        /// @throws IndexOutOfBoundsException if `index` is not below [#count()]
        public int length(int index) {
            return lengths[Objects.checkIndex(index, count)];
        }
    }

    /// Encodes a RED payload into a new heap buffer.
    ///
    /// @param redundant          the redundant blocks, oldest first
    /// @param primaryPayloadType the primary block's payload type, `0..127`
    /// @param primary            the primary block's data
    /// @return the payload, positioned at zero
    /// @throws IllegalArgumentException if `primaryPayloadType` is not in `0..127`, or a redundant block's length
    ///                                  does not fit its header
    public static ByteBuffer encode(List<Redundant> redundant, int primaryPayloadType, ByteBuffer primary) {
        var header = encodeHeader(redundant, primaryPayloadType);
        return ByteBuffer.allocate(header.remaining() + primary.remaining()).put(header).put(primary.duplicate())
                .flip();
    }

    /// Writes everything of a RED payload that precedes the primary block's data: the block headers and the
    /// redundant data. A sender writes it and then the primary data into the packet, so the primary block, the bulk
    /// of the payload, is copied once.
    ///
    /// @param redundant          the redundant blocks, oldest first; their data are copied
    /// @param primaryPayloadType the payload type of the primary encoding, `0..127`
    /// @return a new buffer, from position zero to its limit
    /// @throws IllegalArgumentException if `primaryPayloadType` is not in `0..127`, or a block's length does not fit
    ///                                  its field
    public static ByteBuffer encodeHeader(List<Redundant> redundant, int primaryPayloadType) {
        checkPayloadType(primaryPayloadType);
        var length = 1;
        for (var block : redundant) {
            if (block.data().remaining() > MAX_BLOCK_LENGTH) {
                throw new IllegalArgumentException("block length does not fit 10 bits: " + block.data().remaining());
            }
            length += 4 + block.data().remaining();
        }
        var out = ByteBuffer.allocate(length);
        for (var block : redundant) {
            out.put((byte) (0x80 | block.payloadType()));
            var rest = block.timestampOffset() << 10 | block.data().remaining();
            out.put((byte) (rest >>> 16)).put((byte) (rest >>> 8)).put((byte) rest);
        }
        out.put((byte) primaryPayloadType);
        for (var block : redundant) {
            out.put(block.data().duplicate());
        }
        return out.flip();
    }
}
