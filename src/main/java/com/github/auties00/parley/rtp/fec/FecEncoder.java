package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.rtp.RtpPacket;

import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/// Generates the repair payloads protecting the media packets of one stream.
///
/// An encoder follows one of three schemes:
///
/// - **Masks** ([#create(FecFormat, long, int)], ULPFEC and FlexFEC with flexible masks): one batch (usually one
///   video frame) at a time. For a batch of `k` packets and a protection rate of `p` percent it emits
///   `ceil(k * p / 100)` payloads, whose masks follow the [FecMaskType]: [FecMaskType#BURSTY] interleaves (payload
///   `j` protects every packet whose index modulo the payload count is `j`, so a burst of up to one loss per payload
///   is recoverable), [FecMaskType#RANDOM] adds to each interleaved set the contiguous block of the batch of the
///   same index, so most packets are protected twice and two scattered losses are recoverable more often. A batch
///   spanning more sequence numbers than one FEC header can list is split into groups.
/// - **Rows and columns** ([#rowColumn(long, int, int, boolean)], RFC 8627 `F=1`): media packets are laid out in
///   blocks of `L` columns by `D` rows of consecutive sequence numbers; each completed row and, for `D > 1`, each
///   completed column gets one payload. A gap in the sequence numbers starts a new block.
/// - **Retransmission** ([#retransmission(long, int)], RFC 8627 `R=1`): the protection rate's share of each batch
///   is repeated whole, the last packet (the marker packet) first.
///
/// A packet whose sequence number is already in the current batch or block (a duplicate) is ignored, since protecting
/// it twice would cancel it out of the parity. Payloads are returned by [#flush()] at the end of each batch. An
/// encoder is not thread-safe.
///
/// @implNote The two mask types are generated rather than read from libwebrtc's tables of hand-tuned masks; they
/// follow the same two designs (interleaved for bursts, overlapping for random loss).
///
/// @spec https://www.rfc-editor.org/rfc/rfc5109.html RFC 5109: RTP Payload Format for Generic Forward Error Correction
/// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
public final class FecEncoder {
    private enum Scheme {
        MASK, ROW_COLUMN, RETRANSMISSION
    }

    private final FecFormat format;
    private final Scheme scheme;
    private final long protectedSsrc;
    private final int columns;
    private final int rows;
    private final boolean rowParity;
    private int protectionPercent;
    /// The spare bytes left before each repair payload produced, for the sender to write its packet header there.
    private int headroom;
    /// The spare bytes left after each repair payload produced, for the sender to protect the packet in place.
    private int tailroom;
    private FecMaskType maskType = FecMaskType.RANDOM;
    /// The packets of the current batch, heap buffers with accessible arrays from their position to their limit.
    private final List<ByteBuffer> batch = new ArrayList<>();
    /// For each packet of [#batch], the offset from its position of the RED header of a packet added as carried in
    /// RED, or `-1`; meaningful only while [#redInBatch] is set.
    private int[] batchRedOffsets = new int[16];
    /// Whether a packet of the current batch was added as carried in RED.
    private boolean redInBatch;
    private final List<ByteBuffer> ready = new ArrayList<>();
    private int blockBase = -1;
    private int blockIndex;
    private int nextSequence = -1;
    /// The parity of the current row, XOR-ed in place packet by packet; `null` without row parity.
    private final FecCodec.ParityAccumulator row;
    /// The parity of each column of the current block; `null` without columns.
    private final FecCodec.ParityAccumulator[] columnParities;

    private FecEncoder(FecFormat format, Scheme scheme, long protectedSsrc, int protectionPercent, int columns,
                       int rows, boolean rowParity) {
        this.format = Objects.requireNonNull(format, "format cannot be null");
        this.scheme = scheme;
        this.protectedSsrc = protectedSsrc;
        this.columns = columns;
        this.rows = rows;
        this.rowParity = rowParity;
        this.row = scheme == Scheme.ROW_COLUMN && rowParity ? new FecCodec.ParityAccumulator() : null;
        if (scheme == Scheme.ROW_COLUMN && rows > 1) {
            this.columnParities = new FecCodec.ParityAccumulator[columns];
            for (var column = 0; column < columns; column++) {
                columnParities[column] = new FecCodec.ParityAccumulator();
            }
        } else {
            this.columnParities = null;
        }
        setProtectionPercent(protectionPercent);
    }

    /// Creates a mask encoder.
    ///
    /// @param format            the FEC format
    /// @param protectedSsrc     the SSRC of the protected stream
    /// @param protectionPercent the FEC payloads per media packet in percent, `0..100`
    /// @throws IllegalArgumentException if `protectionPercent` is out of range
    public FecEncoder(FecFormat format, long protectedSsrc, int protectionPercent) {
        this(format, Scheme.MASK, protectedSsrc, protectionPercent, 0, 0, false);
    }

    /// {@return a mask encoder}
    ///
    /// @param format            the FEC format
    /// @param protectedSsrc     the SSRC of the protected stream
    /// @param protectionPercent the FEC payloads per media packet in percent, `0..100`
    /// @throws IllegalArgumentException if `protectionPercent` is out of range
    public static FecEncoder create(FecFormat format, long protectedSsrc, int protectionPercent) {
        return new FecEncoder(format, protectedSsrc, protectionPercent);
    }

    /// {@return an RFC 8627 encoder with fixed columns and rows}
    ///
    /// @param protectedSsrc the SSRC of the protected stream
    /// @param columns       `L`, the packets of a row, `1..255`
    /// @param rows          `D`, the rows of a block: `0` for rows only, else `2..255` with `L * (D - 1)` below
    ///                      [FecDecoder#MEDIA_WINDOW], so that a column spans fewer sequence numbers than a decoder
    ///                      keeps
    /// @param rowParity     whether each row is protected
    /// @throws IllegalArgumentException if a value is out of range or nothing would be protected
    public static FecEncoder rowColumn(long protectedSsrc, int columns, int rows, boolean rowParity) {
        if (columns < 1 || columns > 255 || (rows != 0 && (rows < 2 || rows > 255)) || (rows == 0 && !rowParity)
                || (rows != 0 && columns * (rows - 1) >= FecDecoder.MEDIA_WINDOW)) {
            throw new IllegalArgumentException("invalid row and column layout: L=" + columns + ", D=" + rows);
        }
        return new FecEncoder(FecFormat.FLEXFEC, Scheme.ROW_COLUMN, protectedSsrc, 100, columns, rows, rowParity);
    }

    /// {@return an RFC 8627 retransmission encoder}
    ///
    /// @param protectedSsrc     the SSRC of the protected stream
    /// @param protectionPercent the packets repeated per media packet in percent, `0..100`
    /// @throws IllegalArgumentException if `protectionPercent` is out of range
    public static FecEncoder retransmission(long protectedSsrc, int protectionPercent) {
        return new FecEncoder(FecFormat.FLEXFEC, Scheme.RETRANSMISSION, protectedSsrc, protectionPercent, 0, 0,
                false);
    }

    /// {@return an RFC 8627 retransmission repair payload repeating one packet}
    ///
    /// @param packet the packet to repeat; its bytes are copied
    public static ByteBuffer retransmissionOf(RtpPacket packet) {
        return FecCodec.encodeRetransmission(packet.buffer());
    }

    /// Sets the spare bytes each repair payload produced from now on leaves around itself in its buffer: a sender
    /// that knows its packet header length writes the packet around the payload instead of copying it.
    ///
    /// @param headroom the bytes before the payload, the buffer's position, at least zero
    /// @param tailroom the bytes after the payload, between the buffer's limit and its capacity, at least zero
    /// @throws IllegalArgumentException if a value is negative
    public void reserve(int headroom, int tailroom) {
        if (headroom < 0 || tailroom < 0) {
            throw new IllegalArgumentException("headroom and tailroom must not be negative");
        }
        this.headroom = headroom;
        this.tailroom = tailroom;
    }

    /// Changes the protection rate for the next batches; ignored by a row and column encoder.
    ///
    /// @param protectionPercent the FEC payloads per media packet in percent, `0..100`
    /// @throws IllegalArgumentException if `protectionPercent` is out of range
    public void setProtectionPercent(int protectionPercent) {
        if (protectionPercent < 0 || protectionPercent > 100) {
            throw new IllegalArgumentException("protectionPercent must be in 0..100: " + protectionPercent);
        }
        this.protectionPercent = protectionPercent;
    }

    /// Changes the masks of the next batches of a mask encoder.
    ///
    /// @param maskType the mask type
    public void setMaskType(FecMaskType maskType) {
        this.maskType = Objects.requireNonNull(maskType, "maskType cannot be null");
    }

    /// {@return the mask type of the next batch}
    public FecMaskType maskType() {
        return maskType;
    }

    /// {@return the FEC format}
    public FecFormat format() {
        return format;
    }

    /// Adds a media packet to the current batch, keeping the buffer itself rather than a copy.
    ///
    /// The encoder reads the packet's bytes until the next [#flush()] returns (the row and column scheme only while
    /// this method runs), so the caller must not change them before then: a sender that builds a frame's repair
    /// packets before sending any of the frame's packets passes them here and saves a copy per packet.
    ///
    /// @param media the packet, as sent (before RED encapsulation for ULPFEC), from the buffer's position to its
    ///              limit; a read-only or direct buffer is copied, since the XOR kernels read an array
    public void addOwned(ByteBuffer media) {
        var packet = media.hasArray() ? media.duplicate() : copyOf(media);
        if (scheme == Scheme.ROW_COLUMN) {
            addToBlock(packet);
        } else {
            addMasked(packet, -1);
        }
    }

    /// Adds a media packet to the current batch.
    ///
    /// @param media the packet, as sent (before RED encapsulation for ULPFEC), from the buffer's position to its
    ///              limit; its bytes are copied
    public void add(ByteBuffer media) {
        var copy = copyOf(media);
        if (scheme == Scheme.ROW_COLUMN) {
            addToBlock(copy);
        } else {
            addMasked(copy, -1);
        }
    }

    /// Adds a media packet to the current batch.
    ///
    /// @param media the packet, as sent (before RED encapsulation for ULPFEC); its bytes are copied
    public void add(RtpPacket media) {
        var copy = FecCodec.heapCopy(media);
        if (scheme == Scheme.ROW_COLUMN) {
            addToBlock(copy);
        } else {
            addMasked(copy, -1);
        }
    }

    /// Adds a media packet the sender carries in RED (RFC 2198) with a primary block only, as ULPFEC media travels,
    /// keeping the buffer itself rather than a copy.
    ///
    /// The encoder protects the packet the RED packet wraps (its payload type the one the RED header names, its
    /// payload the primary block), reading it from the RED packet in place, so a sender writes each media packet
    /// once, for the wire, rather than once more for the encoder. The buffer is read until the next [#flush()]
    /// returns, as for [#addOwned(ByteBuffer)].
    ///
    /// @param redPacket the RED packet, as sent, from the buffer's position to its limit; a read-only or direct
    ///                  buffer is copied
    /// @throws IllegalStateException    if the encoder's format is not ULPFEC
    /// @throws IllegalArgumentException if the packet is not an RTP packet whose payload starts with the 1-byte RED
    ///                                  header of a primary block
    /// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
    public void addOwnedRed(ByteBuffer redPacket) {
        var offset = redOffsetOf(redPacket);
        addMasked(redPacket.hasArray() ? redPacket.duplicate() : copyOf(redPacket), offset);
    }

    /// Adds a media packet the sender carries in RED (RFC 2198) with a primary block only, as
    /// [#addOwnedRed(ByteBuffer)] does, copying its bytes.
    ///
    /// @param redPacket the RED packet, as sent, from the buffer's position to its limit; its bytes are copied
    /// @throws IllegalStateException    if the encoder's format is not ULPFEC
    /// @throws IllegalArgumentException if the packet is not an RTP packet whose payload starts with the 1-byte RED
    ///                                  header of a primary block
    /// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
    public void addRed(ByteBuffer redPacket) {
        var offset = redOffsetOf(redPacket);
        addMasked(copyOf(redPacket), offset);
    }

    /// {@return the offset from the packet's position of its RED header byte}
    private int redOffsetOf(ByteBuffer redPacket) {
        Objects.requireNonNull(redPacket, "redPacket cannot be null");
        if (format != FecFormat.ULPFEC) {
            throw new IllegalStateException("only ULPFEC protects packets carried in RED");
        }
        var start = redPacket.position();
        var length = redPacket.remaining();
        if (length < RtpPacket.FIXED_HEADER_LENGTH + 1) {
            throw new IllegalArgumentException("shorter than an RTP header and a RED header: " + length);
        }
        var first = redPacket.get(start);
        var offset = RtpPacket.FIXED_HEADER_LENGTH + 4 * (first & 0x0F);
        if ((first & 0x10) != 0) {
            if (length < offset + 4) {
                throw new IllegalArgumentException("truncated header extension");
            }
            offset += 4 + 4 * (redPacket.getShort(start + offset + 2) & 0xFFFF);
        }
        if ((first & 0x20) != 0 || length <= offset || (redPacket.get(start + offset) & 0x80) != 0) {
            throw new IllegalArgumentException("not a RED packet of a primary block only");
        }
        return offset;
    }

    /// Adds a packet to the batch of the mask scheme, with the offset of its RED header or `-1`.
    private void addMasked(ByteBuffer packet, int redOffset) {
        var index = batch.size();
        var sequence = FecCodec.sequenceOf(packet);
        for (var i = 0; i < index; i++) {
            if (FecCodec.sequenceOf(batch.get(i)) == sequence) {
                return;
            }
        }
        if (index == batchRedOffsets.length) {
            batchRedOffsets = java.util.Arrays.copyOf(batchRedOffsets, index * 2);
        }
        if (redOffset >= 0 && !redInBatch) {
            java.util.Arrays.fill(batchRedOffsets, 0, index, -1);
            redInBatch = true;
        }
        batchRedOffsets[index] = redOffset;
        batch.add(packet);
    }

    private static ByteBuffer copyOf(ByteBuffer media) {
        var bytes = new byte[media.remaining()];
        media.get(media.position(), bytes);
        return ByteBuffer.wrap(bytes);
    }

    /// Ends the current batch.
    ///
    /// @return the repair payloads ready, each between the position and the limit of a new heap buffer with the
    ///         [reserved][#reserve(int, int)] spare bytes around it; empty when the rate is zero, the batch is empty,
    ///         or no row or column completed
    public List<ByteBuffer> flush() {
        var out = new ArrayList<>(ready);
        ready.clear();
        try {
            if (!batch.isEmpty() && protectionPercent > 0) {
                switch (scheme) {
                    case MASK -> encodeMasks(out);
                    case RETRANSMISSION -> encodeRetransmissions(out);
                    case ROW_COLUMN -> {
                    }
                }
            }
        } finally {
            // A batch that failed to encode must not fail every later flush as well
            batch.clear();
            redInBatch = false;
        }
        return List.copyOf(out);
    }

    private void encodeMasks(List<ByteBuffer> out) {
        var start = 0;
        while (start < batch.size()) {
            var base = FecCodec.sequenceOf(batch.get(start));
            var end = start;
            while (end < batch.size()
                    && ((FecCodec.sequenceOf(batch.get(end)) - base) & 0xFFFF) < format.maxProtected()) {
                end++;
            }
            var group = batch.subList(start, end);
            var count = Math.max(1, (group.size() * protectionPercent + 99) / 100);
            count = Math.min(count, group.size());
            for (var j = 0; j < count; j++) {
                var protectedPackets = new ArrayList<ByteBuffer>();
                var redOffsets = redInBatch ? new int[group.size()] : null;
                for (var i = 0; i < group.size(); i++) {
                    if (protects(j, i, count, group.size())) {
                        if (redOffsets != null) {
                            redOffsets[protectedPackets.size()] = batchRedOffsets[start + i];
                        }
                        protectedPackets.add(group.get(i));
                    }
                }
                out.add(FecCodec.encode(format, protectedSsrc, protectedPackets, redOffsets, headroom, tailroom));
            }
            start = end;
        }
    }

    /// {@return whether payload `j` of `count` protects packet `i` of `size`, under the current mask type}
    boolean protects(int j, int i, int count, int size) {
        var interleaved = i % count == j;
        if (maskType == FecMaskType.BURSTY || count == 1) {
            return interleaved;
        }
        return interleaved || (long) i * count / size == j;
    }

    private void encodeRetransmissions(List<ByteBuffer> out) {
        var count = Math.min(batch.size(), Math.max(1, (batch.size() * protectionPercent + 99) / 100));
        var chosen = new boolean[batch.size()];
        for (var n = 0; n < count; n++) {
            var index = batch.size() - 1 - (int) ((long) n * batch.size() / count);
            chosen[index] = true;
        }
        for (var index = batch.size() - 1; index >= 0; index--) {
            if (chosen[index]) {
                out.add(FecCodec.encodeRetransmission(batch.get(index)));
            }
        }
    }

    private void addToBlock(ByteBuffer packet) {
        var sequence = FecCodec.sequenceOf(packet);
        if (blockBase >= 0 && ((sequence - blockBase) & 0xFFFF) < blockIndex) {
            return;
        }
        if (blockBase < 0 || sequence != nextSequence) {
            startBlock(sequence);
        }
        nextSequence = (sequence + 1) & 0xFFFF;
        var column = blockIndex % columns;
        var rowNumber = blockIndex / columns;
        if (rowParity) {
            row.add(packet);
            if (column == columns - 1) {
                var rowBase = (blockBase + rowNumber * columns) & 0xFFFF;
                ready.add(row.encodeFixed(rowBase, columns, rows == 0 ? 0 : 1, headroom, tailroom));
                row.reset();
            }
        }
        if (rows > 1) {
            columnParities[column].add(packet);
            if (rowNumber == rows - 1) {
                ready.add(columnParities[column].encodeFixed((blockBase + column) & 0xFFFF, columns, rows, headroom,
                        tailroom));
                columnParities[column].reset();
            }
        }
        blockIndex++;
        if (rows > 1 && blockIndex == columns * rows) {
            blockBase = -1;
        } else if (rows == 0 && blockIndex == columns) {
            blockBase = -1;
        }
    }

    private void startBlock(int sequence) {
        blockBase = sequence;
        blockIndex = 0;
        if (row != null) {
            row.reset();
        }
        if (columnParities != null) {
            for (var parity : columnParities) {
                parity.reset();
            }
        }
    }
}
