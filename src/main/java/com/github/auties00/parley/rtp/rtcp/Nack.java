package com.github.auties00.parley.rtp.rtcp;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.AbstractList;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.RandomAccess;

/// A generic negative acknowledgement (transport-layer feedback, format 1): the receiver asks the sender of
/// `mediaSsrc` to retransmit the listed packets.
///
/// On the wire the sequence numbers are packed into `PID`/`BLP` pairs: a packet id plus a bitmask of the 16 that
/// follow it. Writing packs [#sequences()] in their order, starting a new pair whenever a number is not within 16
/// after the current pair's id. Parsing unpacks the pairs, drops repeated numbers and orders the rest in sequence
/// wrap order from the first `PID`: by distance from it modulo 65536. A parsed NACK therefore re-encodes to the
/// same set of numbers however its sender repeated or ordered them.
///
/// The numbers are held unboxed: [#sequences()] is a read-only view over them, and [#sequence(int)] reads one
/// without boxing it, so a NACK naming thousands of packets costs one `int` per number. [#of(long, long, int\[\], int, int)]
/// builds a NACK from an `int` array without boxing either. The `PID`/`BLP` pairs are packed once, when the NACK is
/// built, and every [#encodedLength()] and [#writeTo(ByteBuffer)] reuses them.
///
/// @param senderSsrc the feedback sender, an unsigned 32-bit value
/// @param mediaSsrc  the media source whose packets are missing, an unsigned 32-bit value
/// @param sequences  the missing sequence numbers, `0..65535` each, at least one, packing into at most
///                   [#MAX_ITEMS] pairs
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
public record Nack(long senderSsrc, long mediaSsrc, List<Integer> sequences) implements RtcpPacket {
    /// The feedback message type of a generic NACK.
    public static final int FORMAT = 1;
    /// The most `PID`/`BLP` pairs one NACK holds: as many as fit after the header and the two SSRCs in a packet of
    /// [RtcpPacket#MAX_LENGTH] bytes. Numbers that repeat or follow one another closely share a pair; scattered ones
    /// take one each.
    public static final int MAX_ITEMS = (MAX_LENGTH - RtcpCodec.HEADER_LENGTH - 8) / 4;

    /// Validates the fields and copies `sequences`.
    ///
    /// @throws IllegalArgumentException if an SSRC or a sequence number is out of range, `sequences` is empty, or
    ///                                  its numbers pack into more than [#MAX_ITEMS] pairs
    public Nack {
        RtcpCodec.checkUint32(senderSsrc, "senderSsrc");
        RtcpCodec.checkUint32(mediaSsrc, "mediaSsrc");
        Objects.requireNonNull(sequences, "sequences cannot be null");
        // A view is immutable and was validated when it was built, by this constructor or by parse
        if (!(sequences instanceof Sequences)) {
            var values = new int[sequences.size()];
            var count = 0;
            for (var sequence : sequences) {
                int value = Objects.requireNonNull(sequence, "sequences cannot contain null");
                if (value < 0 || value > 0xFFFF) {
                    throw new IllegalArgumentException("sequence must be in 0..65535: " + value);
                }
                if (count == values.length) {
                    values = Arrays.copyOf(values, Math.max(1, count * 2));
                }
                values[count++] = value;
            }
            sequences = new Sequences(values, count);
        }
        if (sequences.isEmpty()) {
            throw new IllegalArgumentException("sequences cannot be empty");
        }
        var items = ((Sequences) sequences).items.length;
        if (items > MAX_ITEMS) {
            throw new IllegalArgumentException("the sequences pack into " + items + " PID/BLP pairs, more than the "
                    + MAX_ITEMS + " an RTCP packet holds");
        }
    }

    /// Builds a NACK from a range of an `int` array, without boxing a number.
    ///
    /// The numbers are copied, so the caller may reuse `sequences`.
    ///
    /// @param senderSsrc the feedback sender, an unsigned 32-bit value
    /// @param mediaSsrc  the media source whose packets are missing, an unsigned 32-bit value
    /// @param sequences  the array holding the missing sequence numbers, `0..65535` each
    /// @param from       the index of the first number, inclusive
    /// @param to         the index after the last number, exclusive
    /// @return the NACK naming the numbers in `sequences[from..to)`, in that order
    /// @throws IndexOutOfBoundsException if `from` is negative, `to` is more than the length of `sequences`, or
    ///                                   `from` is more than `to`
    /// @throws IllegalArgumentException  if an SSRC or a sequence number is out of range, the range is empty, or its
    ///                                   numbers pack into more than [#MAX_ITEMS] pairs
    public static Nack of(long senderSsrc, long mediaSsrc, int[] sequences, int from, int to) {
        Objects.requireNonNull(sequences, "sequences cannot be null");
        Objects.checkFromToIndex(from, to, sequences.length);
        var values = Arrays.copyOfRange(sequences, from, to);
        for (var value : values) {
            if (value < 0 || value > 0xFFFF) {
                throw new IllegalArgumentException("sequence must be in 0..65535: " + value);
            }
        }
        return new Nack(senderSsrc, mediaSsrc, new Sequences(values, values.length));
    }

    /// Builds the NACKs naming a range of an `int` array, each encoding to at most `maxLength` bytes.
    ///
    /// The numbers are packed as by [#of(long, long, int\[\], int, int)] and cut only where a new `PID`/`BLP` pair
    /// starts, so the NACKs together name every number of the range, in order, in as few pairs as one NACK would,
    /// and a receiver sees the same pairs it would have seen in one oversized packet. Bounding each piece keeps a
    /// round with many scattered losses within the path MTU, where one packet holding every pair would be
    /// IP-fragmented, and so likely lost on the lossy path that produced it.
    ///
    /// @param senderSsrc the feedback sender, an unsigned 32-bit value
    /// @param mediaSsrc  the media source whose packets are missing, an unsigned 32-bit value
    /// @param sequences  the array holding the missing sequence numbers, `0..65535` each
    /// @param from       the index of the first number, inclusive
    /// @param to         the index after the last number, exclusive
    /// @param maxLength  the most bytes one NACK may encode to, at least `16` (one pair)
    /// @return the NACKs naming the numbers in `sequences[from..to)`, in that order; empty when the range is empty
    /// @throws IndexOutOfBoundsException if `from` is negative, `to` is more than the length of `sequences`, or
    ///                                   `from` is more than `to`
    /// @throws IllegalArgumentException  if an SSRC or a sequence number is out of range, or `maxLength` is less
    ///                                   than `16`
    /// @spec https://www.rfc-editor.org/rfc/rfc4585.html#section-6.2.1 RFC 4585 section 6.2.1: Generic NACK
    public static List<Nack> split(long senderSsrc, long mediaSsrc, int[] sequences, int from, int to,
                                   int maxLength) {
        Objects.requireNonNull(sequences, "sequences cannot be null");
        Objects.checkFromToIndex(from, to, sequences.length);
        var minLength = RtcpCodec.HEADER_LENGTH + 8 + 4;
        if (maxLength < minLength) {
            throw new IllegalArgumentException("maxLength must be at least " + minLength + ": " + maxLength);
        }
        var maxItems = Math.min(MAX_ITEMS, (maxLength - RtcpCodec.HEADER_LENGTH - 8) / 4);
        if (from == to) {
            return List.of();
        }
        ArrayList<Nack> pieces = null;
        var start = from;
        var items = 1;
        var pid = sequences[from];
        for (var index = from + 1; index < to; index++) {
            var distance = (sequences[index] - pid) & 0xFFFF;
            if (distance <= 16) {
                continue;
            }
            if (items == maxItems) {
                if (pieces == null) {
                    pieces = new ArrayList<>();
                }
                pieces.add(of(senderSsrc, mediaSsrc, sequences, start, index));
                start = index;
                items = 0;
            }
            items++;
            pid = sequences[index];
        }
        var last = of(senderSsrc, mediaSsrc, sequences, start, to);
        if (pieces == null) {
            return List.of(last);
        }
        pieces.add(last);
        return List.copyOf(pieces);
    }

    /// Reads one sequence number of [#sequences()] without boxing it.
    ///
    /// @param index the position in [#sequences()], `0` to its size less one
    /// @return the sequence number at `index`, in `0..65535`
    /// @throws IndexOutOfBoundsException if `index` is negative or not less than the size of [#sequences()]
    public int sequence(int index) {
        return ((Sequences) sequences).getInt(index);
    }

    static Nack parse(ByteBuffer body) throws RtcpFormatException {
        RtcpCodec.requireRemaining(body, 12, "NACK");
        if (body.remaining() % 4 != 0) {
            throw new RtcpFormatException("NACK body is not a multiple of four bytes");
        }
        var sender = RtcpCodec.uint32(body);
        var media = RtcpCodec.uint32(body);
        // The numbers are collected as distances from the first PID, which sort into the wrap order and expose
        // repeats as neighbours, so the work and the allocation follow the packet's size
        var named = 0;
        for (var at = body.position(); at < body.limit(); at += 4) {
            named += 1 + Integer.bitCount(body.getShort(at + 2) & 0xFFFF);
        }
        var distances = new int[named];
        var count = 0;
        var first = -1;
        while (body.hasRemaining()) {
            var pid = body.getShort() & 0xFFFF;
            var blp = body.getShort() & 0xFFFF;
            if (first < 0) {
                first = pid;
            }
            var base = (pid - first) & 0xFFFF;
            distances[count++] = base;
            for (var bits = blp; bits != 0; bits &= bits - 1) {
                distances[count++] = (base + Integer.numberOfTrailingZeros(bits) + 1) & 0xFFFF;
            }
        }
        Arrays.sort(distances, 0, count);
        var unique = 0;
        for (var index = 0; index < count; index++) {
            if (index == 0 || distances[index] != distances[index - 1]) {
                distances[unique++] = distances[index];
            }
        }
        for (var index = 0; index < unique; index++) {
            distances[index] = (first + distances[index]) & 0xFFFF;
        }
        return new Nack(sender, media, new Sequences(distances, unique));
    }

    @Override
    public int encodedLength() {
        return RtcpCodec.HEADER_LENGTH + 8 + 4 * ((Sequences) sequences).items.length;
    }

    @Override
    public int writeTo(ByteBuffer destination) {
        var items = ((Sequences) sequences).items;
        var length = RtcpCodec.HEADER_LENGTH + 8 + 4 * items.length;
        if (destination.remaining() < length) {
            throw new java.nio.BufferOverflowException();
        }
        var order = destination.order();
        destination.order(ByteOrder.BIG_ENDIAN);
        try {
            RtcpCodec.writeHeader(destination, FORMAT, TRANSPORT_FEEDBACK, length);
            destination.putInt((int) senderSsrc);
            destination.putInt((int) mediaSsrc);
            for (var item : items) {
                destination.putInt(item);
            }
            return length;
        } finally {
            destination.order(order);
        }
    }

    /// The read-only list behind [#sequences()]: the first `size` numbers of `values`, which nothing writes once
    /// the view exists, and their wire form.
    private static final class Sequences extends AbstractList<Integer> implements RandomAccess {
        private final int[] values;
        private final int size;
        /// The numbers packed into `PID`/`BLP` items, each an int holding `PID << 16 | BLP`, in wire order.
        private final int[] items;

        private Sequences(int[] values, int size) {
            this.values = values;
            this.size = size;
            this.items = new int[pack(values, size, null)];
            pack(values, size, items);
        }

        /// Packs the numbers into `PID`/`BLP` items, starting a new item whenever a number is not within 16 after
        /// the current item's id.
        ///
        /// @param out the array to write the items into, or `null` to count them only
        /// @return the number of items
        private static int pack(int[] values, int size, int[] out) {
            if (size == 0) {
                return 0;
            }
            var count = 0;
            var pid = values[0];
            var blp = 0;
            for (var index = 1; index < size; index++) {
                var sequence = values[index];
                var distance = (sequence - pid) & 0xFFFF;
                if (distance == 0) {
                    continue;
                }
                if (distance <= 16) {
                    blp |= 1 << (distance - 1);
                    continue;
                }
                if (out != null) {
                    out[count] = pid << 16 | blp;
                }
                count++;
                pid = sequence;
                blp = 0;
            }
            if (out != null) {
                out[count] = pid << 16 | blp;
            }
            return count + 1;
        }

        /// {@return the number at `index`, unboxed}
        int getInt(int index) {
            Objects.checkIndex(index, size);
            return values[index];
        }

        @Override
        public Integer get(int index) {
            return getInt(index);
        }

        @Override
        public int size() {
            return size;
        }

        @Override
        public boolean equals(Object other) {
            if (other instanceof Sequences that) {
                return Arrays.equals(values, 0, size, that.values, 0, that.size);
            }
            return super.equals(other);
        }

        @Override
        public int hashCode() {
            var hash = 1;
            for (var index = 0; index < size; index++) {
                hash = 31 * hash + values[index];
            }
            return hash;
        }
    }
}
