package com.github.auties00.parley.rtp.rtcp;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.AbstractList;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.OptionalLong;
import java.util.RandomAccess;

/// Transport-wide congestion control feedback (transport-layer feedback, format 15): the arrival time, or the loss,
/// of every packet of a range of transport-wide sequence numbers, which the sender's congestion controller turns into
/// a delay-based bandwidth estimate.
///
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |V=2|P|  FMT=15 |    PT=205     |           length              |
/// |                     SSRC of packet sender                     |
/// |                      SSRC of media source                     |
/// |      base sequence number     |      packet status count      |
/// |                 reference time                | fb pkt. count |
/// |          packet chunk         |         packet chunk          |
/// .                                                               .
/// |         packet chunk          |  recv delta   |  recv delta   |
/// .                                                               .
/// ```
///
/// Each packet's status is one of "not received", "received with a small delta" (one byte, `0..63.75` ms) or
/// "received with a large or negative delta" (two signed bytes), packed into 16-bit chunks: run-length chunks (one
/// status repeated up to 8191 times) and status vector chunks (fourteen 1-bit or seven 2-bit statuses). Writing picks
/// a run-length chunk for runs of seven or more equal statuses and the densest vector otherwise. Receive deltas are
/// in units of 250 microseconds: a written delta is rounded down to that unit.
///
/// The results are held as runs of equal statuses plus the deltas of the received packets, so a feedback takes
/// memory in proportion to its encoded size, however many lost packets a run-length chunk names: [#results()]
/// builds each [PacketResult] when it is read, and [#forEachResult(ResultVisitor)] visits a run of lost packets as
/// one call. A feedback is encoded from the chunks it was parsed from, or the ones computed once when it was
/// created.
///
/// @param senderSsrc        the feedback sender, an unsigned 32-bit value
/// @param mediaSsrc         the media source field; senders write the SSRC of one of the reported streams, but the
///                          transport-wide sequence spans every stream of the transport
/// @param baseSequence      the transport-wide sequence number of the first result, `0..65535`
/// @param referenceTime64ms the arrival time base, a signed 24-bit multiple of 64 milliseconds in the receiver's time
///                          base, `-2^23..2^23 - 1`; `2^23..2^24 - 1` is also accepted, as the unsigned form of the
///                          same 24 bits, and is stored as its signed value (`value - 2^24`), the one parsing yields,
///                          so a feedback equals its own decoding
/// @param feedbackCount     the feedback packet counter, `0..255`, which wraps; a gap tells the sender a feedback
///                          packet was lost
/// @param results           one result per transport-wide sequence number from `baseSequence`, consecutive modulo
///                          65536, `1..`[#MAX_STATUS_COUNT] of them
/// @spec https://datatracker.ietf.org/doc/html/draft-holmer-rmcat-transport-wide-cc-extensions-01 draft-holmer-rmcat-transport-wide-cc-extensions-01: RTP Extensions for Transport-wide Congestion Control
public record TransportFeedback(long senderSsrc, long mediaSsrc, int baseSequence, long referenceTime64ms,
                                int feedbackCount, List<PacketResult> results) implements RtcpPacket {
    /// The feedback message type of transport-wide feedback.
    public static final int FORMAT = 15;

    /// The most packet statuses a feedback may report, whether it is built or parsed: half the sequence space, beyond
    /// which the sender could not tell the range from a wrap, and the bound libwebrtc puts on one feedback
    /// (`kMaxReportedPackets`). The 16-bit status count field could name more, but no feedback that does is built,
    /// so every feedback built here parses back.
    public static final int MAX_STATUS_COUNT = 0x7FFF;

    /// The unit of the receive deltas, in microseconds.
    public static final long DELTA_UNIT_MICROS = 250;

    private static final int NOT_RECEIVED = 0;
    private static final int SMALL_DELTA = 1;
    private static final int LARGE_DELTA = 2;

    /// Validates the fields and copies `results`.
    ///
    /// @throws IllegalArgumentException if a field is out of range, `results` is empty, longer than
    ///                                  [#MAX_STATUS_COUNT] or not consecutive from `baseSequence`, or a delta does
    ///                                  not fit 16 signed bits of 250 microseconds
    public TransportFeedback {
        RtcpCodec.checkUint32(senderSsrc, "senderSsrc");
        RtcpCodec.checkUint32(mediaSsrc, "mediaSsrc");
        if (baseSequence < 0 || baseSequence > 0xFFFF) {
            throw new IllegalArgumentException("baseSequence must be in 0..65535: " + baseSequence);
        }
        if (referenceTime64ms < -0x800000 || referenceTime64ms > 0xFFFFFF) {
            throw new IllegalArgumentException("referenceTime64ms must fit 24 bits: " + referenceTime64ms);
        }
        referenceTime64ms = referenceTime64ms << 40 >> 40;
        if (feedbackCount < 0 || feedbackCount > 255) {
            throw new IllegalArgumentException("feedbackCount must be in 0..255: " + feedbackCount);
        }
        Objects.requireNonNull(results, "results cannot be null");
        if (!(results instanceof Results own && own.base == baseSequence)) {
            results = Results.copyOf(baseSequence, results);
        }
    }

    /// The fate of one packet.
    ///
    /// @param transportSequence  the transport-wide sequence number, `0..65535`
    /// @param receiveDeltaMicros the arrival time relative to the previous received packet of the feedback (to the
    ///                           reference time for the first one), in microseconds and a multiple of 250 when parsed;
    ///                           empty when the packet was not received
    public record PacketResult(int transportSequence, OptionalLong receiveDeltaMicros) {
        /// Validates the sequence number.
        ///
        /// @throws IllegalArgumentException if `transportSequence` is out of range
        public PacketResult {
            if (transportSequence < 0 || transportSequence > 0xFFFF) {
                throw new IllegalArgumentException("transportSequence must be in 0..65535: " + transportSequence);
            }
            Objects.requireNonNull(receiveDeltaMicros, "receiveDeltaMicros cannot be null");
        }

        /// {@return a result for a lost packet}
        ///
        /// @param transportSequence the transport-wide sequence number
        public static PacketResult lost(int transportSequence) {
            return new PacketResult(transportSequence, OptionalLong.empty());
        }

        /// {@return a result for a received packet}
        ///
        /// @param transportSequence  the transport-wide sequence number
        /// @param receiveDeltaMicros the arrival delta in microseconds
        public static PacketResult received(int transportSequence, long receiveDeltaMicros) {
            return new PacketResult(transportSequence, OptionalLong.of(receiveDeltaMicros));
        }

        /// {@return whether the packet was received}
        public boolean isReceived() {
            return receiveDeltaMicros.isPresent();
        }
    }

    /// Receives the results of a feedback in sequence order from [#forEachResult(ResultVisitor)], without a
    /// [PacketResult] per packet.
    public interface ResultVisitor {
        /// Receives a packet that arrived.
        ///
        /// @param transportSequence  the transport-wide sequence number, `0..65535`
        /// @param receiveDeltaMicros the arrival time relative to the previous received packet of the feedback (to
        ///                           the reference time for the first one), in microseconds
        void received(int transportSequence, long receiveDeltaMicros);

        /// Receives a run of consecutive packets that did not arrive.
        ///
        /// @param firstTransportSequence the transport-wide sequence number of the first, `0..65535`; the others
        ///                               follow it modulo 65536
        /// @param count                  the packets in the run, positive
        void lost(int firstTransportSequence, int count);
    }

    /// {@return a builder of a feedback, which appends results one by one without a [PacketResult] per packet}
    ///
    /// @param senderSsrc        the feedback sender, an unsigned 32-bit value
    /// @param mediaSsrc         the media source field
    /// @param baseSequence      the transport-wide sequence number of the first result, `0..65535`
    /// @param referenceTime64ms the arrival time base, in 64 millisecond units, `-2^23..2^24 - 1`; a value above
    ///                          `2^23 - 1` is stored as its signed 24-bit value, as the record does
    /// @param feedbackCount     the feedback packet counter, `0..255`
    /// @throws IllegalArgumentException if `baseSequence` is out of range
    public static Builder builder(long senderSsrc, long mediaSsrc, int baseSequence, long referenceTime64ms,
                                  int feedbackCount) {
        if (baseSequence < 0 || baseSequence > 0xFFFF) {
            throw new IllegalArgumentException("baseSequence must be in 0..65535: " + baseSequence);
        }
        return new Builder(senderSsrc, mediaSsrc, baseSequence, referenceTime64ms, feedbackCount);
    }

    /// Builds a [TransportFeedback] result by result, in sequence order from its base sequence number, holding at
    /// most [#MAX_STATUS_COUNT] results. Not thread-safe.
    public static final class Builder {
        private final long senderSsrc;
        private final long mediaSsrc;
        private final int baseSequence;
        private final long referenceTime64ms;
        private final int feedbackCount;
        private final Results.Writer writer = new Results.Writer();

        private Builder(long senderSsrc, long mediaSsrc, int baseSequence, long referenceTime64ms, int feedbackCount) {
            this.senderSsrc = senderSsrc;
            this.mediaSsrc = mediaSsrc;
            this.baseSequence = baseSequence;
            this.referenceTime64ms = referenceTime64ms;
            this.feedbackCount = feedbackCount;
        }

        /// Appends a packet that arrived.
        ///
        /// @param receiveDeltaMicros the arrival time relative to the previous received packet (to the reference
        ///                           time for the first one), in microseconds
        /// @return this builder
        /// @throws IllegalArgumentException if the delta does not fit 16 signed bits of 250 microseconds, or the
        ///                                  feedback already holds [#MAX_STATUS_COUNT] results
        public Builder received(long receiveDeltaMicros) {
            writer.append(symbolOf(receiveDeltaMicros), 1, receiveDeltaMicros);
            return this;
        }

        /// Appends a run of packets that did not arrive.
        ///
        /// @param count the packets, zero or more
        /// @return this builder
        /// @throws IllegalArgumentException if `count` is negative or the feedback would hold more than
        ///                                  [#MAX_STATUS_COUNT] results
        public Builder lost(int count) {
            if (count < 0) {
                throw new IllegalArgumentException("count cannot be negative: " + count);
            }
            if (count > 0) {
                writer.append(NOT_RECEIVED, count, 0);
            }
            return this;
        }

        /// {@return the results appended so far}
        public int size() {
            return writer.size;
        }

        /// {@return the feedback}
        ///
        /// @throws IllegalArgumentException if a field is out of range or no result was appended
        public TransportFeedback build() {
            return new TransportFeedback(senderSsrc, mediaSsrc, baseSequence, referenceTime64ms, feedbackCount,
                    writer.finish(baseSequence, null));
        }
    }

    /// Visits every result in sequence order: each received packet with its delta, and each run of lost packets in
    /// one call.
    ///
    /// @param visitor the visitor
    public void forEachResult(ResultVisitor visitor) {
        Objects.requireNonNull(visitor, "visitor cannot be null");
        ((Results) results).visit(visitor);
    }

    /// {@return the arrival time of each packet, in microseconds of the receiver's time base: the reference time plus
    /// the running sum of deltas; empty for lost packets}
    public List<OptionalLong> receiveTimesMicros() {
        var out = new ArrayList<OptionalLong>(results.size());
        var time = new long[]{referenceTime64ms * 64_000};
        forEachResult(new ResultVisitor() {
            @Override
            public void received(int transportSequence, long receiveDeltaMicros) {
                time[0] += receiveDeltaMicros;
                out.add(OptionalLong.of(time[0]));
            }

            @Override
            public void lost(int firstTransportSequence, int count) {
                for (var i = 0; i < count; i++) {
                    out.add(OptionalLong.empty());
                }
            }
        });
        return List.copyOf(out);
    }

    /// {@return the status a delta is written with}
    ///
    /// @throws IllegalArgumentException if the delta does not fit 16 signed bits of 250 microseconds
    private static int symbolOf(long receiveDeltaMicros) {
        var ticks = Math.floorDiv(receiveDeltaMicros, DELTA_UNIT_MICROS);
        if (ticks >= 0 && ticks <= 255) {
            return SMALL_DELTA;
        }
        if (ticks < Short.MIN_VALUE || ticks > Short.MAX_VALUE) {
            throw new IllegalArgumentException("receive delta does not fit 16 bits: " + receiveDeltaMicros + " us");
        }
        return LARGE_DELTA;
    }

    static TransportFeedback parse(ByteBuffer body) throws RtcpFormatException {
        RtcpCodec.requireRemaining(body, 16, "transport feedback");
        var sender = RtcpCodec.uint32(body);
        var media = RtcpCodec.uint32(body);
        var base = body.getShort() & 0xFFFF;
        var count = body.getShort() & 0xFFFF;
        var word = body.getInt();
        var reference = (long) (word >> 8);
        var feedbackCount = word & 0xFF;
        if (count == 0) {
            throw new RtcpFormatException("transport feedback with no packet status");
        }
        if (count > MAX_STATUS_COUNT) {
            throw new RtcpFormatException("transport feedback reports more than " + MAX_STATUS_COUNT + " packets: "
                    + count);
        }
        var writer = new Results.Writer();
        var chunks = new short[Math.min(count, 64)];
        var chunkCount = 0;
        while (writer.size < count) {
            RtcpCodec.requireRemaining(body, 2, "transport feedback chunk");
            var chunk = body.getShort() & 0xFFFF;
            if (chunkCount == chunks.length) {
                chunks = Arrays.copyOf(chunks, chunks.length * 2);
            }
            chunks[chunkCount++] = (short) chunk;
            var left = count - writer.size;
            if ((chunk & 0x8000) == 0) {
                var symbol = (chunk >>> 13) & 0x3;
                if (symbol == 3) {
                    throw new RtcpFormatException("transport feedback run of the reserved status");
                }
                var run = Math.min(chunk & 0x1FFF, left);
                if (run > 0) {
                    writer.appendStatuses(symbol, run);
                }
            } else if ((chunk & 0x4000) == 0) {
                for (var i = 13; i >= 0 && writer.size < count; i--) {
                    writer.appendStatuses((chunk >>> i) & 0x1, 1);
                }
            } else {
                for (var i = 6; i >= 0 && writer.size < count; i--) {
                    var symbol = (chunk >>> (2 * i)) & 0x3;
                    if (symbol == 3) {
                        throw new RtcpFormatException("transport feedback vector with the reserved status");
                    }
                    writer.appendStatuses(symbol, 1);
                }
            }
        }
        RtcpCodec.requireRemaining(body, writer.deltaBytes, "transport feedback delta");
        writer.readDeltas(body);
        var results = writer.finish(base, Arrays.copyOf(chunks, chunkCount));
        return new TransportFeedback(sender, media, base, reference, feedbackCount, results);
    }

    @Override
    public int encodedLength() {
        var own = (Results) results;
        return RtcpCodec.padTo4(RtcpCodec.HEADER_LENGTH + 16 + 2 * own.chunks.length + own.deltaBytes);
    }

    @Override
    public int writeTo(ByteBuffer destination) {
        var own = (Results) results;
        var unpadded = RtcpCodec.HEADER_LENGTH + 16 + 2 * own.chunks.length + own.deltaBytes;
        var length = RtcpCodec.padTo4(unpadded);
        if (destination.remaining() < length) {
            throw new java.nio.BufferOverflowException();
        }
        var order = destination.order();
        destination.order(ByteOrder.BIG_ENDIAN);
        try {
            // Zero padding inside the packet, with the P bit clear: RFC 3550 allows the P bit only on the last packet
            // of a compound, and this packet may lead one
            var padding = length - unpadded;
            destination.put((byte) (0x80 | FORMAT));
            destination.put((byte) TRANSPORT_FEEDBACK);
            destination.putShort((short) (length / 4 - 1));
            destination.putInt((int) senderSsrc);
            destination.putInt((int) mediaSsrc);
            destination.putShort((short) baseSequence);
            destination.putShort((short) results.size());
            destination.putInt((int) ((referenceTime64ms & 0xFFFFFF) << 8 | feedbackCount));
            for (var chunk : own.chunks) {
                destination.putShort(chunk);
            }
            own.writeDeltas(destination);
            for (var i = 0; i < padding; i++) {
                destination.put((byte) 0);
            }
            return length;
        } finally {
            destination.order(order);
        }
    }

    /// The results of a feedback as runs of equal statuses plus the deltas of the received packets: an unmodifiable
    /// list whose elements are built when read.
    private static final class Results extends AbstractList<PacketResult> implements RandomAccess {
        /// The sequence number of the first result.
        final int base;
        /// The results.
        final int size;
        /// The runs: the index of each run's first result, ascending.
        final int[] starts;
        /// The status of each run.
        final byte[] symbols;
        /// The index in [#deltas] of each run's first delta.
        final int[] deltaStarts;
        /// The runs.
        final int runs;
        /// The delta of each received packet, in microseconds, in sequence order.
        final long[] deltas;
        /// The bytes the deltas take on the wire.
        final int deltaBytes;
        /// The packet chunks the results are written as.
        final short[] chunks;

        private Results(int base, Writer writer, short[] chunks) {
            this.base = base;
            this.size = writer.size;
            this.starts = writer.starts;
            this.symbols = writer.symbols;
            this.deltaStarts = writer.deltaStarts;
            this.runs = writer.runs;
            this.deltas = writer.deltas;
            this.deltaBytes = writer.deltaBytes;
            this.chunks = chunks;
        }

        /// {@return the results of `list`, validated: consecutive from `base`, every delta in range}
        static Results copyOf(int base, List<PacketResult> list) {
            var writer = new Writer();
            for (var i = 0; i < list.size(); i++) {
                var result = Objects.requireNonNull(list.get(i), "results cannot hold null");
                if (result.transportSequence() != ((base + i) & 0xFFFF)) {
                    throw new IllegalArgumentException("results are not consecutive from the base sequence at " + i);
                }
                if (result.receiveDeltaMicros().isPresent()) {
                    var delta = result.receiveDeltaMicros().getAsLong();
                    writer.append(symbolOf(delta), 1, delta);
                } else {
                    writer.append(NOT_RECEIVED, 1, 0);
                }
            }
            return writer.finish(base, null);
        }

        @Override
        public PacketResult get(int index) {
            Objects.checkIndex(index, size);
            var run = runOf(index);
            var sequence = (base + index) & 0xFFFF;
            if (symbols[run] == NOT_RECEIVED) {
                return PacketResult.lost(sequence);
            }
            return PacketResult.received(sequence, deltas[deltaStarts[run] + index - starts[run]]);
        }

        @Override
        public int size() {
            return size;
        }

        /// {@return the run holding the result at `index`}
        private int runOf(int index) {
            var found = Arrays.binarySearch(starts, 0, runs, index);
            return found >= 0 ? found : -found - 2;
        }

        void visit(ResultVisitor visitor) {
            for (var run = 0; run < runs; run++) {
                var start = starts[run];
                var end = run + 1 < runs ? starts[run + 1] : size;
                if (symbols[run] == NOT_RECEIVED) {
                    visitor.lost((base + start) & 0xFFFF, end - start);
                    continue;
                }
                var delta = deltaStarts[run];
                for (var index = start; index < end; index++) {
                    visitor.received((base + index) & 0xFFFF, deltas[delta++]);
                }
            }
        }

        void writeDeltas(ByteBuffer destination) {
            for (var run = 0; run < runs; run++) {
                if (symbols[run] == NOT_RECEIVED) {
                    continue;
                }
                var end = run + 1 < runs ? starts[run + 1] : size;
                var delta = deltaStarts[run];
                for (var index = starts[run]; index < end; index++) {
                    var ticks = Math.floorDiv(deltas[delta++], DELTA_UNIT_MICROS);
                    if (symbols[run] == SMALL_DELTA) {
                        destination.put((byte) ticks);
                    } else {
                        destination.putShort((short) ticks);
                    }
                }
            }
        }

        /// Accumulates runs and deltas, for parsing and for building.
        static final class Writer {
            int size;
            int runs;
            int[] starts = new int[8];
            byte[] symbols = new byte[8];
            int[] deltaStarts = new int[8];
            long[] deltas = new long[16];
            int deltaCount;
            int deltaBytes;

            /// Appends `count` results of one status, with `delta` for a received one.
            void append(int symbol, int count, long delta) {
                appendStatuses(symbol, count);
                if (symbol != NOT_RECEIVED) {
                    if (deltaCount == deltas.length) {
                        deltas = Arrays.copyOf(deltas, deltas.length * 2);
                    }
                    deltas[deltaCount++] = delta;
                }
            }

            /// Appends `count` statuses whose deltas [#readDeltas(ByteBuffer)] reads later.
            void appendStatuses(int symbol, int count) {
                if (count > MAX_STATUS_COUNT - size) {
                    throw new IllegalArgumentException("a feedback holds at most " + MAX_STATUS_COUNT + " results");
                }
                if (runs == 0 || symbols[runs - 1] != symbol) {
                    if (runs == starts.length) {
                        starts = Arrays.copyOf(starts, runs * 2);
                        symbols = Arrays.copyOf(symbols, runs * 2);
                        deltaStarts = Arrays.copyOf(deltaStarts, runs * 2);
                    }
                    starts[runs] = size;
                    symbols[runs] = (byte) symbol;
                    deltaStarts[runs] = receivedBefore();
                    runs++;
                }
                size += count;
                deltaBytes += symbol == SMALL_DELTA ? count : symbol == LARGE_DELTA ? 2 * count : 0;
            }

            /// {@return the received results before the next run}
            private int receivedBefore() {
                var last = runs - 1;
                if (last < 0) {
                    return 0;
                }
                var length = size - starts[last];
                return deltaStarts[last] + (symbols[last] == NOT_RECEIVED ? 0 : length);
            }

            /// Reads the deltas of every received status from `body`, which holds at least [#deltaBytes].
            void readDeltas(ByteBuffer body) {
                deltas = new long[deltaCountOf()];
                deltaCount = 0;
                for (var run = 0; run < runs; run++) {
                    if (symbols[run] == NOT_RECEIVED) {
                        continue;
                    }
                    var end = run + 1 < runs ? starts[run + 1] : size;
                    for (var index = starts[run]; index < end; index++) {
                        var ticks = symbols[run] == SMALL_DELTA ? body.get() & 0xFF : body.getShort();
                        deltas[deltaCount++] = ticks * DELTA_UNIT_MICROS;
                    }
                }
            }

            private int deltaCountOf() {
                var count = 0;
                for (var run = 0; run < runs; run++) {
                    if (symbols[run] != NOT_RECEIVED) {
                        count += (run + 1 < runs ? starts[run + 1] : size) - starts[run];
                    }
                }
                return count;
            }

            /// {@return the results, written as `chunks`, or as chunks computed from the statuses when `null`}
            ///
            /// @throws IllegalArgumentException if there is no result
            Results finish(int base, short[] chunks) {
                if (size == 0) {
                    throw new IllegalArgumentException("results must hold 1.." + MAX_STATUS_COUNT + " entries: 0");
                }
                return new Results(base, this, chunks != null ? chunks : encodeChunks());
            }

            /// Encodes the statuses as chunks: a run-length chunk for runs of seven or more equal statuses (or the
            /// last statuses), otherwise the densest vector.
            private short[] encodeChunks() {
                var out = new short[Math.min(size, 2 * runs + 1)];
                var count = 0;
                var i = 0;
                while (i < size) {
                    var run = runAt(i);
                    var runEnd = run + 1 < runs ? starts[run + 1] : size;
                    var length = Math.min(runEnd - i, 0x1FFF);
                    int chunk;
                    if (length >= 7 || i + length == size) {
                        chunk = symbols[run] << 13 | length;
                        i += length;
                    } else {
                        var span = Math.min(14, size - i);
                        var oneBit = true;
                        for (var j = 0; j < span; j++) {
                            if (symbols[runAt(i + j)] > SMALL_DELTA) {
                                oneBit = false;
                                break;
                            }
                        }
                        if (oneBit && (span == 14 || i + span == size)) {
                            chunk = 0x8000;
                            for (var j = 0; j < span; j++) {
                                chunk |= symbols[runAt(i + j)] << (13 - j);
                            }
                            i += span;
                        } else {
                            var take = Math.min(7, size - i);
                            chunk = 0xC000;
                            for (var j = 0; j < take; j++) {
                                chunk |= symbols[runAt(i + j)] << (2 * (6 - j));
                            }
                            i += take;
                        }
                    }
                    if (count == out.length) {
                        out = Arrays.copyOf(out, out.length * 2);
                    }
                    out[count++] = (short) chunk;
                }
                return count == out.length ? out : Arrays.copyOf(out, count);
            }

            /// {@return the run holding the status at `index`}
            private int runAt(int index) {
                var found = Arrays.binarySearch(starts, 0, runs, index);
                return found >= 0 ? found : -found - 2;
            }
        }
    }
}
