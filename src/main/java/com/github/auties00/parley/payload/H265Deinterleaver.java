package com.github.auties00.parley.payload;

import com.github.auties00.parley.media.Codec;
import com.github.auties00.parley.media.EncodedFrame;
import com.github.auties00.parley.rtp.RtpPacket;

import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.PriorityQueue;

/// The de-packetization process of RFC 7798 section 6 for a stream with decoding order numbers across access units.
///
/// NAL units enter the de-packetization buffer in transmission order with their `AbsDon` (section 4.6). While the
/// `AbsDon` values buffered span `sprop-max-don-diff` or more, while more than `sprop-depack-buf-nalus` units are
/// buffered, or while the buffered bytes exceed `sprop-depack-buf-bytes` (when given, and never more than
/// [#MAX_BUFFER_BYTES]), the unit with the smallest
/// `AbsDon` is passed on; units of equal `AbsDon` keep their transmission order. The units passed on are grouped into
/// access units by the RTP timestamp of the packets that carried them (every packet carries the units of one access
/// unit, section 4.1 and 4.4.2), and an access unit is complete when a unit of another one is passed on, or when its
/// marker packet arrived and none of its units is still buffered.
///
/// # Loss
///
/// RFC 7798 lets decoding order numbers skip values, so a lost unit leaves no trace in them. An access unit is found
/// incomplete when a packet is lost before its marker packet arrived, or when its first packet arrives within
/// `sprop-depack-buf-nalus` plus `sprop-max-don-diff` packets after a loss (its earlier packets may be the lost ones:
/// the packets sent between them belong to later access units, at most `sprop-depack-buf-nalus` of them, or to
/// earlier ones, whose `AbsDon` lies within `sprop-max-don-diff` below the lost unit's). Its frame is dropped and its
/// frame id skipped.
///
/// @implNote The incompleteness rule is a heuristic: without per-unit numbering a receiver cannot tell which access
/// unit a lost packet belonged to. It errs towards dropping a frame, which the frame ids then turn into a wait for
/// the next key frame, rather than handing a decoder an access unit with a hole.
///
/// # Bounds
///
/// The remote peer chooses the buffer parameters and the decoding order numbers, so the memory a deinterleaver holds
/// is bounded whatever it sends: the buffer by [#MAX_BUFFER_BYTES] even without `sprop-depack-buf-bytes`, an access
/// unit by [#MAX_ACCESS_UNIT_BYTES] (a larger one is dropped as incomplete), each of its units charged
/// [#UNIT_OVERHEAD] bytes on top of its own so that a peer sending NAL units of two bytes cannot make it hold many
/// times the bytes it is charged, a fragmented NAL unit by [#MAX_NAL_BYTES] in one array with no object per
/// fragment, and the reception state of access units
/// by a multiple of `sprop-depack-buf-nalus`. The work per packet is bounded too: a packet, a loss and a finished
/// access unit cost amortised constant time plus the logarithm of the buffered units, however many access units are
/// tracked, so a peer that declares the largest buffer cannot make each packet scan it.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7798.html#section-6 RFC 7798 section 6: Packetization Rules
final class H265Deinterleaver implements Deinterleaver {
    /// The largest NAL unit reassembled from fragments; a larger one is dropped as malformed.
    static final int MAX_NAL_BYTES = 16 * 1024 * 1024;

    /// The most bytes the de-packetization buffer holds, whatever `sprop-depack-buf-bytes` says; twice
    /// [#MAX_NAL_BYTES], so the largest unit still waits for its neighbours in decoding order.
    static final long MAX_BUFFER_BYTES = 2L * MAX_NAL_BYTES;

    /// The largest access unit built; a larger one is dropped as incomplete.
    static final long MAX_ACCESS_UNIT_BYTES = 2L * MAX_NAL_BYTES;

    /// The bytes each unit of an access unit is charged toward [#MAX_ACCESS_UNIT_BYTES] beyond its own: about what
    /// the heap holds for it apart from its bytes (the read-only buffer, its backing array's header and its list
    /// slot, measured at about 83 bytes), rounded up so the bound covers the heap an access unit really holds.
    static final int UNIT_OVERHEAD = 96;

    /// The access units tracked beyond the two per buffered unit, the room [#forgetIdle(boolean)] keeps when the map is
    /// full.
    private static final int ACCESS_UNIT_SLACK = 64;

    /// The parser of payloads and the builder of frames.
    private final H265Depacketizer depacketizer;

    /// The visitor that buffers the NAL units of an aggregation packet, reused from packet to packet.
    private final AggregateEnqueuer aggregated = new AggregateEnqueuer();

    /// The reader of the frames' presentation, or `null` when no presentation extension is negotiated.
    private final PresentationReader presentation;

    /// `sprop-max-don-diff`, positive.
    private final int maxDonDiff;

    /// `sprop-depack-buf-nalus`, positive.
    private final int bufferUnits;

    /// The byte bound of the buffer: `sprop-depack-buf-bytes` when given, at most [#MAX_BUFFER_BYTES].
    private final long bufferBytes;

    /// The most access units tracked before those with nothing buffered are forgotten.
    private final int maxAccessUnits;

    /// The de-packetization buffer, smallest `AbsDon` first, then transmission order.
    private final PriorityQueue<Buffered> buffer = new PriorityQueue<>(
            Comparator.comparingLong(Buffered::absDon).thenComparingLong(Buffered::order));

    /// The access units with units received and not yet complete, by RTP timestamp.
    private final Map<Long, AccessUnit> accessUnits = new HashMap<>();

    /// The tracked access units that had no unit buffered when they were queued, each at most once.
    ///
    /// Every entry of [#accessUnits] with no unit buffered is in it, so [#forgetIdle(boolean)] visits only these
    /// instead of every tracked access unit; an entry that buffered a unit since, or left the map, is dropped when
    /// visited.
    private final ArrayDeque<AccessUnit> idle = new ArrayDeque<>();

    /// The access unit being built from the units passed on, or `null`.
    private Building current;

    /// The fragmented NAL unit being reassembled, or `null`.
    private Fragments fragments;

    /// The transmission index of the next packet, lost ones included.
    private long packetIndex;

    /// The transmission order of the next buffered unit.
    private long unitOrder;

    /// Whether a decoding order number was seen since the last reset.
    private boolean hasPrevious;

    /// The decoding order number of the previous unit in transmission order.
    private int previousDon;

    /// The `AbsDon` of the previous unit in transmission order.
    private long previousAbsDon;

    /// The largest `AbsDon` buffered; meaningful while the buffer is not empty.
    private long largestBuffered;

    /// The `AbsDon` of the last unit passed on, or `Long.MIN_VALUE`.
    private long lastOutput = Long.MIN_VALUE;

    /// The packet index up to which a new access unit is found incomplete after a loss, or `-1`.
    private long damagedUntil = -1;

    /// The transmission index of the last lost packet, or `-1`.
    private long lastLoss = -1;

    /// The bytes buffered.
    private long bytes;

    /// The id of the next frame; the first is `1`, so a first frame that is not a key frame depends on a frame that
    /// never comes.
    private long nextFrameId = 1;

    private long malformedPackets;
    private long lateUnits;
    private long donViolations;
    private long framesDropped;
    private long framesOutput;

    /// One buffered NAL unit.
    ///
    /// @param absDon    its `AbsDon`
    /// @param order     its transmission order
    /// @param timestamp the RTP timestamp of the packet that carried it
    /// @param nal       the NAL unit, header included, owned
    private record Buffered(long absDon, long order, long timestamp, ByteBuffer nal) {
    }

    /// The state of an access unit whose units are being received.
    private static final class AccessUnit {
        /// Its RTP timestamp.
        private final long timestamp;

        /// The packet index at which it was first tracked.
        private final long created;

        /// The units buffered.
        private int buffered;

        /// The packet index of its marker packet, or `-1`.
        private long markerIndex = -1;

        /// Whether it is known incomplete, apart from a loss while its marker packet is outstanding, which
        /// [#isDamaged(AccessUnit)] adds.
        private boolean damaged;

        /// Whether it is in [#idle].
        private boolean queued;

        AccessUnit(long timestamp, long created) {
            this.timestamp = timestamp;
            this.created = created;
        }
    }

    /// An access unit being built from the units passed on.
    private static final class Building {
        /// Its RTP timestamp.
        private final long timestamp;

        /// Its reception state.
        private final AccessUnit state;

        /// Its units so far, in decoding order; emptied once it grows past [#MAX_ACCESS_UNIT_BYTES].
        private final List<ByteBuffer> nals = new ArrayList<>();

        /// The bytes its units are charged so far: their own plus [#UNIT_OVERHEAD] each.
        private long size;

        Building(long timestamp, AccessUnit state) {
            this.timestamp = timestamp;
            this.state = state;
        }
    }

    /// A fragmented NAL unit being reassembled.
    private static final class Fragments {
        /// The initial capacity of [#data], enough for a fragment of a typical MTU.
        private static final int INITIAL_CAPACITY = 2048;

        /// The decoding order number its first fragment carried.
        private final int don;

        /// The RTP timestamp of its packets.
        private final long timestamp;

        /// The NAL unit so far, its header first, in [#size] bytes; one array whatever the number of fragments, so
        /// fragments of one byte cost the heap one byte each.
        private byte[] data;

        /// The bytes of [#data] in use.
        private int size;

        Fragments(int header, int don, long timestamp) {
            this.don = don;
            this.timestamp = timestamp;
            this.data = new byte[INITIAL_CAPACITY];
            data[0] = (byte) (header >>> 8);
            data[1] = (byte) header;
            this.size = 2;
        }

        /// Appends a fragment's data, at most [#MAX_NAL_BYTES] in all.
        ///
        /// @return whether it fit
        boolean append(ByteBuffer chunk) {
            var length = chunk.remaining();
            if (length > MAX_NAL_BYTES - size) {
                return false;
            }
            var needed = size + length;
            if (needed > data.length) {
                data = Arrays.copyOf(data, (int) Math.min(MAX_NAL_BYTES, Math.max(needed, 2L * data.length)));
            }
            chunk.get(data, size, length);
            size = needed;
            return true;
        }

        /// {@return the NAL unit, read-only, in an array of its own size}
        ByteBuffer nal() {
            return ByteBuffer.wrap(size == data.length ? data : Arrays.copyOf(data, size)).asReadOnlyBuffer();
        }
    }

    /// Creates a deinterleaver that also gives each frame the presentation the header extensions `config` names
    /// signal: the values of the packets taken so far, since an interleaved access unit has no single last packet.
    ///
    /// @param codec       the codec of the format, which every frame names
    /// @param initialSets the parameter sets the format parameters declare
    /// @param maxDonDiff  `sprop-max-don-diff`, positive
    /// @param bufferUnits `sprop-depack-buf-nalus`, positive
    /// @param bufferBytes `sprop-depack-buf-bytes`, or `0` when not given; either way at most [#MAX_BUFFER_BYTES] are
    ///                    buffered
    /// @param config      the header extensions read
    /// @throws IllegalArgumentException if `maxDonDiff` or `bufferUnits` is outside `1..32767`, the ranges RFC 7798
    ///                                  section 7.1 allows, or `bufferBytes` is negative
    H265Deinterleaver(Codec codec, List<ByteBuffer> initialSets, int maxDonDiff, int bufferUnits, long bufferBytes,
                      DepacketizerConfig config) {
        if (maxDonDiff <= 0 || maxDonDiff > H265Format.MAX_DON_DIFF || bufferUnits <= 0
                || bufferUnits > H265Format.MAX_DEPACK_BUF_NALUS || bufferBytes < 0) {
            throw new IllegalArgumentException("invalid de-packetization buffer parameters");
        }
        this.depacketizer = new H265Depacketizer(codec, initialSets, true);
        this.maxDonDiff = maxDonDiff;
        this.bufferUnits = bufferUnits;
        this.bufferBytes = bufferBytes == 0 ? MAX_BUFFER_BYTES : Math.min(bufferBytes, MAX_BUFFER_BYTES);
        this.maxAccessUnits = 2 * bufferUnits + ACCESS_UNIT_SLACK;
        this.presentation = PresentationReader.of(config).orElse(null);
    }

    @Override
    public List<EncodedFrame> add(ParsedPacket packet) {
        Objects.requireNonNull(packet, "packet cannot be null");
        var index = packetIndex++;
        var rtp = packet.packet();
        if (presentation != null) {
            presentation.observe(rtp);
        }
        // An H.264 packet carries units too, with 1-byte NAL unit headers
        if (!(packet.header() instanceof NalDepacketizer.Units units) || units.headerSize() != depacketizer.headerSize()
                || !numbered(units)) {
            malformedPackets++;
            lost(index);
            return List.of();
        }
        var timestamp = rtp.timestamp();
        var state = accessUnits.get(timestamp);
        if (state == null) {
            state = new AccessUnit(timestamp, index);
            state.damaged = index <= damagedUntil;
            if (accessUnits.size() >= maxAccessUnits) {
                forgetIdle(true);
            }
            accessUnits.put(timestamp, state);
            queueIdle(state);
        }
        // Each NAL unit is copied once, out of the packet, from the bounds the parse recorded
        var payload = rtp.payload();
        var base = payload.position();
        switch (units) {
            case NalDepacketizer.Units.Whole whole -> {
                if (fragments != null) {
                    dropFragments(state);
                }
                enqueue(whole.don(), timestamp, whole.inPlace()
                        ? NalUnits.copy(payload.slice(base + whole.offset(), whole.length()))
                        : detached(whole.header(), payload.slice(base + whole.offset(), whole.length())), state);
            }
            case NalDepacketizer.Units.Aggregate aggregate -> {
                if (fragments != null) {
                    dropFragments(state);
                }
                aggregated.timestamp = timestamp;
                aggregated.state = state;
                aggregate.replay(payload, aggregated);
                aggregated.state = null;
            }
            case NalDepacketizer.Units.Fragment fragment -> addFragment(fragment,
                    payload.slice(base + fragment.offset(), fragment.length()), timestamp, state);
        }
        if (rtp.marker()) {
            if (state.markerIndex < 0 && lastLoss > state.created) {
                state.damaged = true;
            }
            state.markerIndex = index;
        }
        var out = new ArrayList<EncodedFrame>(1);
        drain(out);
        completeCurrent(out);
        return out;
    }

    /// {@return whether every NAL unit carries the decoding order number it must: a whole NAL unit and the first
    /// fragment of one; a packet parsed for a stream without decoding order numbers carries none}
    private static boolean numbered(NalDepacketizer.Units units) {
        return switch (units) {
            case NalDepacketizer.Units.Whole whole -> whole.don() != NalDepacketizer.NO_DON;
            case NalDepacketizer.Units.Fragment fragment -> !fragment.start()
                    || fragment.don() != NalDepacketizer.NO_DON;
            case NalDepacketizer.Units.Aggregate aggregate -> aggregate.numbered();
        };
    }

    /// {@return a copy of a NAL unit whose header is apart from the rest in the payload: `header`, then `rest`}
    private static ByteBuffer detached(int header, ByteBuffer rest) {
        return ByteBuffer.allocate(2 + rest.remaining()).putShort((short) header).put(rest).flip()
                .asReadOnlyBuffer();
    }

    /// Forgets the access units with no unit buffered and none being reassembled, and, when `keepCurrent` is set,
    /// the one being built.
    ///
    /// Such an entry only remembers a marker or a loss for units that may never come; a peer sending fragments whose
    /// start never arrives, each at a new timestamp, would otherwise add one per packet. Only the queued entries are
    /// visited, and every one but the two kept leaves the queue, so the cost is amortised over the entries queued.
    private void forgetIdle(boolean keepCurrent) {
        for (var remaining = idle.size(); remaining > 0; remaining--) {
            var state = idle.poll();
            if (state.buffered > 0 || accessUnits.get(state.timestamp) != state) {
                state.queued = false;
            } else if ((fragments != null && fragments.timestamp == state.timestamp)
                    || (keepCurrent && current != null && current.state == state)) {
                idle.add(state);
            } else {
                accessUnits.remove(state.timestamp);
                state.queued = false;
            }
        }
    }

    /// Queues a tracked access unit that has no unit buffered, unless it is queued already.
    private void queueIdle(AccessUnit state) {
        if (!state.queued) {
            state.queued = true;
            idle.add(state);
        }
    }

    /// {@return whether an access unit is incomplete: marked so, or a packet was lost after it was first tracked and
    /// before its marker packet arrived}
    private boolean isDamaged(AccessUnit state) {
        return state.damaged || (state.markerIndex < 0 && lastLoss > state.created);
    }

    /// Adds one fragment of a fragmented NAL unit, enqueuing the unit at its last fragment.
    ///
    /// @param data the fragment's data, a view of the packet
    private void addFragment(NalDepacketizer.Units.Fragment fragment, ByteBuffer data, long timestamp,
                             AccessUnit state) {
        if (fragment.start()) {
            if (fragments != null) {
                dropFragments(state);
            }
            fragments = new Fragments(fragment.header(), fragment.don(), timestamp);
        } else if (fragments == null || fragments.timestamp != timestamp) {
            // The start was lost, which the loss already accounts for, or the fragments mix access units
            if (fragments != null) {
                dropFragments(state);
            }
            state.damaged = true;
            return;
        }
        if (!fragments.append(data)) {
            dropFragments(state);
            return;
        }
        if (fragment.end()) {
            var done = fragments;
            fragments = null;
            enqueue(done.don, done.timestamp, done.nal(), state);
        }
    }

    /// Drops the fragmented NAL unit being reassembled, which never ended, and marks its access unit incomplete.
    private void dropFragments(AccessUnit state) {
        var owner = accessUnits.get(fragments.timestamp);
        (owner == null ? state : owner).damaged = true;
        fragments = null;
        malformedPackets++;
    }

    /// The visitor that buffers each NAL unit of an aggregation packet, all whole and in place, for the access unit and
    /// timestamp [#add(ParsedPacket)] sets before each replay.
    private final class AggregateEnqueuer implements NalDepacketizer.UnitVisitor {
        /// The timestamp of the packet replayed.
        private long timestamp;

        /// The access unit of the packet replayed, `null` between replays.
        private AccessUnit state;

        @Override
        public void whole(ByteBuffer payload, int offset, int length, int don) {
            enqueue(don, timestamp, NalUnits.copy(payload.slice(offset, length)), state);
        }

        @Override
        public void detached(int header, ByteBuffer payload, int offset, int length, int don) {
            throw new IllegalStateException("detached NAL unit in an aggregation packet");
        }

        @Override
        public void fragment(int header, boolean start, boolean end, ByteBuffer payload, int offset, int length,
                             int don) {
            throw new IllegalStateException("fragment in an aggregation packet");
        }
    }

    /// Buffers one NAL unit.
    private void enqueue(int don, long timestamp, ByteBuffer nal, AccessUnit state) {
        var absDon = absDon(don);
        if (lastOutput != Long.MIN_VALUE && absDon < lastOutput) {
            lateUnits++;
            state.damaged = true;
            if (current != null && current.timestamp == timestamp) {
                current.state.damaged = true;
            }
            return;
        }
        var reference = buffer.isEmpty() ? lastOutput : buffer.peek().absDon();
        if (reference != Long.MIN_VALUE && Math.abs(absDon - reference) > maxDonDiff) {
            donViolations++;
        }
        largestBuffered = buffer.isEmpty() ? absDon : Math.max(largestBuffered, absDon);
        buffer.add(new Buffered(absDon, unitOrder++, timestamp, nal));
        bytes += nal.remaining();
        state.buffered++;
    }

    /// {@return the `AbsDon` of the next unit in transmission order, as RFC 7798 section 4.6 derives it}
    private long absDon(int don) {
        long absDon;
        if (!hasPrevious) {
            absDon = don;
        } else {
            var difference = (don - previousDon) & 0xFFFF;
            absDon = difference < 32768 ? previousAbsDon + difference : previousAbsDon - (65536 - difference);
        }
        hasPrevious = true;
        previousDon = don;
        previousAbsDon = absDon;
        return absDon;
    }

    /// Passes on units while the buffer holds more than its bounds allow.
    private void drain(List<EncodedFrame> out) {
        while (!buffer.isEmpty() && (largestBuffered - buffer.peek().absDon() >= maxDonDiff
                || buffer.size() > bufferUnits || bytes > bufferBytes)) {
            output(buffer.poll(), out);
        }
    }

    /// Passes one unit on to the access unit being built.
    private void output(Buffered unit, List<EncodedFrame> out) {
        lastOutput = unit.absDon();
        bytes -= unit.nal().remaining();
        var state = accessUnits.get(unit.timestamp());
        if (state == null) {
            state = new AccessUnit(unit.timestamp(), packetIndex - 1);
        } else if (--state.buffered == 0) {
            queueIdle(state);
        }
        if (current != null && current.timestamp != unit.timestamp()) {
            finish(out);
        }
        if (current == null) {
            current = new Building(unit.timestamp(), state);
        }
        current.size += unit.nal().remaining() + UNIT_OVERHEAD;
        if (current.size > MAX_ACCESS_UNIT_BYTES) {
            current.state.damaged = true;
            current.nals.clear();
        } else {
            current.nals.add(unit.nal());
        }
        completeCurrent(out);
    }

    /// Finishes the access unit being built when its marker packet arrived and none of its units is buffered.
    private void completeCurrent(List<EncodedFrame> out) {
        if (current != null && current.state.markerIndex >= 0 && current.state.buffered == 0) {
            finish(out);
        }
    }

    /// Finishes the access unit being built: its frame is returned when complete, else dropped; its frame id is
    /// used either way.
    private void finish(List<EncodedFrame> out) {
        var building = current;
        current = null;
        var state = building.state;
        if (state.buffered == 0) {
            accessUnits.remove(building.timestamp, state);
        }
        // An access unit with nothing buffered and no fragment pending has nothing more to pass on
        forgetIdle(false);
        var id = nextFrameId++;
        if (isDamaged(state)) {
            framesDropped++;
            return;
        }
        try {
            var frame = depacketizer.frame(building.nals, building.timestamp);
            if (presentation != null) {
                frame = presentation.apply(frame);
            }
            out.add(frame.withMetadata(frame.metadata().withDependencies(id,
                    frame.keyFrame() ? List.of() : List.of(id - 1))));
            framesOutput++;
        } catch (PayloadFormatException | IllegalArgumentException exception) {
            framesDropped++;
        }
    }

    @Override
    public void skip() {
        lost(packetIndex++);
    }

    /// Records the loss of the packet at a transmission index.
    private void lost(long index) {
        if (fragments != null) {
            var owner = accessUnits.get(fragments.timestamp);
            if (owner != null) {
                owner.damaged = true;
            }
            fragments = null;
        }
        // Every tracked access unit whose marker packet is outstanding is now incomplete, which isDamaged derives from
        // the index instead of visiting each one
        lastLoss = index;
        damagedUntil = Math.max(damagedUntil, index + bufferUnits + maxDonDiff);
    }

    @Override
    public List<EncodedFrame> flush() {
        var out = new ArrayList<EncodedFrame>();
        while (!buffer.isEmpty()) {
            output(buffer.poll(), out);
        }
        if (current != null) {
            finish(out);
        }
        return out;
    }

    @Override
    public boolean isEmpty() {
        return buffer.isEmpty() && current == null;
    }

    @Override
    public void reset() {
        buffer.clear();
        accessUnits.clear();
        idle.clear();
        current = null;
        fragments = null;
        hasPrevious = false;
        lastOutput = Long.MIN_VALUE;
        damagedUntil = -1;
        lastLoss = -1;
        bytes = 0;
        // Skips an id, so the first frame after the reset decodes only if it is a key frame
        nextFrameId++;
    }

    @Override
    public Statistics statistics() {
        return new Statistics(malformedPackets, lateUnits, donViolations, framesDropped, framesOutput, buffer.size(),
                bytes);
    }
}
