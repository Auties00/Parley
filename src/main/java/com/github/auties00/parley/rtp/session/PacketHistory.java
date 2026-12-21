package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;

import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.Optional;

/// The packets a send stream sent recently, kept so NACKs can be served, by sequence number.
///
/// Entries leave when older than the history length, stretched to [#ROUND_TRIPS_KEPT] round trips of the path
/// when that is longer, or when more than the configured bound (at most [#MAX_PACKETS]) are kept. Not thread-safe:
/// the owning stream serializes access.
///
/// @spec https://www.rfc-editor.org/rfc/rfc4588.html RFC 4588: RTP Retransmission Payload Format
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
final class PacketHistory {
    /// The most packets kept, whatever their age: 2^15, half the sequence space, so a number is never ambiguous.
    static final int MAX_PACKETS = 1 << 15;

    /// The slots the ring starts with; it doubles, up to [#MAX_PACKETS], while the kept packets span more numbers.
    static final int INITIAL_SLOTS = 256;

    /// The round trips a packet stays kept for when they last longer than the configured length: a NACK reaches the
    /// sender about one round trip plus the receiver's wait after the packet left, and a lost retransmission is
    /// NACKed again a round trip later.
    static final int ROUND_TRIPS_KEPT = 3;

    /// The longest the round trip stretches the history to, so a round trip measured from a corrupt report does not
    /// keep packets, and the retransmission budget's window, for hours.
    static final long MAX_ROUND_TRIP_AGE_NANOS = 60_000_000_000L;

    /// The configured history length; changed by [#setMaxAge(long)].
    private long maxAgeNanos;
    /// How long the round trip last stretched the history to, or `0` before a round trip was measured.
    private long roundTripAgeNanos;
    /// The most packets kept, at most [#MAX_PACKETS]; changed by [#setMaxPackets(int)].
    private int maxPackets;
    /// How long packets are kept: [#maxAgeNanos], or [#ROUND_TRIPS_KEPT] round trips when longer.
    private long ageNanos;
    /// The kept packets by `sequence & (slots.length - 1)`; an empty slot is `null`.
    private Entry[] slots = new Entry[INITIAL_SLOTS];
    /// Every stored entry in storage order, evicted ones included until they reach the head.
    private final ArrayDeque<Entry> order = new ArrayDeque<>();
    /// The entries kept, evicted ones excluded.
    private int live;

    /// One stored packet: the array the writer wrote it into, parsed only when it is resent, since most packets
    /// never are.
    static final class Entry {
        private final byte[] array;
        private final int offset;
        final int length;
        final int sequence;
        final long storedNanos;
        final OutgoingPacketScheduler.Priority priority;
        long lastResentNanos = Long.MIN_VALUE;
        int resends;
        /// Whether the entry left the ring before reaching the head of the storage order.
        boolean evicted;
        /// The view of the packet once [#packet()] parsed it, or `null`.
        private RtpPacket parsed;

        Entry(byte[] array, int offset, int length, long storedNanos, OutgoingPacketScheduler.Priority priority) {
            this.array = array;
            this.offset = offset;
            this.length = length;
            this.sequence = (array[offset + 2] & 0xFF) << 8 | array[offset + 3] & 0xFF;
            this.storedNanos = storedNanos;
            this.priority = priority;
        }

        /// {@return a view of the packet, parsed on the first call with the [ExtensionLayout#RFC8285] framing}
        ///
        /// @throws IllegalStateException if the stored bytes are not an RTP packet, which the writer never produces
        RtpPacket packet() {
            return packet(ExtensionLayout.RFC8285);
        }

        /// {@return a view of the packet, parsed on the first call with `layout`, the framing the stream wrote it
        /// with, so its header extension elements are indexed}
        ///
        /// @throws IllegalStateException if the stored bytes are not an RTP packet, which the writer never produces
        RtpPacket packet(ExtensionLayout layout) {
            var view = parsed;
            if (view == null) {
                try {
                    view = RtpPacket.parse(ByteBuffer.wrap(array, offset, length), layout);
                } catch (RtpFormatException exception) {
                    throw new IllegalStateException("the writer produced an unparsable packet", exception);
                }
                parsed = view;
            }
            return view;
        }

        /// {@return whether [#packet()] parsed the packet, for tests}
        boolean isParsed() {
            return parsed != null;
        }
    }

    PacketHistory(long maxAgeNanos) {
        this(maxAgeNanos, MAX_PACKETS);
    }

    /// Creates a history keeping packets for `maxAgeNanos`, at most `maxPackets` of them.
    ///
    /// @param maxPackets the most packets kept, `1..`[#MAX_PACKETS]
    PacketHistory(long maxAgeNanos, int maxPackets) {
        this.maxAgeNanos = maxAgeNanos;
        this.ageNanos = maxAgeNanos;
        this.maxPackets = maxPackets;
    }

    /// Keeps packets for the longer of the configured length and [#ROUND_TRIPS_KEPT] times a round trip the stream's
    /// session measured, at most [#MAX_ROUND_TRIP_AGE_NANOS]; a negative round trip, none measured, changes nothing.
    ///
    /// @return how long packets are kept from now on, in nanoseconds
    long followRoundTrip(long rttNanos) {
        if (rttNanos >= 0) {
            roundTripAgeNanos = Math.min(rttNanos, MAX_ROUND_TRIP_AGE_NANOS / ROUND_TRIPS_KEPT) * ROUND_TRIPS_KEPT;
            ageNanos = Math.max(maxAgeNanos, roundTripAgeNanos);
        }
        return ageNanos;
    }

    /// Changes the configured history length; the round trip still stretches it, and packets older than the new
    /// length leave at the next store.
    ///
    /// @param newMaxAgeNanos the history length, positive
    /// @return how long packets are kept from now on, in nanoseconds
    long setMaxAge(long newMaxAgeNanos) {
        maxAgeNanos = newMaxAgeNanos;
        ageNanos = Math.max(maxAgeNanos, roundTripAgeNanos);
        return ageNanos;
    }

    /// Changes the most packets kept, dropping the oldest ones at once while more are kept.
    ///
    /// @param newMaxPackets the most packets kept, `1..`[#MAX_PACKETS]
    void setMaxPackets(int newMaxPackets) {
        maxPackets = newMaxPackets;
        while (live > maxPackets) {
            dropOldest();
        }
    }

    /// {@return how long packets are kept, in nanoseconds: the configured length, or the round trip's stretch of it}
    long ageNanos() {
        return ageNanos;
    }

    /// Stores a packet the writer produced, between the position and the limit of a heap buffer whose content is
    /// never changed again but by the send-time stamps of its first sending, replacing a packet stored under the same
    /// sequence number. The history keeps the array, not a copy.
    void store(ByteBuffer packet, long nowNanos, OutgoingPacketScheduler.Priority priority) {
        prune(nowNanos);
        insert(new Entry(packet.array(), packet.arrayOffset() + packet.position(), packet.remaining(), nowNanos,
                priority));
    }

    /// Takes over the packets another history keeps, oldest first, with their send and resend times, as a stream
    /// that replaces another of the same source does; they leave this history by its own length, stretched to the
    /// round trip `previous` followed. `previous` is no longer used afterwards.
    void takeOver(PacketHistory previous) {
        if (previous.ageNanos > previous.maxAgeNanos) {
            roundTripAgeNanos = previous.roundTripAgeNanos;
            ageNanos = Math.max(maxAgeNanos, previous.ageNanos);
        }
        for (var entry : previous.order) {
            if (!entry.evicted) {
                insert(entry);
            }
        }
    }

    /// Keeps an entry, replacing a packet stored under the same sequence number.
    private void insert(Entry entry) {
        var sequence = entry.sequence;
        var occupant = slots[sequence & (slots.length - 1)];
        if (occupant != null && occupant.sequence != sequence) {
            grow(sequence);
            occupant = slots[sequence & (slots.length - 1)];
        }
        if (occupant != null) {
            // The same number again, or one 2^15 numbers away once the ring is full: the older packet is ambiguous
            evict(occupant);
        }
        slots[sequence & (slots.length - 1)] = entry;
        order.addLast(entry);
        live++;
        while (live > maxPackets) {
            dropOldest();
        }
    }

    /// {@return the packet stored under a sequence number, if still kept}
    Optional<Entry> find(int sequence, long nowNanos) {
        prune(nowNanos);
        var entry = slots[sequence & 0xFFFF & (slots.length - 1)];
        return entry != null && entry.sequence == (sequence & 0xFFFF) ? Optional.of(entry) : Optional.empty();
    }

    /// Fills an array with the most recently stored packets, newest first, as many as it holds, so the padding the
    /// pacer asks for every few milliseconds builds no list.
    ///
    /// @return the entries written from index `0`
    int newest(Entry[] into) {
        var count = 0;
        var iterator = order.descendingIterator();
        while (count < into.length && iterator.hasNext()) {
            var entry = iterator.next();
            if (!entry.evicted) {
                into[count++] = entry;
            }
        }
        return count;
    }

    /// Forgets every packet, as after an SSRC change.
    void clear() {
        slots = new Entry[INITIAL_SLOTS];
        order.clear();
        live = 0;
    }

    /// {@return the packets kept}
    int size() {
        return live;
    }

    /// Doubles the ring until `sequence` no longer shares a slot with another kept packet, or the ring holds
    /// [#MAX_PACKETS] slots.
    private void grow(int sequence) {
        while (slots.length < MAX_PACKETS) {
            var occupant = slots[sequence & (slots.length - 1)];
            if (occupant == null || occupant.sequence == sequence) {
                return;
            }
            var bigger = new Entry[slots.length * 2];
            for (var entry : slots) {
                if (entry != null) {
                    bigger[entry.sequence & (bigger.length - 1)] = entry;
                }
            }
            slots = bigger;
        }
    }

    private void evict(Entry entry) {
        entry.evicted = true;
        slots[entry.sequence & (slots.length - 1)] = null;
        live--;
    }

    private void dropOldest() {
        var entry = order.removeFirst();
        if (!entry.evicted) {
            evict(entry);
        }
    }

    private void prune(long nowNanos) {
        while (!order.isEmpty()
                && (order.peekFirst().evicted || nowNanos - order.peekFirst().storedNanos > ageNanos)) {
            dropOldest();
        }
    }
}
