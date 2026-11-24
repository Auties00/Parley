package com.github.auties00.parley.rtp.session;

import java.util.Arrays;

/// Tracks the missing packets of one incoming stream and decides when to NACK them again.
///
/// A gap is NACKed as soon as it is seen, including one below the lowest packet received so far when an earlier
/// packet arrives late, at most [#MAX_MISORDER] behind the newest one. A packet still missing is NACKed again once a
/// retransmission had a round trip to arrive, up to the retry limit; a packet that runs out of retries is given up
/// without asking for a key frame, as libwebrtc's NACK module does, since the number may never have carried media (a
/// lost ULPFEC packet, which no sender keeps for retransmission) and a missing media packet is the frame assembler's
/// to escalate. A gap too large to track asks the stream for a key frame instead. A packet more than
/// [#MAX_PACKET_AGE] sequence numbers behind the newest one, or sent before a key frame the receiver already has
/// ([#clearUpTo(long)]), is no longer asked for. Sequence numbers are unwrapped. Not thread-safe: the owning stream
/// serializes access.
///
/// [#due(long, long)] writes the numbers due into an `int` array the tracker owns and reuses ([#dueSequences()]),
/// so a NACK round boxes nothing either.
///
/// The tracker keeps the earliest time any missing packet was last NACKed (never, for a new gap), a bound that may
/// be early but is never late, so [#due(long, long)] and [#nextDeadline(long)] answer without walking the missing
/// packets until a retry may actually be due.
///
/// A packet recovered ahead of the newest one the media stream delivered, such as the redundant block of a RED
/// packet that overtook the original, is remembered until the media stream passes it, so the gap that stream then
/// shows does not ask again for a packet already here.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
final class NackTracker {
    /// The most missing packets tracked; a larger gap clears the list and asks for a key frame.
    static final int MAX_MISSING = 1000;
    /// How far behind the newest sequence number a missing packet is still asked for, as libwebrtc's NACK module
    /// does: a packet that old is past any jitter buffer.
    static final long MAX_PACKET_AGE = 10_000;
    /// How far behind the newest sequence number a packet below every one received so far still opens a gap below
    /// them, RFC 3550 appendix A.1's `MAX_MISORDER`: such a packet is the reordered start of the stream, and the
    /// numbers between it and the lowest one received are missing.
    static final int MAX_MISORDER = 100;
    /// The retry interval while no round-trip time is known.
    static final long DEFAULT_RTT_NANOS = 100_000_000L;
    /// The shortest retry interval, however short the round trip.
    static final long MIN_RETRY_NANOS = 10_000_000L;
    /// The slots the missing list starts with; it doubles up to [#MAX_MISSING] while more are missing.
    private static final int INITIAL_SLOTS = 16;
    /// The retry count of a slot whose packet arrived or was given up: a hole that keeps the slots sorted until the
    /// list is compacted.
    private static final int GONE = -1;
    /// The sequence numbers above [#highest] the bitmap of packets recovered ahead covers, a power of two above
    /// [#MAX_MISSING], the furthest ahead one is recorded.
    private static final int AHEAD_WINDOW = 1024;

    private final int maxRetries;
    /*
     * The missing packets are kept in ascending order in three parallel rings, so recording a packet looks it up by
     * binary search and boxes nothing. A gap above the newest packet appends sequence numbers above every one kept,
     * and a gap below the lowest packet received prepends numbers below every one kept; a packet that arrives or is
     * given up leaves a hole (retries GONE) that the ends trim at once and a compaction removes when the ring needs
     * room.
     */
    private long[] sequences = new long[INITIAL_SLOTS];
    private long[] lastSent = new long[INITIAL_SLOTS];
    private int[] retries = new int[INITIAL_SLOTS];
    /// The 16-bit sequence numbers the last [#due(long, long)] found, in its first entries; as long as the rings,
    /// since no more packets than they hold can be due.
    private int[] due = new int[INITIAL_SLOTS];
    /// The ring index of the oldest slot.
    private int head;
    /// The slots in use, holes included.
    private int slots;
    /// The missing packets: the slots in use that are not holes.
    private int live;
    /// The packets recovered above [#highest], at most [#MAX_MISSING] ahead of it, one bit per sequence number
    /// indexed by its low bits: the gap the next media packet opens leaves them out. Empty unless redundancy
    /// overtakes the media stream.
    private final long[] recoveredAhead = new long[AHEAD_WINDOW / Long.SIZE];
    /// The bits set in [#recoveredAhead].
    private int recoveredAheadCount;
    /// The earliest last-sent time of the missing packets, or earlier: [Long#MIN_VALUE] while a gap has not been
    /// NACKed yet, [Long#MAX_VALUE] when nothing is missing.
    private long earliestSentNanos = Long.MAX_VALUE;
    private long highest = Long.MIN_VALUE;
    /// The lowest media sequence number received since the tracker started, below which a late packet opens a gap;
    /// every missing packet kept is above it. [Long#MIN_VALUE] once the tracker forgot missing packets above it
    /// ([#clear()], [#clearUpTo(long)]), since the numbers it then no longer tracks were not all received.
    private long lowest = Long.MIN_VALUE;
    private boolean keyFrameNeeded;

    NackTracker(int maxRetries) {
        this.maxRetries = maxRetries;
    }

    /// Records a packet.
    ///
    /// @param sequence  the unwrapped sequence number
    /// @param recovered whether the packet came from RTX, FEC or RED rather than the media stream itself, which says
    ///                  nothing about later packets
    /// @return whether the packet had been NACKed, so it is most likely a retransmission
    boolean onPacket(long sequence, boolean recovered) {
        var nacked = live != 0 && remove(sequence);
        if (recovered) {
            if (highest != Long.MIN_VALUE && sequence > highest && sequence - highest <= MAX_MISSING) {
                markRecoveredAhead(sequence);
            }
            return nacked;
        }
        if (highest == Long.MIN_VALUE) {
            highest = sequence;
            lowest = sequence;
            return nacked;
        }
        if (sequence <= highest) {
            if (sequence < lowest && highest - sequence <= MAX_MISORDER) {
                addBelowLowest(sequence);
            }
            return nacked;
        }
        var gap = sequence - highest - 1;
        if (gap > 0) {
            if (live + gap > MAX_MISSING) {
                clear();
                keyFrameNeeded = true;
            } else {
                var added = false;
                for (var s = highest + 1; s < sequence; s++) {
                    if (recoveredAheadCount == 0 || !isRecoveredAhead(s)) {
                        append(s);
                        added = true;
                    }
                }
                if (added) {
                    earliestSentNanos = Long.MIN_VALUE;
                }
            }
        }
        if (recoveredAheadCount != 0) {
            forgetRecoveredAhead(highest, sequence);
        }
        highest = sequence;
        if (live != 0) {
            clearUpTo(sequence - MAX_PACKET_AGE);
        }
        return nacked;
    }

    /// Records the numbers between `sequence`, a media packet below every one received, and the lowest one received
    /// as missing, unless that many would pass [#MAX_MISSING].
    private void addBelowLowest(long sequence) {
        var gap = lowest - sequence - 1;
        if (gap > 0) {
            if (live + gap > MAX_MISSING) {
                clear();
                keyFrameNeeded = true;
                return;
            }
            for (var s = lowest - 1; s > sequence; s--) {
                prepend(s);
            }
            earliestSentNanos = Long.MIN_VALUE;
        }
        lowest = sequence;
    }

    /// Finds the missing sequence numbers due for a NACK now and marks them sent.
    ///
    /// The numbers, cut to their 16 wire bits, are the first entries of [#dueSequences()], oldest first; they stay
    /// there until the next call.
    ///
    /// @param rttNanos the current round-trip time, or a negative value when unknown
    /// @return how many numbers are due
    int due(long nowNanos, long rttNanos) {
        var interval = interval(rttNanos);
        if (live == 0 || earliestSentNanos != Long.MIN_VALUE && nowNanos - earliestSentNanos < interval) {
            return 0;
        }
        var out = 0;
        var earliest = Long.MAX_VALUE;
        var mask = sequences.length - 1;
        for (var offset = 0; offset < slots; offset++) {
            var slot = (head + offset) & mask;
            var count = retries[slot];
            if (count == GONE) {
                continue;
            }
            var sent = lastSent[slot];
            if (sent != Long.MIN_VALUE && nowNanos - sent < interval) {
                earliest = Math.min(earliest, sent);
                continue;
            }
            if (count >= maxRetries) {
                retries[slot] = GONE;
                live--;
                continue;
            }
            retries[slot] = count + 1;
            lastSent[slot] = nowNanos;
            earliest = Math.min(earliest, nowNanos);
            due[out++] = (int) (sequences[slot] & 0xFFFF);
        }
        trim();
        earliestSentNanos = live == 0 ? Long.MAX_VALUE : earliest;
        return out;
    }

    /// {@return whether `sequence` is missing and was handed out by [#due(long, long)], so [#requeue(int)] can take
    /// it back}
    ///
    /// @param sequence the 16-bit sequence number
    boolean isNacked(int sequence) {
        return nackedSlot(sequence) >= 0;
    }

    /// Takes back a NACK [#due(long, long)] handed out that never left: the retry it counted is returned and the
    /// packet is due again at once, so a retry is spent only on a NACK that reaches the wire. Does nothing unless
    /// [#isNacked(int)].
    ///
    /// @param sequence the 16-bit sequence number
    void requeue(int sequence) {
        var slot = nackedSlot(sequence);
        if (slot < 0) {
            return;
        }
        retries[slot]--;
        lastSent[slot] = Long.MIN_VALUE;
        earliestSentNanos = Long.MIN_VALUE;
    }

    /// {@return the slot of a missing packet that was NACKed, by its 16 wire bits, or `-1`}
    ///
    /// The missing packets span fewer than 65536 sequence numbers ([#MAX_PACKET_AGE]), so the wire bits name at
    /// most one of them.
    private int nackedSlot(int sequence) {
        var mask = sequences.length - 1;
        for (var offset = 0; offset < slots; offset++) {
            var slot = (head + offset) & mask;
            if (retries[slot] != GONE && lastSent[slot] != Long.MIN_VALUE
                    && (int) (sequences[slot] & 0xFFFF) == sequence) {
                return slot;
            }
        }
        return -1;
    }

    /// {@return the array the last [#due(long, long)] wrote its numbers into, which the next call overwrites}
    int[] dueSequences() {
        return due;
    }

    private static long interval(long rttNanos) {
        return Math.max(MIN_RETRY_NANOS, rttNanos < 0 ? DEFAULT_RTT_NANOS : rttNanos);
    }

    /// {@return the earliest time a retry or give-up is due, or [Long#MAX_VALUE] when nothing is missing}
    long nextDeadline(long rttNanos) {
        if (live == 0) {
            return Long.MAX_VALUE;
        }
        return earliestSentNanos == Long.MIN_VALUE ? Long.MIN_VALUE : earliestSentNanos + interval(rttNanos);
    }

    /// {@return whether a gap too large to track was cleared since the last call, and clears the flag}
    boolean takeKeyFrameNeeded() {
        var needed = keyFrameNeeded;
        keyFrameNeeded = false;
        return needed;
    }

    /// Forgets every missing packet, after a key frame made them useless.
    void clear() {
        head = 0;
        slots = 0;
        live = 0;
        Arrays.fill(recoveredAhead, 0);
        recoveredAheadCount = 0;
        earliestSentNanos = Long.MAX_VALUE;
        lowest = Long.MIN_VALUE;
    }

    /// Forgets everything about the current source, its newest sequence number included, for a new media SSRC
    /// whose sequence numbers start afresh.
    void reset() {
        clear();
        highest = Long.MIN_VALUE;
        lowest = Long.MIN_VALUE;
        keyFrameNeeded = false;
    }

    /// Records a packet recovered at most [#MAX_MISSING] above [#highest].
    private void markRecoveredAhead(long sequence) {
        var slot = (int) (sequence & (AHEAD_WINDOW - 1));
        var bit = 1L << slot;
        if ((recoveredAhead[slot >>> 6] & bit) == 0) {
            recoveredAhead[slot >>> 6] |= bit;
            recoveredAheadCount++;
        }
    }

    /// {@return whether a packet above [#highest] was recovered ahead}
    private boolean isRecoveredAhead(long sequence) {
        var slot = (int) (sequence & (AHEAD_WINDOW - 1));
        return (recoveredAhead[slot >>> 6] & (1L << slot)) != 0;
    }

    /// Forgets the packets recovered ahead in `(from, to]`, which the media stream passed.
    private void forgetRecoveredAhead(long from, long to) {
        if (to - from >= AHEAD_WINDOW) {
            Arrays.fill(recoveredAhead, 0);
            recoveredAheadCount = 0;
            return;
        }
        for (var sequence = from + 1; sequence <= to && recoveredAheadCount != 0; sequence++) {
            var slot = (int) (sequence & (AHEAD_WINDOW - 1));
            var bit = 1L << slot;
            if ((recoveredAhead[slot >>> 6] & bit) != 0) {
                recoveredAhead[slot >>> 6] &= ~bit;
                recoveredAheadCount--;
            }
        }
    }

    /// Forgets the missing packets below `sequence`, such as those sent before a key frame the receiver already
    /// has, which a decoder no longer needs.
    ///
    /// @param sequence the unwrapped sequence number of the oldest packet still worth asking for
    void clearUpTo(long sequence) {
        if (lowest < sequence) {
            lowest = Long.MIN_VALUE;
        }
        var mask = sequences.length - 1;
        while (slots != 0 && sequences[head] < sequence) {
            if (retries[head] != GONE) {
                live--;
            }
            head = (head + 1) & mask;
            slots--;
        }
        trim();
    }

    /// {@return the newest unwrapped sequence number received on the media stream, or [Long#MIN_VALUE] before the
    /// first}
    long highest() {
        return highest;
    }

    int missingCount() {
        return live;
    }

    /// Empties the ring without forgetting the packets recovered ahead.
    private void clear0() {
        head = 0;
        slots = 0;
        earliestSentNanos = Long.MAX_VALUE;
    }

    /// Removes `sequence` from the missing packets; returns whether it was missing and had been NACKed.
    private boolean remove(long sequence) {
        var mask = sequences.length - 1;
        var low = 0;
        var high = slots - 1;
        while (low <= high) {
            var middle = (low + high) >>> 1;
            var slot = (head + middle) & mask;
            var value = sequences[slot];
            if (value < sequence) {
                low = middle + 1;
            } else if (value > sequence) {
                high = middle - 1;
            } else {
                if (retries[slot] == GONE) {
                    return false;
                }
                retries[slot] = GONE;
                live--;
                var nacked = lastSent[slot] != Long.MIN_VALUE;
                trim();
                return nacked;
            }
        }
        return false;
    }

    /// Drops the holes at both ends of the ring.
    private void trim() {
        if (live == 0) {
            clear0();
            return;
        }
        var mask = sequences.length - 1;
        while (retries[head] == GONE) {
            head = (head + 1) & mask;
            slots--;
        }
        while (retries[(head + slots - 1) & mask] == GONE) {
            slots--;
        }
    }

    /// Appends a missing sequence number above every one kept, making room first.
    private void append(long sequence) {
        makeRoom();
        var slot = (head + slots) & (sequences.length - 1);
        sequences[slot] = sequence;
        lastSent[slot] = Long.MIN_VALUE;
        retries[slot] = 0;
        slots++;
        live++;
    }

    /// Prepends a missing sequence number below every one kept, making room first.
    private void prepend(long sequence) {
        makeRoom();
        head = (head - 1) & (sequences.length - 1);
        sequences[head] = sequence;
        lastSent[head] = Long.MIN_VALUE;
        retries[head] = 0;
        slots++;
        live++;
    }

    /// Frees a slot when the ring is full, by compacting its holes or growing it.
    private void makeRoom() {
        if (slots == sequences.length) {
            if (live < slots) {
                compact();
            } else {
                grow();
            }
        }
    }

    /// Drops the holes in place, moving each missing packet back to the slot after the previous one kept: the slot
    /// written never runs ahead of the slot read, so nothing is overwritten before it is read.
    private void compact() {
        var mask = sequences.length - 1;
        var kept = 0;
        for (var offset = 0; offset < slots; offset++) {
            var slot = (head + offset) & mask;
            if (retries[slot] != GONE) {
                if (kept != offset) {
                    var target = (head + kept) & mask;
                    sequences[target] = sequences[slot];
                    lastSent[target] = lastSent[slot];
                    retries[target] = retries[slot];
                }
                kept++;
            }
        }
        slots = kept;
    }

    /// Doubles the ring, which is full of missing packets.
    private void grow() {
        var mask = sequences.length - 1;
        var capacity = sequences.length * 2;
        var newSequences = new long[capacity];
        var newLastSent = new long[capacity];
        var newRetries = new int[capacity];
        for (var offset = 0; offset < slots; offset++) {
            var slot = (head + offset) & mask;
            newSequences[offset] = sequences[slot];
            newLastSent[offset] = lastSent[slot];
            newRetries[offset] = retries[slot];
        }
        Arrays.fill(newRetries, slots, capacity, GONE);
        sequences = newSequences;
        lastSent = newLastSent;
        retries = newRetries;
        due = new int[capacity];
        head = 0;
    }
}
