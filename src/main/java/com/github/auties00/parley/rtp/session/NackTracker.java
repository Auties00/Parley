package com.github.auties00.parley.rtp.session;

import java.util.Arrays;

/// Tracks the missing packets of one incoming stream and decides when to NACK them again.
///
/// The [NackPolicy] sets the numbers. A gap is NACKed once its reorder tolerance passed (at once by default),
/// including one below the lowest packet received so far when an earlier packet arrives late, at most
/// [#MAX_MISORDER] behind the newest one. A packet still missing is NACKed again once a retransmission had the
/// policy's multiple of a round trip to arrive, up to the retry limit; a packet that runs out of retries is given up
/// and reported ([#takeGivenUp()]), and the stream's [KeyFrameEscalationPolicy] decides whether that asks for a key
/// frame. A gap too large to track clears the list and reports it ([#takeKeyFrameNeeded()]). A packet more than
/// [#MAX_PACKET_AGE] sequence numbers behind the newest one, or sent before a key frame the receiver already has
/// ([#clearUpTo(long)]), is no longer asked for. Sequence numbers are unwrapped. Not thread-safe: the owning stream
/// serializes access.
///
/// [#due(long, long)] writes the numbers due into an `int` array the tracker owns and reuses ([#dueSequences()]),
/// so a NACK round boxes nothing either.
///
/// The tracker keeps the earliest time any missing packet was last NACKed (never, for a new gap), and the earliest
/// time a gap still within its reorder tolerance comes due, bounds that may be early but are never late, so
/// [#due(long, long)] and [#nextDeadline(long)] answer without walking the missing packets until a retry may actually
/// be due.
///
/// A packet recovered ahead of the newest one the media stream delivered, such as the redundant block of a RED
/// packet that overtook the original, is remembered until the media stream passes it, so the gap that stream then
/// shows does not ask again for a packet already here.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
/// @spec https://www.rfc-editor.org/rfc/rfc4585.html RFC 4585: Extended RTP Profile for Real-time Transport Control Protocol (RTCP)-Based Feedback (RTP/AVPF)
final class NackTracker {
    /// The most missing packets the default policy tracks; a larger gap clears the list.
    static final int MAX_MISSING = NackPolicy.DEFAULT_MAX_LIST_SIZE;
    /// How far behind the newest sequence number a missing packet is still asked for, as libwebrtc's NACK module
    /// does: a packet that old is past any jitter buffer.
    static final long MAX_PACKET_AGE = 10_000;
    /// How far behind the newest sequence number a packet below every one received so far still opens a gap below
    /// them, RFC 3550 appendix A.1's `MAX_MISORDER`: such a packet is the reordered start of the stream, and the
    /// numbers between it and the lowest one received are missing.
    static final int MAX_MISORDER = 100;
    /// The round-trip time the retry interval is a multiple of while none is known.
    static final long DEFAULT_RTT_NANOS = 100_000_000L;
    /// The shortest retry interval, however short the round trip.
    static final long MIN_RETRY_NANOS = 10_000_000L;
    /// The slots the missing list starts with; it doubles while more are missing, up to the policy's list size.
    private static final int INITIAL_SLOTS = 16;
    /// The retry count of a slot whose packet arrived or was given up: a hole that keeps the slots sorted until the
    /// list is compacted.
    private static final int GONE = -1;
    /// The fewest sequence numbers the bitmap of packets recovered ahead covers, one word of it.
    private static final int MIN_AHEAD_WINDOW = Long.SIZE;

    /// The NACKs sent for one missing packet before it is given up; changed by [#setPolicy(NackPolicy, long)].
    private int maxRetries;
    /// The most missing packets tracked; a larger gap clears the list.
    private final int maxMissing;
    /// The retry interval in round trips; changed by [#setPolicy(NackPolicy, long)].
    private double rttMultiplier;
    /// How long a new gap waits before its first NACK; `0` NACKs it at once. Changed by
    /// [#setPolicy(NackPolicy, long)].
    private long reorderToleranceNanos;
    /// The sequence numbers above [#highest] the bitmap of packets recovered ahead covers: a power of two above
    /// [#maxMissing], the furthest ahead one is recorded.
    private final int aheadWindow;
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
    /// The time each missing packet's gap was seen, in the slots of the rings; `null` without a reorder tolerance,
    /// which needs none.
    private long[] seenAt;
    /// The 16-bit sequence numbers the last [#due(long, long)] found, in its first entries; as long as the rings,
    /// since no more packets than they hold can be due.
    private int[] due = new int[INITIAL_SLOTS];
    /// The ring index of the oldest slot.
    private int head;
    /// The slots in use, holes included.
    private int slots;
    /// The missing packets: the slots in use that are not holes.
    private int live;
    /// The packets recovered above [#highest], at most [#maxMissing] ahead of it, one bit per sequence number
    /// indexed by its low bits: the gap the next media packet opens leaves them out. Empty unless redundancy
    /// overtakes the media stream.
    private final long[] recoveredAhead;
    /// The bits set in [#recoveredAhead].
    private int recoveredAheadCount;
    /// The earliest last-sent time of the missing packets, or earlier: [Long#MIN_VALUE] while a gap has not been
    /// NACKed yet, [Long#MAX_VALUE] when nothing is missing.
    private long earliestSentNanos = Long.MAX_VALUE;
    /// The earliest time a gap not yet NACKed passes its reorder tolerance, or earlier; [Long#MAX_VALUE] when none
    /// waits for it. Always [Long#MAX_VALUE] without a reorder tolerance.
    private long earliestPendingNanos = Long.MAX_VALUE;
    private long highest = Long.MIN_VALUE;
    /// The lowest media sequence number received since the tracker started, below which a late packet opens a gap;
    /// every missing packet kept is above it. [Long#MIN_VALUE] once the tracker forgot missing packets above it
    /// ([#clear()], [#clearUpTo(long)]), since the numbers it then no longer tracks were not all received.
    private long lowest = Long.MIN_VALUE;
    private boolean keyFrameNeeded;
    /// Whether a packet ran out of retries since [#takeGivenUp()] last read it.
    private boolean givenUp;

    NackTracker(NackPolicy policy) {
        this.maxRetries = policy.maxRetries();
        this.maxMissing = policy.maxListSize();
        this.rttMultiplier = policy.rttMultiplier();
        this.reorderToleranceNanos = policy.reorderTolerance().toNanos();
        this.aheadWindow = Math.max(MIN_AHEAD_WINDOW, Integer.highestOneBit(maxMissing) << 1);
        this.recoveredAhead = new long[aheadWindow / Long.SIZE];
        this.seenAt = reorderToleranceNanos == 0 ? null : new long[INITIAL_SLOTS];
    }

    /// Takes the retry limit, round-trip multiplier and reorder tolerance of `policy`; its list size must be the one
    /// the tracker was created with, since it sizes the tracker.
    ///
    /// A packet already NACKed as often as the new limit is given up at its next retry. A gap not NACKed yet keeps
    /// the time it was seen when the tracker had a tolerance; without one it is counted as seen at `nowNanos`. The
    /// next [#due(long, long)] walks every missing packet, so the new interval and tolerance apply at once.
    ///
    /// @param nowNanos the time of the change
    void setPolicy(NackPolicy policy, long nowNanos) {
        this.maxRetries = policy.maxRetries();
        this.rttMultiplier = policy.rttMultiplier();
        var tolerance = policy.reorderTolerance().toNanos();
        if (tolerance == 0) {
            seenAt = null;
        } else if (seenAt == null) {
            seenAt = new long[sequences.length];
            Arrays.fill(seenAt, nowNanos);
        }
        this.reorderToleranceNanos = tolerance;
        earliestSentNanos = live == 0 ? Long.MAX_VALUE : Long.MIN_VALUE;
        earliestPendingNanos = Long.MAX_VALUE;
    }

    /// Records a packet.
    ///
    /// @param sequence  the unwrapped sequence number
    /// @param recovered whether the packet came from RTX, FEC or RED rather than the media stream itself, which says
    ///                  nothing about later packets
    /// @param nowNanos  the packet's arrival, from which a gap it opens counts its reorder tolerance
    /// @return whether the packet had been NACKed, so it is most likely a retransmission
    boolean onPacket(long sequence, boolean recovered, long nowNanos) {
        var nacked = live != 0 && remove(sequence);
        if (recovered) {
            if (highest != Long.MIN_VALUE && sequence > highest && sequence - highest <= maxMissing) {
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
                addBelowLowest(sequence, nowNanos);
            }
            return nacked;
        }
        var gap = sequence - highest - 1;
        if (gap > 0) {
            if (live + gap > maxMissing) {
                clear();
                keyFrameNeeded = true;
            } else {
                var added = false;
                for (var s = highest + 1; s < sequence; s++) {
                    if (recoveredAheadCount == 0 || !isRecoveredAhead(s)) {
                        append(s, nowNanos);
                        added = true;
                    }
                }
                if (added) {
                    gapAdded(nowNanos);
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
    /// as missing, unless that many would pass [#maxMissing].
    private void addBelowLowest(long sequence, long nowNanos) {
        var gap = lowest - sequence - 1;
        if (gap > 0) {
            if (live + gap > maxMissing) {
                clear();
                keyFrameNeeded = true;
                return;
            }
            for (var s = lowest - 1; s > sequence; s--) {
                prepend(s, nowNanos);
            }
            gapAdded(nowNanos);
        }
        lowest = sequence;
    }

    /// Notes that a gap seen at `nowNanos` was added: due at once without a reorder tolerance, else once it passed.
    private void gapAdded(long nowNanos) {
        if (reorderToleranceNanos == 0) {
            earliestSentNanos = Long.MIN_VALUE;
        } else {
            earliestPendingNanos = Math.min(earliestPendingNanos, nowNanos + reorderToleranceNanos);
        }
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
        if (live == 0 || earliestSentNanos != Long.MIN_VALUE
                && (earliestSentNanos == Long.MAX_VALUE || nowNanos - earliestSentNanos < interval)
                && (earliestPendingNanos == Long.MAX_VALUE || nowNanos - earliestPendingNanos < 0)) {
            return 0;
        }
        var out = 0;
        var earliest = Long.MAX_VALUE;
        var pending = Long.MAX_VALUE;
        var mask = sequences.length - 1;
        for (var offset = 0; offset < slots; offset++) {
            var slot = (head + offset) & mask;
            var count = retries[slot];
            if (count == GONE) {
                continue;
            }
            var sent = lastSent[slot];
            if (sent != Long.MIN_VALUE) {
                if (nowNanos - sent < interval) {
                    earliest = Math.min(earliest, sent);
                    continue;
                }
            } else if (seenAt != null && count == 0) {
                var at = seenAt[slot] + reorderToleranceNanos;
                if (nowNanos - at < 0) {
                    pending = Math.min(pending, at);
                    continue;
                }
            }
            if (count >= maxRetries) {
                retries[slot] = GONE;
                live--;
                givenUp = true;
                continue;
            }
            retries[slot] = count + 1;
            lastSent[slot] = nowNanos;
            earliest = Math.min(earliest, nowNanos);
            due[out++] = (int) (sequences[slot] & 0xFFFF);
        }
        trim();
        earliestSentNanos = live == 0 ? Long.MAX_VALUE : earliest;
        earliestPendingNanos = live == 0 ? Long.MAX_VALUE : pending;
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

    /// {@return the retry interval: the round trip, or [#DEFAULT_RTT_NANOS] when none is known, times the policy's
    /// multiplier, at least [#MIN_RETRY_NANOS]}
    private long interval(long rttNanos) {
        var rtt = rttNanos < 0 ? DEFAULT_RTT_NANOS : rttNanos;
        return Math.max(MIN_RETRY_NANOS, rttMultiplier == 1.0 ? rtt : (long) (rtt * rttMultiplier));
    }

    /// {@return the earliest time a first NACK, a retry or a give-up is due, or [Long#MAX_VALUE] when nothing is
    /// missing}
    long nextDeadline(long rttNanos) {
        if (live == 0) {
            return Long.MAX_VALUE;
        }
        if (earliestSentNanos == Long.MIN_VALUE) {
            return Long.MIN_VALUE;
        }
        var retry = earliestSentNanos == Long.MAX_VALUE ? Long.MAX_VALUE : earliestSentNanos + interval(rttNanos);
        return Math.min(retry, earliestPendingNanos);
    }

    /// {@return whether a gap too large to track was cleared since the last call, and clears the flag}
    boolean takeKeyFrameNeeded() {
        var needed = keyFrameNeeded;
        keyFrameNeeded = false;
        return needed;
    }

    /// {@return whether a packet ran out of retries since the last call, and clears the flag}
    boolean takeGivenUp() {
        var gone = givenUp;
        givenUp = false;
        return gone;
    }

    /// Forgets every missing packet, after a key frame made them useless.
    void clear() {
        head = 0;
        slots = 0;
        live = 0;
        Arrays.fill(recoveredAhead, 0);
        recoveredAheadCount = 0;
        earliestSentNanos = Long.MAX_VALUE;
        earliestPendingNanos = Long.MAX_VALUE;
        lowest = Long.MIN_VALUE;
    }

    /// Forgets everything about the current source, its newest sequence number included, for a new media SSRC
    /// whose sequence numbers start afresh.
    void reset() {
        clear();
        highest = Long.MIN_VALUE;
        lowest = Long.MIN_VALUE;
        keyFrameNeeded = false;
        givenUp = false;
    }

    /// Records a packet recovered at most [#maxMissing] above [#highest].
    private void markRecoveredAhead(long sequence) {
        var slot = (int) (sequence & (aheadWindow - 1));
        var bit = 1L << slot;
        if ((recoveredAhead[slot >>> 6] & bit) == 0) {
            recoveredAhead[slot >>> 6] |= bit;
            recoveredAheadCount++;
        }
    }

    /// {@return whether a packet above [#highest] was recovered ahead}
    private boolean isRecoveredAhead(long sequence) {
        var slot = (int) (sequence & (aheadWindow - 1));
        return (recoveredAhead[slot >>> 6] & (1L << slot)) != 0;
    }

    /// Forgets the packets recovered ahead in `(from, to]`, which the media stream passed.
    private void forgetRecoveredAhead(long from, long to) {
        if (to - from >= aheadWindow) {
            Arrays.fill(recoveredAhead, 0);
            recoveredAheadCount = 0;
            return;
        }
        for (var sequence = from + 1; sequence <= to && recoveredAheadCount != 0; sequence++) {
            var slot = (int) (sequence & (aheadWindow - 1));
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
        earliestPendingNanos = Long.MAX_VALUE;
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
    private void append(long sequence, long nowNanos) {
        makeRoom();
        var slot = (head + slots) & (sequences.length - 1);
        sequences[slot] = sequence;
        lastSent[slot] = Long.MIN_VALUE;
        retries[slot] = 0;
        if (seenAt != null) {
            seenAt[slot] = nowNanos;
        }
        slots++;
        live++;
    }

    /// Prepends a missing sequence number below every one kept, making room first.
    private void prepend(long sequence, long nowNanos) {
        makeRoom();
        head = (head - 1) & (sequences.length - 1);
        sequences[head] = sequence;
        lastSent[head] = Long.MIN_VALUE;
        retries[head] = 0;
        if (seenAt != null) {
            seenAt[head] = nowNanos;
        }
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
                    if (seenAt != null) {
                        seenAt[target] = seenAt[slot];
                    }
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
        var newSeenAt = seenAt == null ? null : new long[capacity];
        for (var offset = 0; offset < slots; offset++) {
            var slot = (head + offset) & mask;
            newSequences[offset] = sequences[slot];
            newLastSent[offset] = lastSent[slot];
            newRetries[offset] = retries[slot];
            if (newSeenAt != null) {
                newSeenAt[offset] = seenAt[slot];
            }
        }
        Arrays.fill(newRetries, slots, capacity, GONE);
        seenAt = newSeenAt;
        sequences = newSequences;
        lastSent = newLastSent;
        retries = newRetries;
        due = new int[capacity];
        head = 0;
    }
}
