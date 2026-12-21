package com.github.auties00.parley.rtp.session;

/// Bounds the bytes a send stream retransmits in answer to NACKs by a share of the bytes of media it sent over a
/// window as long as its history (at least [#MIN_WINDOW_NANOS], and as long as the longest the round trip stretched
/// the history to), the [RetransmissionPolicy#budgetPercent()], so NACKs can at most double the stream's rate over
/// that window by default and the copies they cost are bounded by it.
///
/// One generic NACK names thousands of sequence numbers and the peer may repeat it every few milliseconds; served
/// without a bound, each would copy every packet still in the history and queue it ahead of new media, pushing the
/// send rate past the congestion controller's target.
///
/// The window covers the whole history, so the bytes of every packet still there to be resent count toward the
/// budget: a key frame a quiet stream (a static screen share, a paused camera) sent, NACKed after a long round trip
/// or again after its first retransmission was lost, is served while its resends stay below the media of the window,
/// rather than declined because its bytes aged out of a shorter window than the packets.
///
/// Both totals are kept in [#BUCKETS] buckets; the window is one bucket longer than the history, so a packet sent
/// at any point of a bucket stays counted for as long as the history keeps it. Not thread-safe: the owning stream
/// serializes access.
///
/// @implNote This implementation measures the budget against the stream's own media rate rather than the congestion
/// controller's target, which the stream does not know: the target is shared by every stream of the transport, while
/// a stream's own rate is what its losses can cost.
final class RetransmissionBudget {
    /// The shortest window the media and retransmitted bytes are summed over.
    static final long MIN_WINDOW_NANOS = 1_000_000_000L;

    /// The buckets the window is split into.
    static final int BUCKETS = 10;

    /// The length of one bucket: the history spans at most `BUCKETS - 1` of them, so the oldest packet it keeps is
    /// still in a counted bucket.
    private long bucketNanos;
    /// The bytes that may be resent, in percent of the media bytes; changed by [#setPercent(int)].
    private int percent;

    private final long[] media = new long[BUCKETS];
    private final long[] resent = new long[BUCKETS];
    private long mediaTotal;
    private long resentTotal;
    /// The index (time divided by the bucket length) of the newest bucket, or [Long#MIN_VALUE] before any byte.
    private long newestBucket = Long.MIN_VALUE;

    /// Creates a budget for a stream whose history keeps packets for `historyNanos`.
    ///
    /// @param historyNanos how long the history keeps a sent packet, positive
    RetransmissionBudget(long historyNanos) {
        this(historyNanos, RetransmissionPolicy.DEFAULT_BUDGET_PERCENT);
    }

    /// Creates a budget for a stream whose history keeps packets for `historyNanos`, letting `percent` percent of
    /// the media bytes be resent.
    ///
    /// @param historyNanos how long the history keeps a sent packet, positive
    /// @param percent      the bytes that may be resent, in percent of the media bytes, `0..10000`
    RetransmissionBudget(long historyNanos, int percent) {
        this.bucketNanos = bucketLength(historyNanos);
        this.percent = percent;
    }

    /// {@return the bucket length of a window covering a history that keeps packets for `historyNanos`}
    private static long bucketLength(long historyNanos) {
        var window = Math.max(MIN_WINDOW_NANOS, historyNanos);
        return Math.max(1, (window + BUCKETS - 2) / (BUCKETS - 1));
    }

    /// Widens the window to cover a history that now keeps packets for `historyNanos`, as one stretched to the round
    /// trip does, so the packets it keeps longer stay paid for; each bucket counted so far is counted at its start,
    /// in the longer bucket that holds it. The window never narrows: a shorter history leaves it as it is.
    void cover(long historyNanos) {
        var length = bucketLength(historyNanos);
        if (length <= bucketNanos) {
            return;
        }
        var previousMedia = media.clone();
        var previousResent = resent.clone();
        var previousNewest = newestBucket;
        var previousLength = bucketNanos;
        clear();
        bucketNanos = length;
        absorb(previousMedia, previousResent, previousNewest, previousLength);
    }

    /// Changes the bytes that may be resent from now on, in percent of the media bytes counted in the window,
    /// `0..10000`; the bytes already resent stay charged.
    void setPercent(int newPercent) {
        percent = newPercent;
    }

    /// Counts media bytes that left.
    void onMedia(int bytes, long nowNanos) {
        var slot = advance(nowNanos);
        media[slot] += bytes;
        mediaTotal += bytes;
    }

    /// Charges a retransmission of `bytes` to the budget.
    ///
    /// @return whether it fits, in which case it is charged; a retransmission that does not fit is not charged
    boolean tryRetransmit(int bytes, long nowNanos) {
        var slot = advance(nowNanos);
        var allowed = percent == 100 ? mediaTotal : mediaTotal * percent / 100;
        if (resentTotal + bytes > allowed) {
            return false;
        }
        resent[slot] += bytes;
        resentTotal += bytes;
        return true;
    }

    /// Gives back `bytes` of a retransmission [#tryRetransmit(int, long)] charged that the transport then refused to
    /// send, from the newest buckets first; bytes whose bucket left the window are no longer counted anyway.
    void refund(int bytes, long nowNanos) {
        var slot = advance(nowNanos);
        long remaining = bytes;
        for (var age = 0; age < BUCKETS && remaining > 0; age++) {
            var current = Math.floorMod(slot - age, BUCKETS);
            var taken = Math.min(remaining, resent[current]);
            resent[current] -= taken;
            resentTotal -= taken;
            remaining -= taken;
        }
    }

    /// Takes over the bytes another budget counts, as a stream that replaces another of the same source does, so the
    /// packets of the history it takes over stay paid for; each bucket of `previous` is counted at its start, in the
    /// bucket of this budget's length that holds it. `previous` is no longer used afterwards.
    void takeOver(RetransmissionBudget previous) {
        absorb(previous.media, previous.resent, previous.newestBucket, previous.bucketNanos);
    }

    /// Counts the buckets of another window, whose newest is `newest` and whose buckets last `length`, each at its
    /// start in the bucket of this budget's length that holds it.
    private void absorb(long[] fromMedia, long[] fromResent, long newest, long length) {
        if (newest == Long.MIN_VALUE) {
            return;
        }
        for (var age = BUCKETS - 1; age >= 0; age--) {
            var bucket = newest - age;
            var from = (int) Math.floorMod(bucket, (long) BUCKETS);
            if (fromMedia[from] == 0 && fromResent[from] == 0) {
                continue;
            }
            var slot = advance(bucket * length);
            media[slot] += fromMedia[from];
            mediaTotal += fromMedia[from];
            resent[slot] += fromResent[from];
            resentTotal += fromResent[from];
        }
    }

    /// Forgets every byte, as after an SSRC change.
    void clear() {
        java.util.Arrays.fill(media, 0);
        java.util.Arrays.fill(resent, 0);
        mediaTotal = 0;
        resentTotal = 0;
        newestBucket = Long.MIN_VALUE;
    }

    /// Empties the buckets that left the window and returns the slot of the current one.
    private int advance(long nowNanos) {
        var bucket = Math.floorDiv(nowNanos, bucketNanos);
        if (newestBucket == Long.MIN_VALUE || bucket - newestBucket >= BUCKETS) {
            java.util.Arrays.fill(media, 0);
            java.util.Arrays.fill(resent, 0);
            mediaTotal = 0;
            resentTotal = 0;
            newestBucket = bucket;
        } else {
            while (newestBucket < bucket) {
                newestBucket++;
                var slot = (int) Math.floorMod(newestBucket, (long) BUCKETS);
                mediaTotal -= media[slot];
                resentTotal -= resent[slot];
                media[slot] = 0;
                resent[slot] = 0;
            }
        }
        return (int) Math.floorMod(newestBucket, (long) BUCKETS);
    }
}
