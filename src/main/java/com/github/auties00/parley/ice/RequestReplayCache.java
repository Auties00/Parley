package com.github.auties00.parley.ice;

import com.github.auties00.parley.stun.StunTransactionId;

import java.net.InetSocketAddress;
import java.util.Arrays;
import java.util.concurrent.ThreadLocalRandom;

/// Remembers the transaction ids of the last [#CAPACITY] authenticated Binding requests an agent answered, with the
/// local candidate, the source and the time each first arrived, so a captured request sent again is told apart from
/// the peer's own retransmission of it.
///
/// `MESSAGE-INTEGRITY` covers neither the source address nor the time of a request, so without this record anyone
/// who saw one check could send it again from any address, and the agent would learn that address as a
/// peer-reflexive candidate, answer it and, on `USE-CANDIDATE`, nominate it; or send it again from the peer's own
/// address long after the peer left, and a lite agent, whose consent rests on the requests it receives, would keep
/// sending media there. A retransmission comes from the same source to the same candidate with the same transaction
/// id, and only within the life of its transaction, [#TRANSACTION_RTOS] times its `RTO` after the first (RFC 8489
/// section 6.2.1); the peer starts every new check with a fresh random id. So an id seen before on another source or
/// candidate, or longer ago than that, is a replay. The `RTO` of a connectivity check grows with the peer's checklist
/// (RFC 8445 section 14.3), so it is taken from the gap between the first copy and the first retransmission, never
/// below [#MIN_RTO_NANOS]; until a retransmission arrives, the transaction lives [#RETRANSMISSION_WINDOW_NANOS], as
/// with the minimum `RTO`, and the first retransmission must arrive within it.
///
/// The ids sit in parallel arrays scanned linearly: the agent's peer is the only one able to add entries, since
/// only requests that passed the integrity check are recorded, and a scan of a thousand `long`s costs less than the
/// HMAC that precedes it. The arrays grow on demand up to [#CAPACITY], then the oldest entry is overwritten, and a
/// 32-bit fingerprint of the id it held joins a set of evicted ids: an id found there is a replay too, so a request
/// captured more than [#CAPACITY] requests ago does not turn fresh again once the ring wraps. Only a request whose
/// first copy is no longer remembered at all is taken as new: the set keeps the fingerprints of the last
/// [#EVICTED_GENERATION] to twice as many evicted ids, more than two days of consent checks on a few pairs, and a
/// fresh id the peer draws collides with one of them with a probability below `2^-14`.
///
/// Not thread-safe; the agent calls it under its lock.
///
/// @spec https://www.rfc-editor.org/rfc/rfc8489.html RFC 8489: Session Traversal Utilities for NAT (STUN)
/// @spec https://www.rfc-editor.org/rfc/rfc8445.html RFC 8445: Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal
final class RequestReplayCache {
    /// The most requests remembered: during connectivity checks a peer sends a few hundred, and afterwards one
    /// consent check every few seconds per pair it keeps, so the record reaches back more than an hour of a call.
    static final int CAPACITY = 1024;

    /// The smallest `RTO` of a check, 500 ms (RFC 8445 section 14.3).
    static final long MIN_RTO_NANOS = 500_000_000L;

    /// How many times its `RTO` a STUN transaction over UDP lasts with the default `Rc` of 7 and `Rm` of 16: the six
    /// doubling waits before the last copy, `63 * RTO`, plus the final wait of `16 * RTO` (RFC 8489 section 6.2.1).
    static final long TRANSACTION_RTOS = 79;

    /// How long after a request's first arrival a copy of it can still be the peer's retransmission while no
    /// retransmission has shown its `RTO`: the 39.5 seconds a transaction lasts with the minimum `RTO`.
    static final long RETRANSMISSION_WINDOW_NANOS = TRANSACTION_RTOS * MIN_RTO_NANOS;

    /// How many evicted ids one generation of the evicted set holds before the older generation is forgotten.
    static final int EVICTED_GENERATION = 1 << 17;

    /// What a request is, compared with the ones remembered.
    enum Verdict {
        /// A transaction id not seen before, now remembered.
        FRESH,
        /// A copy of a remembered request from the same source to the same candidate, within the life of its
        /// transaction: the peer's retransmission, to be answered again but not taken as new evidence.
        RETRANSMISSION,
        /// A copy of a remembered request from another source or candidate, or arriving after its transaction ended.
        REPLAY
    }

    /// The first eight bytes of each remembered id.
    private long[] highs = new long[16];

    /// The last four bytes of each remembered id.
    private int[] lows = new int[16];

    /// The local candidate each request arrived on, compared by identity.
    private Object[] locals = new Object[16];

    /// The source each request came from.
    private InetSocketAddress[] sources = new InetSocketAddress[16];

    /// When each request first arrived, on the agent's clock.
    private long[] arrivals = new long[16];

    /// The `RTO` each request's first retransmission showed, at least [#MIN_RTO_NANOS], or `0` before one arrived.
    private long[] rtos = new long[16];

    /// The entries in use.
    private int size;

    /// The slot the next new entry takes once the cache is full.
    private int next;

    /// The random key the fingerprints of evicted ids are computed with, so no peer can aim a fresh id at one.
    private final long salt = ThreadLocalRandom.current().nextLong();

    /// The fingerprints of the ids evicted most recently, or `null` before the ring first wrapped.
    private Fingerprints evicted;

    /// The fingerprints of the generation of evicted ids before [#evicted], or `null`.
    private Fingerprints evictedBefore;

    /// Classifies a request against the ones remembered, recording it when its id is new.
    ///
    /// @param id           the request's transaction id
    /// @param local        the local candidate it arrived on
    /// @param source       the address it came from
    /// @param arrivalNanos when it arrived, on the agent's clock
    /// @return [Verdict#FRESH] for a new id, which is recorded; for a known id [Verdict#RETRANSMISSION], which
    ///         records the `RTO` the first retransmission shows, or [Verdict#REPLAY], which leaves the cache as it was
    Verdict classify(StunTransactionId id, Object local, InetSocketAddress source, long arrivalNanos) {
        var high = id.high();
        var low = id.low();
        for (var index = 0; index < size; index++) {
            if (highs[index] == high && lows[index] == low) {
                if (locals[index] != local || !sources[index].equals(source)) {
                    return Verdict.REPLAY;
                }
                var elapsed = arrivalNanos - arrivals[index];
                var rto = rtos[index];
                if (rto == 0) {
                    if (elapsed > RETRANSMISSION_WINDOW_NANOS) {
                        return Verdict.REPLAY;
                    }
                    rtos[index] = Math.max(MIN_RTO_NANOS, elapsed);
                    return Verdict.RETRANSMISSION;
                }
                return elapsed <= TRANSACTION_RTOS * rto ? Verdict.RETRANSMISSION : Verdict.REPLAY;
            }
        }
        if (evicted != null) {
            var fingerprint = fingerprint(high, low);
            if (evicted.contains(fingerprint) || evictedBefore != null && evictedBefore.contains(fingerprint)) {
                return Verdict.REPLAY;
            }
        }
        int slot;
        if (size < CAPACITY) {
            if (size == highs.length) {
                var length = Math.min(CAPACITY, size * 2);
                highs = Arrays.copyOf(highs, length);
                lows = Arrays.copyOf(lows, length);
                locals = Arrays.copyOf(locals, length);
                sources = Arrays.copyOf(sources, length);
                arrivals = Arrays.copyOf(arrivals, length);
                rtos = Arrays.copyOf(rtos, length);
            }
            slot = size++;
        } else {
            slot = next;
            next = (next + 1) % CAPACITY;
            evict(highs[slot], lows[slot]);
        }
        highs[slot] = high;
        lows[slot] = low;
        locals[slot] = local;
        sources[slot] = source;
        arrivals[slot] = arrivalNanos;
        rtos[slot] = 0;
        return Verdict.FRESH;
    }

    /// {@return the requests remembered}
    int size() {
        return size;
    }

    /// Records the fingerprint of an id the ring overwrites, starting a new generation of the evicted set when the
    /// current one is full.
    private void evict(long high, int low) {
        if (evicted == null) {
            evicted = new Fingerprints();
        } else if (evicted.size() >= EVICTED_GENERATION) {
            evictedBefore = evicted;
            evicted = new Fingerprints();
        }
        evicted.add(fingerprint(high, low));
    }

    /// {@return the non-zero 32-bit fingerprint of an id under [#salt]}
    private int fingerprint(long high, int low) {
        var mixed = (high ^ salt) * 0x9E3779B97F4A7C15L;
        mixed ^= mixed >>> 29;
        mixed = (mixed + low) * 0xBF58476D1CE4E5B9L;
        var fingerprint = (int) (mixed ^ (mixed >>> 32));
        return fingerprint == 0 ? 1 : fingerprint;
    }

    /// A set of non-zero `int`s in an open-addressed table kept at most half full.
    private static final class Fingerprints {
        /// The table; `0` marks an empty slot.
        private int[] table = new int[1024];

        /// The fingerprints held.
        private int size;

        /// {@return the fingerprints held}
        int size() {
            return size;
        }

        /// {@return whether `fingerprint` is held}
        boolean contains(int fingerprint) {
            var mask = table.length - 1;
            for (var index = fingerprint & mask; ; index = (index + 1) & mask) {
                var held = table[index];
                if (held == fingerprint) {
                    return true;
                }
                if (held == 0) {
                    return false;
                }
            }
        }

        /// Adds `fingerprint`, doubling the table when it would be more than half full.
        void add(int fingerprint) {
            if ((size + 1) * 2 > table.length) {
                var old = table;
                table = new int[old.length * 2];
                size = 0;
                for (var held : old) {
                    if (held != 0) {
                        insert(held);
                    }
                }
            }
            insert(fingerprint);
        }

        /// Puts `fingerprint` in the table, which has room for it.
        private void insert(int fingerprint) {
            var mask = table.length - 1;
            var index = fingerprint & mask;
            while (table[index] != 0) {
                if (table[index] == fingerprint) {
                    return;
                }
                index = (index + 1) & mask;
            }
            table[index] = fingerprint;
            size++;
        }
    }
}
