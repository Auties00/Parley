package com.github.auties00.parley.dtls;

import java.util.Arrays;
import java.util.BitSet;
import java.util.Optional;
import java.util.TreeMap;

/// Rebuilds handshake messages from DTLS fragments and releases them in message sequence order.
///
/// Fragments may overlap, repeat and arrive in any order; a message is released once every byte of it arrived and
/// every earlier message was released. Messages before the next expected one are reported as old, so the caller can
/// treat them as a retransmission by the peer; messages too far ahead are dropped rather than buffered.
///
/// Until the peer's first flight is verified ([#relax()]) only one message is buffered and a hello is capped at
/// [#MAX_HELLO_LENGTH], so an off-path sender cannot make this side hold more than one small message. In that phase a
/// hello (`ClientHello`, `ServerHello`, `HelloVerifyRequest`) may carry any message sequence number of the
/// [#HELLO_WINDOW] from the next expected one, because each hello a client sends after a `HelloVerifyRequest` or a
/// `HelloRetryRequest` takes the next number and the answer repeats it; the connection rewinds the expected number
/// ([#rewind(int)]) after every hello that does not verify the peer, so a forged hello never makes a genuine one look
/// old.
///
/// Nothing authenticates the fragments of epoch 0, so the first sender of a fragment may not be the peer. A partial
/// message of epoch 0 remembers the span of every fragment it holds, and a fragment whose bytes disagree with some of
/// them replaces those fragments whole, keeping the ones it agrees with: a forged fragment, however small, never
/// merges into a genuine fragment it overlaps, a genuine message sent in one fragment, as every hello and almost every
/// message of a flight is, always completes intact whatever was buffered before it, and one sent in several fragments
/// completes once they all arrive after the last forged fragment overlapping them. A message completed from several
/// fragments that the handshake refuses is taken back ([#refuse(int)]) with the fragments it held, and released again
/// only once a fragment changes it, so a genuine fragment arriving after a forged one it disagrees with replaces it
/// instead of starting a message the next copy of the forged one would displace again. Only a complete message
/// waiting for an earlier one keeps its bytes against a disagreeing fragment that does not cover the whole message,
/// which could not complete it again. A forged fragment that overlaps no genuine one still fills the bytes it covers
/// until a genuine fragment overlapping it replaces it; a message the handshake refuses because of it is expected
/// again.
///
/// Each partial message keeps one buffer, grown to the highest offset received and never past the length its header
/// claims, so fragments of any size cost no more than the span they cover. Every buffer is charged against
/// [#MAX_RETAINED_BYTES] across all partial messages: a fragment that would pass it first evicts the partial messages
/// furthest ahead of it, and is dropped if that is not enough, so the messages of the peer's next flight keep their
/// room whatever an off-path sender buffers beyond them. [#dropEpochsBelow(long)] discards what the handshake epochs
/// left behind once the handshake completed.
///
/// Instances are not thread-safe.
///
/// @spec https://www.rfc-editor.org/rfc/rfc6347.html RFC 6347: Datagram Transport Layer Security Version 1.2
/// @spec https://www.rfc-editor.org/rfc/rfc9147.html RFC 9147: The Datagram Transport Layer Security (DTLS) Protocol Version 1.3
final class HandshakeReassembler {
    /// The largest handshake message accepted, which bounds the memory a peer can make this side hold.
    static final int MAX_MESSAGE_LENGTH = 1 << 17;

    /// The largest `ClientHello` or `ServerHello` accepted: these arrive before the peer proved its address, and a
    /// real one is a few hundred bytes.
    static final int MAX_HELLO_LENGTH = 1 << 14;

    /// How many messages beyond the next expected one are buffered once the peer is verified.
    static final int MAX_LOOKAHEAD = 16;

    /// How many message sequence numbers, from the next expected one, a hello may carry before the peer is verified:
    /// the hellos a client sends at most, which bounds the retries it answers.
    static final int HELLO_WINDOW = 8;

    /// The memory all partial messages may retain together, buffers and their received-byte bitmaps: two messages of
    /// [#MAX_MESSAGE_LENGTH], room for the largest flight a peer sends (one large certificate chain and the small
    /// messages around it).
    static final long MAX_RETAINED_BYTES = 2 * Partial.cost(MAX_MESSAGE_LENGTH);

    /// The partial messages, by message sequence number.
    private final TreeMap<Integer, Partial> partials = new TreeMap<>();

    /// The memory the partial messages retain, as [Partial#cost()] counts it.
    private long retained;

    /// The next message sequence number to release.
    private int nextReceiveSeq;

    /// Whether only the next expected message is buffered, as before the peer's first flight was verified.
    private boolean strict = true;

    /// The epoch 0 message last released by [#poll()] if it was completed from several fragments, which
    /// [#refuse(int)] takes back; `null` otherwise. It is not charged against [#MAX_RETAINED_BYTES] until taken back.
    private Partial released;

    /// The message sequence number of [#released].
    private int releasedSeq;

    /// What happened to an offered fragment.
    enum Result {
        /// The fragment belongs to the next expected message or a buffered later one.
        ACCEPTED,

        /// The fragment belongs to an already released message.
        OLD,

        /// The fragment was dropped: too far ahead, a hello too large, inconsistent with earlier fragments, or beyond
        /// the memory budget.
        DROPPED
    }

    /// {@return the next message sequence number to release}
    int nextReceiveSeq() {
        return nextReceiveSeq;
    }

    /// Allows buffering messages beyond the next expected one, once the peer's first flight was verified (its cookie
    /// checked by a server, its `ServerHello` accepted by a client).
    void relax() {
        strict = false;
    }

    /// Moves the next message sequence number back after a hello that did not verify the peer, keeping the buffered
    /// fragments, so the message the hello took the place of can still arrive.
    ///
    /// @param messageSeq the number expected before the hello was released
    void rewind(int messageSeq) {
        nextReceiveSeq = messageSeq;
    }

    /// {@return whether a handshake type is a hello, the only messages that arrive before the peer is verified}
    ///
    /// @param type the handshake type
    static boolean isHello(int type) {
        return type == HandshakeMessage.CLIENT_HELLO || type == HandshakeMessage.SERVER_HELLO
                || type == HandshakeMessage.HELLO_VERIFY_REQUEST;
    }

    /// Sets the next message sequence number, dropping every buffered fragment before it.
    ///
    /// @param messageSeq the number
    void expect(int messageSeq) {
        nextReceiveSeq = messageSeq;
        released = null;
        var before = partials.headMap(messageSeq);
        for (var partial : before.values()) {
            retained -= partial.cost();
        }
        before.clear();
    }

    /// Drops every partial message whose fragments arrived in an epoch below `epoch`: once the handshake completed
    /// none of them is ever released, and their memory would otherwise stay held for the life of the connection.
    ///
    /// @param epoch the lowest epoch kept
    void dropEpochsBelow(long epoch) {
        released = null;
        var iterator = partials.values().iterator();
        while (iterator.hasNext()) {
            var partial = iterator.next();
            if (partial.epoch < epoch) {
                retained -= partial.cost();
                iterator.remove();
            }
        }
    }

    /// Offers one fragment.
    ///
    /// @param type           the handshake type
    /// @param length         the full message length
    /// @param messageSeq     the message sequence number
    /// @param fragmentOffset the fragment offset
    /// @param fragment       the fragment bytes
    /// @param epoch          the epoch of the record that carried the fragment; a fragment in a higher epoch than
    ///                       those buffered for its message replaces them, one in a lower epoch is dropped; in
    ///                       the unauthenticated epoch 0 a fragment that disagrees with the buffered ones on the type
    ///                       or the length replaces them too, and one that disagrees with some of them on a byte they
    ///                       overlap replaces those, so a forged fragment can neither block the real message nor merge
    ///                       into it
    /// @return what happened to the fragment
    /// @throws DtlsException if the fragment is malformed or the message exceeds [#MAX_MESSAGE_LENGTH]
    Result offer(int type, int length, int messageSeq, int fragmentOffset, byte[] fragment, long epoch)
            throws DtlsException {
        if (length > MAX_MESSAGE_LENGTH) {
            throw new DtlsException(DtlsAlert.ILLEGAL_PARAMETER, "handshake message of " + length + " bytes");
        }
        if (fragmentOffset + fragment.length > length) {
            throw new DtlsException(DtlsAlert.DECODE_ERROR, "handshake fragment beyond its message");
        }
        if (messageSeq < nextReceiveSeq) {
            return Result.OLD;
        }
        var window = strict ? (isHello(type) ? HELLO_WINDOW : 1) : MAX_LOOKAHEAD;
        if (messageSeq >= nextReceiveSeq + window) {
            return Result.DROPPED;
        }
        if ((type == HandshakeMessage.CLIENT_HELLO || type == HandshakeMessage.SERVER_HELLO) && length > MAX_HELLO_LENGTH) {
            return Result.DROPPED;
        }
        if (strict) {
            // one message at a time before the peer is verified: a fragment of another one replaces it
            var iterator = partials.entrySet().iterator();
            while (iterator.hasNext()) {
                var entry = iterator.next();
                if (entry.getKey() != messageSeq) {
                    retained -= entry.getValue().cost();
                    iterator.remove();
                }
            }
        }
        var partial = partials.get(messageSeq);
        if (partial != null && (partial.epoch != epoch || partial.type != type || partial.length != length)) {
            // a higher epoch replaces what a lower one buffered, and in epoch 0 a disagreeing fragment replaces a
            // possibly forged one; anything else is inconsistent with the buffered fragments
            var replaces = partial.epoch < epoch || (epoch == 0 && partial.epoch == 0);
            if (!replaces) {
                return Result.DROPPED;
            }
            retained -= partial.cost();
            partials.remove(messageSeq);
            partial = null;
        } else if (partial != null && epoch == 0 && partial.complete() && !partial.refused
                && (fragmentOffset != 0 || fragment.length != length) && partial.disagrees(fragmentOffset, fragment)) {
            return Result.DROPPED;
        }
        var end = fragmentOffset + fragment.length;
        var capacity = partial == null ? Partial.capacityFor(length, end) : partial.capacityFor(end);
        var growth = Partial.cost(capacity) - (partial == null ? 0 : partial.cost());
        if (growth > 0 && !reserve(growth, messageSeq)) {
            return Result.DROPPED;
        }
        if (partial == null) {
            partial = new Partial(type, length, epoch);
            partials.put(messageSeq, partial);
        }
        partial.add(fragmentOffset, fragment, capacity);
        retained += growth;
        return Result.ACCEPTED;
    }

    /// Makes room for `bytes` more retained memory, evicting the partial messages after `messageSeq`, the furthest
    /// ahead first.
    ///
    /// @return whether the room was made; nothing is evicted when it cannot be
    private boolean reserve(long bytes, int messageSeq) {
        if (retained + bytes <= MAX_RETAINED_BYTES) {
            return true;
        }
        var evictable = 0L;
        for (var partial : partials.tailMap(messageSeq, false).values()) {
            evictable += partial.cost();
        }
        if (retained - evictable + bytes > MAX_RETAINED_BYTES) {
            return false;
        }
        while (retained + bytes > MAX_RETAINED_BYTES) {
            retained -= partials.pollLastEntry().getValue().cost();
        }
        return true;
    }

    /// {@return the next complete message in order, removing it, or an empty optional when it is not complete yet}
    ///
    /// Before the peer is verified the one buffered message is released whatever its sequence number within the
    /// window, and the next expected number moves past it. A message taken back by [#refuse(int)] is not released
    /// again until a fragment changes it.
    Optional<Received> poll() {
        released = null;
        var seq = nextReceiveSeq;
        if (strict && partials.size() == 1) {
            seq = partials.firstKey();
        }
        var partial = partials.get(seq);
        if (partial == null || !partial.complete() || partial.refused) {
            return Optional.empty();
        }
        partials.remove(seq);
        retained -= partial.cost();
        nextReceiveSeq = seq + 1;
        if (partial.spans > 1) {
            released = partial;
            releasedSeq = seq;
        }
        return Optional.of(new Received(new HandshakeMessage(partial.type, seq, partial.body()), partial.epoch));
    }

    /// Takes back the message the last [#poll()] released, which the handshake refused, if it was an epoch 0 message
    /// completed from several fragments: it is buffered again with the fragments it held, and not released until a
    /// fragment changes it. Those fragments may come from different senders, so a genuine fragment that arrives later
    /// and disagrees with a forged one replaces it, as it would have before the message completed. Nothing is taken
    /// back when the message does not fit [#MAX_RETAINED_BYTES]. The caller moves the next expected number back itself
    /// ([#rewind(int)]).
    ///
    /// @param messageSeq the message sequence number of the refused message
    void refuse(int messageSeq) {
        var partial = released;
        released = null;
        if (partial == null || releasedSeq != messageSeq || partials.containsKey(messageSeq)
                || !reserve(partial.cost(), messageSeq)) {
            return;
        }
        // the released body may be the buffer itself
        partial.data = partial.data.clone();
        partial.refused = true;
        partials.put(messageSeq, partial);
        retained += partial.cost();
    }

    /// A released message with the epoch its fragments arrived in.
    ///
    /// @param message the message
    /// @param epoch   the epoch
    record Received(HandshakeMessage message, long epoch) {
    }

    /// {@return whether a fragment of the next expected message, or of a later one, is buffered}
    boolean hasPending() {
        return !partials.isEmpty();
    }

    /// {@return the distinct fragment bytes received across every partial message}
    long bufferedBytes() {
        var total = 0L;
        for (var partial : partials.values()) {
            total += partial.receivedCount;
        }
        return total;
    }

    /// {@return the memory the partial messages retain, buffers and bitmaps, at most [#MAX_RETAINED_BYTES]}
    long retainedBytes() {
        return retained;
    }

    /// A message being reassembled into one buffer, grown to the highest offset received.
    private static final class Partial {
        /// The smallest buffer a partial message allocates, so a message arriving in small fragments does not grow it
        /// one fragment at a time.
        private static final int MIN_CAPACITY = 256;

        /// How many fragment spans an epoch 0 partial message remembers: past it, touching and overlapping spans are
        /// merged, then the smallest is dropped with its bytes. A genuine message of [#MAX_MESSAGE_LENGTH] bytes in
        /// fragments of a few hundred bytes merges into a few spans, so in practice only forged fragments are dropped.
        /// The spans take at most 512 bytes beyond the [#cost()] of the message.
        private static final int MAX_SPANS = 64;

        /// The handshake type.
        private final int type;

        /// The full message length.
        private final int length;

        /// The epoch of the fragments.
        private final long epoch;

        /// Which body bytes have arrived.
        private final BitSet received = new BitSet();

        /// The body received so far, at the offsets of the message; never longer than [#length].
        private byte[] data = new byte[0];

        /// How many distinct body bytes have arrived.
        private int receivedCount;

        /// The start of each fragment span held by an epoch 0 message, or `null` in a protected epoch; every span
        /// agrees with the buffer.
        private int[] spanStarts;

        /// The end of each fragment span held, exclusive, matching [#spanStarts].
        private int[] spanEnds;

        /// How many spans are held.
        private int spans;

        /// Whether the handshake refused this message as it stands: set by [HandshakeReassembler#refuse(int)], cleared
        /// once a fragment changes a byte.
        private boolean refused;

        /// Creates an empty partial message.
        private Partial(int type, int length, long epoch) {
            this.type = type;
            this.length = length;
            this.epoch = epoch;
            if (epoch == 0) {
                this.spanStarts = new int[8];
                this.spanEnds = new int[8];
            }
        }

        /// {@return the memory a partial message with a buffer of `capacity` bytes retains: the buffer and the bitmap
        /// of received bytes}
        private static long cost(int capacity) {
            return capacity + (capacity + 7L) / 8;
        }

        /// {@return the memory this partial message retains}
        private long cost() {
            return cost(data.length);
        }

        /// {@return the buffer capacity a partial message of `length` bytes needs to hold the bytes before `end`}
        private static int capacityFor(int length, int end) {
            if (end == 0) {
                return 0;
            }
            var rounded = end <= MIN_CAPACITY ? MIN_CAPACITY : Integer.highestOneBit(end - 1) << 1;
            return Math.min(length, rounded);
        }

        /// {@return the buffer capacity this partial message needs to hold the bytes before `end`}
        private int capacityFor(int end) {
            return end <= data.length ? data.length : capacityFor(length, end);
        }

        /// Copies a fragment into the buffer, grown to `capacity` first.
        ///
        /// In epoch 0 the fragments it disagrees with are dropped first, with the bytes no other fragment holds, and
        /// its span is remembered unless the same span already is, even when a larger span already holds every byte
        /// of it; in a protected epoch only the bytes not received yet are copied, since the peer
        /// authenticated every fragment.
        private void add(int offset, byte[] fragment, int capacity) {
            if (capacity > data.length) {
                data = Arrays.copyOf(data, capacity);
            }
            var end = offset + fragment.length;
            if (spanStarts == null || offset == end) {
                copyMissing(offset, fragment, end);
                return;
            }
            for (var index = spans - 1; index >= 0; index--) {
                var from = Math.max(offset, spanStarts[index]);
                var to = Math.min(end, spanEnds[index]);
                if (from < to && Arrays.mismatch(data, from, to, fragment, from - offset, to - offset) >= 0) {
                    removeSpan(index);
                    refused = false;
                }
            }
            for (var index = 0; index < spans; index++) {
                if (spanStarts[index] == offset && spanEnds[index] == end) {
                    // the same span is held already, and agrees: a covering span that agrees is still recorded, so
                    // dropping that span later keeps the bytes this fragment vouched for
                    return;
                }
            }
            if (spans == MAX_SPANS) {
                // before the copy: dropping a span clears the bytes no other span holds, which would include the
                // bytes this fragment shares with it while its own span is not recorded yet
                compact();
            }
            copyMissing(offset, fragment, end);
            if (spans == spanStarts.length) {
                spanStarts = Arrays.copyOf(spanStarts, Math.min(MAX_SPANS, spans * 2));
                spanEnds = Arrays.copyOf(spanEnds, spanStarts.length);
            }
            spanStarts[spans] = offset;
            spanEnds[spans++] = end;
        }

        /// Copies the bytes of a fragment that were not received yet into the buffer, which holds them.
        private void copyMissing(int offset, byte[] fragment, int end) {
            var start = received.nextClearBit(offset);
            while (start < end) {
                var next = received.nextSetBit(start);
                var stop = next < 0 || next > end ? end : next;
                System.arraycopy(fragment, start - offset, data, start, stop - start);
                refused = false;
                received.set(start, stop);
                receivedCount += stop - start;
                start = received.nextClearBit(stop);
            }
        }

        /// Makes room for one more span once [#MAX_SPANS] are held: merges the spans that touch or overlap, which
        /// agree, then drops the smallest one if none did.
        private void compact() {
            var order = new long[spans];
            for (var index = 0; index < spans; index++) {
                order[index] = (long) spanStarts[index] << 32 | spanEnds[index];
            }
            Arrays.sort(order);
            var merged = 0;
            for (var entry : order) {
                var start = (int) (entry >>> 32);
                var end = (int) entry;
                if (merged > 0 && start <= spanEnds[merged - 1]) {
                    spanEnds[merged - 1] = Math.max(spanEnds[merged - 1], end);
                } else {
                    spanStarts[merged] = start;
                    spanEnds[merged++] = end;
                }
            }
            spans = merged;
            if (spans < MAX_SPANS) {
                return;
            }
            var smallest = 0;
            for (var index = 1; index < spans; index++) {
                if (spanEnds[index] - spanStarts[index] < spanEnds[smallest] - spanStarts[smallest]) {
                    smallest = index;
                }
            }
            removeSpan(smallest);
        }

        /// Drops a span, clearing the bytes it held that no other span holds.
        private void removeSpan(int index) {
            var start = spanStarts[index];
            var end = spanEnds[index];
            spans--;
            spanStarts[index] = spanStarts[spans];
            spanEnds[index] = spanEnds[spans];
            receivedCount -= countReceived(start, end);
            received.clear(start, end);
            for (var other = 0; other < spans; other++) {
                var from = Math.max(start, spanStarts[other]);
                var to = Math.min(end, spanEnds[other]);
                if (from < to) {
                    received.set(from, to);
                }
            }
            receivedCount += countReceived(start, end);
        }

        /// {@return how many bytes between `start` and `end` were received}
        private int countReceived(int start, int end) {
            var count = 0;
            var from = received.nextSetBit(start);
            while (from >= 0 && from < end) {
                var to = Math.min(received.nextClearBit(from), end);
                count += to - from;
                from = received.nextSetBit(to);
            }
            return count;
        }

        /// {@return whether a fragment differs from the bytes already received at any offset it covers}
        private boolean disagrees(int offset, byte[] fragment) {
            var end = offset + fragment.length;
            var start = received.nextSetBit(offset);
            while (start >= 0 && start < end) {
                var stop = Math.min(received.nextClearBit(start), end);
                if (Arrays.mismatch(data, start, stop, fragment, start - offset, stop - offset) >= 0) {
                    return true;
                }
                start = received.nextSetBit(stop);
            }
            return false;
        }

        /// {@return whether every byte arrived}
        private boolean complete() {
            return receivedCount == length;
        }

        /// {@return the body of a complete message, the buffer itself, which then holds exactly the message}
        private byte[] body() {
            return data.length == length ? data : Arrays.copyOf(data, length);
        }

        /// {@return a description for debugging}
        @Override
        public String toString() {
            return "Partial[type=" + type + ", received=" + receivedCount + "/" + length + "]";
        }
    }
}
