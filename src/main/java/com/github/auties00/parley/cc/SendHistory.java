package com.github.auties00.parley.cc;

import com.github.auties00.parley.rtp.session.OutgoingPacketScheduler;

import java.util.Arrays;
import java.util.Optional;

/// The record of recently sent packets, which congestion feedback is matched against: by transport-wide sequence
/// number for transport-wide feedback, and by SSRC and RTP sequence number for RFC 8888 feedback.
///
/// Transport-wide sequence numbers are unwrapped to `long`; the history keeps the last [#CAPACITY] of them, about 13
/// seconds at 2,500 packets per second, beyond which feedback could not be matched anyway since the 16-bit counter
/// has wrapped halfway. Per SSRC it keeps the last [#SSRC_CAPACITY] packets of at most [#MAX_SSRCS] SSRCs: the local
/// media, retransmission and FEC streams, which a forwarding endpoint has many of. An SSRC past the bound takes over
/// the ring of one that sent nothing for [#IDLE_NANOS]; while every ring is busy its packets are not kept by SSRC, so
/// RFC 8888 feedback does not match them, and a busy ring is never taken from the SSRC using it.
///
/// The history also counts the bytes in flight: packets sent after the newest one any feedback reported, received or
/// lost. A packet older than a reported one, or that leaves the history, stops counting, so a lost feedback
/// message cannot leave its packets in flight for good. Under RFC 8888 feedback, which reports each SSRC apart, a
/// packet sent before a reported one of any SSRC stops counting too: the receiver reports an SSRC only up to the
/// last packet of it that arrived, so the lost tail of an SSRC that sends nothing more (a stream the full window
/// holds) would otherwise stay in flight and keep the window closed for good. Only packets the feedback in use can
/// report count: a packet without a transport-wide sequence number (a retransmission on the media SSRC, a stream
/// that did not negotiate the extension) counts only once RFC 8888 feedback, which reports packets by SSRC, has
/// arrived, since transport-wide feedback never names it and it would otherwise stay in flight, closing the
/// congestion window.
///
/// @spec https://datatracker.ietf.org/doc/html/draft-holmer-rmcat-transport-wide-cc-extensions-01 draft-holmer-rmcat-transport-wide-cc-extensions-01: RTP Extensions for Transport-wide Congestion Control
/// @spec https://www.rfc-editor.org/rfc/rfc8888.html RFC 8888: RTP Control Protocol (RTCP) Feedback for Congestion Control
final class SendHistory {
    /// The packets kept by transport-wide sequence number: half the 16-bit sequence space.
    static final int CAPACITY = 1 << 15;

    /// The packets kept per SSRC for RFC 8888 feedback.
    static final int SSRC_CAPACITY = 1 << 12;

    /// The packets without a transport-wide sequence number kept in send order, so RFC 8888 feedback reporting a
    /// packet of one SSRC settles those of every SSRC sent before it.
    static final int SSRC_ONLY_ORDER_CAPACITY = 1 << 15;

    /// The SSRCs kept for RFC 8888 feedback.
    static final int MAX_SSRCS = 1024;

    /// How long an SSRC must have sent nothing before a new SSRC may take over its ring: far longer than any feedback
    /// takes to come back, so no feedback can still name the packets the ring forgets.
    static final long IDLE_NANOS = 10_000_000_000L;

    /// A [#named] state: no transport-wide feedback has named the packet yet.
    private static final byte UNNAMED = 0;
    /// A [#named] state: transport-wide feedback reported the packet lost.
    private static final byte NAMED_LOST = 1;
    /// A [#named] state: transport-wide feedback reported the packet received.
    private static final byte NAMED_RECEIVED = 2;

    /// One sent packet.
    ///
    /// @param sequence  the unwrapped transport-wide sequence number, or `-1` without one
    /// @param sizeBytes the packet size
    /// @param sendNanos when it was sent
    /// @param priority  its priority class
    /// @param probe     the probe cluster it was part of, if any
    record SentPacket(long sequence, int sizeBytes, long sendNanos, OutgoingPacketScheduler.Priority priority,
                      Optional<ProbeCluster> probe) {
    }

    /// The last packets of one SSRC, by RTP sequence number.
    private static final class SsrcRing {
        final SentPacket[] packets = new SentPacket[SSRC_CAPACITY];
        final int[] sequences = new int[SSRC_CAPACITY];
        /// Whether each packet stopped counting in flight, because RFC 8888 feedback named it or a newer one.
        final boolean[] reported = new boolean[SSRC_CAPACITY];
        /// What RFC 8888 feedback said of each packet: [#UNNAMED], [#NAMED_LOST] or [#NAMED_RECEIVED].
        final byte[] named = new byte[SSRC_CAPACITY];
        /// For each packet, the ordinal in [#ssrcOnlyOrder] the next packet without a transport-wide sequence number
        /// takes after it, so reporting the packet settles every one sent before it.
        final long[] ordinalsAfter = new long[SSRC_CAPACITY];
        /// For each packet without a transport-wide sequence number, the newest unwrapped transport-wide sequence
        /// number sent before it, or `-1` for none, so reporting the packet settles the transport-sequenced packets
        /// sent before it.
        final long[] transportSequencesBefore = new long[SSRC_CAPACITY];
        /// The index of the ring in [#rings].
        final int index;
        long ssrc;
        /// When the SSRC last sent a packet.
        long lastSendNanos;
        /// The bytes of the ring's packets without a transport-wide sequence number that no feedback reported, so
        /// forgetting the ring takes them out of flight without a scan.
        long unreportedSsrcOnlyBytes;

        SsrcRing(int index, long ssrc) {
            this.index = index;
            this.ssrc = ssrc;
        }

        /// Forgets every packet, for a new SSRC to use the ring.
        void reuse(long ssrc) {
            Arrays.fill(packets, null);
            Arrays.fill(reported, false);
            Arrays.fill(named, UNNAMED);
            this.ssrc = ssrc;
            this.unreportedSsrcOnlyBytes = 0;
        }
    }

    private final SentPacket[] packets;
    /// Whether each packet of [#packets] stopped counting in flight, because feedback named it or a newer one.
    private final boolean[] reported;
    /// What transport-wide feedback said of each packet of [#packets]: [#UNNAMED], [#NAMED_LOST] or
    /// [#NAMED_RECEIVED], so a feedback repeating a result never counts it twice.
    private final byte[] named;
    private final SequenceUnwrapper unwrapper;
    /// The index in [#rings] of each SSRC that has a ring.
    private final SsrcIndex ringIndex = new SsrcIndex(MAX_SSRCS);
    /// The rings, the first [#ringCount] of them allocated, each on first use.
    private final SsrcRing[] rings = new SsrcRing[MAX_SSRCS];
    private int ringCount;
    /// The ring found last, tried first, or `null`.
    private SsrcRing lastRing;
    /// The send time before which no ring can have been idle for [#IDLE_NANOS], learnt by the last search for one
    /// that found none, so an SSRC past the bound does not search again on every packet.
    private long noIdleRingBefore = Long.MIN_VALUE;
    private long lastSequence;
    private boolean any;
    /// The in-flight bytes of packets with a transport-wide sequence number, which either kind of feedback reports.
    private long bytesInFlight;
    /// The in-flight bytes of packets without one, which only RFC 8888 feedback reports.
    private long ssrcOnlyBytesInFlight;
    /// Whether RFC 8888 feedback arrived, so [#ssrcOnlyBytesInFlight] counts in [#bytesInFlight()].
    private boolean ssrcFeedbackSeen;
    /// The packets without a transport-wide sequence number kept by SSRC, in send order: the entry of ordinal `o` is
    /// at `o & (SSRC_ONLY_ORDER_CAPACITY - 1)`, an entry whose ring slot now holds another packet is ignored.
    private final SentPacket[] ssrcOnlyOrder = new SentPacket[SSRC_ONLY_ORDER_CAPACITY];
    /// The ring index of each entry of [#ssrcOnlyOrder].
    private final int[] ssrcOnlyOrderRings = new int[SSRC_ONLY_ORDER_CAPACITY];
    /// The ring slot of each entry of [#ssrcOnlyOrder].
    private final int[] ssrcOnlyOrderSlots = new int[SSRC_ONLY_ORDER_CAPACITY];
    /// The ordinal the next packet without a transport-wide sequence number takes in [#ssrcOnlyOrder].
    private long nextSsrcOnlyOrdinal;
    /// The ordinals of [#ssrcOnlyOrder] below this one were settled by a report of a packet sent after them.
    private long ssrcOnlySettledBelow;
    private long settledBelow;

    /// Creates an empty history.
    SendHistory() {
        this.packets = new SentPacket[CAPACITY];
        this.reported = new boolean[CAPACITY];
        this.named = new byte[CAPACITY];
        this.unwrapper = new SequenceUnwrapper(16);
    }

    /// Records a sent packet.
    ///
    /// @param transportSequence the 16-bit transport-wide sequence number, or `-1` without one
    /// @param ssrc              the packet's SSRC
    /// @param rtpSequence       the packet's RTP sequence number
    /// @param sizeBytes         the packet size
    /// @param sendNanos         when it was sent
    /// @param priority          its priority class
    /// @param probe             its probe cluster, if any
    void add(int transportSequence, long ssrc, int rtpSequence, int sizeBytes, long sendNanos,
             OutgoingPacketScheduler.Priority priority, Optional<ProbeCluster> probe) {
        var unwrapped = transportSequence < 0 ? -1 : unwrapper.unwrap(transportSequence & 0xFFFF);
        var packet = new SentPacket(unwrapped, sizeBytes, sendNanos, priority, probe);
        if (unwrapped >= 0) {
            var slot = (int) (unwrapped & (CAPACITY - 1));
            var evicted = packets[slot];
            if (evicted != null && !reported[slot]) {
                bytesInFlight -= evicted.sizeBytes();
            }
            packets[slot] = packet;
            reported[slot] = false;
            named[slot] = UNNAMED;
            bytesInFlight += sizeBytes;
            if (!any || unwrapped > lastSequence) {
                lastSequence = unwrapped;
            }
            any = true;
        }
        var ring = ringOf(ssrc);
        if (ring == null && (ring = newRing(ssrc, sendNanos)) == null) {
            return;
        }
        ring.lastSendNanos = sendNanos;
        var slot = rtpSequence & (SSRC_CAPACITY - 1);
        var evicted = ring.packets[slot];
        if (evicted != null && evicted.sequence() < 0 && !ring.reported[slot]) {
            ssrcOnlyBytesInFlight -= evicted.sizeBytes();
            ring.unreportedSsrcOnlyBytes -= evicted.sizeBytes();
        }
        if (unwrapped < 0) {
            ssrcOnlyBytesInFlight += sizeBytes;
            ring.unreportedSsrcOnlyBytes += sizeBytes;
            var order = (int) (nextSsrcOnlyOrdinal++ & (SSRC_ONLY_ORDER_CAPACITY - 1));
            ssrcOnlyOrder[order] = packet;
            ssrcOnlyOrderRings[order] = ring.index;
            ssrcOnlyOrderSlots[order] = slot;
        }
        ring.packets[slot] = packet;
        ring.sequences[slot] = rtpSequence;
        ring.reported[slot] = false;
        ring.named[slot] = UNNAMED;
        ring.ordinalsAfter[slot] = nextSsrcOnlyOrdinal;
        ring.transportSequencesBefore[slot] = any ? lastSequence : -1;
    }

    /// {@return a ring for an SSRC that has none sending a packet now, created or taken over from an idle SSRC, or
    /// `null` when every ring is in use by an SSRC that is not idle}; kept out of [#add] so the per-packet path the
    /// compiler inlines stays small
    private SsrcRing newRing(long ssrc, long sendNanos) {
        SsrcRing ring;
        if (ringCount < MAX_SSRCS) {
            ring = new SsrcRing(ringCount, ssrc);
            rings[ringCount++] = ring;
        } else {
            if (sendNanos < noIdleRingBefore) {
                return null;
            }
            var stalest = rings[0];
            for (var i = 1; i < ringCount; i++) {
                if (rings[i].lastSendNanos < stalest.lastSendNanos) {
                    stalest = rings[i];
                }
            }
            if (sendNanos - stalest.lastSendNanos < IDLE_NANOS) {
                noIdleRingBefore = stalest.lastSendNanos + IDLE_NANOS;
                return null;
            }
            ssrcOnlyBytesInFlight -= stalest.unreportedSsrcOnlyBytes;
            ringIndex.remove(stalest.ssrc);
            stalest.reuse(ssrc);
            ring = stalest;
        }
        ringIndex.put(ssrc, ring.index);
        lastRing = ring;
        return ring;
    }

    /// {@return the ring of an SSRC, or `null`}
    private SsrcRing ringOf(long ssrc) {
        var last = lastRing;
        if (last != null && last.ssrc == ssrc) {
            return last;
        }
        var index = ringIndex.get(ssrc);
        if (index < 0) {
            return null;
        }
        lastRing = rings[index];
        return lastRing;
    }

    /// {@return the unwrapped form of a 16-bit sequence number from feedback, nearest to the last sent one}
    ///
    /// @param sequence the 16-bit sequence number
    long unwrap(int sequence) {
        return any ? SequenceUnwrapper.nearest(lastSequence, sequence & 0xFFFF, 1 << 16) : sequence & 0xFFFF;
    }

    /// {@return the packet sent with the unwrapped sequence number, if it is still in the history}
    ///
    /// @param unwrappedSequence the unwrapped sequence number
    Optional<SentPacket> get(long unwrappedSequence) {
        return kept(unwrappedSequence)
                ? Optional.of(packets[(int) (unwrappedSequence & (CAPACITY - 1))]) : Optional.empty();
    }

    /// {@return whether the packet sent with the unwrapped sequence number is still in the history}
    private boolean kept(long unwrappedSequence) {
        if (!any || unwrappedSequence < 0 || unwrappedSequence > lastSequence
                || lastSequence - unwrappedSequence >= CAPACITY) {
            return false;
        }
        var packet = packets[(int) (unwrappedSequence & (CAPACITY - 1))];
        return packet != null && packet.sequence() == unwrappedSequence;
    }

    /// Marks the packet with the unwrapped transport-wide sequence number received, as transport-wide feedback
    /// reported it, so it stops counting in flight.
    ///
    /// @param unwrappedSequence the unwrapped sequence number
    /// @return what feedback said of the packet before: [ReceivedResult#ABSENT] when the history does not keep it or
    ///         feedback already reported it received, so the result is ignored
    ReceivedResult markReceived(long unwrappedSequence) {
        if (!kept(unwrappedSequence)) {
            return ReceivedResult.ABSENT;
        }
        var slot = (int) (unwrappedSequence & (CAPACITY - 1));
        var before = named[slot];
        if (before == NAMED_RECEIVED) {
            return ReceivedResult.ABSENT;
        }
        named[slot] = NAMED_RECEIVED;
        settleThrough(unwrappedSequence);
        return before == NAMED_LOST ? ReceivedResult.LOST_BEFORE : ReceivedResult.FIRST;
    }

    /// What [#markReceived(long)] and [#reportBySsrc(long, int, boolean)] found.
    enum ReceivedResult {
        /// The history does not keep the packet, or feedback already gave this result or reported it received.
        ABSENT,
        /// No feedback named the packet before.
        FIRST,
        /// An earlier feedback reported the packet lost, and it arrived late.
        LOST_BEFORE
    }

    /// Marks the kept packets of a run of consecutive unwrapped sequence numbers lost, as transport-wide feedback
    /// reported them, so they stop counting in flight.
    ///
    /// Only the packets no feedback has named yet count: those sent after the newest packet any feedback named. A
    /// run repeating packets an earlier feedback named, or reaching back past it, counts nothing again and costs
    /// nothing for that part, so the work of every run over the life of the history is bounded by the packets
    /// sent, however long the runs a peer reports.
    ///
    /// @param firstUnwrapped the unwrapped sequence number of the first packet of the run
    /// @param count          the packets in the run
    /// @return the packets of the run no feedback had named before
    int markRunLost(long firstUnwrapped, int count) {
        if (!any || count <= 0) {
            return 0;
        }
        var from = Math.max(firstUnwrapped, Math.max(settledBelow, lastSequence - CAPACITY + 1));
        var to = Math.min(firstUnwrapped + count - 1, lastSequence);
        var newlyNamed = 0;
        var lastNamed = -1L;
        for (var sequence = from; sequence <= to; sequence++) {
            var slot = (int) (sequence & (CAPACITY - 1));
            var packet = packets[slot];
            if (packet != null && packet.sequence() == sequence && named[slot] == UNNAMED) {
                named[slot] = NAMED_LOST;
                newlyNamed++;
                lastNamed = sequence;
            }
        }
        if (lastNamed >= 0) {
            settleThrough(lastNamed);
        }
        return newlyNamed;
    }

    /// Marks the packet with the unwrapped transport-wide sequence number reported by feedback, so it stops counting
    /// in flight.
    ///
    /// @param unwrappedSequence the unwrapped sequence number
    void markReported(long unwrappedSequence) {
        if (kept(unwrappedSequence)) {
            settleThrough(unwrappedSequence);
        }
    }

    /// Stops counting in flight the packet with a kept unwrapped sequence number and every older one not yet settled.
    private void settleThrough(long unwrappedSequence) {
        var from = Math.max(settledBelow, unwrappedSequence - CAPACITY + 1);
        for (var sequence = from; sequence <= unwrappedSequence; sequence++) {
            settle(sequence);
        }
        settledBelow = Math.max(settledBelow, unwrappedSequence + 1);
    }

    /// Stops counting one packet in flight. A packet older than one a feedback reported, which no feedback named
    /// (its feedback was lost), is settled with it, as libwebrtc counts in flight only what follows the newest
    /// acknowledged packet.
    private void settle(long unwrappedSequence) {
        var slot = (int) (unwrappedSequence & (CAPACITY - 1));
        var packet = packets[slot];
        if (packet != null && packet.sequence() == unwrappedSequence && !reported[slot]) {
            reported[slot] = true;
            bytesInFlight -= packet.sizeBytes();
        }
    }

    /// {@return the packet of one SSRC with an RTP sequence number, if it is still in the history}
    ///
    /// @param ssrc        the SSRC
    /// @param rtpSequence the RTP sequence number
    Optional<SentPacket> getBySsrc(long ssrc, int rtpSequence) {
        var ring = ringOf(ssrc);
        if (ring == null) {
            return Optional.empty();
        }
        var slot = rtpSequence & (SSRC_CAPACITY - 1);
        var packet = ring.packets[slot];
        return packet != null && ring.sequences[slot] == rtpSequence ? Optional.of(packet) : Optional.empty();
    }

    /// Records what RFC 8888 feedback said of the packet of one SSRC with an RTP sequence number. The first report
    /// of a packet, received or not, stops counting it and every unreported packet sent before it in flight, of any
    /// SSRC.
    ///
    /// A packet reported not received may be reported received by a later, overlapping report: RFC 8888 section 3.1
    /// defines the R bit of `0` as "not yet received" and lets a later report update an earlier one, while a packet
    /// reported received stays received.
    ///
    /// @param ssrc        the SSRC
    /// @param rtpSequence the RTP sequence number
    /// @param received    whether the report says the packet was received
    /// @return [ReceivedResult#FIRST] for the first report of the packet, [ReceivedResult#LOST_BEFORE] when a report
    ///         says it was received after an earlier one said it was not, and [ReceivedResult#ABSENT] when the history
    ///         does not keep it or the report repeats what an earlier one said (or says not received of a received
    ///         packet), so the report is ignored
    ReceivedResult reportBySsrc(long ssrc, int rtpSequence, boolean received) {
        ssrcFeedbackSeen = true;
        var ring = ringOf(ssrc);
        if (ring == null) {
            return ReceivedResult.ABSENT;
        }
        var slot = rtpSequence & (SSRC_CAPACITY - 1);
        var packet = ring.packets[slot];
        if (packet == null || ring.sequences[slot] != rtpSequence) {
            return ReceivedResult.ABSENT;
        }
        var before = ring.named[slot];
        if (before == NAMED_RECEIVED || before == NAMED_LOST && !received) {
            return ReceivedResult.ABSENT;
        }
        ring.named[slot] = received ? NAMED_RECEIVED : NAMED_LOST;
        if (before == NAMED_LOST) {
            return ReceivedResult.LOST_BEFORE;
        }
        settleBySsrc(ring, slot, packet, rtpSequence);
        settleSsrcOnlyBelow(ring.ordinalsAfter[slot]);
        return ReceivedResult.FIRST;
    }

    /// Stops counting in flight a packet RFC 8888 feedback named for the first time, the older packets of its SSRC
    /// no feedback reported, and the packets with a transport-wide sequence number sent before it.
    private void settleBySsrc(SsrcRing ring, int slot, SentPacket packet, int rtpSequence) {
        if (ring.reported[slot]) {
            return;
        }
        ring.reported[slot] = true;
        if (packet.sequence() >= 0) {
            markReported(packet.sequence());
        } else {
            ssrcOnlyBytesInFlight -= packet.sizeBytes();
            ring.unreportedSsrcOnlyBytes -= packet.sizeBytes();
            var transportBefore = ring.transportSequencesBefore[slot];
            if (transportBefore >= 0) {
                settleThrough(transportBefore);
            }
        }
        for (var back = 1; back < SSRC_CAPACITY; back++) {
            var older = (rtpSequence - back) & 0xFFFF;
            var olderSlot = older & (SSRC_CAPACITY - 1);
            var olderPacket = ring.packets[olderSlot];
            if (olderPacket == null || ring.sequences[olderSlot] != older || ring.reported[olderSlot]) {
                break;
            }
            ring.reported[olderSlot] = true;
            if (olderPacket.sequence() < 0) {
                ssrcOnlyBytesInFlight -= olderPacket.sizeBytes();
                ring.unreportedSsrcOnlyBytes -= olderPacket.sizeBytes();
            }
        }
    }

    /// Stops counting in flight the packets without a transport-wide sequence number sent before the ordinal `bound`
    /// of [#ssrcOnlyOrder], of every SSRC; each entry is visited once over the life of the history.
    private void settleSsrcOnlyBelow(long bound) {
        var from = Math.max(ssrcOnlySettledBelow, nextSsrcOnlyOrdinal - SSRC_ONLY_ORDER_CAPACITY);
        for (var ordinal = from; ordinal < bound; ordinal++) {
            var order = (int) (ordinal & (SSRC_ONLY_ORDER_CAPACITY - 1));
            var packet = ssrcOnlyOrder[order];
            var ring = rings[ssrcOnlyOrderRings[order]];
            var slot = ssrcOnlyOrderSlots[order];
            ssrcOnlyOrder[order] = null;
            if (packet != null && ring.packets[slot] == packet && !ring.reported[slot]) {
                ring.reported[slot] = true;
                ssrcOnlyBytesInFlight -= packet.sizeBytes();
                ring.unreportedSsrcOnlyBytes -= packet.sizeBytes();
            }
        }
        ssrcOnlySettledBelow = Math.max(ssrcOnlySettledBelow, bound);
    }

    /// {@return the bytes sent and not yet reported by feedback, counting only the packets the feedback in use can
    /// report: those with a transport-wide sequence number, and every packet once RFC 8888 feedback arrived}
    long bytesInFlight() {
        return ssrcFeedbackSeen ? bytesInFlight + ssrcOnlyBytesInFlight : bytesInFlight;
    }
}
