package com.github.auties00.parley.rtp.session;

import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.SequenceNumbers;

import java.nio.ByteBuffer;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/// Rewrites the packets of several source streams into one continuous output stream: the SFU helper that forwards
/// one simulcast layer at a time to a receiver and switches layers without the receiver seeing a new stream.
///
/// The output keeps one SSRC, a sequence number space without gaps or jumps across switches (gaps from loss
/// upstream are kept, so the receiver still NACKs them) and a timestamp line that advances by the wall time between
/// the last packet of the old source and the first of the new one. A switch requested with [#switchTo(long)] takes
/// effect at the next packet of the new source passed as a switch point (the first packet of a key frame, which the
/// payload format tells), so the receiver's decoder can start on it; until then the old source keeps flowing.
///
/// A packet of the active source left out on purpose, as when the forwarding unit thins a stream to the temporal or
/// spatial layers a receiver can take, is passed to [#drop(RtpPacket)] instead: the packets after it move down to
/// close its number, so the receiver sees no gap to NACK and the sender, whose history never held the packet, is
/// asked for nothing it cannot resend.
///
/// Only the fixed header is rewritten. Header extensions, payload descriptors (VP8 picture id and TL0PICIDX, the AV1
/// dependency descriptor's frame number) and RTCP are the caller's to translate; [#sourceOf(int)] maps a NACKed
/// output sequence number back to the source packet.
///
/// A rewriter is not thread-safe.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7667.html RFC 7667: RTP Topologies
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html RFC 3550: RTP: A Transport Protocol for Real-Time Applications
public final class RtpStreamRewriter {
    /// The output sequence numbers remembered for [#sourceOf(int)].
    public static final int SOURCE_WINDOW = 2048;

    /// The reservations and drops remembered, so a late source packet sent before them keeps the sequence offset it
    /// had: enough for the separate drop runs of more than a minute of a stream thinned to its base temporal layer.
    static final int MAX_ADJUSTMENTS = 1024;

    /// How many sequence numbers a source packet may trail the newest one and still be forwarded: a quarter of the
    /// sequence space, well inside the half serial-number arithmetic can order.
    public static final int MAX_LATENESS = 0x4000;

    private final long outputSsrc;
    private final int clockRate;
    private long activeSource = -1;
    private long pendingSource = -1;
    private int sequenceOffset;
    private long timestampOffset;
    private int switchBase;
    private boolean started;
    private boolean anchored;
    private int initialSequence;
    private long initialTimestamp;
    private int lastSequence;
    private int lastSourceSequence;
    private long lastTimestamp;
    private long lastArrivalNanos;
    private final long[] sources = new long[SOURCE_WINDOW];
    private final int[] sourceSequences = new int[SOURCE_WINDOW];
    private final int[] outputSequences = new int[SOURCE_WINDOW];
    /// The first source sequence number each remembered reservation or drop run shifted, oldest first, in a ring of
    /// [#MAX_ADJUSTMENTS] starting at `reservationStart`.
    private final int[] reservationFrom = new int[MAX_ADJUSTMENTS];
    /// The sequence offset of the source packets before each remembered reservation or drop run.
    private final int[] reservationOffset = new int[MAX_ADJUSTMENTS];
    private int reservationStart;
    private int reservationCount;
    /// Whether an adjustment was forgotten since the last switch, so a packet older than `forgottenFrom` cannot be
    /// mapped.
    private boolean reservationsForgotten;
    /// The first source sequence number the newest forgotten adjustment shifted.
    private int forgottenFrom;
    /// The source sequence number of the last packet dropped while the newest adjustment is the run of drops it
    /// ends, so a drop right after it extends the run; `-1` otherwise.
    private int dropRunEnd = -1;

    /// The source packet an output sequence number came from.
    ///
    /// @param ssrc     the source SSRC
    /// @param sequence the source sequence number
    public record SourcePacket(long ssrc, int sequence) {
    }

    private RtpStreamRewriter(long outputSsrc, int clockRate) {
        this.outputSsrc = outputSsrc;
        this.clockRate = clockRate;
        java.util.Arrays.fill(outputSequences, -1);
    }

    /// Creates a rewriter.
    ///
    /// @param outputSsrc the SSRC of the output stream, an unsigned 32-bit value
    /// @param clockRate  the RTP clock rate shared by the sources, in hertz
    /// @return the rewriter, forwarding nothing until the first [#switchTo(long)]
    /// @throws IllegalArgumentException if a value is out of range
    public static RtpStreamRewriter create(long outputSsrc, int clockRate) {
        SessionChecks.ssrc(outputSsrc, "outputSsrc");
        SessionChecks.clockRate(clockRate);
        return new RtpStreamRewriter(outputSsrc, clockRate);
    }

    /// {@return the output SSRC}
    public long outputSsrc() {
        return outputSsrc;
    }

    /// {@return the source currently forwarded, if any}
    public OptionalLong activeSource() {
        return activeSource < 0 ? OptionalLong.empty() : OptionalLong.of(activeSource);
    }

    /// Requests a switch to another source at its next switch point.
    ///
    /// @param sourceSsrc the source SSRC; requesting the active source cancels a pending switch
    public void switchTo(long sourceSsrc) {
        SessionChecks.ssrc(sourceSsrc, "sourceSsrc");
        pendingSource = sourceSsrc == activeSource ? -1 : sourceSsrc;
    }

    /// Makes the active source start again at its next switch point, as a source switched to would: its packets
    /// before that are not forwarded, and the first one forwarded continues the output spaces from the newest
    /// output packet, so the source packets this rewriter never saw leave no gap. Does nothing before a source is
    /// active.
    void restart() {
        if (activeSource >= 0) {
            pendingSource = activeSource;
            activeSource = -1;
        }
    }

    /// Rewrites one source packet.
    ///
    /// @param packet       a packet of any source
    /// @param switchPoint  whether a decoder can start at the packet (the first packet of a key frame)
    /// @param arrivalNanos when the packet arrived, in nanoseconds of any monotonic clock
    /// @param tailroom     spare bytes to leave after the rewritten packet, such as the SRTP overhead
    /// @return the rewritten packet in a new heap buffer, positioned at zero, or empty when the packet is not
    ///         forwarded (another source, older than the switch to its source, or more than [#MAX_LATENESS]
    ///         sequence numbers behind the newest packet of its source)
    public Optional<ByteBuffer> rewrite(RtpPacket packet, boolean switchPoint, long arrivalNanos, int tailroom) {
        Objects.requireNonNull(packet, "packet cannot be null");
        if (tailroom < 0) {
            throw new IllegalArgumentException("tailroom cannot be negative: " + tailroom);
        }
        var mapped = map(packet, switchPoint, arrivalNanos);
        if (mapped.isEmpty()) {
            return Optional.empty();
        }
        var out = ByteBuffer.allocate(packet.length() + tailroom);
        out.put(packet.buffer());
        out.putShort(2, (short) mapped.get().sequence());
        out.putInt(4, (int) mapped.get().timestamp());
        out.putInt(8, (int) outputSsrc);
        out.flip();
        return Optional.of(out);
    }

    /// The output sequence number and timestamp a source packet maps to.
    ///
    /// @param sequence  the output sequence number
    /// @param timestamp the output timestamp
    /// @param repeated  whether the same source packet was already mapped to this number (a duplicate)
    record Mapped(int sequence, long timestamp, boolean repeated) {
    }

    /// Makes the output start at a given sequence number and timestamp, so it continues a stream that sent before
    /// the rewriter forwarded anything; ignored once a packet was forwarded.
    ///
    /// @param sequence  the first output sequence number
    /// @param timestamp the first output timestamp
    void startAt(int sequence, long timestamp) {
        if (!started) {
            initialSequence = sequence & 0xFFFF;
            initialTimestamp = timestamp & 0xFFFFFFFFL;
            anchored = true;
        }
    }

    /// Maps one source packet to the output spaces, advancing the switch state as [#rewrite] does, without copying
    /// the packet.
    ///
    /// @param packet       a packet of any source
    /// @param switchPoint  whether a decoder can start at the packet
    /// @param arrivalNanos when the packet arrived
    /// @return the output numbers, or empty when the packet is not forwarded
    Optional<Mapped> map(RtpPacket packet, boolean switchPoint, long arrivalNanos) {
        return map(packet, switchPoint, arrivalNanos, clockRate);
    }

    /// Maps one source packet as [#map(RtpPacket, boolean, long)] does, counting the time between the last output
    /// packet and a switched-to source's first one at `lastClockRate`, the rate of the last output packet's
    /// timestamp, which differs from the rate the rewriter was created with when it was an alternative payload type.
    ///
    /// @param lastClockRate the clock rate of the last output packet's timestamp, in hertz
    Optional<Mapped> map(RtpPacket packet, boolean switchPoint, long arrivalNanos, int lastClockRate) {
        if (packet.ssrc() == pendingSource && switchPoint) {
            if (!started && anchored) {
                sequenceOffset = (initialSequence - packet.sequence()) & 0xFFFF;
                timestampOffset = (initialTimestamp - packet.timestamp()) & 0xFFFFFFFFL;
            } else if (started) {
                sequenceOffset = (lastSequence + 1 - packet.sequence()) & 0xFFFF;
                var elapsed = Math.max(0, arrivalNanos - lastArrivalNanos);
                var ticks = Math.max(1, (elapsed / 1_000_000_000L) * lastClockRate
                        + (elapsed % 1_000_000_000L) * lastClockRate / 1_000_000_000L);
                timestampOffset = (lastTimestamp + ticks - packet.timestamp()) & 0xFFFFFFFFL;
            }
            activeSource = pendingSource;
            pendingSource = -1;
            switchBase = packet.sequence();
            lastSourceSequence = packet.sequence();
            reservationCount = 0;
            reservationsForgotten = false;
            dropRunEnd = -1;
        }
        if (packet.ssrc() != activeSource) {
            return Optional.empty();
        }
        advanceFloor(SequenceNumbers.isNewer(packet.sequence(), lastSourceSequence) ? packet.sequence()
                : lastSourceSequence);
        if (SequenceNumbers.isNewer(switchBase, packet.sequence())) {
            return Optional.empty();
        }
        var offset = offsetOf(packet.sequence());
        if (offset < 0) {
            return Optional.empty();
        }
        var sequence = (packet.sequence() + offset) & 0xFFFF;
        var timestamp = (packet.timestamp() + timestampOffset) & 0xFFFFFFFFL;
        if (!started || SequenceNumbers.isNewer(packet.sequence(), lastSourceSequence)) {
            // The newest source packet seen, forwarded here or dropped; a late packet filling its own gap is not
            lastSourceSequence = packet.sequence();
            dropRunEnd = -1;
        }
        if (!started || SequenceNumbers.isNewer(sequence, lastSequence)) {
            lastSequence = sequence;
            lastTimestamp = timestamp;
            lastArrivalNanos = arrivalNanos;
            started = true;
        }
        var slot = sequence % SOURCE_WINDOW;
        var repeated = outputSequences[slot] == sequence && sources[slot] == packet.ssrc()
                && sourceSequences[slot] == packet.sequence();
        sources[slot] = packet.ssrc();
        sourceSequences[slot] = packet.sequence();
        outputSequences[slot] = sequence;
        return Optional.of(new Mapped(sequence, timestamp, repeated));
    }

    /// {@return the sequence offset of a source packet of the active source, or `-1` when it precedes every
    /// remembered reservation and one was forgotten}
    ///
    /// A packet sent before a reservation keeps the offset it had then, so a late packet fills its own gap rather
    /// than landing on a reserved number.
    private int offsetOf(int sourceSequence) {
        var offset = sequenceOffset;
        for (var index = reservationCount - 1; index >= 0; index--) {
            var slot = (reservationStart + index) % MAX_ADJUSTMENTS;
            if (!SequenceNumbers.isNewer(reservationFrom[slot], sourceSequence)) {
                return offset;
            }
            offset = reservationOffset[slot];
        }
        return reservationsForgotten && SequenceNumbers.isNewer(forgottenFrom, sourceSequence) ? -1 : offset;
    }

    /// Keeps the oldest source sequence number still forwarded (`switchBase`) and the remembered reservations
    /// within [#MAX_LATENESS] of `newestSource`, so serial-number arithmetic keeps telling them apart from new
    /// packets: a source packet later than that is dropped.
    private void advanceFloor(int newestSource) {
        if ((short) (newestSource - switchBase) > MAX_LATENESS) {
            switchBase = (newestSource - MAX_LATENESS) & 0xFFFF;
        }
        while (reservationCount > 0 && (short) (newestSource - reservationFrom[reservationStart]) > MAX_LATENESS) {
            forget();
        }
        if (reservationsForgotten && !SequenceNumbers.isNewer(forgottenFrom, switchBase)) {
            reservationsForgotten = false;
        }
    }

    /// Forgets the oldest remembered reservation.
    private void forget() {
        forgottenFrom = reservationFrom[reservationStart];
        reservationStart = (reservationStart + 1) % MAX_ADJUSTMENTS;
        reservationCount--;
        reservationsForgotten = true;
    }

    /// Leaves out a packet of the active source on purpose, closing its output sequence number: the source packets
    /// after it move down by one, and older ones keep their numbers.
    ///
    /// Only a packet newer than every packet of the source forwarded or dropped so far can be closed over; an older
    /// one already has a number the packets after it count on, so its gap stays and the receiver may NACK it. A
    /// packet dropped once must be dropped again whenever it is seen again (a duplicate or an upstream
    /// retransmission): rewritten instead, it would take the number of the packet after it.
    ///
    /// @param packet a packet of any source
    /// @return whether its number was closed: `false` for a packet of another source, before the first forwarded
    ///         packet, or not newer than the newest packet of the source seen
    public boolean drop(RtpPacket packet) {
        Objects.requireNonNull(packet, "packet cannot be null");
        var sequence = packet.sequence();
        if (!started || packet.ssrc() != activeSource || !SequenceNumbers.isNewer(sequence, lastSourceSequence)) {
            return false;
        }
        advanceFloor(sequence);
        if (dropRunEnd != ((sequence - 1) & 0xFFFF)) {
            addAdjustment(sequence);
        }
        sequenceOffset = (sequenceOffset - 1) & 0xFFFF;
        lastSourceSequence = sequence;
        dropRunEnd = sequence;
        return true;
    }

    /// Remembers that the source packets from `fromSequence` on take a new offset, the current one applying to the
    /// older ones.
    private void addAdjustment(int fromSequence) {
        if (reservationCount == MAX_ADJUSTMENTS) {
            forget();
        }
        var slot = (reservationStart + reservationCount) % MAX_ADJUSTMENTS;
        reservationFrom[slot] = fromSequence & 0xFFFF;
        reservationOffset[slot] = sequenceOffset;
        reservationCount++;
    }

    /// {@return whether a source packet was forwarded, so [#reserve(int)] has a newest output number to follow}
    boolean started() {
        return started;
    }

    /// Reserves output sequence numbers at the one the next source packet would take, for packets the output stream
    /// adds between source packets (ULPFEC repair packets share the media sequence space); the source packets newer
    /// than the newest one forwarded or dropped move up by `count`, and older ones keep their numbers, so the
    /// reserved numbers never fall in a gap a late source packet still fills.
    ///
    /// @param count the sequence numbers to reserve, positive
    /// @return the first reserved output sequence number
    /// @throws IllegalStateException if nothing was forwarded yet
    int reserve(int count) {
        if (!started) {
            throw new IllegalStateException("nothing was forwarded yet");
        }
        if (count <= 0) {
            throw new IllegalArgumentException("count must be positive: " + count);
        }
        var first = (lastSourceSequence + 1 + sequenceOffset) & 0xFFFF;
        addAdjustment(lastSourceSequence + 1);
        dropRunEnd = -1;
        sequenceOffset = (sequenceOffset + count) & 0xFFFF;
        for (var index = 0; index < count; index++) {
            outputSequences[((first + index) & 0xFFFF) % SOURCE_WINDOW] = -1;
        }
        lastSequence = (first + count - 1) & 0xFFFF;
        return first;
    }

    /// {@return the source packet an output sequence number was rewritten from, while it is among the last
    /// [#SOURCE_WINDOW]}
    ///
    /// @param outputSequence an output sequence number, `0..65535`
    public Optional<SourcePacket> sourceOf(int outputSequence) {
        var slot = (outputSequence & 0xFFFF) % SOURCE_WINDOW;
        if (outputSequences[slot] != (outputSequence & 0xFFFF)) {
            return Optional.empty();
        }
        return Optional.of(new SourcePacket(sources[slot], sourceSequences[slot]));
    }
}
