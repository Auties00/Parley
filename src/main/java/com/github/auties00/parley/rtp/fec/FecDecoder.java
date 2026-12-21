package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.rtp.ExtensionLayout;
import com.github.auties00.parley.rtp.RtpFormatException;
import com.github.auties00.parley.rtp.RtpPacket;
import com.github.auties00.parley.rtp.SequenceNumbers;

import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;

/// Recovers lost media packets of one stream from the FEC packets that protect it: ULPFEC and FlexFEC parity
/// payloads with flexible masks, RFC 8627 payloads with fixed columns and rows (`F=1`), and RFC 8627
/// retransmissions (`R=1`), which carry a lost packet whole.
///
/// The decoder keeps the media packets of the last [#MEDIA_WINDOW] sequence numbers, in a ring indexed by sequence
/// number, and the last [#FEC_WINDOW] FEC payloads that could not recover anything yet, each counting how many of
/// the packets it protects are held. A new media packet updates the count of the pending payloads that protect it,
/// and a payload that misses only one packet recovers it at once, so recoveries chain (a recovered packet can
/// complete another payload). A media packet or FEC payload longer than [#MAX_PACKET_LENGTH] is not kept, so a peer
/// cannot make the windows hold more than that many bytes per entry. A decoder is not thread-safe.
///
/// @spec https://www.rfc-editor.org/rfc/rfc5109.html RFC 5109: RTP Payload Format for Generic Forward Error Correction
/// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
public final class FecDecoder {
    /// The media sequence numbers kept for recovery, a power of two.
    public static final int MEDIA_WINDOW = 512;
    /// The FEC payloads kept while they cannot recover anything.
    public static final int FEC_WINDOW = 64;
    /// The longest media packet or FEC payload the decoder keeps: 2048 bytes, past every path MTU media is sent
    /// over, so the windows hold at most that many bytes per entry whatever the peer sends.
    public static final int MAX_PACKET_LENGTH = 2048;

    private final FecFormat format;
    private final long protectedSsrc;
    /// The framing the header extensions of the recovered packets are read with.
    private final ExtensionLayout layout;
    /// The bytes of the media packet of each kept sequence number, by `sequence & (MEDIA_WINDOW - 1)`.
    private final byte[][] media = new byte[MEDIA_WINDOW][];
    /// The byte ranges of each slot of [#media] read as zero, pairs of offset and length, or `null` for none; `null`
    /// itself until a packet with such ranges is stored, so a decoder that never sees one does not pay for the ring.
    private int[][] zeroed;
    /// The sequence number each slot of [#media] holds, or `-1` for an empty slot.
    private final int[] mediaSequence = new int[MEDIA_WINDOW];
    private final ArrayDeque<Pending> pending = new ArrayDeque<>();
    /// The headers of the FEC payload being added, read before its parity body is copied, so a payload that misses
    /// no packet, the usual case, is dropped without a copy.
    private final FecCodec.Header header = new FecCodec.Header();
    /// The sequence numbers whose packets arrived or were recovered and whose pending payloads still have to be
    /// told, a stack.
    private int[] arrivals = new int[8];
    private int arrivalCount;
    private int newest = -1;
    private long recovered;
    /// The FEC payloads that recovered nothing and never will, as [#discardedCount()] counts them.
    private long discarded;

    /// An FEC payload waiting for packets.
    private static final class Pending {
        final FecCodec.Parity parity;
        final int[] sequences;
        /// The offsets of [#sequences] from the first, ascending.
        final int[] offsets;
        /// The packets of [#sequences] held when last counted.
        int held;

        Pending(FecCodec.Parity parity, int[] sequences) {
            this.parity = parity;
            this.sequences = sequences;
            this.offsets = new int[sequences.length];
            for (var i = 0; i < sequences.length; i++) {
                offsets[i] = (sequences[i] - sequences[0]) & 0xFFFF;
            }
        }

        boolean protects(int sequence) {
            return Arrays.binarySearch(offsets, (sequence - sequences[0]) & 0xFFFF) >= 0;
        }

        int last() {
            return sequences[sequences.length - 1];
        }
    }

    /// Creates a decoder whose recovered packets are read with the RFC 8285 extension framing.
    ///
    /// @param format        the FEC format
    /// @param protectedSsrc the SSRC of the protected media stream
    public FecDecoder(FecFormat format, long protectedSsrc) {
        this(format, protectedSsrc, ExtensionLayout.RFC8285);
    }

    /// Creates a decoder whose recovered packets are read with `layout`, the framing the protected stream's header
    /// extensions use, so their elements are indexed as the received packets' are.
    ///
    /// @param format        the FEC format
    /// @param protectedSsrc the SSRC of the protected media stream
    /// @param layout        the framing of the protected stream's header extensions
    public FecDecoder(FecFormat format, long protectedSsrc, ExtensionLayout layout) {
        this.format = Objects.requireNonNull(format, "format cannot be null");
        this.layout = Objects.requireNonNull(layout, "layout cannot be null");
        this.protectedSsrc = protectedSsrc;
        Arrays.fill(mediaSequence, -1);
    }

    /// Records a received (or otherwise recovered) media packet.
    ///
    /// @param packet a packet of the protected stream, as protected (without RED encapsulation for ULPFEC); its
    ///               bytes are copied
    /// @return the packets this one let the decoder recover, new heap packets; usually empty
    public List<RtpPacket> addMedia(RtpPacket packet) {
        if (packet.ssrc() != protectedSsrc || packet.length() > MAX_PACKET_LENGTH || holds(packet.sequence())) {
            return List.of();
        }
        var bytes = new byte[packet.length()];
        packet.buffer().get(0, bytes);
        return addOwned(bytes);
    }

    /// Records a received media packet whose bytes the decoder takes over.
    ///
    /// @param packet the whole packet of the protected stream, as protected (without RED encapsulation for ULPFEC);
    ///               the decoder keeps the array, which the caller must not change afterwards
    /// @return the packets this one let the decoder recover, new heap packets; usually empty
    public List<RtpPacket> addOwned(byte[] packet) {
        return addShared(packet, null);
    }

    /// Records a received media packet whose array the decoder shares with other readers: it keeps the array and
    /// never changes it, and reads the `zeroed` ranges as zero bytes, as the values a sender stamps after computing
    /// its FEC (the transport-wide sequence number, the absolute send time, the transmission time offset, the pacer
    /// and network fields of `video-timing`) must be.
    ///
    /// @param packet the whole packet of the protected stream, as protected (without RED encapsulation for ULPFEC);
    ///               no one may change the array afterwards
    /// @param zeroed the byte ranges of `packet` read as zero, pairs of offset and length, or `null` for none; the
    ///               decoder keeps the array
    /// @return the packets this one let the decoder recover, new heap packets; usually empty
    public List<RtpPacket> addShared(byte[] packet, int[] zeroed) {
        Objects.requireNonNull(packet, "packet cannot be null");
        if (packet.length < RtpPacket.FIXED_HEADER_LENGTH || packet.length > MAX_PACKET_LENGTH) {
            return List.of();
        }
        var buffer = ByteBuffer.wrap(packet);
        var sequence = buffer.getShort(2) & 0xFFFF;
        if ((buffer.getInt(8) & 0xFFFFFFFFL) != protectedSsrc || holds(sequence) || isStale(sequence)) {
            return List.of();
        }
        store(sequence, packet, zeroed);
        return settle(sequence, null);
    }

    /// Records a received FEC packet: a FlexFEC packet of either format, or a ULPFEC packet sent under its own
    /// payload type rather than in RED.
    ///
    /// An RFC 8627 parity payload names the streams it protects in the CSRC list of its packet, one SN base and mask
    /// per CSRC, and its parity is the XOR of the packets of all of them. The decoder holds the packets of one stream
    /// only, so a parity packet whose CSRC list is not exactly the protected SSRC can recover nothing and is counted
    /// by [#discardedCount()]; a retransmission (`R=1`) names its SSRC in the packet it carries, which is checked
    /// instead.
    ///
    /// @param packet the FEC packet; it is not modified and not retained
    /// @return the packets this packet let the decoder recover, new heap packets
    /// @throws RtpFormatException if the payload is malformed or uses an unsupported FlexFEC variant
    /// @spec https://www.rfc-editor.org/rfc/rfc8627.html RFC 8627: RTP Payload Format for Flexible Forward Error Correction (FEC)
    public List<RtpPacket> addFec(RtpPacket packet) throws RtpFormatException {
        var payload = packet.payload();
        if (format == FecFormat.FLEXFEC && !FecCodec.isRetransmission(payload)
                && (packet.csrcCount() != 1 || packet.csrc(0) != protectedSsrc)) {
            discarded++;
            return List.of();
        }
        return addFec(payload);
    }

    /// Records a received FEC payload.
    ///
    /// A payload that cannot recover anything, now or later, is counted by [#discardedCount()]. An RFC 8627
    /// ([FecFormat#FLEXFEC]) parity payload does not carry the SSRCs it protects, which travel in its packet's CSRC
    /// list, so it is taken to protect this decoder's stream alone; a caller holding the packet passes it to
    /// [#addFec(RtpPacket)], which checks the list.
    ///
    /// @param payload the FEC payload: the RED block data for ULPFEC, the RTP payload of a FlexFEC packet; it is not
    ///                modified and not retained
    /// @return the packets this payload let the decoder recover, new heap packets
    /// @throws RtpFormatException if the payload is malformed or uses an unsupported FlexFEC variant
    public List<RtpPacket> addFec(ByteBuffer payload) throws RtpFormatException {
        try {
            return decodeFec(payload);
        } catch (RtpFormatException exception) {
            discarded++;
            throw exception;
        }
    }

    /// Records a received FEC payload, as [#addFec(ByteBuffer)] does, without counting a malformed one.
    private List<RtpPacket> decodeFec(ByteBuffer payload) throws RtpFormatException {
        if (payload.remaining() > MAX_PACKET_LENGTH) {
            discarded++;
            return List.of();
        }
        if (format == FecFormat.FLEXFEC && FecCodec.isRetransmission(payload)) {
            var bytes = FecCodec.decodeRetransmission(payload);
            var packet = RtpPacket.parseOwned(bytes, layout);
            if (packet.ssrc() != protectedSsrc || holds(packet.sequence()) || isStale(packet.sequence())) {
                discarded++;
                return List.of();
            }
            store(packet.sequence(), bytes, null);
            recovered++;
            var out = new ArrayList<RtpPacket>();
            out.add(packet);
            return settle(packet.sequence(), out);
        }
        FecCodec.parseHeader(format, payload, header);
        if (header.protectedSsrc >= 0 && header.protectedSsrc != protectedSsrc) {
            discarded++;
            return List.of();
        }
        if (header.count == 0) {
            discarded++;
            return List.of();
        }
        var held = count(header.sequences, header.count);
        if (held == header.count) {
            discarded++;
            return List.of();
        }
        var fec = new Pending(header.parity(payload), header.protectedSequences());
        fec.held = held;
        var missing = fec.sequences.length - held;
        if (missing > 1) {
            pending.addLast(fec);
            while (pending.size() > FEC_WINDOW) {
                pending.removeFirst();
                discarded++;
            }
            return List.of();
        }
        var out = new ArrayList<RtpPacket>();
        var sequence = recoverFrom(fec, out);
        if (sequence < 0) {
            discarded++;
            return out;
        }
        return settle(sequence, out);
    }

    /// {@return the number of packets recovered since the decoder was created}
    public long recoveredCount() {
        return recovered;
    }

    /// {@return the number of FEC payloads, since the decoder was created, that recovered nothing and never will}
    ///
    /// A payload is counted once, when the decoder lets it go: every packet it protects had arrived or been
    /// recovered, it fell out of the [#FEC_WINDOW] or [#MEDIA_WINDOW] before it could recover one, it protects
    /// another stream or no packet, it was malformed, or its parity rebuilt no valid packet. A payload that
    /// recovered a packet is never counted, and one still waiting for packets ([#pendingCount()]) not yet, so the
    /// count never decreases and never exceeds the payloads given to [#addFec(ByteBuffer)].
    ///
    /// @spec https://www.w3.org/TR/webrtc-stats/ Identifiers for WebRTC's Statistics API
    public long discardedCount() {
        return discarded;
    }

    /// {@return the number of FEC payloads waiting for packets, which may still recover one}
    public int pendingCount() {
        return pending.size();
    }

    private boolean holds(int sequence) {
        var slot = sequence & (MEDIA_WINDOW - 1);
        return mediaSequence[slot] == sequence && media[slot] != null;
    }

    /// {@return whether `sequence` is older than the [#MEDIA_WINDOW] sequence numbers the decoder keeps}
    ///
    /// Its slot belongs to a packet of the window, so storing it would evict that packet.
    private boolean isStale(int sequence) {
        return newest >= 0 && SequenceNumbers.difference(newest, sequence) >= MEDIA_WINDOW;
    }

    private void store(int sequence, byte[] packet, int[] zeroedRanges) {
        var slot = sequence & (MEDIA_WINDOW - 1);
        media[slot] = packet;
        if (zeroedRanges != null && zeroed == null) {
            zeroed = new int[MEDIA_WINDOW][];
        }
        if (zeroed != null) {
            zeroed[slot] = zeroedRanges;
        }
        mediaSequence[slot] = sequence;
        if (newest < 0 || SequenceNumbers.isNewer(sequence, newest)) {
            newest = sequence;
        }
    }

    /// {@return the packets of a payload the decoder holds}
    private int count(Pending fec) {
        return count(fec.sequences, fec.sequences.length);
    }

    /// {@return the packets the decoder holds of the first `length` sequence numbers of `sequences`}
    private int count(int[] sequences, int length) {
        var held = 0;
        for (var index = 0; index < length; index++) {
            if (holds(sequences[index])) {
                held++;
            }
        }
        return held;
    }

    /// Tells the pending payloads of the arrival of `sequence` and of every packet that arrival lets them recover.
    ///
    /// @param out the list recovered packets are added to, or `null` to create one when the first is
    /// @return `out`, or an empty list when nothing was recovered and `out` is `null`
    private List<RtpPacket> settle(int sequence, List<RtpPacket> out) {
        if (pending.isEmpty()) {
            return out == null ? List.of() : out;
        }
        push(sequence);
        while (arrivalCount > 0) {
            var arrived = arrivals[--arrivalCount];
            for (Iterator<Pending> iterator = pending.iterator(); iterator.hasNext(); ) {
                var fec = iterator.next();
                if (SequenceNumbers.difference(newest, fec.last()) > MEDIA_WINDOW) {
                    iterator.remove();
                    discarded++;
                    continue;
                }
                if (!fec.protects(arrived)) {
                    continue;
                }
                fec.held++;
                if (fec.sequences.length - fec.held > 1) {
                    continue;
                }
                // A packet counted earlier may have left the window since, so the last ones are counted again
                fec.held = count(fec);
                var missing = fec.sequences.length - fec.held;
                if (missing > 1) {
                    continue;
                }
                iterator.remove();
                if (missing == 0) {
                    discarded++;
                } else {
                    if (out == null) {
                        out = new ArrayList<>();
                    }
                    var rebuilt = recoverFrom(fec, out);
                    if (rebuilt >= 0) {
                        push(rebuilt);
                    } else {
                        discarded++;
                    }
                }
            }
        }
        return out == null ? List.of() : out;
    }

    private void push(int sequence) {
        if (arrivalCount == arrivals.length) {
            arrivals = Arrays.copyOf(arrivals, arrivalCount * 2);
        }
        arrivals[arrivalCount++] = sequence;
    }

    /// Rebuilds the one packet a payload misses, stores it and adds it to `out`.
    ///
    /// @return the sequence number of the packet rebuilt, or `-1` when the payload misses no packet or more than one,
    ///         misses one older than the [#MEDIA_WINDOW], or rebuilds no valid packet
    private int recoverFrom(Pending fec, List<RtpPacket> out) {
        var present = new byte[fec.sequences.length][];
        var presentZeroed = new int[fec.sequences.length][];
        var count = 0;
        var missing = -1;
        for (var sequence : fec.sequences) {
            if (holds(sequence)) {
                presentZeroed[count] = zeroed == null ? null : zeroed[sequence & (MEDIA_WINDOW - 1)];
                present[count++] = media[sequence & (MEDIA_WINDOW - 1)];
            } else if (missing < 0) {
                missing = sequence;
            } else {
                return -1;
            }
        }
        if (missing < 0 || isStale(missing)) {
            return -1;
        }
        try {
            var bytes = FecCodec.recover(fec.parity, present, presentZeroed, count, missing, protectedSsrc);
            var packet = RtpPacket.parseOwned(bytes, layout);
            store(missing, bytes, null);
            out.add(packet);
            recovered++;
            return missing;
        } catch (RtpFormatException ignored) {
            // A parity block that does not rebuild a valid packet protects nothing usable
            return -1;
        }
    }
}
