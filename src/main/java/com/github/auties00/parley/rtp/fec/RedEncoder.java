package com.github.auties00.parley.rtp.fec;

import com.github.auties00.parley.rtp.session.RedundancySelector;

import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.Deque;

/// Builds the RED payloads of an audio stream: each payload carries the new frame as primary and up to `distance`
/// earlier frames as redundancy, the Opus RED scheme browsers use.
///
/// A previous frame is left out when its [RedundancySelector] leaves it out, when its timestamp offset or its length
/// does not fit its RED header block, or when the payload would then pass the encoder's largest payload size: the
/// newest earlier frames are offered first, and one that does not fit in the room left is skipped, so a large frame goes without redundancy rather than in a
/// packet longer than the path or the peer's receive buffer carries. A frame whose timestamp does not follow the
/// newest one remembered (a late or repeated frame, as a forwarding SFU sees after reordering upstream) carries
/// redundancy but is not remembered, so it never displaces a newer frame. An encoder is not thread-safe.
///
/// A sender that writes packets itself asks for [#headerLength(long,int)], writes the header straight into the
/// packet with [#writeHeader(int,long,int,ByteBuffer)], then the frame, and hands the frame to
/// [#remember(int,long,ByteBuffer,ByteBuffer)]: each redundant byte is then copied once, from the history into the
/// packet.
///
/// @spec https://www.rfc-editor.org/rfc/rfc2198.html RFC 2198: RTP Payload for Redundant Audio Data
public final class RedEncoder {
    private static final ByteBuffer EMPTY = ByteBuffer.allocate(0);

    private final int distance;
    private final int maxPayloadSize;
    private final RedundancySelector selector;
    private final Deque<Previous> history = new ArrayDeque<>();
    /// Whether [#cachedRepeated] holds the choice for [#cachedTimestamp] and [#cachedLength], so the header's length
    /// and its writing ask the selector once.
    private boolean cached;
    private long cachedTimestamp;
    private int cachedLength;
    private int cachedRepeated;

    private record Previous(int payloadType, long timestamp, ByteBuffer data) {
    }

    /// Creates an encoder.
    ///
    /// @param distance       how many earlier frames each payload repeats, `0..8`
    /// @param maxPayloadSize the largest RED payload, block headers, redundant copies and frame included, that
    ///                       carries redundancy; a frame too large to leave room for any is sent with the primary
    ///                       block alone, whatever its size
    /// @throws IllegalArgumentException if `distance` is out of range or `maxPayloadSize` is not positive
    public RedEncoder(int distance, int maxPayloadSize) {
        this(distance, maxPayloadSize, RedundancySelector.NEWEST_FIRST);
    }

    /// Creates an encoder whose payloads repeat the earlier frames `selector` picks.
    ///
    /// @param distance       how many earlier frames the encoder remembers, `0..8`
    /// @param maxPayloadSize the largest RED payload, block headers, redundant copies and frame included, that
    ///                       carries redundancy
    /// @param selector       which remembered frames a payload repeats
    /// @throws IllegalArgumentException if `distance` is out of range or `maxPayloadSize` is not positive
    public RedEncoder(int distance, int maxPayloadSize, RedundancySelector selector) {
        this.selector = java.util.Objects.requireNonNull(selector, "selector cannot be null");
        if (distance < 0 || distance > 8) {
            throw new IllegalArgumentException("distance must be in 0..8: " + distance);
        }
        if (maxPayloadSize <= 0) {
            throw new IllegalArgumentException("max payload size must be positive: " + maxPayloadSize);
        }
        this.distance = distance;
        this.maxPayloadSize = maxPayloadSize;
    }

    /// Encodes the next frame.
    ///
    /// @param payloadType the frame's payload type, `0..127`
    /// @param timestamp   the frame's RTP timestamp
    /// @param frame       the frame; its bytes are copied into the history
    /// @return the RED payload, a new heap buffer
    /// @throws IllegalArgumentException if `payloadType` is not in `0..127`
    public ByteBuffer encode(int payloadType, long timestamp, ByteBuffer frame) {
        Red.checkPayloadType(payloadType);
        var out = ByteBuffer.allocate(headerLength(timestamp, frame.remaining()) + frame.remaining());
        writeHeader(payloadType, timestamp, frame.remaining(), out);
        out.put(frame.duplicate()).flip();
        remember(payloadType, timestamp, EMPTY, frame);
        return out;
    }

    /// Encodes the part of the next RED payload before the frame itself, the block headers and the redundant copies
    /// of earlier frames ([Red#encodeHeader(List,int)]) that fit beside `frame`, and remembers the frame for the next payloads. The payload
    /// is this header followed by `frame`.
    ///
    /// @param payloadType the frame's payload type, `0..127`
    /// @param timestamp   the frame's RTP timestamp
    /// @param frame       the frame, copied into the history when the distance is positive
    /// @return the header, a new buffer
    /// @throws IllegalArgumentException if `payloadType` is not in `0..127`
    public ByteBuffer encodeHeader(int payloadType, long timestamp, ByteBuffer frame) {
        Red.checkPayloadType(payloadType);
        var header = ByteBuffer.allocate(headerLength(timestamp, frame.remaining()));
        writeHeader(payloadType, timestamp, frame.remaining(), header);
        remember(payloadType, timestamp, EMPTY, frame);
        return header.flip();
    }

    /// {@return the length of the header [#writeHeader(int,long,int,ByteBuffer)] writes for a frame of
    /// `frameLength` bytes with RTP timestamp `timestamp`: one byte for the primary block, and four plus the data of
    /// each earlier frame repeated}
    ///
    /// @param timestamp   the frame's RTP timestamp
    /// @param frameLength the length of the frame the header precedes
    public int headerLength(long timestamp, int frameLength) {
        cached = false;
        var repeated = repeated(timestamp, frameLength);
        var length = 1;
        var index = 0;
        for (var previous : history) {
            if ((repeated & 1 << index++) != 0) {
                length += 4 + previous.data().remaining();
            }
        }
        return length;
    }

    /// Writes the part of the next RED payload before the frame itself, the block headers and the redundant copies of
    /// earlier frames, into `destination` at its position, which advances by [#headerLength(long,int)]. The frame is
    /// not remembered: [#remember(int,long,ByteBuffer,ByteBuffer)] does that once it is written.
    ///
    /// @param payloadType the frame's payload type, `0..127`
    /// @param timestamp   the frame's RTP timestamp
    /// @param frameLength the length of the frame the header precedes, as given to [#headerLength(long,int)]
    /// @param destination the buffer written
    /// @throws IllegalArgumentException         if `payloadType` is not in `0..127`; nothing is written
    /// @throws java.nio.BufferOverflowException if `destination` has less room than [#headerLength(long,int)]
    public void writeHeader(int payloadType, long timestamp, int frameLength, ByteBuffer destination) {
        Red.checkPayloadType(payloadType);
        var repeated = repeated(timestamp, frameLength);
        var index = 0;
        for (var previous : history) {
            if ((repeated & 1 << index++) != 0) {
                var offset = (int) ((timestamp - previous.timestamp()) & 0xFFFFFFFFL);
                var rest = offset << 10 | previous.data().remaining();
                destination.put((byte) (0x80 | previous.payloadType())).put((byte) (rest >>> 16))
                        .put((byte) (rest >>> 8)).put((byte) rest);
            }
        }
        destination.put((byte) payloadType);
        index = 0;
        for (var previous : history) {
            if ((repeated & 1 << index++) != 0) {
                destination.put(previous.data().duplicate());
            }
        }
    }

    /// {@return the earlier frames the payload of a frame of `frameLength` bytes at `timestamp` repeats, bit `i` set
    /// for the `i`-th oldest frame remembered}
    ///
    /// The newest frames are offered to the selector first, each taken while its block still fits in the room the
    /// largest payload leaves; one that does not is skipped and an older, smaller one may still be taken. The choice
    /// [#headerLength(long,int)] made is kept for the same timestamp and length, so the header written next agrees
    /// with the length the sender reserved for it.
    private int repeated(long timestamp, int frameLength) {
        if (cached && cachedTimestamp == timestamp && cachedLength == frameLength) {
            return cachedRepeated;
        }
        var room = (long) maxPayloadSize - 1 - frameLength;
        var repeated = 0;
        var index = history.size();
        var age = 0;
        for (var iterator = history.descendingIterator(); iterator.hasNext() && room >= 4; age++) {
            var previous = iterator.next();
            index--;
            var length = previous.data().remaining();
            var choice = selector.select(age, (timestamp - previous.timestamp()) & 0xFFFFFFFFL, length,
                    (int) Math.min(room, Integer.MAX_VALUE));
            if (choice == RedundancySelector.Choice.STOP) {
                break;
            }
            var cost = 4 + length;
            if (choice == RedundancySelector.Choice.REPEAT && cost <= room && fits(previous, timestamp)) {
                repeated |= 1 << index;
                room -= cost;
            }
        }
        cached = true;
        cachedTimestamp = timestamp;
        cachedLength = frameLength;
        cachedRepeated = repeated;
        return repeated;
    }

    /// Remembers a frame for the next payloads, unless the distance is zero or its timestamp does not follow the
    /// newest frame remembered. The frame is `header` followed by `frame`, as a packetizer splits a payload header
    /// from the data; both are copied, into one buffer.
    ///
    /// @param payloadType the frame's payload type, `0..127`
    /// @param timestamp   the frame's RTP timestamp
    /// @param header      the first bytes of the frame, possibly empty
    /// @param frame       the rest of the frame
    /// @throws IllegalArgumentException if `payloadType` is not in `0..127`
    public void remember(int payloadType, long timestamp, ByteBuffer header, ByteBuffer frame) {
        Red.checkPayloadType(payloadType);
        if (distance > 0 && (history.isEmpty() || isLater(timestamp, history.getLast().timestamp()))) {
            var copy = ByteBuffer.allocate(header.remaining() + frame.remaining()).put(header.duplicate())
                    .put(frame.duplicate()).flip();
            history.addLast(new Previous(payloadType, timestamp, copy));
            while (history.size() > distance) {
                history.removeFirst();
            }
            cached = false;
        }
    }

    /// {@return whether an earlier frame fits a block of the payload of a frame at `timestamp`: its timestamp offset
    /// and its length fit their header fields}
    private static boolean fits(Previous previous, long timestamp) {
        var offset = (timestamp - previous.timestamp()) & 0xFFFFFFFFL;
        return offset > 0 && offset <= Red.MAX_TIMESTAMP_OFFSET && previous.data().remaining() <= Red.MAX_BLOCK_LENGTH;
    }

    /// {@return whether RTP timestamp `timestamp` follows `previous` in serial-number arithmetic}
    private static boolean isLater(long timestamp, long previous) {
        var difference = (timestamp - previous) & 0xFFFFFFFFL;
        return difference != 0 && difference < 0x80000000L;
    }

    /// Forgets the history, so the next payload carries no redundancy (after a discontinuity).
    public void reset() {
        history.clear();
        cached = false;
    }
}
