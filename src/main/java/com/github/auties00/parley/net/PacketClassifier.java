package com.github.auties00.parley.net;

import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Objects;

/// Classifies a datagram by its first byte, through a table of 256 class ids fixed when the classifier is built, so
/// classifying a packet costs one array load and allocates nothing.
///
/// Several protocols share one transport address by keeping their first bytes apart: RFC 7983 assigns the ranges
/// of STUN, ZRTP, DTLS, TURN channel data and RTP or RTCP, which [#RFC7983] maps to the standard class ids. A protocol
/// outside those ranges, such as a relay's own control messages or a test probe, gets a class id of its own from
/// [#CUSTOM_BASE] up through [Builder#route(int, int, int)]:
///
/// {@snippet lang = java :
/// int CONTROL = PacketClassifier.CUSTOM_BASE;
/// var classifier = PacketClassifier.builder(PacketClassifier.RFC7983)
///         .route(0x09, 0x09, CONTROL)
///         .build();
/// }
///
/// A first byte no range covers classifies as [#UNMATCHED], and so does an empty packet. The classifier only names
/// a class; what a class means is up to the layer that reads it: a [DatagramDemux] hands each class to a route of its
/// own, and the ICE, DTLS and SRTP layers that take a classifier document which classes they keep.
///
/// Classifiers are immutable and safe for use by several threads at once. Two classifiers are equal when they map
/// every first byte to the same class.
///
/// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
public final class PacketClassifier {
    /// The class of a packet whose first byte no range covers, and of an empty packet.
    public static final int UNMATCHED = -1;

    /// The class of STUN messages, first byte `0` to `3`.
    public static final int STUN = 0;

    /// The class of ZRTP packets, first byte `16` to `19`.
    public static final int ZRTP = 1;

    /// The class of DTLS records, first byte `20` to `63`.
    public static final int DTLS = 2;

    /// The class of TURN channel data messages, first byte `64` to `79`.
    public static final int TURN_CHANNEL = 3;

    /// The class of RTP and RTCP packets, first byte `128` to `191`.
    public static final int RTP_RTCP = 4;

    /// The first class id an application may give a protocol of its own; the ids between [#RTP_RTCP] and this one
    /// are reserved for standard classes.
    public static final int CUSTOM_BASE = 16;

    /// The largest class id.
    public static final int MAX_CLASS = 255;

    /// The RFC 7983 ranges: STUN `0` to `3`, ZRTP `16` to `19`, DTLS `20` to `63`, TURN channel data `64` to `79`, and
    /// RTP and RTCP `128` to `191`; every other first byte is [#UNMATCHED].
    ///
    /// @spec https://www.rfc-editor.org/rfc/rfc7983.html RFC 7983: Multiplexing Scheme Updates for Secure Real-time Transport Protocol (SRTP) Extension for Datagram Transport Layer Security (DTLS)
    public static final PacketClassifier RFC7983 = builder()
            .route(0, 3, STUN)
            .route(16, 19, ZRTP)
            .route(20, 63, DTLS)
            .route(64, 79, TURN_CHANNEL)
            .route(128, 191, RTP_RTCP)
            .build();

    /// The class of each first byte, indexed by the byte's unsigned value; never written after construction.
    final int[] table;

    /// The largest class id [#table] holds, or [#UNMATCHED] when it holds none.
    private final int maxClassId;

    private PacketClassifier(int[] table) {
        this.table = table;
        var max = UNMATCHED;
        for (var classId : table) {
            max = Math.max(max, classId);
        }
        this.maxClassId = max;
    }

    /// {@return a builder whose every first byte starts [#UNMATCHED]}
    public static Builder builder() {
        var table = new int[256];
        Arrays.fill(table, UNMATCHED);
        return new Builder(table);
    }

    /// {@return a builder that starts from the ranges of `base`}
    ///
    /// @param base the classifier to start from, such as [#RFC7983]
    public static Builder builder(PacketClassifier base) {
        Objects.requireNonNull(base, "base");
        return new Builder(base.table.clone());
    }

    /// {@return the class of a packet whose first byte is `firstByte`}
    ///
    /// @param firstByte the first byte; only its low eight bits are read
    public int classify(int firstByte) {
        return table[firstByte & 0xFF];
    }

    /// {@return the class of the packet between the buffer's position and its limit, [#UNMATCHED] when it is empty}
    ///
    /// The buffer's position and limit are not changed.
    ///
    /// @param packet the packet
    public int classify(ByteBuffer packet) {
        var position = packet.position();
        return position < packet.limit() ? table[packet.get(position) & 0xFF] : UNMATCHED;
    }

    /// {@return the class of the `length` bytes of `packet` from the absolute index `offset`, [#UNMATCHED] when
    /// `length` is not positive}
    ///
    /// The buffer's position and limit are neither read nor changed.
    ///
    /// @param packet the buffer holding the packet
    /// @param offset the absolute index of the packet's first byte
    /// @param length the packet's length in bytes
    /// @throws IndexOutOfBoundsException if `length` is positive and `offset` is not a valid index of `packet`
    public int classify(ByteBuffer packet, int offset, int length) {
        return length > 0 ? table[packet.get(offset) & 0xFF] : UNMATCHED;
    }

    /// {@return the largest class id any first byte maps to, or [#UNMATCHED] when every first byte is unmatched}
    public int maxClassId() {
        return maxClassId;
    }

    /// {@return whether some first byte maps to `classId`}
    ///
    /// @param classId the class id
    public boolean hasClass(int classId) {
        if (classId < 0 || classId > maxClassId) {
            return false;
        }
        for (var entry : table) {
            if (entry == classId) {
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof PacketClassifier that && Arrays.equals(table, that.table);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(table);
    }

    @Override
    public String toString() {
        var text = new StringBuilder("PacketClassifier[");
        var first = true;
        var start = 0;
        while (start < 256) {
            var end = start;
            while (end + 1 < 256 && table[end + 1] == table[start]) {
                end++;
            }
            if (table[start] != UNMATCHED) {
                if (!first) {
                    text.append(", ");
                }
                first = false;
                text.append(start).append('-').append(end).append('=').append(table[start]);
            }
            start = end + 1;
        }
        return text.append(']').toString();
    }

    /// Builds a [PacketClassifier] one range of first bytes at a time; a later range replaces what an earlier one
    /// mapped for the bytes they share.
    ///
    /// A builder is not safe for use by several threads at once.
    public static final class Builder {
        private final int[] table;

        private Builder(int[] table) {
            this.table = table;
        }

        /// Maps the first bytes from `from` to `to`, both included, to `classId`.
        ///
        /// @param from    the first byte of the range, `0` to `255`
        /// @param to      the last byte of the range, `from` to `255`
        /// @param classId a standard class ([#STUN], [#ZRTP], [#DTLS], [#TURN_CHANNEL] or [#RTP_RTCP]) or a custom
        ///                one, [#CUSTOM_BASE] to [#MAX_CLASS]
        /// @return this builder
        /// @throws IllegalArgumentException if the range is out of bounds or empty, or `classId` is neither a
        ///                                  standard nor a custom class
        public Builder route(int from, int to, int classId) {
            checkRange(from, to);
            if (classId < STUN || (classId > RTP_RTCP && classId < CUSTOM_BASE) || classId > MAX_CLASS) {
                throw new IllegalArgumentException("classId must be a standard class (0.." + RTP_RTCP
                        + ") or a custom one (" + CUSTOM_BASE + ".." + MAX_CLASS + "): " + classId);
            }
            Arrays.fill(table, from, to + 1, classId);
            return this;
        }

        /// Makes the first bytes from `from` to `to`, both included, [#UNMATCHED] again.
        ///
        /// @param from the first byte of the range, `0` to `255`
        /// @param to   the last byte of the range, `from` to `255`
        /// @return this builder
        /// @throws IllegalArgumentException if the range is out of bounds or empty
        public Builder unroute(int from, int to) {
            checkRange(from, to);
            Arrays.fill(table, from, to + 1, UNMATCHED);
            return this;
        }

        /// {@return the classifier of the ranges mapped so far}; the builder may go on and build others
        public PacketClassifier build() {
            return new PacketClassifier(table.clone());
        }

        private static void checkRange(int from, int to) {
            if (from < 0 || to > 255 || from > to) {
                throw new IllegalArgumentException("the range must be within 0..255 and not empty: " + from + ".."
                        + to);
            }
        }
    }
}
