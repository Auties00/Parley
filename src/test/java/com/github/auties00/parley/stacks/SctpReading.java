package com.github.auties00.parley.stacks;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;

/// The test's own reading of plain SCTP packets, written from RFC 9260 section 3, RFC 3758 section 3.2 and RFC 8260
/// section 2, never from Parley's codec: the chunks of a packet, the DATA and I-DATA chunks, and the FORWARD TSN and
/// I-FORWARD-TSN chunks. Both forms are read alike, since two stacks that support user message interleaving (pion/sctp
/// and Parley do) negotiate I-DATA and never send a DATA chunk.
///
/// A packet is a 12-byte common header (source port, destination port, verification tag, checksum) followed by
/// chunks; a chunk is a type byte, a flags byte, a 16-bit length that counts its 4-byte header and its value but not
/// the padding, and its value, padded to a multiple of 4 bytes.
final class SctpReading {
    /// The DATA chunk type (RFC 9260 section 3.3.1).
    static final int DATA = 0;

    /// The FORWARD TSN chunk type (RFC 3758 section 3.2).
    static final int FORWARD_TSN = 192;

    /// The I-DATA chunk type (RFC 8260 section 2.1).
    static final int I_DATA = 64;

    /// The I-FORWARD-TSN chunk type (RFC 8260 section 2.3.1).
    static final int I_FORWARD_TSN = 194;

    /// The E bit of a DATA chunk: the last fragment of a message (RFC 9260 section 3.3.1).
    static final int ENDING = 0x01;

    /// The B bit of a DATA chunk: the first fragment of a message.
    static final int BEGINNING = 0x02;

    /// The U bit of a DATA chunk: an unordered message.
    static final int UNORDERED = 0x04;

    private static final int COMMON_HEADER = 12;

    private SctpReading() {
    }

    /// One chunk.
    ///
    /// @param type  the chunk type
    /// @param flags the chunk flags
    /// @param value the bytes after the 4-byte chunk header, without padding
    record Chunk(int type, int flags, byte[] value) {
        /// {@return the chunk as a DATA or I-DATA chunk, or empty when it is another type}
        ///
        /// A DATA chunk's value is the TSN, the stream, the stream sequence number and the PPID, then the user data
        /// (RFC 9260 section 3.3.1); an I-DATA chunk's is the TSN, the stream, two reserved bytes, the message
        /// identifier, and the PPID on the first fragment or the fragment sequence number on the others, then the
        /// user data (RFC 8260 section 2.1).
        ///
        /// @throws AssertionError if it is shorter than its fixed bytes
        Optional<Data> data() {
            if (type != DATA && type != I_DATA) {
                return Optional.empty();
            }
            var fixed = type == DATA ? 12 : 16;
            if (value.length < fixed) {
                throw new AssertionError("a chunk of type " + type + " with " + value.length + " value bytes, fewer "
                        + "than its " + fixed + " fixed ones (RFC 9260 3.3.1, RFC 8260 2.1)");
            }
            var sequence = type == DATA ? u16(value, 6) : u32(value, 8);
            var ppid = type == DATA ? u32(value, 8) : (flags & BEGINNING) != 0 ? u32(value, 12) : -1;
            return Optional.of(new Data(type == I_DATA, u32(value, 0), u16(value, 4), sequence, ppid, flags,
                    Arrays.copyOfRange(value, fixed, value.length)));
        }

        /// {@return the new cumulative TSN of a FORWARD TSN or I-FORWARD-TSN chunk, or empty when it is another
        /// type; both start with it (RFC 3758 section 3.2, RFC 8260 section 2.3.1)}
        ///
        /// @throws AssertionError if it is shorter than its 4 fixed bytes
        Optional<Long> forwardTsn() {
            if (type != FORWARD_TSN && type != I_FORWARD_TSN) {
                return Optional.empty();
            }
            if (value.length < 4) {
                throw new AssertionError("a chunk of type " + type + " with " + value.length + " value bytes, fewer "
                        + "than the new cumulative TSN (RFC 3758 3.2, RFC 8260 2.3.1)");
            }
            return Optional.of(u32(value, 0));
        }
    }

    /// A DATA chunk (RFC 9260 section 3.3.1) or I-DATA chunk (RFC 8260 section 2.1).
    ///
    /// @param interleaved whether it is an I-DATA chunk
    /// @param tsn         its transmission sequence number
    /// @param stream      its stream identifier
    /// @param sequence    its stream sequence number, or the message identifier of an I-DATA chunk
    /// @param ppid        its payload protocol identifier, or `-1` for an I-DATA chunk that is not a first fragment
    /// @param flags       its flags ([#UNORDERED], [#BEGINNING], [#ENDING])
    /// @param userData    its user data
    record Data(boolean interleaved, long tsn, int stream, long sequence, long ppid, int flags, byte[] userData) {
        /// {@return whether the chunk carries a whole message, first and last fragment at once}
        boolean whole() {
            return (flags & (BEGINNING | ENDING)) == (BEGINNING | ENDING);
        }
    }

    /// {@return the chunks of a packet, in order}
    ///
    /// @throws AssertionError if the packet is shorter than its common header or a chunk runs past its end
    static List<Chunk> chunks(byte[] packet) {
        if (packet.length < COMMON_HEADER) {
            throw new AssertionError("an SCTP packet of " + packet.length + " bytes, shorter than the common header "
                    + "of RFC 9260 3.1");
        }
        var result = new ArrayList<Chunk>();
        var offset = COMMON_HEADER;
        while (offset + 4 <= packet.length) {
            var type = packet[offset] & 0xFF;
            var flags = packet[offset + 1] & 0xFF;
            var length = u16(packet, offset + 2);
            if (length < 4 || offset + length > packet.length) {
                throw new AssertionError("a chunk of type " + type + " with length " + length + " at offset " + offset
                        + " of a " + packet.length + "-byte packet (RFC 9260 3.2)");
            }
            result.add(new Chunk(type, flags, Arrays.copyOfRange(packet, offset + 4, offset + length)));
            offset += (length + 3) & ~3;
        }
        return result;
    }

    /// {@return the DATA and I-DATA chunks of a packet, in order}
    static List<Data> dataChunks(byte[] packet) {
        var result = new ArrayList<Data>();
        for (var chunk : chunks(packet)) {
            chunk.data().ifPresent(result::add);
        }
        return result;
    }

    /// {@return the new cumulative TSNs of the FORWARD TSN and I-FORWARD-TSN chunks of a packet, in order}
    static List<Long> forwardTsns(byte[] packet) {
        var result = new ArrayList<Long>();
        for (var chunk : chunks(packet)) {
            chunk.forwardTsn().ifPresent(result::add);
        }
        return result;
    }

    /// {@return whether TSN `a` is at or after TSN `b` in the serial number arithmetic of RFC 1982 on 32 bits, which
    /// RFC 9260 section 1.6 prescribes for TSNs}
    static boolean atOrAfter(long a, long b) {
        return ((a - b) & 0xFFFFFFFFL) < 0x80000000L;
    }

    private static int u16(byte[] bytes, int offset) {
        return ((bytes[offset] & 0xFF) << 8) | (bytes[offset + 1] & 0xFF);
    }

    private static long u32(byte[] bytes, int offset) {
        return ((long) (bytes[offset] & 0xFF) << 24) | ((bytes[offset + 1] & 0xFF) << 16)
                | ((bytes[offset + 2] & 0xFF) << 8) | (bytes[offset + 3] & 0xFF);
    }
}
