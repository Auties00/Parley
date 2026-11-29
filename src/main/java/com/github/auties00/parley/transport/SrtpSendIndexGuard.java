package com.github.auties00.parley.transport;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/// Refuses to send an RTP packet protected under an SRTP index already used for different bytes, for the encrypting
/// suites whose send replay protection the srtp library leaves off so that a NACK answered without RTX can resend a
/// packet under its original index.
///
/// Encrypting two different packets under one index and key reuses the AES-CM keystream, so the XOR of the two
/// ciphertexts is the XOR of the two plaintexts (RFC 3711 section 9.1), and under AES-GCM it also repeats the nonce,
/// which gives away the authentication key (RFC 7714 section 14.1). A resend of the same bytes is harmless, since it
/// produces the same packet, and is told apart by its authentication tag: the tag is a keyed MAC of the ciphertext,
/// so the same bytes under the same index give the same tag, and other bytes another one, except with the chance of
/// a tag collision (`2^-64` for the 80-bit and 128-bit tags, of which the guard keeps 64 bits, and `2^-32` for the
/// 32-bit ones). A peer whose packets are forwarded cannot aim for a collision, because it does not know the key.
///
/// So the guard costs nothing for a packet sent once: [#admit(ByteBuffer, int)] reads its sequence number and SSRC,
/// and [#commit(ByteBuffer)] keeps the tag of the protected packet. Only a repeated index costs a second protection,
/// into a scratch buffer, whose tag [#matches(ByteBuffer)] compares before anything is sent. An index older than the
/// [#WINDOW] last ones of its SSRC cannot be checked and is refused, as the library's own window refuses one when send
/// replay protection is on. Each SSRC costs two arrays of [#WINDOW] longs, kept like the SRTP context of the SSRC
/// itself, whose index restarting would reuse keystream, until [#remove(long)] drops it for an SSRC the transport
/// retired and refuses from then on.
///
/// Not thread-safe: [SrtpTransport] calls it under its protection lock.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3711.html RFC 3711: The Secure Real-time Transport Protocol (SRTP)
/// @spec https://www.rfc-editor.org/rfc/rfc7714.html RFC 7714: AES-GCM Authenticated Encryption in the Secure Real-time Transport Protocol (SRTP)
final class SrtpSendIndexGuard {
    /// The indexes of each SSRC whose tag is kept, a power of two.
    static final int WINDOW = 1024;

    /// The outcome of [#admit(ByteBuffer, int)].
    enum Admission {
        /// The index was never protected: protect the packet, then [#commit(ByteBuffer)] it.
        NEW,
        /// The index was protected before: protect the packet apart and send it only if [#matches(ByteBuffer)].
        REPEAT,
        /// The index is older than the window, or before the first index of the SSRC: refuse the packet.
        OLD
    }

    /// The bytes of an authentication tag the guard keeps, at most 8.
    private final int tagBytes;

    /// The sources by SSRC, an open-addressing table whose length is a power of two.
    private Source[] sources = new Source[8];

    /// The sources in [#sources].
    private int size;

    /// The source of the packet [#admit(ByteBuffer, int)] last answered for.
    private Source pendingSource;

    /// The index of that packet.
    private long pendingIndex;

    /// Creates a guard for protected packets that end with an authentication tag of `tagLength` bytes.
    ///
    /// @throws IllegalArgumentException if `tagLength` is smaller than 4
    SrtpSendIndexGuard(int tagLength) {
        if (tagLength < 4) {
            throw new IllegalArgumentException("an authentication tag of " + tagLength
                    + " bytes cannot tell packets apart");
        }
        this.tagBytes = Math.min(tagLength, Long.BYTES);
    }

    /// Decides whether the plain RTP packet at `offset` in `packet` may be protected under the index its sequence
    /// number maps to, reading only its header and leaving the buffer untouched.
    ///
    /// @param packet a plain RTP packet of at least 12 bytes
    /// @param offset the absolute offset of the packet
    Admission admit(ByteBuffer packet, int offset) {
        var ssrc = networkInt(packet, offset + 8);
        var sequence = networkShort(packet, offset + 2);
        var source = source(ssrc);
        long index;
        var repeat = false;
        if (source.highest < 0) {
            index = sequence;
        } else {
            // RFC 3711 Appendix A, as the srtp library guesses the index: a difference of exactly 2^15 lies ahead
            // when the highest sequence number is below 2^15 and behind otherwise
            var highestSequence = (int) (source.highest & 0xFFFF);
            var rollover = source.highest >>> 16;
            if (highestSequence < 0x8000) {
                if (sequence - highestSequence > 0x8000) {
                    rollover--;
                }
            } else if (highestSequence - 0x8000 > sequence) {
                rollover++;
            }
            index = (rollover << 16) | sequence;
            if (index < 0) {
                return Admission.OLD;
            }
            if (index <= source.highest) {
                if (source.highest - index >= WINDOW) {
                    return Admission.OLD;
                }
                repeat = source.indexes[(int) (index & (WINDOW - 1))] == index;
            }
        }
        pendingSource = source;
        pendingIndex = index;
        return repeat ? Admission.REPEAT : Admission.NEW;
    }

    /// Records the tag of the packet [#admit(ByteBuffer, int)] last answered [Admission#NEW] for, once it is
    /// protected.
    ///
    /// @param protectedPacket the protected packet, from its position to its limit
    void commit(ByteBuffer protectedPacket) {
        var source = pendingSource;
        if (source == null) {
            return;
        }
        pendingSource = null;
        var slot = (int) (pendingIndex & (WINDOW - 1));
        source.indexes[slot] = pendingIndex;
        source.tags[slot] = tag(protectedPacket);
        if (pendingIndex > source.highest) {
            source.highest = pendingIndex;
        }
    }

    /// {@return whether the packet [#admit(ByteBuffer, int)] last answered [Admission#REPEAT] for, protected again,
    /// carries the tag of the packet first protected under its index, and so the same bytes}
    ///
    /// @param protectedPacket the packet protected again, from its position to its limit
    boolean matches(ByteBuffer protectedPacket) {
        var source = pendingSource;
        if (source == null) {
            return false;
        }
        pendingSource = null;
        return source.tags[(int) (pendingIndex & (WINDOW - 1))] == tag(protectedPacket);
    }

    /// {@return the last [#tagBytes] bytes of a protected packet, which end its authentication tag, whatever the
    /// buffer's byte order}
    private long tag(ByteBuffer protectedPacket) {
        var end = protectedPacket.limit();
        var tag = 0L;
        for (var position = end - tagBytes; position < end; position++) {
            tag = (tag << 8) | (protectedPacket.get(position) & 0xFF);
        }
        return tag;
    }

    /// Forgets the record of an SSRC, which the caller never protects a packet of again.
    ///
    /// @param ssrc the SSRC, an unsigned 32-bit value
    void remove(long ssrc) {
        var mask = sources.length - 1;
        var slot = (int) mix(ssrc) & mask;
        while (sources[slot] != null && sources[slot].ssrc != ssrc) {
            slot = (slot + 1) & mask;
        }
        if (sources[slot] == null) {
            return;
        }
        if (pendingSource == sources[slot]) {
            pendingSource = null;
        }
        sources[slot] = null;
        size--;
        // backward-shift deletion: move each later entry of the probe run into the gap when its home slot does not
        // lie between the gap and itself, so every lookup still finds it before an empty slot
        var gap = slot;
        var next = (gap + 1) & mask;
        while (sources[next] != null) {
            var home = (int) mix(sources[next].ssrc) & mask;
            var fits = gap <= next ? (home <= gap || home > next) : (home <= gap && home > next);
            if (fits) {
                sources[gap] = sources[next];
                sources[next] = null;
                gap = next;
            }
            next = (next + 1) & mask;
        }
    }

    /// {@return the SSRCs the guard keeps a record of}
    int size() {
        return size;
    }

    /// {@return the source of an SSRC, created on first use}
    private Source source(long ssrc) {
        var mask = sources.length - 1;
        var slot = (int) mix(ssrc) & mask;
        while (true) {
            var current = sources[slot];
            if (current == null) {
                break;
            }
            if (current.ssrc == ssrc) {
                return current;
            }
            slot = (slot + 1) & mask;
        }
        if (2 * (size + 1) > sources.length) {
            grow();
            return source(ssrc);
        }
        var created = new Source(ssrc);
        sources[slot] = created;
        size++;
        return created;
    }

    /// Doubles [#sources], re-placing every source.
    private void grow() {
        var old = sources;
        sources = new Source[old.length * 2];
        var mask = sources.length - 1;
        for (var source : old) {
            if (source != null) {
                var slot = (int) mix(source.ssrc) & mask;
                while (sources[slot] != null) {
                    slot = (slot + 1) & mask;
                }
                sources[slot] = source;
            }
        }
    }

    /// {@return the unsigned 32-bit field at `offset` in `packet`, read in network byte order whatever the buffer's
    /// order}
    static long networkInt(ByteBuffer packet, int offset) {
        var value = packet.getInt(offset);
        return Integer.toUnsignedLong(packet.order() == ByteOrder.BIG_ENDIAN ? value : Integer.reverseBytes(value));
    }

    /// {@return the unsigned 16-bit field at `offset` in `packet`, read in network byte order whatever the buffer's
    /// order}
    static int networkShort(ByteBuffer packet, int offset) {
        var value = packet.getShort(offset);
        return Short.toUnsignedInt(packet.order() == ByteOrder.BIG_ENDIAN ? value : Short.reverseBytes(value));
    }

    /// The 64-bit finalizer of MurmurHash3, which spreads every input bit over the result.
    private static long mix(long value) {
        value ^= value >>> 33;
        value *= 0xFF51AFD7ED558CCDL;
        value ^= value >>> 33;
        value *= 0xC4CEB9FE1A85EC53L;
        return value ^ (value >>> 33);
    }

    /// The indexes one SSRC protected and the tags of their packets.
    private static final class Source {
        /// The SSRC.
        final long ssrc;

        /// The index of each slot's packet, `index & (WINDOW - 1)` being the slot, or `-1` for none.
        final long[] indexes = new long[WINDOW];

        /// The kept bytes of the authentication tag of each slot's packet.
        final long[] tags = new long[WINDOW];

        /// The highest index protected, or `-1` before the first.
        long highest = -1;

        Source(long ssrc) {
            this.ssrc = ssrc;
            java.util.Arrays.fill(indexes, -1);
        }
    }
}
