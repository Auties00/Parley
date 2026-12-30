package com.github.auties00.parley.harness.trace.subjects;

import java.util.ArrayList;
import java.util.List;

/// The readings of the wire and the RFC rules [DtlsSrtpSubject] judges Parley by, written from the RFCs and never from
/// Parley's own code: the DTLS record headers of a datagram (RFC 6347 section 4.1, RFC 9147 section 4), the epoch a
/// DTLS 1.3 unified header names (RFC 9147 section 4.2.2), and the SRTP packet index a receiver estimates (RFC 3711
/// section 3.3.1 and Appendix A).
final class DtlsSrtpOracles {
    /// The bytes of a DTLS 1.2 and DTLS 1.3 plaintext record header: type, version, epoch, sequence number, length
    /// (RFC 6347 section 4.1).
    static final int PLAINTEXT_HEADER = 13;

    /// The highest packet index RFC 3711 allows, `2^48 - 1`.
    static final long MAX_INDEX = (1L << 48) - 1;

    private DtlsSrtpOracles() {
        throw new AssertionError("DtlsSrtpOracles cannot be instantiated");
    }

    /// One record header of a datagram.
    ///
    /// @param unified  whether it is a DTLS 1.3 unified header (first bits `001`, RFC 9147 section 4)
    /// @param type     the content type of a plaintext header, `-1` for a unified one, whose type is encrypted
    /// @param epoch    the epoch of a plaintext header; the two low bits of the epoch of a unified one
    /// @param sequence the 48-bit sequence number of a plaintext header, `-1` for a unified one, whose sequence number
    ///                 is encrypted (RFC 9147 section 4.2.3)
    record Header(boolean unified, int type, int epoch, long sequence) {
    }

    /// {@return the record headers of a datagram, in order, or `null` when the datagram does not parse as DTLS: a
    /// first byte that opens no record, a length past its end, or a unified header with a connection id, whose length
    /// this reading does not know}
    ///
    /// A plaintext header is 13 bytes (RFC 6347 section 4.1): type, a 16-bit version, a 16-bit epoch, a 48-bit
    /// sequence number and a 16-bit length. A unified header (RFC 9147 section 4) is one byte `001CSLEE`, a
    /// connection id when `C` is set, an 8- or 16-bit sequence number (`S`), a 16-bit length when `L` is set, and
    /// without it the record runs to the end of the datagram.
    ///
    /// @param datagram the datagram
    static List<Header> headers(byte[] datagram) {
        var headers = new ArrayList<Header>();
        var offset = 0;
        while (offset < datagram.length) {
            var first = datagram[offset] & 0xFF;
            if ((first & 0xE0) == 0x20) {
                if ((first & 0x10) != 0) {
                    return null;
                }
                var sequenceBytes = (first & 0x08) != 0 ? 2 : 1;
                var hasLength = (first & 0x04) != 0;
                var header = 1 + sequenceBytes + (hasLength ? 2 : 0);
                if (offset + header > datagram.length) {
                    return null;
                }
                int length;
                if (hasLength) {
                    var at = offset + 1 + sequenceBytes;
                    length = (datagram[at] & 0xFF) << 8 | datagram[at + 1] & 0xFF;
                } else {
                    length = datagram.length - offset - header;
                }
                if (offset + header + length > datagram.length) {
                    return null;
                }
                headers.add(new Header(true, -1, first & 0x03, -1));
                offset += header + length;
            } else if (first >= 20 && first <= 26) {
                if (offset + PLAINTEXT_HEADER > datagram.length) {
                    return null;
                }
                var epoch = (datagram[offset + 3] & 0xFF) << 8 | datagram[offset + 4] & 0xFF;
                var sequence = 0L;
                for (var i = 5; i < 11; i++) {
                    sequence = sequence << 8 | datagram[offset + i] & 0xFF;
                }
                var length = (datagram[offset + 11] & 0xFF) << 8 | datagram[offset + 12] & 0xFF;
                if (offset + PLAINTEXT_HEADER + length > datagram.length) {
                    return null;
                }
                headers.add(new Header(false, first, epoch, sequence));
                offset += PLAINTEXT_HEADER + length;
            } else {
                return null;
            }
        }
        return headers;
    }

    /// {@return the epoch that the two low bits of a unified header name, given the newest epoch of the sender so
    /// far}: the value with those low bits that is closest to `current` and at most one past it, since a sender moves
    /// one epoch at a time and never sends under a newer one before its `KeyUpdate` is acknowledged (RFC 9147
    /// sections 4.2.2 and 8)
    ///
    /// @param lowBits the two low bits
    /// @param current the newest epoch the sender used so far
    static long epoch(int lowBits, long current) {
        var base = current - Math.floorMod(current, 4);
        long best = -1;
        for (var candidate = base - 4 + lowBits; candidate <= current + 1; candidate += 4) {
            if (candidate >= 0 && (best < 0 || Math.abs(candidate - current) <= Math.abs(best - current))) {
                best = candidate;
            }
        }
        return best;
    }

    /// {@return the packet index an SRTP receiver estimates for a sequence number, or `-1` when the estimate is no
    /// index}: RFC 3711 Appendix A, from the highest index authenticated so far, `s_l` its low 16 bits and `ROC` the
    /// rest, `v` being `ROC - 1`, `ROC` or `ROC + 1`
    ///
    /// @param highest  the highest index the receiver authenticated, `-1` for none: the rollover counter is then 0
    ///                 (RFC 3711 section 3.3.1)
    /// @param sequence the packet's 16-bit sequence number
    static long estimate(long highest, int sequence) {
        if (highest < 0) {
            return sequence;
        }
        var roc = highest >>> 16;
        var sl = (int) (highest & 0xFFFF);
        long v;
        if (sl < 32_768) {
            v = sequence - sl > 32_768 ? roc - 1 : roc;
        } else {
            v = sl - 32_768 > sequence ? roc + 1 : roc;
        }
        if (v < 0 || v > 0xFFFF_FFFFL) {
            return -1;
        }
        return v << 16 | sequence;
    }

    /// {@return the most a DTLS handshake may take, in nanoseconds, under the retransmission rule of RFC 9147 section
    /// 5.8.2 and RFC 6347 section 4.2.4.1, with a factor of 2}
    ///
    /// The handshake needs `trips` one-way trips of at most `oneWayNanos` each. Each expiry of a retransmission timer
    /// waits at most the timer, which starts at `initialNanos` and doubles at each expiry up to `capNanos`; the
    /// timers expire at most once for each lost datagram, plus, on each trip, the expiries a round trip at least as
    /// long as the timer causes before the timer has grown past it (none when the initial timer is longer than two
    /// trips), so the waits are at most the first `losses + trips * that` timer values, which a single timer bounds
    /// since they double. On a path that loses nothing and is quicker than the timer the bound is twice the trips.
    ///
    /// @param trips        the one-way trips of the handshake
    /// @param oneWayNanos  the longest one-way travel of a datagram
    /// @param losses       the datagrams the links lost
    /// @param initialNanos the initial retransmission timer
    /// @param capNanos     the largest retransmission timer
    static long handshakeBound(int trips, long oneWayNanos, long losses, long initialNanos, long capNanos) {
        var spurious = 0;
        while (initialNanos * (1L << spurious) <= 2 * oneWayNanos && spurious < 30) {
            spurious++;
        }
        var expiries = losses + (long) trips * spurious;
        long waits = 0;
        var timer = initialNanos;
        for (long i = 0; i < expiries; i++) {
            waits += timer;
            timer = Math.min(capNanos, timer * 2);
            if (waits > Long.MAX_VALUE / 4) {
                break;
            }
        }
        return 2 * (trips * oneWayNanos + waits);
    }
}
