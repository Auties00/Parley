package com.github.auties00.parley.it;

import java.nio.ByteBuffer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/// Reads the fixed header of an RTP datagram as RFC 3550 lays it out, independently of Parley's parser, so a judge
/// that places a datagram in its stream by its sequence number and timestamp does not move together with Parley when
/// Parley misreads them.
///
/// @spec https://www.rfc-editor.org/rfc/rfc3550.html#section-5.1 RFC 3550 section 5.1: RTP Fixed Header Fields
final class RtpHeaders {
    /// The length of the fixed header, before the CSRC list.
    private static final int FIXED_LENGTH = 12;

    private RtpHeaders() {
    }

    /// {@return the sequence number of a datagram, bytes 2 and 3}
    static int sequence(byte[] datagram) {
        checkVersion(datagram);
        return (datagram[2] & 0xFF) << 8 | datagram[3] & 0xFF;
    }

    /// {@return the timestamp of a datagram, bytes 4 to 7, unsigned}
    static long timestamp(byte[] datagram) {
        checkVersion(datagram);
        return (datagram[4] & 0xFFL) << 24 | (datagram[5] & 0xFFL) << 16 | (datagram[6] & 0xFFL) << 8
                | datagram[7] & 0xFFL;
    }

    /// {@return the payload of a datagram: after the CSRC list and the header extension, before the padding}
    static ByteBuffer payload(byte[] datagram) {
        checkVersion(datagram);
        var offset = FIXED_LENGTH + 4 * (datagram[0] & 0x0F);
        if ((datagram[0] & 0x10) != 0) {
            assertTrue(datagram.length >= offset + 4, "a header extension within the datagram");
            offset += 4 + 4 * ((datagram[offset + 2] & 0xFF) << 8 | datagram[offset + 3] & 0xFF);
        }
        var end = datagram.length;
        if ((datagram[0] & 0x20) != 0) {
            end -= datagram[datagram.length - 1] & 0xFF;
        }
        assertTrue(offset <= end, "a payload within the datagram");
        return ByteBuffer.wrap(datagram, offset, end - offset).slice();
    }

    private static void checkVersion(byte[] datagram) {
        assertTrue(datagram.length >= FIXED_LENGTH, "a datagram of " + datagram.length + " bytes, shorter than an RTP"
                + " header");
        assertEquals(2, (datagram[0] & 0xFF) >>> 6, "RTP version 2");
    }
}
