package com.github.auties00.parley.rtp.rtcp;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// Covers the feedback control information some senders append to a [PictureLossIndication], which RFC 4585 does not
/// define: it is kept as [PictureLossIndication#extraFci()] instead of being dropped, so the PLI round-trips.
@DisplayName("PLI extra feedback control information")
class PictureLossIndicationExtraFciTest {
    @Test
    @DisplayName("keeps the word a 16-byte PLI carries after its SSRCs and writes it back")
    void sixteenBytes() throws RtcpFormatException {
        // A PLI of three words after the header: the two SSRCs and a request sequence number
        var wire = ByteBuffer.allocate(16).putInt(0x81CE0003).putInt(0x11).putInt(0x22).putInt(0x0000_0007).flip();
        var pli = assertInstanceOf(PictureLossIndication.class, RtcpPacket.parseCompound(wire).getFirst());
        assertEquals(0x11, pli.senderSsrc());
        assertEquals(0x22, pli.mediaSsrc());
        assertEquals(ByteBuffer.wrap(new byte[]{0, 0, 0, 7}), pli.extraFci());
        assertEquals(16, pli.encodedLength());
        assertEquals(wire, RtcpPacket.encodeCompound(List.of(pli), 0));
    }

    @Test
    @DisplayName("parses a 12-byte PLI with no extra information, equal to one built from its SSRCs")
    void rfc4585() throws RtcpFormatException {
        var pli = new PictureLossIndication(0x11, 0x22);
        var parsed = RtcpPacket.parseCompound(RtcpPacket.encodeCompound(List.of(pli), 0)).getFirst();
        assertEquals(pli, parsed);
        assertFalse(pli.extraFci().hasRemaining());
        assertEquals(12, pli.encodedLength());
    }

    @Test
    @DisplayName("copies the extra information, refuses a length that is not whole words, and pads a padded PLI")
    void validation() throws RtcpFormatException {
        var source = ByteBuffer.wrap(new byte[]{1, 2, 3, 4});
        var pli = new PictureLossIndication(1, 2, source);
        source.put(0, (byte) 9);
        assertEquals(ByteBuffer.wrap(new byte[]{1, 2, 3, 4}), pli.extraFci());
        assertThrows(IllegalArgumentException.class, () -> new PictureLossIndication(1, 2, ByteBuffer.allocate(3)));
        // The padding bit set and two of the last word's bytes padding, leaving two bytes of extra information
        var padded = ByteBuffer.allocate(16).putInt(0xA1CE0003).putInt(1).putInt(2).putInt(0x0506_0002).flip();
        var parsed = assertInstanceOf(PictureLossIndication.class, RtcpPacket.parseCompound(padded).getFirst());
        assertEquals(ByteBuffer.wrap(new byte[]{5, 6, 0, 0}), parsed.extraFci());
    }
}
