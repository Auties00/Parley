package com.github.auties00.parley.stun;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/// An address attribute of family IPv6 (0x02) holding an IPv4-mapped address (`::ffff:a.b.c.d`) keeps its family
/// through decode and re-encode (RFC 8489 sections 14.1 and 14.2 make the family part of the value).
@DisplayName("IPv4-mapped IPv6 address attributes")
class StunIpv4MappedAddressFamilyTest {
    @Test
    @DisplayName("an IPv6-family XOR-PEER-ADDRESS keeps its family through decode and re-encode")
    void familyKept() throws Exception {
        var id = StunTransactionId.of(new byte[12]);
        // ::ffff:192.0.2.1 XORed with the cookie then the zero transaction id; port 4444 XORed with 0x2112
        var mapped = HexFormat.of().parseHex("00000000000000000000ffffc0000201");
        var mask = HexFormat.of().parseHex("2112a442000000000000000000000000");
        var xored = new byte[16];
        for (var i = 0; i < 16; i++) {
            xored[i] = (byte) (mapped[i] ^ mask[i]);
        }
        var value = ByteBuffer.allocate(20).put((byte) 0).put((byte) 0x02)
                .putShort((short) (4444 ^ 0x2112)).put(xored).flip();
        var message = ByteBuffer.allocate(20 + 24)
                .putShort((short) 0x0017).putShort((short) 24).putInt(StunMessage.MAGIC_COOKIE).put(new byte[12])
                .putShort((short) StunAttribute.XorPeerAddress.TYPE).putShort((short) 20).put(value).flip();
        var decoded = StunMessage.decode(message);
        var peer = decoded.attribute(StunAttribute.XorPeerAddress.class).orElseThrow();
        assertEquals(StunAddressFamily.IPV6, StunAddressFamily.of(peer.address().getAddress()),
                "an IPv6-family address attribute decoded as " + peer.address());
        var reencoded = StunMessage.of(StunClass.INDICATION, StunMethod.DATA, id, List.of(peer)).encode(false);
        var bytes = new byte[reencoded.remaining()];
        reencoded.get(bytes);
        message.rewind();
        var original = new byte[message.remaining()];
        message.get(original);
        assertArrayEquals(original, bytes, "the re-encoded attribute differs from the one decoded");
    }
}
