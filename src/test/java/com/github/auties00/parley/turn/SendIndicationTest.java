package com.github.auties00.parley.turn;

import com.github.auties00.parley.fuzz.FuzzInputs;
import com.github.auties00.parley.stun.StunAttribute;
import com.github.auties00.parley.stun.StunClass;
import com.github.auties00.parley.stun.StunMessage;
import com.github.auties00.parley.stun.StunMethod;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// The Send indication framed in place: for random peers of both families, datagram lengths and `DONT-FRAGMENT`, the
/// framed bytes decode to the indication [StunMessage#indication] builds from the same attributes, and re-encode to
/// exactly the same bytes. The cases come from [com.github.auties00.parley.fuzz.FuzzInputs], so the nightly campaign
/// varies them.
@DisplayName("SendIndication")
class SendIndicationTest {
    @Test
    @DisplayName("frames the bytes StunMessage encodes for the same indication, for both families and every padding")
    void matchesStunMessage() throws Exception {
        var random = FuzzInputs.random(0x5E9D_0010L);
        var destination = ByteBuffer.allocateDirect(20 + 0xFFFF);
        for (var round = 0; round < FuzzInputs.iterations(5_000); round++) {
            var raw = new byte[random.nextBoolean() ? 4 : 16];
            random.nextBytes(raw);
            var peer = new InetSocketAddress(InetAddress.getByAddress(raw), random.nextInt(65536));
            var dontFragment = random.nextBoolean();
            var payload = new byte[round % 97 == 0 ? TurnAllocation.MAX_DATA : random.nextInt(1500)];
            random.nextBytes(payload);
            var data = ByteBuffer.wrap(payload);
            destination.clear();
            SendIndication.encodeInto(destination, peer, dontFragment, data);
            assertFalse(data.hasRemaining(), "the datagram is consumed");
            destination.flip();
            assertEquals(SendIndication.length(peer, payload.length, dontFragment), destination.remaining());
            var framed = ByteBuffer.allocate(destination.remaining()).put(destination).flip();
            var decoded = StunMessage.decode(framed.duplicate());
            assertEquals(StunClass.INDICATION, decoded.messageClass());
            assertEquals(StunMethod.SEND, decoded.method());
            assertEquals(peer, decoded.attribute(StunAttribute.XorPeerAddress.class).orElseThrow().address());
            assertEquals(dontFragment, decoded.has(StunAttribute.DontFragment.class));
            assertEquals(ByteBuffer.wrap(payload), decoded.attribute(StunAttribute.Data.class).orElseThrow().value());
            var attributes = dontFragment
                    ? List.<StunAttribute>of(new StunAttribute.XorPeerAddress(peer), new StunAttribute.DontFragment(),
                    new StunAttribute.Data(ByteBuffer.wrap(payload)))
                    : List.<StunAttribute>of(new StunAttribute.XorPeerAddress(peer), new StunAttribute.Data(ByteBuffer.wrap(payload)));
            var reference = StunMessage.of(StunClass.INDICATION, StunMethod.SEND, decoded.transactionId(), attributes)
                    .encode(false);
            assertEquals(reference, framed, "the framed bytes differ from StunMessage's");
        }
    }

    @Test
    @DisplayName("refuses an unresolved peer")
    void unresolved() {
        assertThrows(IllegalArgumentException.class, () -> SendIndication.encodeInto(ByteBuffer.allocate(128),
                InetSocketAddress.createUnresolved("peer.invalid", 9), false, ByteBuffer.allocate(4)));
    }
}
