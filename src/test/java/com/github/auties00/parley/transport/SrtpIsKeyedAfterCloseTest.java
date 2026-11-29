package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.nio.channels.ClosedChannelException;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// [SrtpTransport#isKeyed()] answers whether the transport is keyed and can send; a closed transport wiped its keys
/// and refuses every send.
@DisplayName("SrtpTransport.isKeyed after close")
class SrtpIsKeyedAfterCloseTest {
    @Test
    @DisplayName("a closed transport, which refuses every send, does not report itself keyed")
    void closedIsNotKeyed() {
        try (var pair = SrtpTransportTest.Pair.sdes(SrtpCryptoSuite.AEAD_AES_128_GCM, SrtpOptions.DEFAULT)) {
            pair.left().close();
            assertThrows(ClosedChannelException.class,
                    () -> pair.left().sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, 1, 1))));
            assertFalse(pair.left().isKeyed(), "isKeyed() says the closed transport can send");
        }
    }
}
