package com.github.auties00.parley.transport;

import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/// Closing an [SrtpTransport] leaves its path open, so the peer's packets keep arriving; each one the closed
/// transport drops is counted as unkeyed, as [RtpTransportStatistics] promises for every packet dropped on receipt.
@DisplayName("SrtpTransport drops after close")
class SrtpDropAfterCloseCountedTest {
    @Test
    @DisplayName("counts a packet the closed transport drops as unkeyed and in no received counter")
    void droppedAfterCloseIsCounted() throws Exception {
        try (var pair = SrtpTransportTest.Pair.sdes(SrtpCryptoSuite.AEAD_AES_128_GCM, SrtpOptions.DEFAULT)) {
            pair.left().sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, 1, 10)));
            assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            pair.right().close();
            pair.left().sendRtp(ByteBuffer.wrap(SrtpTransportTest.rtp(1, 2, 10)));
            // the link delivers on a thread of its own
            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
            while (pair.right().statistics().unkeyedPackets() == 0 && System.nanoTime() < deadline) {
                Thread.sleep(10);
            }
            var statistics = pair.right().statistics();
            assertEquals(1, statistics.unkeyedPackets());
            assertEquals(1, statistics.rtpPacketsReceived());
            assertEquals(0, statistics.authenticationFailures() + statistics.replayedPackets()
                    + statistics.malformedPackets());
        }
    }
}
