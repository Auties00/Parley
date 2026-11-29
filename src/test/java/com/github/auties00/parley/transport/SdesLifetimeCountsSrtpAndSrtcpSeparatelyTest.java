package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

/// RFC 4568 section 6.1: a key's lifetime is "the maximum number of SRTP or SRTCP packets using that master key",
/// and "the number of SRTP packets and the number of SRTCP packets each have to be less than the lifetime". A key of
/// lifetime 4 may therefore protect 3 SRTP and 3 SRTCP packets, in each direction.
class SdesLifetimeCountsSrtpAndSrtcpSeparatelyTest {
    @Test
    @DisplayName("a key of lifetime 4 sends 3 RTP and 3 RTCP packets")
    void sendSide() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 11);
        var limited = SdesCrypto.parse(keys.first(suite).value() + "|4");
        var link = new MemoryLink();
        var left = SrtpTransport.sdes(link.left, limited, keys.second(suite));
        var right = SrtpTransport.sdes(link.right, keys.second(suite), limited);
        try (var pair = SrtpTransportTest.Pair.wire(left, right, link)) {
            for (var sequence = 0; sequence < 3; sequence++) {
                var rtp = SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(1, sequence, 20), 32);
                assertDoesNotThrow(() -> left.sendRtp(rtp), "RTP " + sequence);
            }
            for (var count = 0; count < 3; count++) {
                var rtcp = SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(1), 32);
                assertDoesNotThrow(() -> left.sendRtcp(rtcp), "RTCP " + count);
            }
        }
    }

    @Test
    @DisplayName("a peer key of lifetime 4 delivers 3 RTP and 3 RTCP packets")
    void receiveSide() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 12);
        var link = new MemoryLink();
        var sender = SrtpTransport.sdes(link.left, keys.first(suite), keys.second(suite));
        var receiver = SrtpTransport.sdes(link.right, keys.second(suite),
                SdesCrypto.parse(keys.first(suite).value() + "|4"));
        try (var pair = SrtpTransportTest.Pair.wire(sender, receiver, link)) {
            for (var sequence = 0; sequence < 3; sequence++) {
                sender.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(1, sequence, 20), 32));
                assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS));
            }
            for (var count = 0; count < 3; count++) {
                sender.sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(1), 32));
                assertNotNull(pair.rtcpAtRight().poll(5, TimeUnit.SECONDS), "RTCP " + count);
            }
            assertEquals(0, receiver.statistics().unkeyedPackets());
        }
    }
}
