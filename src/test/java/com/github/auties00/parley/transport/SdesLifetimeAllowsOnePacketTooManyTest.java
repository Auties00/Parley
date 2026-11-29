package com.github.auties00.parley.transport;

import com.github.auties00.parley.dtls.MemoryLink;
import com.github.auties00.parley.sdp.SdesCrypto;
import com.github.auties00.srtp.SrtpCryptoSuite;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/// RFC 4568 section 6.1: the lifetime is the "maximum number of SRTP or SRTCP packets using that master key (i.e.,
/// the number of SRTP packets and the number of SRTCP packets each have to be less than the lifetime)", and an
/// endpoint "MUST NOT accept incoming packets that violate the policy (e.g., after the master key lifetime has
/// expired)". A key of lifetime 4 therefore protects 3 SRTP and 3 SRTCP packets and no fourth of either, in each
/// direction.
class SdesLifetimeAllowsOnePacketTooManyTest {
    @Test
    @DisplayName("a key of lifetime 4 refuses to protect a fourth RTP or RTCP packet")
    void sendSide() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 21);
        var limited = SdesCrypto.parse(keys.first(suite).value() + "|4");
        var link = new MemoryLink();
        var left = SrtpTransport.sdes(link.left, limited, keys.second(suite));
        var right = SrtpTransport.sdes(link.right, keys.second(suite), limited);
        try (var pair = SrtpTransportTest.Pair.wire(left, right, link)) {
            for (var sequence = 0; sequence < 3; sequence++) {
                left.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(1, sequence, 20), 32));
                left.sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(1), 32));
            }
            assertThrows(IOException.class,
                    () -> left.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(1, 3, 20), 32)),
                    "a fourth RTP packet under a key of lifetime 4");
            assertThrows(IOException.class,
                    () -> left.sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(1), 32)),
                    "a fourth RTCP packet under a key of lifetime 4");
        }
    }

    @Test
    @DisplayName("a peer key of lifetime 4 delivers no fourth RTP or RTCP packet")
    void receiveSide() throws Exception {
        var suite = SrtpCryptoSuite.AES_CM_128_HMAC_SHA1_80;
        var keys = SrtpTransportTest.Keys.of(suite, 22);
        var link = new MemoryLink();
        var sender = SrtpTransport.sdes(link.left, keys.first(suite), keys.second(suite));
        var receiver = SrtpTransport.sdes(link.right, keys.second(suite),
                SdesCrypto.parse(keys.first(suite).value() + "|4"));
        try (var pair = SrtpTransportTest.Pair.wire(sender, receiver, link)) {
            for (var sequence = 0; sequence < 3; sequence++) {
                sender.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(1, sequence, 20), 32));
                assertNotNull(pair.rtpAtRight().poll(5, TimeUnit.SECONDS), "RTP " + sequence);
                sender.sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(1), 32));
                assertNotNull(pair.rtcpAtRight().poll(5, TimeUnit.SECONDS), "RTCP " + sequence);
            }
            sender.sendRtp(SrtpTransportTest.withTailroom(SrtpTransportTest.rtp(1, 3, 20), 32));
            sender.sendRtcp(SrtpTransportTest.withTailroom(SrtpTransportTest.senderReport(1), 32));
            assertNull(pair.rtpAtRight().poll(1, TimeUnit.SECONDS), "a fourth RTP packet was delivered");
            assertNull(pair.rtcpAtRight().poll(1, TimeUnit.SECONDS), "a fourth RTCP packet was delivered");
            assertEquals(2, receiver.statistics().unkeyedPackets());
        }
    }
}
